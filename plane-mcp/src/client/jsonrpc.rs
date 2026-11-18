// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OUTBOUND WIRE for MCP revision `2026-07-28`: the JSON-RPC envelope busbar sends to an
//! upstream, and how its answer is read.
//!
//! The `_meta` keys and the mirror headers are `crate::codec`'s, the ones the ingress enforces, so
//! a request busbar sends satisfies the MUSTs busbar enforces. There is no session: every request
//! is self-describing. `params.name` is the UN-namespaced tool (busbar's `{server}_{tool}` is its
//! own). An upstream's `InputRequiredResult` is relayed to the caller only under the operator's
//! per-server grant ([`ServerRequestGrants`], deny by default), re-read every round.
//!
//! No value is held as a tree here. A request's `params` is a borrowed struct written in key order
//! (the order the facade writes an object in) around the bytes of the caller's arguments; an answer
//! is read where it lies and its `result` is kept as the bytes [`Raw`] holds.

use crate::codec::wire_json::{int, member, raw_at, same_id, text, valid};
use crate::codec::{H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::identity::ToolKey;
use crate::raw::Raw;
use busbar_contract::json;
use busbar_contract::spans::{self, Span};
use serde::ser::Error as _;
use serde::{Serialize, Serializer};

/// A request busbar is about to send: everything, serialized, in one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundRequest {
    /// The upstream endpoint the request is sent to.
    pub url: String,
    /// Header name/value pairs, lower-cased names, in the order they will be written.
    pub headers: Vec<(String, String)>,
    /// The serialized JSON-RPC body.
    pub body: Vec<u8>,
}

/// WHICH client capabilities the outbound `_meta` declares: one flag per capability busbar can
/// genuinely answer for THIS server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvertisedCaps {
    /// Declare `roots`: the operator grants it to this server AND this caller declared it.
    pub roots: bool,
    /// Declare `sampling`: as `roots`.
    pub sampling: bool,
    /// Declare `elicitation`: as `roots`.
    pub elicitation: bool,
    /// The CALLER asked for progress, so busbar's own token rides `_meta`.
    pub progress: bool,
}

/// `{}`, written for a capability a request declares.
#[derive(Serialize)]
struct Declared {}

/// The client capabilities a request's `_meta` declares, in key order.
#[derive(Serialize)]
struct Capabilities {
    #[serde(skip_serializing_if = "Option::is_none")]
    elicitation: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roots: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampling: Option<Declared>,
}

/// A request's `_meta`, its members in key order.
#[derive(Serialize)]
struct Meta<'a> {
    #[serde(rename = "io.modelcontextprotocol/clientCapabilities")]
    capabilities: Capabilities,
    #[serde(rename = "io.modelcontextprotocol/protocolVersion")]
    protocol_version: &'static str,
    #[serde(rename = "progressToken", skip_serializing_if = "Option::is_none")]
    progress_token: Option<ProgressToken<'a>>,
}

impl<'a> Meta<'a> {
    fn of(advertise: AdvertisedCaps, request_id: &'a Raw) -> Self {
        let declared = |on: bool| on.then_some(Declared {});
        Self {
            capabilities: Capabilities {
                elicitation: declared(advertise.elicitation),
                roots: declared(advertise.roots),
                sampling: declared(advertise.sampling),
            },
            protocol_version: PROTOCOL_VERSION,
            progress_token: advertise.progress.then_some(ProgressToken(request_id)),
        }
    }
}

/// The `params` of a `tools/call`, its members in key order (`_meta`, `arguments`,
/// `inputResponses`, `name`, `requestState`): the object the facade writes for them.
#[derive(Serialize)]
struct CallParams<'a> {
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
    arguments: &'a Raw,
    #[serde(rename = "inputResponses", skip_serializing_if = "Option::is_none")]
    input_responses: Option<Written<'a>>,
    name: &'a str,
    #[serde(rename = "requestState", skip_serializing_if = "Option::is_none")]
    request_state: Option<Written<'a>>,
}

/// The `params` of a `tools/list`: `_meta`, then the page's `cursor`.
#[derive(Serialize)]
struct ListParams<'a> {
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<&'a str>,
}

/// A value already written by the facade, written again as it is.
struct Written<'a>(&'a [u8]);

impl Serialize for Written<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let lazy: json::LazyValue<'_> = json::parse(self.0).map_err(S::Error::custom)?;
        lazy.serialize(serializer)
    }
}

/// Build a `tools/call` for `key` against `url`.
///
/// `authorization` is the already-planned credential header value: this builder never sees the
/// caller's busbar key. `continuation` is the caller's answer to a relayed `InputRequiredResult`
/// (its `inputResponses` and the upstream's `requestState`), echoed onto the retry; `None` is every
/// first round. `advertise` declares the client capabilities in `_meta`.
/// A call whose complete stdio identity may be a JSON-RPC string instead of a legacy number.
pub fn tools_call_id(
    url: &str,
    key: &ToolKey<'_>,
    arguments: &Raw,
    request_id: &Raw,
    authorization: Option<&str>,
    advertise: AdvertisedCaps,
    continuation: Option<&Raw>,
) -> OutboundRequest {
    let name = key.tool();
    let held = continuation.map(Raw::as_bytes);
    let of = |member_name: &str| {
        held.and_then(|doc| member(doc, 0, member_name).map(|span| Written(span.of(doc))))
    };
    let params = CallParams {
        meta: Meta::of(advertise, request_id),
        arguments,
        input_responses: of("inputResponses"),
        name,
        request_state: of("requestState"),
    };
    // As `json(&params)`: a document that cannot be written is written as nothing.
    let body = busbar_contract::jsonrpc::request_bytes(
        request_id.as_bytes(),
        "tools/call",
        Some(&crate::codec::json(&params)),
    );
    envelope(url, "tools/call", Some(name), body, authorization)
}

/// The progress token corresponding to the exact typed id sent to a child: `busbar-` and the id
/// (a string's own text, anything else as written).
#[derive(Clone, Copy)]
pub struct ProgressToken<'a>(pub &'a Raw);

impl std::fmt::Display for ProgressToken<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.0.as_bytes();
        match text(id, Span::new(0, id.len())) {
            Some(text) => write!(f, "busbar-{text}"),
            None => write!(f, "busbar-{}", self.0.as_text()),
        }
    }
}

impl Serialize for ProgressToken<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Build a `tools/list` for one server: the request an operator `connect` and a call's
/// verify-on-call fetch send a member over HTTP (`crate::plane_door`), and the one a stdio child is
/// asked over its pipe (`crate::plane_door`'s program leg).
pub fn tools_list(url: &str, request_id: u64, authorization: Option<&str>) -> OutboundRequest {
    tools_list_id(url, &Raw::of(&request_id), authorization)
}

/// A `tools/list` whose correlation id may be a full ticket's JSON-RPC string id.
pub fn tools_list_id(
    url: &str,
    request_id: &impl Serialize,
    authorization: Option<&str>,
) -> OutboundRequest {
    let body = list_body(&Raw::of(request_id), None);
    envelope(url, "tools/list", None, body, authorization)
}

/// The next page of a `tools/list`: the same request, asked from the member's own `cursor`.
pub fn tools_list_page(url: &str, request_id: &impl Serialize, cursor: &str) -> OutboundRequest {
    let body = list_body(&Raw::of(request_id), Some(cursor));
    envelope(url, "tools/list", None, body, None)
}

fn list_body(request_id: &Raw, cursor: Option<&str>) -> Vec<u8> {
    let params = ListParams {
        meta: Meta::of(AdvertisedCaps::default(), request_id),
        cursor,
    };
    busbar_contract::jsonrpc::request_bytes(
        request_id.as_bytes(),
        "tools/list",
        Some(&crate::codec::json(&params)),
    )
}

/// The shared envelope: the mirrored headers this revision REQUIRES, written from the same values
/// that went into the body so they cannot disagree.
pub fn envelope(
    url: &str,
    method: &str,
    name: Option<&str>,
    body: Vec<u8>,
    authorization: Option<&str>,
) -> OutboundRequest {
    let mut headers = vec![
        (
            crate::cold::text("content-type"),
            crate::cold::text("application/json"),
        ),
        // An event stream is a permitted content type for the RESPONSE to a POST.
        (
            crate::cold::text("accept"),
            crate::cold::text("application/json, text/event-stream"),
        ),
        (
            crate::cold::text(H_PROTOCOL_VERSION),
            crate::cold::text(PROTOCOL_VERSION),
        ),
        (crate::cold::text(H_MCP_METHOD), crate::cold::text(method)),
    ];
    if let Some(name) = name {
        headers.push((crate::cold::text(H_MCP_NAME), encode_sentinel(name)));
    }
    if let Some(auth) = authorization {
        headers.push((
            crate::cold::text("authorization"),
            crate::cold::fmt(format_args!("Bearer {auth}")),
        ));
    }
    OutboundRequest {
        url: crate::cold::text(url),
        headers,
        body,
    }
}

/// Encode a name for a mirror header using this revision's `=?base64?…?=` sentinel when the value
/// is not plain visible ASCII (or holds `=` or `?`).
pub fn encode_sentinel(name: &str) -> String {
    use base64::Engine as _;
    if name
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'=' && b != b'?')
    {
        return crate::cold::text(name);
    }
    crate::cold::fmt(format_args!(
        "=?base64?{}?=",
        base64::engine::general_purpose::STANDARD.encode(name)
    ))
}

/// The parsed shape of a JSON-RPC response, reduced to the outcomes dispatch cares about.
#[derive(Clone, Debug, PartialEq)]
pub enum RpcOutcome {
    /// A normal result, as the bytes [`Raw`] holds.
    Result(Raw),
    /// A JSON-RPC error object with an integer `code`.
    Error {
        /// The error's `code`.
        code: i64,
        /// The error's `message`.
        message: String,
    },
    /// An `InputRequiredResult`: the upstream asks busbar's caller for something.
    InputRequired {
        /// The most privileged ask the result names.
        kind: ServerAsk,
    },
    /// The body was not a JSON-RPC response at all.
    Malformed(String),
    /// A JSON-RPC response to something else: a mismatched, `null` or absent `id`.
    Uncorrelated(String),
}

/// The three things an upstream may ask for, in ORDER OF DANGER (what answering costs the caller):
/// `roots` discloses filesystem structure, `elicitation` interrupts a human, `sampling` is an LLM
/// completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServerAsk {
    /// Disclose filesystem roots.
    Roots,
    /// Ask a human for input.
    Elicitation,
    /// `sampling/createMessage`: an LLM completion, which the caller runs if it answers.
    Sampling,
}

impl ServerAsk {
    /// The ask's grant key, as the registry and the refusal text spell it.
    pub fn key(self) -> &'static str {
        match self {
            ServerAsk::Sampling => "sampling",
            ServerAsk::Elicitation => "elicitation",
            ServerAsk::Roots => "roots",
        }
    }

    /// The ask a request's `method` makes; one that names no method, or one this plane does not
    /// know, is judged as `sampling`, so the refusal lands on a grant set deliberately.
    pub fn of_method(method: Option<&str>) -> Self {
        match method {
            Some(crate::tools_config::ASK_ELICITATION) => ServerAsk::Elicitation,
            Some(crate::tools_config::ASK_ROOTS) => ServerAsk::Roots,
            _ => ServerAsk::Sampling,
        }
    }
}

/// THE ID BUSBAR PUTS ON AN OUTBOUND DISPATCH: the round number, widened, and nothing else.
pub const fn dispatch_request_id(round: u32) -> u64 {
    round as u64
}

/// THE JSON-RPC ID BUSBAR PUTS ON ITS CHILD-PROCESS HANDSHAKE, disjoint from every dispatch id.
const HANDSHAKE_REQUEST_ID: u64 = u32::MAX as u64 + 1;

const _: () = assert!(HANDSHAKE_REQUEST_ID > dispatch_request_id(u32::MAX));

/// Parse an upstream response body AS THE ANSWER TO THE REQUEST `sent_id` NAMES. The envelope rules
/// (the `jsonrpc` member, the `id` cases, exactly one of `result`/`error`) are
/// [`busbar_contract::jsonrpc::read_response`]'s, read over the bytes.
#[cfg(test)]
pub fn parse_response(body: &[u8], sent_id: u64) -> RpcOutcome {
    parse_response_id(body, &sent_id)
}

/// What an envelope that is a response to the request sent holds: where its `result` lies, or
/// where its `error` does.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Answer {
    /// The `result` member (a present `null` is a result).
    Result(Span),
    /// The `error` member (a `null` one is no error).
    Error(Span),
}

/// Read `body` as the JSON-RPC 2.0 response to the request whose id was `sent_id`, without
/// building a tree: [`busbar_contract::jsonrpc::read_response`]'s judgement, its reasons in its
/// words. `Err` is the outcome of a body that is no answer.
pub(crate) fn read_answer(body: &[u8], sent_id: &Raw) -> Result<Answer, RpcOutcome> {
    use crate::cold::fmt;
    if !valid(body) {
        return Err(RpcOutcome::Malformed(crate::cold::text(
            "upstream response is not valid JSON",
        )));
    }
    let (mut jsonrpc, mut id, mut result, mut error) = (None, None, None, None);
    let is_object = spans::scan(body, 0, |m| {
        if m.is("jsonrpc") {
            jsonrpc = Some(m.value());
        } else if m.is("id") {
            id = Some(m.value());
        } else if m.is("result") {
            result = Some(m.value());
        } else if m.is("error") {
            error = Some(m.value());
        }
    })
    .is_some();
    let malformed = |reason: &str| Err(RpcOutcome::Malformed(crate::cold::text(reason)));
    let uncorrelated = |reason: &str| Err(RpcOutcome::Uncorrelated(crate::cold::text(reason)));
    if !is_object {
        return malformed("the response is not a single JSON-RPC message object");
    }
    if jsonrpc.and_then(|s| text(body, s)).as_deref() != Some("2.0") {
        return malformed(
            "the response has no `jsonrpc` member equal to \"2.0\", so it is not a JSON-RPC 2.0 \
             response",
        );
    }
    match id {
        None => return uncorrelated(
            "the response carries no `id` member; JSON-RPC 2.0 section 5 makes it REQUIRED, and \
                 a response that names no request cannot be attributed to one",
        ),
        Some(span) if span.of(body) == b"null" => {
            return uncorrelated(
                "the response carries `\"id\": null`, which JSON-RPC 2.0 section 5 reserves for a \
                 request whose id the sender could not establish; it is not an answer to any \
                 request",
            )
        }
        Some(span) => {
            let got = raw_at(body, span);
            let same = got
                .as_ref()
                .is_some_and(|got| same_id(got.as_bytes(), sent_id.as_bytes()));
            if !same {
                let got = got.as_ref().map_or("null", Raw::as_text);
                return Err(RpcOutcome::Uncorrelated(fmt(format_args!(
                    "the response is correlated to `id` {got}, but this dispatch sent `id` {sent_id}; \
                     it is the answer to a different request and is refused rather than served"
                ))));
            }
        }
    }
    let error = error.filter(|span| span.of(body) != b"null");
    match (result, error) {
        (Some(_), Some(_)) => malformed(
            "the response carries BOTH `result` and `error`; JSON-RPC 2.0 section 5 says both MUST \
             NOT be included, and guessing which one the sender meant is how a failure gets served \
             as a success",
        ),
        (None, None) => malformed(
            "the response carries neither `result` nor `error`; JSON-RPC 2.0 section 5 requires \
             exactly one",
        ),
        (_, Some(error)) => Ok(Answer::Error(error)),
        (Some(result), None) => Ok(Answer::Result(result)),
    }
}

/// Parse the response under the exact JSON-RPC id sent, including its string/number type.
pub fn parse_response_id(body: &[u8], sent_id: &impl Serialize) -> RpcOutcome {
    let answer = match read_answer(body, &Raw::of(sent_id)) {
        Ok(answer) => answer,
        Err(outcome) => return outcome,
    };
    match answer {
        Answer::Error(error) => {
            let code = member(body, error.start, "code").and_then(|code| int(body, code));
            let message = match member(body, error.start, "message").and_then(|m| text(body, m)) {
                Some(message) => crate::cold::text(&message),
                // Non-conforming upstream: keep its text (bounded) rather than dropping it.
                None => {
                    let written = raw_at(body, error).unwrap_or_default();
                    let text = written.as_text();
                    let end = text
                        .char_indices()
                        .nth(512)
                        .map_or(text.len(), |(at, _)| at);
                    crate::cold::text(text.get(..end).unwrap_or_default())
                }
            };
            match code {
                Some(code) => RpcOutcome::Error { code, message },
                None => {
                    let reason: String = crate::cold::fmt(format_args!(
                        "upstream error object has no integer `code` (message: {message})"
                    ));
                    RpcOutcome::Malformed(reason)
                }
            }
        }
        Answer::Result(result) => {
            let Some(result) = raw_at(body, result) else {
                return RpcOutcome::Malformed(crate::cold::text(
                    "upstream response is not valid JSON",
                ));
            };
            match input_required_kind(result.as_bytes()) {
                Some(ask) => RpcOutcome::InputRequired { kind: ask },
                None => RpcOutcome::Result(result),
            }
        }
    }
}

/// Recognise an `InputRequiredResult` (MRTR: `resultType: "input_required"`, its asks a map at
/// `inputRequests`) and the MOST PRIVILEGED ask it names ([`ServerAsk::of_method`]). `result` is a
/// value as [`Raw`] holds it.
pub(crate) fn input_required_kind(result: &[u8]) -> Option<ServerAsk> {
    let by_spec = member(result, 0, "resultType")
        .and_then(|s| text(result, s))
        .as_deref()
        == Some("input_required");
    let legacy = member(result, 0, "type")
        .and_then(|s| text(result, s))
        .as_deref()
        == Some("input_required");
    if !by_spec && !legacy {
        return None;
    }
    let mut kind: Option<ServerAsk> = None;
    if let Some(requests) = member(result, 0, "inputRequests") {
        spans::scan(result, requests.start, |request| {
            let method =
                member(result, request.value_start, "method").and_then(|span| text(result, span));
            let ask = ServerAsk::of_method(method.as_deref());
            kind = kind.max(Some(ask));
        });
    }
    Some(kind.unwrap_or(ServerAsk::Sampling))
}

/// `tools.<server>.grants`: whether the operator lets a server put each ask to callers, consulted
/// on every relay. All false at construction; deny-by-default is a property of the type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRequestGrants {
    /// The server may ask for `sampling/createMessage`: relayed to the caller, who runs the
    /// completion or not; busbar runs none on its behalf.
    #[serde(default)]
    pub sampling: bool,
    /// The server may ask for `elicitation/create`, relayed as `sampling`.
    #[serde(default)]
    pub elicitation: bool,
    /// The server may ask for `roots/list`, relayed as `sampling`.
    #[serde(default)]
    pub roots: bool,
}

impl ServerRequestGrants {
    /// Whether the operator lets this server put `ask` to callers.
    pub fn allows(&self, ask: ServerAsk) -> bool {
        match ask {
            ServerAsk::Sampling => self.sampling,
            ServerAsk::Elicitation => self.elicitation,
            ServerAsk::Roots => self.roots,
        }
    }
}

#[cfg(test)]
#[path = "tests/wire_tests.rs"]
mod wire_tests;

#[cfg(test)]
#[path = "tests/ask_tests.rs"]
mod ask_tests;
