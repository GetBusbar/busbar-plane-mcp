// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OUTBOUND WIRE for MCP revision `2026-07-28`: the JSON-RPC envelope busbar sends to an
//! upstream, and how its answer is read.
//!
//! The `_meta` keys and the mirror headers are `crate::codec`'s, the ones the ingress enforces, so
//! a request busbar sends satisfies the MUSTs busbar enforces. There is no session: every request
//! is self-describing. `params.name` is the UN-namespaced tool (busbar's `{server}_{tool}` is its
//! own). An upstream's `InputRequiredResult` is relayed to the caller only under the operator's
//! per-server grant ([`crate::tools_config::ServerRequestGrants`], deny by default), re-read every round.
//!
//! No value is held as a tree here. A request's `params` is a borrowed struct written in key order
//! (the order the facade writes an object in) around the bytes of the caller's arguments; an answer
//! is read where it lies and its `result` is kept as the bytes [`Raw`] holds.

use std::borrow::Cow;

use crate::codec::wire_json::{int, member, raw_at, same_id, text, valid};
use crate::codec::{H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::identity::ToolKey;
use crate::ir::{self, Json, Operation};
use crate::raw::Raw;
use busbar_plugin_sdk::spans::{self, Span};
use serde::{Serialize, Serializer};

/// The header rows of a request, name and value, in the order they are written. Rows keep their
/// text across [`Headers::clear`], so a request built into the same [`OutboundRequest`] again
/// writes into the rows it already has.
#[derive(Clone, Debug, Default)]
pub struct Headers {
    rows: Vec<(String, String)>,
    live: usize,
}

impl Headers {
    /// The rows, moved out.
    #[must_use]
    pub fn into_rows(mut self) -> Vec<(String, String)> {
        self.rows.truncate(self.live);
        self.rows
    }

    /// No rows (their text is kept for the next write).
    pub fn clear(&mut self) {
        self.live = 0;
    }

    /// The rows written, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, (String, String)> {
        self.rows.get(..self.live).unwrap_or_default().iter()
    }

    /// Whether no row is written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.live == 0
    }

    /// Write one row at the end: `write` fills its name and value, which arrive empty.
    fn row(&mut self, write: impl FnOnce(&mut String, &mut String)) {
        if self.rows.len() == self.live {
            self.rows.push((String::new(), String::new()));
        }
        if let Some((name, value)) = self.rows.get_mut(self.live) {
            name.clear();
            value.clear();
            write(name, value);
            self.live += 1;
        }
    }

    /// One row, `name` and `value` as they are.
    pub fn push(&mut self, name: &str, value: &str) {
        self.row(|n, v| {
            n.push_str(name);
            v.push_str(value);
        });
    }

    /// One row whose value is written from `value`.
    fn push_fmt(&mut self, name: &str, value: std::fmt::Arguments<'_>) {
        self.row(|n, v| {
            n.push_str(name);
            std::fmt::Write::write_fmt(v, value).ok();
        });
    }

    /// The custom parameter header of an annotation: `mcp-param-<suffix>` lower-cased, its value
    /// `text` as a mirror header carries it.
    pub fn push_param(&mut self, suffix: &str, text: &str) {
        self.row(|n, v| {
            n.push_str("mcp-param-");
            n.push_str(suffix);
            n.make_ascii_lowercase();
            write_sentinel(v, text);
        });
    }

    /// One row whose value is `text` as a mirror header carries it ([`write_sentinel`]).
    pub fn push_sentinel(&mut self, name: &str, text: &str) {
        self.row(|n, v| {
            n.push_str(name);
            write_sentinel(v, text);
        });
    }

    /// Every row named `name` removed (rows after it move up).
    pub fn remove(&mut self, name: &str) {
        let mut at = 0;
        while at < self.live {
            if self.rows.get(at).is_some_and(|(row, _)| row == name) {
                if let Some(rest) = self.rows.get_mut(at..self.live) {
                    rest.rotate_left(1);
                }
                self.live -= 1;
            } else {
                at += 1;
            }
        }
    }
}

impl PartialEq for Headers {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Headers {}

impl<'a> IntoIterator for &'a Headers {
    type Item = &'a (String, String);
    type IntoIter = std::slice::Iter<'a, (String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// What a lowering reads from the request it re-envelopes: its head rows and its body, borrowed
/// from an [`OutboundRequest`] or from the call as built (never copied into a request first).
pub trait Template {
    /// The head rows, in order.
    fn rows(&self) -> &[(String, String)];
    /// The body.
    fn body(&self) -> &[u8];
}

impl Template for OutboundRequest {
    fn rows(&self) -> &[(String, String)] {
        self.headers
            .rows
            .get(..self.headers.live)
            .unwrap_or_default()
    }

    fn body(&self) -> &[u8] {
        &self.body
    }
}

/// A request busbar is about to send: everything, serialized, in one value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundRequest {
    /// The upstream endpoint the request is sent to.
    pub url: String,
    /// Header name/value pairs, lower-cased names, in the order they will be written.
    pub headers: Headers,
    /// The serialized JSON-RPC body.
    pub body: Vec<u8>,
}

/// Write `text` as a mirror header's value into `out`: itself when it is plain visible ASCII (and
/// holds no `=` or `?`), else this revision's `=?base64?…?=` sentinel.
pub fn write_sentinel(out: &mut String, text: &str) {
    use base64::Engine as _;
    if text
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'=' && b != b'?')
    {
        out.push_str(text);
        return;
    }
    out.push_str("=?base64?");
    base64::engine::general_purpose::STANDARD.encode_string(text, out);
    out.push_str("?=");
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

/// Write a stateless operation around the request id supplied by the caller.
fn request_body(
    operation: Operation<'_>,
    advertise: AdvertisedCaps,
    id: &Raw,
) -> Result<Vec<u8>, ir::Error> {
    request_body_with_log(operation, advertise, id, None)
}

fn request_body_with_log(
    operation: Operation<'_>,
    advertise: AdvertisedCaps,
    id: &Raw,
    log_level: Option<ir::Severity>,
) -> Result<Vec<u8>, ir::Error> {
    let declared = |on: bool| on.then_some(Declared {});
    let caps = Raw::of(&Capabilities {
        elicitation: declared(advertise.elicitation),
        roots: declared(advertise.roots),
        sampling: declared(advertise.sampling),
    });
    let progress = advertise.progress.then(|| Raw::of(&ProgressToken(id)));
    let metadata = ir::Metadata::Fields(ir::RequestMetadata {
        revision: Some(Cow::Borrowed(PROTOCOL_VERSION)),
        capabilities: Some(
            Json::read(caps.as_bytes()).map_err(|_| ir::Error("clientCapabilities"))?,
        ),
        client: None,
        log_level,
        progress: progress
            .as_ref()
            .map(|token| Json::read(token.as_bytes()))
            .transpose()
            .map_err(|_| ir::Error("progressToken"))?,
        extensions: Vec::new(),
    });
    let mut body = Vec::new();
    crate::registry::originate(
        crate::registry::Revision::R2026_07_28,
        Some(Json::read(id.as_bytes()).map_err(|_| ir::Error("id"))?),
        operation,
        Some(metadata),
        true,
        &mut body,
    )?;
    Ok(body)
}

/// What a `tools/call` is built from.
#[derive(Clone, Copy)]
pub struct ToolsCall<'a> {
    /// The upstream endpoint.
    pub url: &'a str,
    /// The tool, as the upstream names it.
    pub key: &'a ToolKey<'a>,
    /// The caller's arguments, as written.
    pub arguments: &'a Raw,
    /// The JSON-RPC id the request is sent under.
    pub request_id: &'a Raw,
    /// The already-planned credential header value: this builder never sees the caller's busbar key.
    pub authorization: Option<&'a str>,
    /// The client capabilities `_meta` declares.
    pub advertise: AdvertisedCaps,
    /// The caller's answer to a relayed `InputRequiredResult` (its `inputResponses` and the
    /// upstream's `requestState`), echoed onto the retry; `None` is every first round.
    pub continuation: Option<&'a Raw>,
}

/// Build the `tools/call` of `call` into `out`. A call whose complete stdio identity may be a
/// JSON-RPC string instead of a legacy number.
#[cfg(test)]
pub fn tools_call_id(out: &mut OutboundRequest, call: &ToolsCall<'_>) -> Result<(), ir::Error> {
    tools_call_id_with_log(out, call, None)
}

/// Build the `tools/call` of `call` into `out`, forwarding an optional minimum log threshold.
pub fn tools_call_id_with_log(
    out: &mut OutboundRequest,
    call: &ToolsCall<'_>,
    log_level: Option<ir::Severity>,
) -> Result<(), ir::Error> {
    let name = call.key.tool();
    let held = call
        .continuation
        .map(|raw| Json::read(raw.as_bytes()))
        .transpose()
        .map_err(|_| ir::Error("continuation"))?;
    let input_responses = held
        .and_then(|doc| doc.member("inputResponses"))
        .map(|v| {
            v.bytes()
                .starts_with(b"{")
                .then_some(ir::Object(v))
                .ok_or(ir::Error("params.inputResponses"))
        })
        .transpose()?;
    let request_state = held
        .and_then(|doc| doc.member("requestState"))
        .map(|v| v.text().ok_or(ir::Error("params.requestState")))
        .transpose()?;
    let params = ir::ToolCall {
        name: Cow::Borrowed(name),
        arguments: Some(
            Json::read(call.arguments.as_bytes()).map_err(|_| ir::Error("params.arguments"))?,
        ),
        input_responses,
        request_state,
        task: None,
        extensions: Vec::new(),
    };
    let body = request_body_with_log(
        Operation::CallTool(params),
        call.advertise,
        call.request_id,
        log_level,
    )?;
    envelope(
        out,
        call.url,
        "tools/call",
        Some(name),
        body,
        call.authorization,
    );
    Ok(())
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

/// Build a `tools/list` for one server into `out`: the request an operator `connect` and a call's
/// verify-on-call fetch send a member over HTTP (`crate::plane_door`), and the one a stdio child is
/// asked over its pipe (`crate::plane_door`'s program leg).
pub fn tools_list(
    out: &mut OutboundRequest,
    url: &str,
    request_id: u64,
    authorization: Option<&str>,
) -> Result<(), ir::Error> {
    tools_list_id(out, url, &request_id, authorization)
}

/// A `tools/list` whose correlation id may be a full ticket's JSON-RPC string id.
pub fn tools_list_id(
    out: &mut OutboundRequest,
    url: &str,
    request_id: &impl Serialize,
    authorization: Option<&str>,
) -> Result<(), ir::Error> {
    let body = list_body(&Raw::of(request_id), None)?;
    envelope(out, url, "tools/list", None, body, authorization);
    Ok(())
}

/// The next page of a `tools/list`: the same request, asked from the member's own `cursor`.
pub fn tools_list_page(
    out: &mut OutboundRequest,
    url: &str,
    request_id: &impl Serialize,
    cursor: &str,
) -> Result<(), ir::Error> {
    let body = list_body(&Raw::of(request_id), Some(cursor))?;
    envelope(out, url, "tools/list", None, body, None);
    Ok(())
}

/// A self-describing stateless discovery request on a child channel.
pub(crate) fn channel_discover(id: &Raw) -> Vec<u8> {
    let operation = Operation::Discover(ir::Empty {
        extensions: Vec::new(),
    });
    // The default capabilities around a written id always encode.
    request_body(operation, AdvertisedCaps::default(), id).unwrap_or_default()
}

fn list_body(request_id: &Raw, cursor: Option<&str>) -> Result<Vec<u8>, ir::Error> {
    let page = ir::Page {
        cursor: cursor.map(Cow::Borrowed),
        extensions: Vec::new(),
    };
    request_body(
        Operation::ListTools(page),
        AdvertisedCaps::default(),
        request_id,
    )
}

/// The shared envelope: the mirrored headers this revision REQUIRES, written from the same values
/// that went into the body so they cannot disagree.
pub fn envelope(
    out: &mut OutboundRequest,
    url: &str,
    method: &str,
    name: Option<&str>,
    body: Vec<u8>,
    authorization: Option<&str>,
) {
    out.url.clear();
    out.url.push_str(url);
    out.body = body;
    let headers = &mut out.headers;
    headers.clear();
    headers.push("content-type", "application/json");
    // An event stream is a permitted content type for the RESPONSE to a POST.
    headers.push("accept", "application/json, text/event-stream");
    headers.push(H_PROTOCOL_VERSION, PROTOCOL_VERSION);
    headers.push(H_MCP_METHOD, method);
    if let Some(name) = name {
        headers.push_sentinel(H_MCP_NAME, name);
    }
    if let Some(auth) = authorization {
        headers.push_fmt("authorization", format_args!("Bearer {auth}"));
    }
}

/// The parsed shape of a JSON-RPC response, reduced to the outcomes dispatch cares about.
#[derive(Clone, Debug, PartialEq)]
pub enum RpcOutcome<'a> {
    /// A normal result, as the bytes [`Raw`] holds.
    Result(Raw),
    /// A JSON-RPC error object with an integer `code`.
    Error {
        /// The error's `code`.
        code: i64,
        /// The error's `message`.
        message: Cow<'a, str>,
    },
    /// An `InputRequiredResult`: the upstream asks busbar's caller for something.
    InputRequired {
        /// The most privileged ask the result names.
        kind: ServerAsk,
    },
    /// The body was not a JSON-RPC response at all.
    Malformed(Cow<'a, str>),
    /// A JSON-RPC response to something else: a mismatched, `null` or absent `id`.
    Uncorrelated(Cow<'a, str>),
}

pub use crate::ir::AskKind as ServerAsk;
#[cfg(test)]
pub use crate::tools_config::ServerRequestGrants;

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
        crate::registry::ask_kind(method)
    }
}

/// The numeric round ID on the ordinary stateless HTTP dispatch. A negotiated upstream
/// session uses a scoped string ID, and a child uses its channel operation ID.
pub const fn dispatch_request_id(round: u32) -> u64 {
    round as u64
}

/// Parse an upstream response body AS THE ANSWER TO THE REQUEST `sent_id` NAMES. The envelope rules
/// (the `jsonrpc` member, the `id` cases, exactly one of `result`/`error`) are
/// [`busbar_plugin_sdk::jsonrpc::read_response`]'s, read over the bytes.
#[cfg(test)]
pub fn parse_response(body: &[u8], sent_id: u64) -> RpcOutcome<'_> {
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
/// building a tree: [`busbar_plugin_sdk::jsonrpc::read_response`]'s judgement, its reasons in its
/// words. `Err` is the outcome of a body that is no answer.
pub(crate) fn read_answer(body: &[u8], sent_id: &Raw) -> Result<Answer, RpcOutcome<'static>> {
    use crate::cold::fmt;
    if !valid(body) {
        return Err(RpcOutcome::Malformed(Cow::Borrowed(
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
    let malformed = |reason: &'static str| Err(RpcOutcome::Malformed(Cow::Borrowed(reason)));
    let uncorrelated = |reason: &'static str| Err(RpcOutcome::Uncorrelated(Cow::Borrowed(reason)));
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
                return Err(RpcOutcome::Uncorrelated(Cow::Owned(fmt(format_args!(
                    "the response is correlated to `id` {got}, but this dispatch sent `id` {sent_id}; \
                     it is the answer to a different request and is refused rather than served"
                )))));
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
pub fn parse_response_id<'a>(body: &'a [u8], sent_id: &impl Serialize) -> RpcOutcome<'a> {
    let answer = match read_answer(body, &Raw::of(sent_id)) {
        Ok(answer) => answer,
        Err(outcome) => return outcome,
    };
    match answer {
        Answer::Error(error) => response_error(body, error),
        Answer::Result(result) => {
            let Some(result) = raw_at(body, result) else {
                return RpcOutcome::Malformed(Cow::Borrowed("upstream response is not valid JSON"));
            };
            match input_required_kind(result.as_bytes()) {
                Some(ask) => RpcOutcome::InputRequired { kind: ask },
                None => RpcOutcome::Result(result),
            }
        }
    }
}

/// The required integer code of a correlated error response.
pub(crate) fn error_code(body: &[u8], error: Span) -> Option<i64> {
    member(body, error.start, "code").and_then(|code| int(body, code))
}

/// Read the diagnostic from the error span of a correlated envelope.
pub(crate) fn response_error(body: &[u8], error: Span) -> RpcOutcome<'_> {
    let code = error_code(body, error);
    let message = match member(body, error.start, "message").and_then(|m| text(body, m)) {
        Some(message) => message,
        // Non-conforming upstream: keep its text (bounded) rather than dropping it.
        None => {
            let written = raw_at(body, error).unwrap_or_default();
            let end = written
                .as_text()
                .char_indices()
                .nth(512)
                .map_or(written.as_bytes().len(), |(at, _)| at);
            let mut kept = written.into_bytes();
            kept.truncate(end);
            Cow::Owned(String::from_utf8(kept).unwrap_or_default())
        }
    };
    match code {
        Some(code) => RpcOutcome::Error { code, message },
        None => {
            let reason: String = crate::cold::fmt(format_args!(
                "upstream error object has no integer `code` (message: {message})"
            ));
            RpcOutcome::Malformed(Cow::Owned(reason))
        }
    }
}

/// Recognise an `InputRequiredResult` (MRTR: `resultType: "input_required"`, its asks a map at
/// `inputRequests`) and the MOST PRIVILEGED ask it names ([`ServerAsk::of_method`]). `result` is a
/// value as [`Raw`] holds it.
pub(crate) fn input_required_kind(result: &[u8]) -> Option<ServerAsk> {
    crate::registry::input_required_kind(result)
}

#[cfg(test)]
#[path = "tests/wire_tests.rs"]
mod wire_tests;

#[cfg(test)]
#[path = "tests/ask_tests.rs"]
mod ask_tests;
