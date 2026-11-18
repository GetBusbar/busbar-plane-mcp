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

use crate::codec::{json, H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::identity::ToolKey;
use busbar_contract::json::{
    self, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};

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
    arguments: &crate::raw::Raw,
    request_id: &impl serde::Serialize,
    authorization: Option<&str>,
    advertise: AdvertisedCaps,
    continuation: Option<&crate::raw::Raw>,
) -> OutboundRequest {
    let name = key.tool();
    let request_id = json(request_id);

    let progress_token: Option<String> = advertise.progress.then(|| progress_token_of(&request_id));
    let mut capabilities = Map::new();
    for (on, cap) in [
        (advertise.roots, "roots"),
        (advertise.sampling, "sampling"),
        (advertise.elicitation, "elicitation"),
    ] {
        if on {
            capabilities.insert(cap, crate::cold::empty_object());
        }
    }
    let mut meta = crate::cold::request_meta(Value::from(capabilities));
    if let (Some(meta), Some(token)) = (meta.as_object_mut(), progress_token) {
        meta.insert("progressToken", token.as_str());
    }
    // `params` is the object `json!({"name", "arguments", "_meta"})` with the continuation's
    // members inserted after them, written as the facade writes that object (keys in byte order)
    // without first copying the caller's arguments into a second value tree.
    let name_value = crate::cold::string(name);
    let mut members: [(&str, Option<Member<'_>>); 5] = [
        ("name", Some(Member::Tree(&name_value))),
        ("arguments", Some(Member::Written(arguments.as_bytes()))),
        ("_meta", Some(Member::Tree(&meta))),
        ("inputResponses", None),
        ("requestState", None),
    ];
    if let Some(continuation) = continuation {
        let continuation = continuation.as_bytes();
        members[3].1 = crate::checks::member(continuation, "inputResponses").map(Member::Written);
        members[4].1 = crate::checks::member(continuation, "requestState").map(Member::Written);
    }
    // The five keys in byte order (`_meta`, `arguments`, `inputResponses`, `name`,
    // `requestState`), as the facade writes an object: a fixed permutation, so nothing is sorted
    // per call.
    members.swap(0, 2);
    members.swap(2, 3);
    let body = busbar_contract::jsonrpc::request_bytes(
        &request_id,
        "tools/call",
        Some(&object_bytes(&members)),
    );
    envelope(url, "tools/call", Some(name), body, authorization)
}

/// One member's value of an object [`object_bytes`] writes: a tree, or bytes already written (a
/// [`crate::raw::Raw`]'s, copied as they are).
#[derive(Clone, Copy)]
enum Member<'a> {
    Tree(&'a Value),
    Written(&'a [u8]),
}

/// The JSON object of `members` (keys that need no escaping; absent values skipped), in the order
/// given: what `json::to_vec` writes for an object holding them (its keys in byte order).
fn object_bytes(members: &[(&str, Option<Member<'_>>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(b'{');
    let mut first = true;
    for (key, value) in members {
        let Some(value) = value else { continue };
        if !first {
            out.push(b',');
        }
        first = false;
        out.push(b'"');
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(b"\":");
        match value {
            Member::Tree(value) => {
                if json::to_writer(&mut out, value).is_err() {
                    // As `json(&params)`: a document that cannot be written is written as nothing.
                    return Vec::new();
                }
            }
            Member::Written(bytes) => out.extend_from_slice(bytes),
        }
    }
    out.push(b'}');
    out
}

/// The progress token corresponding to the exact typed id sent to a child.
pub fn progress_token(id: &Value) -> String {
    progress_token_of(&json(id))
}

/// [`progress_token`] of an id given as the bytes it is written as.
fn progress_token_of(id: &[u8]) -> String {
    match crate::checks::text_of(id) {
        Some(text) => crate::cold::fmt(format_args!("busbar-{text}")),
        None => crate::cold::fmt(format_args!("busbar-{}", String::from_utf8_lossy(id))),
    }
}

/// Build a `tools/list` for one server: the request an operator `connect` and a call's
/// verify-on-call fetch send a member over HTTP (`crate::plane_door`), and the one a stdio child is
/// asked over its pipe (`crate::plane_door`'s program leg).
pub fn tools_list(url: &str, request_id: u64, authorization: Option<&str>) -> OutboundRequest {
    tools_list_id(url, &Value::from(request_id), authorization)
}

/// A `tools/list` whose correlation id may be a full ticket's JSON-RPC string id.
pub fn tools_list_id(
    url: &str,
    request_id: &Value,
    authorization: Option<&str>,
) -> OutboundRequest {
    let params = crate::cold::list_params(None);
    let body = busbar_contract::jsonrpc::request_bytes(
        &json(request_id),
        "tools/list",
        Some(&json(&params)),
    );
    envelope(url, "tools/list", None, body, authorization)
}

/// The next page of a `tools/list`: the same request, asked from the member's own `cursor`.
pub fn tools_list_page(url: &str, request_id: &Value, cursor: &str) -> OutboundRequest {
    let params = crate::cold::list_params(Some(cursor));
    let body = busbar_contract::jsonrpc::request_bytes(
        &json(request_id),
        "tools/list",
        Some(&json(&params)),
    );
    envelope(url, "tools/list", None, body, None)
}

/// The shared envelope: the mirrored headers this revision REQUIRES, written from the same values
/// that went into the body so they cannot disagree. `super::verb` builds through it too.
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
    /// A normal result.
    Result(Value),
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
/// [`busbar_contract::jsonrpc::read_response`]'s.
#[cfg(test)]
pub fn parse_response(body: &[u8], sent_id: u64) -> RpcOutcome {
    parse_response_id(body, &Value::from(sent_id))
}

/// Parse the response under the exact JSON-RPC id sent, including its string/number type.
pub fn parse_response_id(body: &[u8], sent_id: &impl serde::Serialize) -> RpcOutcome {
    use busbar_contract::jsonrpc::{read_response, NotAnAnswerKind, Reply};

    let Ok(mut value) = crate::codec::wire_json::parse(body) else {
        return RpcOutcome::Malformed(crate::cold::text("upstream response is not valid JSON"));
    };
    let sent_id = crate::codec::wire_json::parse(&json(sent_id)).unwrap_or_default();
    // The contract's reader answers a result by cloning it; it judges only that a `result` member
    // is THERE (and the `jsonrpc`, `id` and `error` members), never what it holds. The result is
    // moved out first (`null` left in its place) and is the one answered, not a deep copy.
    let held_result = value.get_mut("result").map(std::mem::take);
    let reply = match read_response(&value, &sent_id) {
        Ok(reply) => reply,
        Err(e) => {
            return match e.kind {
                NotAnAnswerKind::Uncorrelated => RpcOutcome::Uncorrelated(e.reason),
                NotAnAnswerKind::NotAResponse => RpcOutcome::Malformed(e.reason),
            };
        }
    };
    match reply {
        Reply::Error { code, message } => match code.as_ref().and_then(Value::as_i64) {
            Some(code) => RpcOutcome::Error { code, message },

            None => {
                let reason: String = crate::cold::fmt(format_args!(
                    "upstream error object has no integer `code` (message: {message})"
                ));
                RpcOutcome::Malformed(reason)
            }
        },
        Reply::Result(_) => {
            let result = held_result.unwrap_or_default();
            match input_required_kind(&result) {
                Some(ask) => RpcOutcome::InputRequired { kind: ask },
                None => RpcOutcome::Result(result),
            }
        }
    }
}

/// Recognise an `InputRequiredResult` (MRTR: `resultType: "input_required"`, its asks a map at
/// `inputRequests`) and the MOST PRIVILEGED ask it names ([`ServerAsk::of_method`]).
pub(crate) fn input_required_kind(result: &Value) -> Option<ServerAsk> {
    let obj = result.as_object()?;
    let by_spec = obj.get(&"resultType").and_then(|v| v.as_str()) == Some("input_required");

    let legacy = obj.get(&"type").and_then(|v| v.as_str()) == Some("input_required");
    if !by_spec && !legacy {
        return None;
    }
    let kind = obj
        .get(&"inputRequests")
        .and_then(|v| v.as_object())
        .and_then(|requests| {
            requests
                .iter()
                .map(|(_, request)| {
                    ServerAsk::of_method(request.get("method").and_then(|v| v.as_str()))
                })
                .max()
        });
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
