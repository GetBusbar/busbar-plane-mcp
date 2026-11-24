// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION REVISIONS (2024-11-05, 2025-06-18, 2025-11-25) ON RECORDS: how a request is read as
//! a session's, what a session is, and the words of the legacy event stream.
//!
//! The plane keeps no session table: a session is one record in the caller's scope (`ses/<id>`,
//! `LK_CALLER`), so a session another caller presents is simply not found, a replica that did not
//! open it reads it back, and its idle expiry is the record's TTL, renewed by every message. The
//! `2024-11-05` event stream is a detached response whose answers arrive as mailbox records
//! (`lg/<id>/<order>`) that the stream session collects on its signal and on its poll tick. Pure:
//! the flows that write the records are `session.rs`.

use busbar_contract::json::{
    self, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};
use serde::{Deserialize, Serialize};

use crate::adapt::{self, PostKind, SessionMethod};
use crate::revision::{self, Revision};
use crate::tool_arrival::Refusal;

/// How long a session lives without a message, in seconds (the record's TTL, renewed per message).
pub(crate) const SESSION_TTL_S: u64 = 30 * 60;
/// How long an answer waits in a legacy stream's mailbox for the stream to collect it.
pub(crate) const MAILBOX_TTL_S: u64 = 300;
/// How often a legacy stream looks at its mailbox when no signal came (another replica's answer).
pub(crate) const POLL_NS: u64 = 1_000_000_000;
/// The most mailbox answers one poll collects (a full poll polls again at once).
pub(crate) const POLL_LIMIT: u32 = 16;
/// The most resources one session subscribes to.
pub(crate) const MAX_SUBSCRIPTIONS: usize = 256;
/// The ceiling on one subscribed uri, in bytes.
pub(crate) const MAX_URI_BYTES: usize = 2048;

/// The declared error number raised when a legacy stream opens on the ungoverned chain (`docs/diagnostics.json`).
pub(crate) const UNGOVERNED_STREAM: u16 = 7108;

/// The status of a session that is not the caller's (unknown, ended, expired, or another owner's).
pub(crate) const STATUS_NOT_FOUND: u32 = 404;
/// The status of a session request whose version header disagrees with its session.
pub(crate) const STATUS_BAD_REQUEST: u32 = 400;
/// The status of a verb a session's endpoint does not serve as it came.
pub(crate) const STATUS_METHOD_NOT_ALLOWED: u32 = crate::statement::STATUS_METHOD_NOT_ALLOWED;

/// The record key of one session.
pub(crate) fn session_key(id: &str) -> String {
    format!("ses/{id}")
}

/// Renew the record only while it still contains the snapshot returned by lookup.
pub(crate) fn renew_ops(
    writer: &mut impl crate::tool_tasks::Ops,
    id: &str,
    seen: &[u8],
    next: &[u8],
) -> Result<(), busbar_plugin_abi::fail::Fail> {
    writer.pred_equals(format_args!("ses/{id}"), seen)?;
    writer.put(format_args!("ses/{id}"), next, SESSION_TTL_S)
}

/// The key prefix of one legacy stream's mailbox.
pub(crate) fn mailbox_prefix(id: &str) -> String {
    format!("lg/{id}/")
}

/// The key of one mailbox answer: ordered by the clock, then by a per-call salt and sequence.
pub(crate) fn mailbox_key(id: &str, now_ns: u64, salt: &str, seq: u32) -> String {
    format!("lg/{id}/{now_ns:020}-{salt}-{seq:04}")
}

/// 128 bits as 32 lower-case hex digits: a session id.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Whether `id` is the shape [`hex`] of 16 bytes writes (anything else is no session, and never a key).
pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A message of a session, raised for the one dispatch, decided under the capabilities its client declared in
/// `initialize`: `caps` stands as the message's `_meta` client capabilities unless the message declares its own
/// (a request's own declaration wins, as it does on the stateless revision).
pub(crate) fn with_session_caps(message: &mut Value, caps: &crate::raw::Raw) {
    let Some(object) = message.as_object_mut() else {
        return;
    };
    if !object.contains_key(&"method") {
        return;
    }
    let params = object.entry("params").or_insert_with(Value::new_object);
    let Some(params) = params.as_object_mut() else {
        return;
    };
    let meta = params.entry("_meta").or_insert_with(Value::new_object);
    if let Some(meta) = meta.as_object_mut() {
        meta.entry(crate::codec::META_CLIENT_CAPABILITIES)
            .or_insert_with(|| crate::codec::wire_json::parse(caps.as_bytes()).unwrap_or_default());
    }
}

/// What a session is: its revision, how it is carried, and the two things its own verbs keep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionRec {
    /// The revision's wire string.
    pub v: String,
    /// Carried on the `2024-11-05` event stream (its messages arrive at the message address).
    #[serde(default)]
    pub legacy: bool,
    /// The log level `logging/setLevel` set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    /// The resources `resources/subscribe` named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subs: Vec<String>,
    /// The capabilities the client declared in its `initialize`: what every message of the session is decided
    /// under when it declares none of its own (an ask the client can answer, the tasks extension).
    /// MCP Apps always uses this negotiated profile, regardless of request overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<crate::raw::Raw>,
}

impl SessionRec {
    /// A new session at `revision`.
    pub(crate) fn new(revision: Revision, legacy: bool) -> Self {
        SessionRec {
            v: revision.wire().to_owned(),
            legacy,
            log: None,
            subs: Vec::new(),
            caps: None,
        }
    }

    /// The revision, `None` for a record naming one this plane does not implement.
    pub(crate) fn revision(&self) -> Option<Revision> {
        Revision::parse(&self.v)
    }

    /// The record's value.
    pub(crate) fn encode(&self) -> Vec<u8> {
        json::to_vec(self).unwrap_or_default()
    }

    /// Reads a record's value back.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        json::parse(bytes).ok()
    }
}

/// How a session's message reached the plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carriage {
    /// The endpoint, the session named in `Mcp-Session-Id`.
    Endpoint,
    /// The `2024-11-05` message address, the session named in its query.
    Address,
}

/// What a request on a session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Then {
    /// A message POSTed into the session.
    Message,
    /// The session's end.
    Delete,
    /// A held `GET` stream on the endpoint.
    Stream,
}

/// What one arrival on the endpoint is, before any record is read.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Arrival {
    /// Not a session's: the stateless revision, carried as before.
    Stateless,
    /// `initialize`: opens a session.
    Open {
        /// The request id.
        id: Value,
        /// The revision the client asked for.
        requested: Option<String>,
    },
    /// A malformed opening message.
    Rejected(Refusal),
    /// An opening notification: accepted, no session.
    Notice,
    /// A request in a session: read the record first.
    Session {
        /// The session id (a well-formed one).
        id: String,
        /// How it arrived.
        carriage: Carriage,
        /// The `MCP-Protocol-Version` the request carried.
        header: Option<String>,
        /// What it asks.
        then: Then,
    },
    /// A session id no record could hold: unknown.
    Unknown,
    /// The `2024-11-05` client's GET: open its event stream.
    OpenStream,
    /// A verb the endpoint does not serve as it came.
    NotAllowed,
}

/// Split a header list or its parameters without treating quoted delimiters as separators.
fn header_parts(value: &str, delimiter: char) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    value.split(move |ch| {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == delimiter {
            return true;
        }
        false
    })
}

/// An HTTP quality weight is zero or one, optionally with up to three decimal digits.
fn positive_weight(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    fraction.len() <= 3
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && match whole {
            "1" => fraction.bytes().all(|b| b == b'0'),
            "0" => fraction.bytes().any(|b| b != b'0'),
            _ => false,
        }
}

fn accepts_event_stream(accept: &str) -> bool {
    header_parts(accept, ',').any(|range| {
        let mut parts = header_parts(range, ';');
        parts
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/event-stream"))
            && parts.all(|param| {
                let (name, value) = param.split_once('=').unwrap_or((param, ""));
                !name.trim().eq_ignore_ascii_case("q") || positive_weight(value.trim())
            })
    })
}

/// READ ONE ARRIVAL on the endpoint. `session` is the `Mcp-Session-Id` header, `version` the
/// `MCP-Protocol-Version` header, `accept` the `Accept` header, `query` the request's query string.
pub(crate) fn arrive(
    verb: &str,
    query: &str,
    accept: Option<&str>,
    session: Option<&str>,
    version: Option<&str>,
    body: Option<&Value>,
) -> Arrival {
    let session = session.filter(|s| !s.is_empty());
    let known = |id: &str, carriage: Carriage, then: Then| {
        if valid_id(id) {
            Arrival::Session {
                id: id.to_owned(),
                carriage,
                header: version.map(str::to_owned),
                then,
            }
        } else {
            Arrival::Unknown
        }
    };
    match verb {
        "GET" => {
            let streams = accept.is_some_and(accepts_event_stream);
            match session {
                None if streams && revision::sessionless_get_streams(version) => {
                    Arrival::OpenStream
                }
                // A session's own held stream (`2025-06-18`, `2025-11-25`).
                Some(id) if streams => known(id, Carriage::Endpoint, Then::Stream),
                _ => Arrival::NotAllowed,
            }
        }
        "DELETE" => match session {
            Some(id) => known(id, Carriage::Endpoint, Then::Delete),
            None => Arrival::NotAllowed,
        },
        "POST" => {
            let at = adapt::message_session_of(Some(query));
            let kind = match body {
                Some(value) => {
                    if at.is_some() {
                        PostKind::EventStreamMessage
                    } else if json::pointer(value, "/params/_meta")
                        .and_then(|meta| meta.get(crate::codec::META_PROTOCOL_VERSION))
                        .is_some()
                    {
                        PostKind::Stateless
                    } else if session.is_some() {
                        PostKind::InSession
                    } else if value.get("method").and_then(Value::as_str)
                        == Some(adapt::METHOD_INITIALIZE)
                    {
                        PostKind::Initialize
                    } else {
                        PostKind::Stateless
                    }
                }
                None if at.is_some() => PostKind::EventStreamMessage,
                None if session.is_some() => PostKind::InSession,
                None => PostKind::Stateless,
            };
            match (kind, body) {
                (PostKind::Initialize, Some(value)) => {
                    match crate::tool_arrival::request(&crate::raw::Raw::of(value)) {
                        Ok(crate::tool_arrival::Envelope::Request { id, .. }) => Arrival::Open {
                            id: id.to_value(),
                            requested: json::pointer(value, "/params/protocolVersion")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        },
                        Ok(crate::tool_arrival::Envelope::Notification { .. }) => Arrival::Notice,
                        Err(refusal) => Arrival::Rejected(refusal),
                    }
                }
                (PostKind::InSession, _) => known(
                    session.unwrap_or_default(),
                    Carriage::Endpoint,
                    Then::Message,
                ),
                (PostKind::EventStreamMessage, _) => {
                    known(at.unwrap_or_default(), Carriage::Address, Then::Message)
                }
                _ => Arrival::Stateless,
            }
        }
        _ => Arrival::NotAllowed,
    }
}

/// Whether the session record may be served on this carriage and header: the address carries exactly
/// the legacy sessions, the endpoint carries the rest, and a version header that names another
/// revision than the session's is a `400` (an absent one never is).
pub(crate) fn admits(
    rec: &SessionRec,
    carriage: Carriage,
    header: Option<&str>,
) -> Result<Revision, u32> {
    let Some(revision) = rec.revision() else {
        return Err(STATUS_NOT_FOUND);
    };
    if rec.legacy != (carriage == Carriage::Address) {
        return Err(STATUS_NOT_FOUND);
    }
    if carriage == Carriage::Endpoint && revision::header_disagrees(revision, header) {
        return Err(STATUS_BAD_REQUEST);
    }
    Ok(revision)
}

/// What a message in a session is.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Step {
    /// A notification or a client's response: accepted (`202`), never answered.
    Accepted,
    /// A roots-change notification: move the caller-scoped epoch before acknowledging.
    RootsChanged,
    /// `ping`: an empty result.
    Ping(Value),
    /// A request the one dispatch answers, already raised into the stateless shape.
    Dispatch(Box<Value>),
    /// `initialize` on the address: the legacy handshake, answered from the discovery document.
    Initialize {
        /// The request id.
        id: Value,
        /// The capabilities declared by the legacy handshake.
        caps: Option<crate::raw::Raw>,
    },
    /// A verb of the session's own state.
    State {
        /// The request id.
        id: Value,
        /// The method.
        method: String,
        /// The request's `params`.
        params: Option<Value>,
    },
    /// Refused: the session revisions do not define it, or it is malformed.
    Refuse(Refusal),
}

/// Raise the tree already parsed for session state without serializing its argument payload again.
/// Leave absent capabilities unset until dispatch inherits the session profile or an empty default.
fn raise_in_place(value: &mut Value) -> bool {
    if value.get("method").and_then(Value::as_str).is_none() {
        return false;
    }
    let Some(object) = value.as_object_mut() else {
        return false;
    };
    let Some(params) = object
        .entry("params")
        .or_insert_with(Value::new_object)
        .as_object_mut()
    else {
        return false;
    };
    let Some(meta) = params
        .entry("_meta")
        .or_insert_with(Value::new_object)
        .as_object_mut()
    else {
        return false;
    };
    meta.insert(
        crate::codec::META_PROTOCOL_VERSION,
        Value::from(crate::codec::PROTOCOL_VERSION),
    );
    true
}

/// Reads one message of a session. `legacy` = it arrived at the message address.
pub(crate) fn step(message: Option<&crate::raw::Raw>, legacy: bool) -> Step {
    // The message was read and written by the facade when it arrived: it reads back.
    let parsed = message.and_then(|m| crate::codec::wire_json::parse(m.as_bytes()).ok());
    let Some(mut value) = parsed else {
        return Step::Refuse(Refusal {
            status: STATUS_BAD_REQUEST,
            id: None,
            code: busbar_contract::jsonrpc::PARSE_ERROR,
            message: "The body is not JSON.".into(),
            data: None,
        });
    };
    if value.get("method").is_none() {
        // A client's response to a request of the server's.
        return Step::Accepted;
    }
    let written = message.expect("a parsed message has its written bytes");
    let (id, method) = match crate::tool_arrival::request(written) {
        Ok(crate::tool_arrival::Envelope::Notification { method }) => {
            return if crate::roots::announces(&method) {
                Step::RootsChanged
            } else {
                Step::Accepted
            };
        }
        Ok(crate::tool_arrival::Envelope::Request { id, method }) => (id.to_value(), method),
        Err(refusal) => return Step::Refuse(refusal),
    };
    if legacy && method == adapt::METHOD_INITIALIZE {
        return Step::Initialize {
            id,
            caps: json::pointer(&value, "/params/capabilities").map(crate::raw::Raw::of),
        };
    }
    match adapt::session_method(Some(&method), true) {
        SessionMethod::Accept => Step::Accepted,
        SessionMethod::Ping => Step::Ping(id),
        SessionMethod::Dispatch => {
            if !raise_in_place(&mut value) {
                return Step::Refuse(Refusal {
                    status: STATUS_BAD_REQUEST,
                    id: Some(crate::raw::Raw::of(&id)),
                    code: crate::codec::CODE_INVALID_PARAMS,
                    message: "`params` must be an object when present.".into(),
                    data: None,
                });
            };
            Step::Dispatch(Box::new(value))
        }
        SessionMethod::Session => {
            let params = value.get_mut("params").map(Value::take);
            Step::State {
                id,
                method: method.into_owned(),
                params,
            }
        }
        SessionMethod::NotFound => Step::Refuse(Refusal {
            status: 200,
            id: Some(crate::raw::Raw::of(&id)),
            code: crate::codec::CODE_METHOD_NOT_FOUND,
            message: format!("Method `{method}` is not implemented by this server.").into(),
            data: None,
        }),
    }
}

/// What a session's own verb did to its record, and the answer it gives.
pub(crate) fn state_verb(
    rec: &mut SessionRec,
    id: &Value,
    method: &str,
    params: Option<&Value>,
) -> Result<Vec<u8>, Refusal> {
    let invalid = |message: &str| Refusal {
        status: 200,
        id: Some(crate::raw::Raw::of(&id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: message.to_owned().into(),
        data: None,
    };
    match method {
        "resources/subscribe" | "resources/unsubscribe" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| invalid("`params.uri` must be a non-empty string."))?;
            if uri.len() > MAX_URI_BYTES {
                return Err(invalid("`params.uri` is longer than this server keeps."));
            }
            if method == "resources/subscribe" {
                if !rec.subs.iter().any(|s| s == uri) {
                    if rec.subs.len() >= MAX_SUBSCRIPTIONS {
                        return Err(invalid(
                            "This session already holds the most subscriptions.",
                        ));
                    }
                    rec.subs.push(uri.to_owned());
                }
            } else {
                rec.subs.retain(|s| s != uri);
            }
        }
        _ => {
            let level = params
                .and_then(|p| p.get("level"))
                .and_then(Value::as_str)
                .filter(|l| !l.is_empty())
                .ok_or_else(|| invalid("`params.level` must be a non-empty string."))?;
            rec.log = Some(level.to_owned());
        }
    }
    Ok(empty_result(id))
}

/// A JSON-RPC answer whose result is the empty object.
pub(crate) fn empty_result(id: &Value) -> Vec<u8> {
    busbar_contract::jsonrpc::result_bytes(&crate::codec::json(id), b"{}")
}

/// The `initialize` answer for `id`, at `revision`, from the discovery answer's bytes: `None` when
/// that answer is not a result.
pub(crate) fn initialize_answer(
    id: &crate::raw::Raw,
    discovery: &[u8],
    revision: Revision,
) -> Option<Vec<u8>> {
    if !crate::codec::wire_json::valid(discovery) {
        return None;
    }
    let result = crate::codec::wire_json::at(discovery, "/result")?;
    let result = adapt::initialize_result(result.of(discovery), revision);
    Some(busbar_contract::jsonrpc::result_bytes(
        id.as_bytes(),
        result.as_bytes(),
    ))
}

/// The status and body a session's client receives for one dispatch answer: the result in the session
/// revision's shape (one it cannot carry becomes an error), every JSON-RPC answer at `200` but a
/// malformed message, which keeps its refusal status.
pub(crate) fn lowered(status: u32, body: &[u8]) -> (u32, Vec<u8>) {
    let Ok(parsed) = json::parse_value(body) else {
        return (status, body.to_vec());
    };
    let Some(envelope) = parsed.as_object().filter(|o| o.contains_key(&"jsonrpc")) else {
        return (status, body.to_vec());
    };
    let id = envelope.get(&"id").cloned().unwrap_or_default();
    let malformed = envelope
        .get(&"error")
        .and_then(|e| e.get("code"))
        .and_then(Value::as_i64)
        .is_some_and(|code| {
            code == busbar_contract::jsonrpc::PARSE_ERROR
                || code == crate::codec::CODE_INVALID_REQUEST
        });
    let kept = if malformed { status } else { 200 };
    let mut spliced = Vec::new();
    match adapt::lower_answer(body, &mut spliced) {
        None | Some(adapt::Lowered::Unchanged) => (kept, body.to_vec()),
        Some(adapt::Lowered::Spliced) => (kept, spliced),
        Some(adapt::Lowered::Inexpressible) => (
            200,
            busbar_contract::jsonrpc::error_bytes(
                &crate::codec::json(&id),
                crate::codec::CODE_INTERNAL,
                "This answer needs a revision that this session's revision does not define.",
                None,
            ),
        ),
    }
}

/// One answer as the event the legacy stream carries it in.
pub(crate) fn message_event<R>(body: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_frame(
        None,
        Some(adapt::EVENT_MESSAGE),
        &String::from_utf8_lossy(body),
        f,
    )
}

/// The legacy stream's opening bytes: the event that names the message address.
pub(crate) fn opening_event<R>(mount_path: &str, session: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_endpoint_event(mount_path, session, f)
}

#[cfg(test)]
#[path = "tests/sessions.rs"]
mod tests;
