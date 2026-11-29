// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LINE CARRIER: one JSON-RPC message per line, each line its own request unit through the
//! door: the carrier is the host's (it holds the
//! process's own stdin/stdout open as one session and opens a unit per line); every meaning a line
//! has is here, on the plane side, and what the plane writes unsolicited it writes with the host's
//! `session.emit` on that session.
//!
//! - THE MIRRORED FIELDS a header block would carry are SYNTHESISED FROM THE BODY
//!   ([`crate::codec::mirrored`]): nothing the body does not state is stated, so a body defect stays a
//!   body defect.
//! - THE STDIO-ERA VERBS (`initialize`, `ping`) are answered here ([`era`]), and none reaches the
//!   dispatch, the catalogue or an upstream. `logging/setLevel`, `resources/subscribe` and
//!   `resources/unsubscribe` are REFUSED (`-32601`) and not advertised: this revision keeps no
//!   per-session floor or watch set, and nothing on the plane announces a resource's change to
//!   deliver (a watch is `subscriptions/listen`'s; the 1.6.0 design, mcp bullet, keeps `subscribe` for
//!   the old revisions, on their sessions).
//! - BUSBAR'S OWN ASKS are LIVE REQUESTS on the line ([`LiveAsk`]): an `input_required` answer is
//!   issued as one request per ask, in order, each spelled `busbar:<n>`; the caller's answers become
//!   `inputResponses`, and the RETRY is the unit of the caller's last answer, through the whole
//!   door (its own admission; the seal, the round charge and the epoch checks run as they do when
//!   an HTTP caller retries itself). An upstream's ask, relayed, is livened the same way.
//!   A live ask unanswered for [`ASK_TIMEOUT_NS`] is dropped and the caller handed the result
//!   itself; a request is livened at most [`MAX_LIVE_ASK_ROUNDS`] times.
//! - A SUBSCRIPTION is answered with its acknowledgement and kept on the session: what changes, a
//!   keepalive and its end are emitted on the session, until the carrier ends.

use busbar_plugin_sdk::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};

use crate::codec::PROTOCOL_VERSION;
use crate::revision::Revision;

/// The prefix of the id busbar spells its own requests on the line in.
pub const ASK_ID_PREFIX: &str = "busbar:";

/// How long busbar waits for the caller to answer ONE live ask before handing it the
/// `input_required` result itself (the sealed `requestState` makes that a continuation).
pub const ASK_TIMEOUT_NS: u64 = 30 * 1_000_000_000;

/// The most live ask rounds busbar drives for one request: the carrier's own belt against a
/// composition that never converges (the per-capability `max_caller_ask_rounds` still applies).
pub const MAX_LIVE_ASK_ROUNDS: u32 = 8;

/// One success envelope.
#[must_use]
pub fn result(id: &Value, result: Value) -> Value {
    let mut envelope = json!({ "jsonrpc": "2.0", "id": id });
    envelope["result"] = result;
    envelope
}

/// One method-not-found envelope.
fn unsupported(id: Value, message: &str) -> Value {
    busbar_plugin_sdk::jsonrpc::error_body(id, crate::codec::CODE_METHOD_NOT_FOUND, message, None)
}

/// What the stateless revision tells a client in its `initialize` answer, written out once (the
/// assertion below holds the revision in it to [`PROTOCOL_VERSION`]).
const INSTRUCTIONS: &str = "This server speaks MCP revision 2026-07-28: no handshake is required, \
                            and every request states its protocol version and client capabilities \
                            in `params._meta`.";
const _: () = assert!(matches!(PROTOCOL_VERSION.as_bytes(), b"2026-07-28"));

/// The `initialize` answer to a client that names no session revision: the stateless revision,
/// which needs no handshake and says so.
#[must_use]
pub fn initialize_result(id: &Value) -> Value {
    result(
        id,
        json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": capabilities(),
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        }),
    )
}

/// The `initialize` answer to a client that asked for a SESSION revision this plane carries: that
/// revision, by negotiation ([`crate::revision::accept_offered`]).
/// The carrier session then speaks it: each following line is raised into the stateless shape and its
/// answer lowered ([`crate::adapt`]).
#[must_use]
pub fn session_initialize_result(id: &Value, revision: Revision) -> Value {
    let mut caps = capabilities();
    for group in ["tools", "prompts", "resources"] {
        caps[group]["listChanged"] = Value::from(false);
    }
    if revision == Revision::R2024_11_05 {
        caps.as_object_mut()
            .expect("capabilities is an object")
            .remove(&"completions");
    }
    result(
        id,
        json!({
            "protocolVersion": revision.wire(),
            "capabilities": caps,
            "serverInfo": server_info(),
        }),
    )
}

/// The capabilities the line carrier declares, in every revision it speaks: no `subscribe` and no
/// `logging`, which the carrier refuses (`-32601`, [`era`]).
fn capabilities() -> Value {
    json!({
        "tools": { "listChanged": true },
        "prompts": { "listChanged": true },
        "resources": { "listChanged": true },
        "completions": {},
    })
}

/// The server's name and version.
fn server_info() -> Value {
    json!({
        "name": "busbar",
        "version": env!("CARGO_PKG_VERSION"),
    })
}

/// What a stdio-era verb came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Era {
    /// Answered here, whole.
    Answer(Value),
    /// `initialize` asking for a session revision: the revision the carrier session now speaks,
    /// and the answer.
    Opened(Revision, Value),
    /// Not a stdio-era verb: the one dispatch's.
    Dispatch,
}

/// THE STDIO-ERA VERBS, read off a request (`method`, `id`) before the `_meta` gate, because a
/// legacy-era client sends them without one: that is what the era negotiation is for.
#[must_use]
pub fn era(value: &Value) -> Era {
    let Some(method) = value.get("method").and_then(Value::as_str) else {
        return Era::Dispatch;
    };
    if !matches!(
        method,
        "initialize"
            | "ping"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe"
    ) {
        return Era::Dispatch;
    }
    let id = match crate::tool_arrival::request(&crate::raw::Raw::of(value)) {
        Ok(crate::tool_arrival::Envelope::Request { id, .. }) => id.to_value(),
        Ok(crate::tool_arrival::Envelope::Notification { .. }) => return Era::Dispatch,
        Err(refusal) => {
            return Era::Answer(json::parse_value(&refusal.body()).expect("a refusal is JSON"))
        }
    };
    match method {
        crate::adapt::METHOD_INITIALIZE => {
            match json::pointer(value, "/params/protocolVersion").and_then(Value::as_str) {
                Some(requested) if requested != PROTOCOL_VERSION => {
                    let revision = crate::revision::negotiate(Some(requested));
                    Era::Opened(revision, session_initialize_result(&id, revision))
                }
                _ => Era::Answer(initialize_result(&id)),
            }
        }
        crate::adapt::METHOD_PING => Era::Answer(result(&id, json!({}))),
        "logging/setLevel" => Era::Answer(unsupported(
            id,
            "the line carrier does not carry `logging/setLevel` in any revision (it declares no \
             `logging` capability): a request states its floor in `params._meta`.",
        )),
        "resources/subscribe" | "resources/unsubscribe" => Era::Answer(unsupported(
            id,
            "this revision has no `resources/subscribe`: open `subscriptions/listen` with \
             `notifications.resourceSubscriptions` instead.",
        )),
        _ => Era::Dispatch,
    }
}

/// What a line that is not a request is, when it answers one of busbar's own.
#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    /// The caller answered ask `n` with this result.
    Answered(u64, Value),
    /// The caller answered ask `n` with an error, or with no answer (an out-of-band elicitation
    /// response carrying no `params.response`).
    Failed(u64),
}

/// The ask number busbar spelled into an id it minted.
fn ask_of(id: &Value) -> Option<u64> {
    let suffix = id.as_str()?.strip_prefix(ASK_ID_PREFIX)?;
    match suffix.as_bytes() {
        b"0" | [b'1'..=b'9', ..] => suffix.parse().ok(),
        _ => None,
    }
}

/// Whether a line answers one of busbar's own requests, and which: a JSON-RPC RESPONSE (no
/// `method`, a `result` or an `error`) whose id busbar minted, or SEP-1036's out-of-band
/// `notifications/elicitation/response`, whose `params.requestId` names the elicitation (admissible
/// only because this one authenticated single-caller channel is the binding HTTP lacks).
#[must_use]
pub fn reply(revision: Revision, value: &Value) -> Option<Reply> {
    let obj = value.as_object()?;
    if obj.get(&"jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    match obj.get(&"method").and_then(Value::as_str) {
        None => {
            if obj.contains_key(&"method") {
                return None;
            }
            let n = ask_of(obj.get(&"id")?)?;
            match busbar_plugin_sdk::jsonrpc::read_response(value, obj.get(&"id")?).ok()? {
                busbar_plugin_sdk::jsonrpc::Reply::Result(result) => {
                    Some(Reply::Answered(n, result))
                }
                busbar_plugin_sdk::jsonrpc::Reply::Error { .. } => Some(Reply::Failed(n)),
            }
        }
        Some("notifications/elicitation/response") => {
            let bytes = crate::raw::Raw::of(value);
            let crate::ir::Notification::ElicitationResponse(reply) =
                notification(revision, &bytes)?
            else {
                return None;
            };
            let id = reply.id.json().text()?;
            let n = id.strip_prefix(ASK_ID_PREFIX)?.parse().ok()?;
            Some(match reply.response {
                Some(response) if response.bytes() != b"null" => {
                    Reply::Answered(n, json::parse(response.bytes()).ok()?)
                }
                _ => Reply::Failed(n),
            })
        }
        Some(_) => None,
    }
}

/// The request id a `notifications/cancelled` names.
#[must_use]
pub fn cancelled(revision: Revision, value: &Value) -> Option<Value> {
    let obj = value.as_object()?;
    if obj.get(&"method").and_then(Value::as_str) != Some("notifications/cancelled")
        || obj.contains_key(&"id")
    {
        return None;
    }
    let bytes = crate::raw::Raw::of(value);
    let crate::ir::Notification::Cancelled(cancel) = notification(revision, &bytes)? else {
        return None;
    };
    json::parse::<Value>(cancel.id?.json().bytes())
        .ok()
        .filter(|id| id.is_str() || id.is_number())
}

fn notification(revision: Revision, body: &crate::raw::Raw) -> Option<crate::ir::Notification<'_>> {
    let request = crate::registry::read_request(revision, body.as_bytes()).ok()?;
    if !request.has_jsonrpc || request.id.is_some() {
        return None;
    }
    match request.operation {
        crate::ir::Operation::Notification(notification) => Some(notification),
        _ => None,
    }
}

/// A sink that only checks the bytes written to it are `expected`, in order: it compares without building them.
struct Same<'a> {
    expected: &'a [u8],
    equal: bool,
}

impl std::io::Write for Same<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.expected.strip_prefix(buf) {
            Some(rest) => self.expected = rest,
            None => self.equal = false,
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether `written`, a JSON-RPC id as the carrier wrote it, is `id`. The text is type-tagged by its quotes, so
/// the string `"1"` and the number `1` (which never correlate on the wire) never match; `id` is written
/// against `written` as it goes, and nothing is built.
#[must_use]
pub fn id_is(written: &[u8], id: &Value) -> bool {
    let mut same = Same {
        expected: written,
        equal: true,
    };
    json::to_writer(&mut same, id).is_ok() && same.equal && same.expected.is_empty()
}

/// ONE LIVE ASK ROUND for one request: the request it continues, the round's asks in order, the
/// answers so far, the sealed state the retry echoes, and the unit holding the caller's answer.
/// The asks and the state are read where they lie in the round's own copy of the answer (`fallback`):
/// the ask keeps that one copy, never a copy of each piece.
#[derive(Debug, Clone)]
pub struct LiveAsk {
    /// The request as the caller sent it (its id is the caller's), as written.
    pub original: crate::raw::Raw,
    /// The `input_required` answer itself: what the caller is handed when it does not answer, and what
    /// the asks and the state are read from.
    pub fallback: crate::raw::Raw,
    /// Where the round's `inputRequests` object lies in `fallback`.
    requests: busbar_plugin_sdk::spans::Span,
    /// How many of its asks were issued, in order.
    issued: usize,
    /// Where the key of the ask in flight lies in `fallback`.
    current: Option<busbar_plugin_sdk::spans::Span>,
    /// The answers so far, by key.
    pub responses: Map,
    /// Where the sealed state the retry echoes lies in `fallback`.
    state: busbar_plugin_sdk::spans::Span,
    /// The live round this is (`0` = the request's first).
    pub round: u32,
    /// When the ask in flight lapses, on the host's monotonic clock.
    pub deadline_ns: u64,
}

impl LiveAsk {
    /// The round the `input_required` answer `fallback` asks of `original`; `None` when its result names
    /// no asks or no state (it is then handed to the caller as it is).
    #[must_use]
    pub fn of(original: crate::raw::Raw, fallback: crate::raw::Raw, round: u32) -> Option<Self> {
        use crate::codec::wire_json::{at, each_member, member, text};
        let doc = fallback.as_bytes();
        let requests = at(doc, "/result/inputRequests")?;
        let state = at(doc, "/result/requestState")?;
        text(doc, state)?;
        let mut count = 0usize;
        let mut askable = true;
        each_member(doc, requests, |_, ask| {
            count += 1;
            askable &= member(doc, ask.start, "method").is_some_and(|m| text(doc, m).is_some());
        })?;
        (count > 0 && askable).then_some(LiveAsk {
            original,
            fallback,
            requests,
            issued: 0,
            current: None,
            responses: Map::new(),
            state,
            round,
            deadline_ns: 0,
        })
    }

    /// Whether this round continues the request whose id is `id`: the id alone is read out of the written
    /// request (the rest stays bytes until a retry), and a request with no id is never named.
    #[must_use]
    pub fn continues(&self, id: &Value) -> bool {
        match busbar_plugin_sdk::spans::resolve_pointer(self.original.as_bytes(), "/id") {
            busbar_plugin_sdk::spans::Resolved::Found(span) => {
                id_is(span.of(self.original.as_bytes()), id)
            }
            _ => false,
        }
    }

    /// Starts the clock on the ask in flight: it lapses [`ASK_TIMEOUT_NS`] after `now_ns`.
    pub fn arm(&mut self, now_ns: u64) {
        self.deadline_ns = now_ns.saturating_add(ASK_TIMEOUT_NS);
    }

    /// Whether the ask in flight went unanswered past its deadline at `now_ns`.
    #[must_use]
    pub fn lapsed(&self, now_ns: u64) -> bool {
        self.deadline_ns != 0 && now_ns >= self.deadline_ns
    }

    /// The next ask as the request line busbar writes, under ask number `n`; `None` once every ask
    /// was issued.
    pub fn issue(&mut self, n: u64) -> Option<Vec<u8>> {
        use crate::codec::wire_json::{member, parse, text};
        let doc = self.fallback.as_bytes();
        let mut index = 0usize;
        let mut next = None;
        busbar_plugin_sdk::spans::scan(doc, self.requests.start, |m| {
            if index == self.issued {
                let key =
                    busbar_plugin_sdk::spans::Span::new(m.key_start, m.key_start + m.raw_key.len());
                next = Some((key, m.value()));
            }
            index += 1;
        })?;
        let (key, ask) = next?;
        self.issued += 1;
        self.current = Some(key);
        let method = text(doc, member(doc, ask.start, "method")?)?;
        // The ask's params as busbar writes a value (the same bytes a parsed copy of them wrote).
        let params = member(doc, ask.start, "params")
            .and_then(|span| parse(span.of(doc)).ok())
            .map(|params| crate::codec::json(&params));
        // The id's JSON string, `"busbar:<n>"`, written on the stack: the prefix needs no escape.
        let mut id = [0u8; ASK_ID_PREFIX.len() + 22];
        let free = {
            let mut cursor = &mut id[..];
            let _ = std::io::Write::write_fmt(&mut cursor, format_args!("\"{ASK_ID_PREFIX}{n}\""));
            cursor.len()
        };
        // No terminator: EMIT writes the tail and one `\n`.
        Some(busbar_plugin_sdk::jsonrpc::request_bytes(
            &id[..id.len() - free],
            &method,
            params.as_deref(),
        ))
    }

    /// The caller's answer to the ask in flight.
    pub fn answered(&mut self, response: Value) {
        let doc = self.fallback.as_bytes();
        let key = self
            .current
            .take()
            .and_then(|key| crate::codec::wire_json::text(doc, key))
            .unwrap_or_default();
        self.responses.insert(&*key, response);
    }

    /// THE RETRY: the request as the caller sent it, carrying the round's answers and the sealed
    /// state. Its id stays the caller's, so its answer is the caller's answer.
    #[must_use]
    pub fn retry(&self) -> Option<Value> {
        let mut retry = crate::codec::wire_json::parse(self.original.as_bytes()).ok()?;
        let params = retry.get_mut("params")?.as_object_mut()?;
        params.insert("inputResponses", Value::from(self.responses.clone()));
        let state = crate::codec::wire_json::text(self.fallback.as_bytes(), self.state)?;
        params.insert("requestState", &*state);
        Some(retry)
    }
}

#[cfg(test)]
#[path = "tests/line_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/line_audit.rs"]
mod line_audit;
