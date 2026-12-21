// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Line-delimited JSON-RPC carrier: stdio-era verbs, live ask rounds, and carrier subscriptions.

use busbar_plugin_sdk::json::{self, json, Map, Value};
crate::use_json_traits!(JsonContainerTrait, JsonValueMutTrait, JsonValueTrait);

use crate::codec::PROTOCOL_VERSION;
use crate::revision::Revision;

pub const ASK_ID_PREFIX: &str = "busbar:";

/// Timeout before an unanswered live ask falls back to returning `input_required` with `requestState`.
pub const ASK_TIMEOUT_NS: u64 = 30 * 1_000_000_000;

/// Upper bound on live ask rounds per request to prevent non-converging loops.
pub const MAX_LIVE_ASK_ROUNDS: u32 = 8;

#[must_use]
pub fn result(id: &Value, result: Value) -> Value {
    let mut envelope = json!({ "jsonrpc": "2.0", "id": id });
    envelope["result"] = result;
    envelope
}

fn unsupported(id: Value, message: &str) -> Value {
    busbar_plugin_sdk::jsonrpc::error_body(id, crate::codec::CODE_METHOD_NOT_FOUND, message, None)
}

const INSTRUCTIONS: &str = "This server speaks MCP revision 2026-07-28: no handshake is required, \
                            and every request states its protocol version and client capabilities \
                            in `params._meta`.";
const _: () = assert!(matches!(PROTOCOL_VERSION.as_bytes(), b"2026-07-28"));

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

#[must_use]
pub fn session_initialize_result(id: &Value, revision: Revision) -> Value {
    let mut caps = capabilities();
    for group in ["tools", "prompts", "resources"] {
        caps[group]["listChanged"] = Value::from(false);
    }
    if revision == Revision::R2024_11_05 {
        caps.as_object_mut()
            .expect("capabilities is an object")
            .remove("completions");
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

fn capabilities() -> Value {
    json!({
        "tools": { "listChanged": true },
        "prompts": { "listChanged": true },
        "resources": { "listChanged": true },
        "completions": {},
    })
}

fn server_info() -> Value {
    json!({
        "name": "busbar",
        "version": env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum Era {
    Answer(Value),
    Opened(Revision, Value),
    Dispatch,
}

/// Handled before the `_meta` gate so legacy-era clients can negotiate without `_meta`.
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

#[derive(Debug, Clone, PartialEq)]
pub enum Reply {
    Answered(u64, Value),
    Failed(u64),
}

fn ask_of(id: &Value) -> Option<u64> {
    let suffix = id.as_str()?.strip_prefix(ASK_ID_PREFIX)?;
    match suffix.as_bytes() {
        b"0" | [b'1'..=b'9', ..] => suffix.parse().ok(),
        _ => None,
    }
}

/// Matches responses to minted `busbar:<n>` requests and SEP-1036 `notifications/elicitation/response`.
#[must_use]
pub fn reply(revision: Revision, value: &Value) -> Option<Reply> {
    let obj = value.as_object()?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    match obj.get("method").and_then(Value::as_str) {
        None => {
            if obj.contains_key("method") {
                return None;
            }
            let n = ask_of(obj.get("id")?)?;
            match busbar_plugin_sdk::jsonrpc::read_response(value, obj.get("id")?).ok()? {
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

#[must_use]
pub fn cancelled(revision: Revision, value: &Value) -> Option<Value> {
    let obj = value.as_object()?;
    if obj.get("method").and_then(Value::as_str) != Some("notifications/cancelled")
        || obj.contains_key("id")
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

/// Compares serialized JSON-RPC id bytes without allocating; string `"1"` and number `1` never match.
#[must_use]
pub fn id_is(written: &[u8], id: &Value) -> bool {
    let mut same = Same {
        expected: written,
        equal: true,
    };
    json::to_writer(&mut same, id).is_ok() && same.equal && same.expected.is_empty()
}

/// Active live-ask round borrowing request and state spans directly from `fallback`.
#[derive(Debug, Clone)]
pub struct LiveAsk {
    pub original: crate::raw::Raw,
    pub fallback: crate::raw::Raw,
    requests: busbar_plugin_sdk::spans::Span,
    issued: usize,
    current: Option<busbar_plugin_sdk::spans::Span>,
    pub responses: Map,
    state: busbar_plugin_sdk::spans::Span,
    pub round: u32,
    pub deadline_ns: u64,
}

impl LiveAsk {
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

    #[must_use]
    pub fn continues(&self, id: &Value) -> bool {
        match busbar_plugin_sdk::spans::resolve_pointer(self.original.as_bytes(), "/id") {
            busbar_plugin_sdk::spans::Resolved::Found(span) => {
                id_is(span.of(self.original.as_bytes()), id)
            }
            _ => false,
        }
    }

    pub fn arm(&mut self, now_ns: u64) {
        self.deadline_ns = now_ns.saturating_add(ASK_TIMEOUT_NS);
    }

    #[must_use]
    pub fn lapsed(&self, now_ns: u64) -> bool {
        self.deadline_ns != 0 && now_ns >= self.deadline_ns
    }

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
        let params = member(doc, ask.start, "params")
            .and_then(|span| parse(span.of(doc)).ok())
            .map(|params| crate::codec::json(&params));
        let mut id = [0u8; ASK_ID_PREFIX.len() + 22];
        let free = {
            let mut cursor = &mut id[..];
            let _ = std::io::Write::write_fmt(&mut cursor, format_args!("\"{ASK_ID_PREFIX}{n}\""));
            cursor.len()
        };
        // No trailing newline: EMIT appends one.
        Some(busbar_plugin_sdk::jsonrpc::request_bytes(
            &id[..id.len() - free],
            &method,
            params.as_deref(),
        ))
    }

    pub fn answered(&mut self, response: Value) {
        let doc = self.fallback.as_bytes();
        let key = self
            .current
            .take()
            .and_then(|key| crate::codec::wire_json::text(doc, key))
            .unwrap_or_default();
        self.responses
            .insert(crate::cold::owned!("{key}"), response);
    }

    #[must_use]
    pub fn retry(&self) -> Option<Value> {
        let mut retry = crate::codec::wire_json::parse(self.original.as_bytes()).ok()?;
        let params = retry.get_mut("params")?.as_object_mut()?;
        params.insert(
            crate::cold::owned!("inputResponses"),
            Value::from(self.responses.clone()),
        );
        let state = crate::codec::wire_json::text(self.fallback.as_bytes(), self.state)?;
        params.insert(
            crate::cold::owned!("requestState"),
            Value::from(state.as_ref()),
        );
        Some(retry)
    }
}

#[cfg(test)]
#[path = "tests/line_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/line_audit.rs"]
mod line_audit;
