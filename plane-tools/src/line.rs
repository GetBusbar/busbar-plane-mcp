// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Line-delimited JSON-RPC carrier: stdio-era verbs, live ask rounds, and carrier subscriptions.

use std::collections::BTreeMap;

#[cfg(test)]
use busbar_plugin_sdk::json::Value;
#[cfg(test)]
crate::use_json_traits!(JsonContainerTrait, JsonValueMutTrait, JsonValueTrait);

use crate::codec::PROTOCOL_VERSION;
use crate::raw::Raw;
use crate::revision::Revision;

pub const ASK_ID_PREFIX: &str = "busbar:";

/// Timeout before an unanswered live ask falls back to returning `input_required` with `requestState`.
pub const ASK_TIMEOUT_NS: u64 = 30 * 1_000_000_000;

/// Upper bound on live ask rounds per request to prevent non-converging loops.
pub const MAX_LIVE_ASK_ROUNDS: u32 = 8;

#[derive(serde::Serialize)]
struct ResultEnvelope<'a, R: serde::Serialize> {
    jsonrpc: &'static str,
    id: &'a Raw,
    result: R,
}

#[derive(serde::Serialize)]
struct ListChanged {
    #[serde(rename = "listChanged")]
    list_changed: bool,
}

#[derive(serde::Serialize)]
struct Capabilities {
    tools: ListChanged,
    prompts: ListChanged,
    resources: ListChanged,
    #[serde(skip_serializing_if = "Option::is_none")]
    completions: Option<crate::answer::Empty>,
}

#[derive(serde::Serialize)]
struct ServerInfo {
    name: &'static str,
    version: &'static str,
}

#[derive(serde::Serialize)]
struct InitializeBody {
    #[serde(rename = "protocolVersion")]
    protocol_version: &'static str,
    capabilities: Capabilities,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    instructions: Option<&'static str>,
}

#[must_use]
pub fn result(id: &Raw, result: &Raw) -> Raw {
    Raw::of(&ResultEnvelope {
        jsonrpc: "2.0",
        id,
        result,
    })
}

fn unsupported(id: &Raw, message: &str) -> Raw {
    Raw::from_written(&busbar_plugin_sdk::jsonrpc::error_bytes(
        id.as_bytes(),
        crate::codec::CODE_METHOD_NOT_FOUND,
        message,
        None,
    ))
}

const INSTRUCTIONS: &str = "This server speaks MCP revision 2026-07-28: no handshake is required, \
                            and every request states its protocol version and client capabilities \
                            in `params._meta`.";
const _: () = assert!(matches!(PROTOCOL_VERSION.as_bytes(), b"2026-07-28"));

#[must_use]
pub fn initialize_result(id: &Raw) -> Raw {
    Raw::of(&ResultEnvelope {
        jsonrpc: "2.0",
        id,
        result: InitializeBody {
            protocol_version: PROTOCOL_VERSION,
            capabilities: Capabilities {
                tools: ListChanged { list_changed: true },
                prompts: ListChanged { list_changed: true },
                resources: ListChanged { list_changed: true },
                completions: Some(crate::answer::Empty {}),
            },
            server_info: ServerInfo {
                name: "busbar",
                version: env!("CARGO_PKG_VERSION"),
            },
            instructions: Some(INSTRUCTIONS),
        },
    })
}

#[must_use]
pub fn session_initialize_result(id: &Raw, revision: Revision) -> Raw {
    Raw::of(&ResultEnvelope {
        jsonrpc: "2.0",
        id,
        result: InitializeBody {
            protocol_version: revision.wire(),
            capabilities: Capabilities {
                tools: ListChanged {
                    list_changed: false,
                },
                prompts: ListChanged {
                    list_changed: false,
                },
                resources: ListChanged {
                    list_changed: false,
                },
                completions: (revision != Revision::R2024_11_05).then_some(crate::answer::Empty {}),
            },
            server_info: ServerInfo {
                name: "busbar",
                version: env!("CARGO_PKG_VERSION"),
            },
            instructions: None,
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Era {
    Answer(Raw),
    Opened(Revision, Raw),
    Dispatch,
}

/// Handled before the `_meta` gate so legacy-era clients can negotiate without `_meta`.
#[must_use]
pub fn era(value: &Raw) -> Era {
    let Some(method) = value.text_at("/method") else {
        return Era::Dispatch;
    };
    if !matches!(
        method.as_ref(),
        "initialize"
            | "ping"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe"
    ) {
        return Era::Dispatch;
    }
    let id = match crate::tool_arrival::request(value) {
        Ok(crate::tool_arrival::Envelope::Request { id, .. }) => id,
        Ok(crate::tool_arrival::Envelope::Notification { .. }) => return Era::Dispatch,
        Err(refusal) => return Era::Answer(Raw::from_written(&refusal.body())),
    };
    match method.as_ref() {
        crate::adapt::METHOD_INITIALIZE => match value.text_at("/params/protocolVersion") {
            Some(requested) if requested.as_ref() != PROTOCOL_VERSION => {
                let revision = crate::revision::negotiate(Some(&requested));
                Era::Opened(revision, session_initialize_result(&id, revision))
            }
            _ => Era::Answer(initialize_result(&id)),
        },
        crate::adapt::METHOD_PING => Era::Answer(result(&id, &Raw::empty_object())),
        "logging/setLevel" => Era::Answer(unsupported(
            &id,
            "the line carrier does not carry `logging/setLevel` in any revision (it declares no \
             `logging` capability): a request states its floor in `params._meta`.",
        )),
        "resources/subscribe" | "resources/unsubscribe" => Era::Answer(unsupported(
            &id,
            "this revision has no `resources/subscribe`: open `subscriptions/listen` with \
             `notifications.resourceSubscriptions` instead.",
        )),
        _ => Era::Dispatch,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Answered(u64, Raw),
    Failed(u64),
}

/// The number of the ask written as `line`.
pub(crate) fn ask_number(line: &[u8]) -> Option<u64> {
    let id = crate::codec::wire_json::at(line, "/id")?;
    ask_of(&crate::codec::wire_json::raw_at(line, id)?)
}

fn ask_suffix(text: &str) -> Option<u64> {
    let suffix = text.strip_prefix(ASK_ID_PREFIX)?;
    match suffix.as_bytes() {
        b"0" | [b'1'..=b'9', ..] => suffix.parse().ok(),
        _ => None,
    }
}

fn ask_of(id: &Raw) -> Option<u64> {
    let bytes = id.as_bytes();
    let text =
        crate::codec::wire_json::text(bytes, busbar_plugin_sdk::spans::Span::new(0, bytes.len()))?;
    ask_suffix(&text)
}

/// Matches responses to minted `busbar:<n>` requests and SEP-1036 `notifications/elicitation/response`.
#[must_use]
pub fn reply(revision: Revision, value: &Raw) -> Option<Reply> {
    let doc = value.as_bytes();
    if !doc.starts_with(b"{") || value.text_at("/jsonrpc").as_deref() != Some("2.0") {
        return None;
    }
    match value.text_at("/method").as_deref() {
        None => {
            if value.has("/method") {
                return None;
            }
            let id_raw = value.at("/id")?;
            let n = ask_of(&id_raw)?;
            if !crate::codec::wire_json::valid(doc) {
                return None;
            }
            let (mut result, mut error) = (None, None);
            busbar_plugin_sdk::spans::scan(doc, 0, |m| {
                if m.is("result") {
                    result = Some(m.value());
                } else if m.is("error") {
                    error = Some(m.value());
                }
            })?;
            let error = error.filter(|span| span.of(doc) != b"null");
            match (result, error) {
                (Some(span), None) => Some(Reply::Answered(
                    n,
                    crate::codec::wire_json::raw_at(doc, span)?,
                )),
                (None, Some(_)) => Some(Reply::Failed(n)),
                (Some(_), Some(_)) | (None, None) => None,
            }
        }
        Some("notifications/elicitation/response") => {
            let crate::ir::Notification::ElicitationResponse(reply) =
                notification(revision, value)?
            else {
                return None;
            };
            let id = reply.id.json().text()?;
            let n = ask_suffix(&id)?;
            Some(match reply.response {
                Some(response) if response.bytes() != b"null" => {
                    Reply::Answered(n, crate::codec::wire_json::raw_of(response.bytes())?)
                }
                _ => Reply::Failed(n),
            })
        }
        Some(_) => None,
    }
}

#[must_use]
pub fn cancelled(revision: Revision, value: &Raw) -> Option<Raw> {
    if value.text_at("/method").as_deref() != Some("notifications/cancelled") || value.has("/id") {
        return None;
    }
    let crate::ir::Notification::Cancelled(cancel) = notification(revision, value)? else {
        return None;
    };
    let raw = crate::codec::wire_json::raw_of(cancel.id?.json().bytes())?;
    let bytes = raw.as_bytes();
    (bytes.starts_with(b"\"") || crate::codec::wire_json::is_number(bytes)).then_some(raw)
}

fn notification(revision: Revision, body: &Raw) -> Option<crate::ir::Notification<'_>> {
    let request = crate::registry::read_request(revision, body.as_bytes()).ok()?;
    if !request.has_jsonrpc || request.id.is_some() {
        return None;
    }
    match request.operation {
        crate::ir::Operation::Notification(notification) => Some(notification),
        _ => None,
    }
}

/// Compares serialized JSON-RPC id bytes without allocating; string `"1"` and number `1` never match.
#[must_use]
pub fn id_is(written: &[u8], id: &Raw) -> bool {
    written == id.as_bytes()
}

/// Active live-ask round borrowing request and state spans directly from `fallback`.
#[derive(Debug, Clone)]
pub struct LiveAsk {
    pub original: Raw,
    pub fallback: Raw,
    requests: busbar_plugin_sdk::spans::Span,
    issued: usize,
    current: Option<busbar_plugin_sdk::spans::Span>,
    pub responses: BTreeMap<String, Raw>,
    state: busbar_plugin_sdk::spans::Span,
    pub round: u32,
    pub deadline_ns: u64,
}

impl LiveAsk {
    #[must_use]
    pub fn of(original: Raw, fallback: Raw, round: u32) -> Option<Self> {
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
            responses: BTreeMap::new(),
            state,
            round,
            deadline_ns: 0,
        })
    }

    #[must_use]
    pub fn continues(&self, id: &Raw) -> bool {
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
        use crate::codec::wire_json::{member, text};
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
        let params = member(doc, ask.start, "params").map(|span| span.of(doc));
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
            params,
        ))
    }

    pub fn answered(&mut self, response: Raw) {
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
    pub fn retry(&self) -> Option<Raw> {
        use crate::codec::wire_json::{is_object, member, Part};
        use std::borrow::Cow;
        let doc = self.original.as_bytes();
        let params_span = member(doc, 0, "params").filter(|&s| is_object(doc, s))?;
        let state = crate::codec::wire_json::text(self.fallback.as_bytes(), self.state)?;
        let responses = Raw::of(&self.responses);
        let state_raw = Raw::of(&state.as_ref());
        let mut params = Part::object_of(params_span.of(doc))?;
        params.insert(
            Cow::Borrowed("inputResponses"),
            Part::Written(responses.as_bytes()),
        );
        params.insert(
            Cow::Borrowed("requestState"),
            Part::Written(state_raw.as_bytes()),
        );
        let mut root = Part::object_of(doc)?;
        root.insert(Cow::Borrowed("params"), Part::Object(params));
        Some(Raw::of(&Part::Object(root)))
    }
}

#[cfg(test)]
#[path = "tests/line_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/line_audit.rs"]
mod line_audit;
