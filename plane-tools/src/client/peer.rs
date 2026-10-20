// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Classifies unsolicited upstream messages; notification payloads are never used for routing or trust decisions.

use std::borrow::Cow;

use crate::codec::wire_json::{text, valid};
use crate::codec::CODE_METHOD_NOT_FOUND;
use crate::ir::AskKind as ServerAsk;
use crate::raw::Raw;
use crate::tools_config::ServerRequestGrants;
use busbar_plugin_sdk::jsonrpc::{error_bytes, result_bytes};
use busbar_plugin_sdk::spans;

/// Policy refusal code for ungranted server asks (distinct from `-32601`).
const ASK_REFUSED: i64 = -32001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerMessage<'a> {
    Notification(ServerNotification),
    UnknownNotification(Cow<'a, str>),
    Request {
        id: Raw,
        verb: ServerRequestVerb,
    },
    /// Must still be answered with `-32601`; dropping leaves a stdio child blocked forever.
    UnknownRequest {
        id: Raw,
        method: Cow<'a, str>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerNotification {
    Cancelled,
    /// RFC 5424 severity in `params.level`.
    Message,
    Progress,
    PromptsListChanged,
    ResourcesListChanged,
    ResourcesUpdated,
    SubscriptionsAcknowledged,
    Tasks,
    ToolsListChanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerRequestVerb {
    Ping,
    RootsList,
    SamplingCreateMessage,
    ElicitationCreate,
}

impl ServerRequestVerb {
    pub fn ask(self) -> Option<ServerAsk> {
        match self {
            ServerRequestVerb::Ping => None,
            ServerRequestVerb::RootsList => Some(ServerAsk::Roots),
            ServerRequestVerb::SamplingCreateMessage => Some(ServerAsk::Sampling),
            ServerRequestVerb::ElicitationCreate => Some(ServerAsk::Elicitation),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationEffect {
    BringRefreshForward,
    RelayResourceUpdate,
    RelayProgress,
    Log,
}

impl ServerNotification {
    pub fn effect(self) -> NotificationEffect {
        match self {
            ServerNotification::ToolsListChanged
            | ServerNotification::PromptsListChanged
            | ServerNotification::ResourcesListChanged => NotificationEffect::BringRefreshForward,
            ServerNotification::ResourcesUpdated => NotificationEffect::RelayResourceUpdate,
            ServerNotification::Progress => NotificationEffect::RelayProgress,

            ServerNotification::Cancelled
            | ServerNotification::Message
            | ServerNotification::SubscriptionsAcknowledged
            | ServerNotification::Tasks => NotificationEffect::Log,
        }
    }
}

/// Returns `None` for responses or invalid JSON. Known notifications never reply even if `id` is set;
/// any other message with `id` (including `null`) is a request. Duplicate keys use the last value.
pub fn classify(line: &[u8]) -> Option<ServerMessage<'_>> {
    if !valid(line) {
        return None;
    }
    let (mut method, mut id, mut answered) = (None, None, false);
    spans::scan(line, 0, |m| {
        if m.is("method") {
            method = Some(m.value());
        } else if m.is("id") {
            id = Some(m.value());
        } else if m.is("result") || m.is("error") {
            answered = true;
        }
    })?;
    if answered {
        return None;
    }
    let method = text(line, method?)?;
    if let Some(n) = notification_of(&method) {
        return Some(ServerMessage::Notification(n));
    }
    let Some(id) = id else {
        return Some(ServerMessage::UnknownNotification(method));
    };
    let id = crate::codec::wire_json::raw_at(line, id)?;
    Some(match request_of(&method) {
        Some(verb) => ServerMessage::Request { id, verb },
        None => ServerMessage::UnknownRequest { id, method },
    })
}

fn notification_of(method: &str) -> Option<ServerNotification> {
    Some(match method {
        "notifications/cancelled" => ServerNotification::Cancelled,
        "notifications/message" => ServerNotification::Message,
        "notifications/progress" => ServerNotification::Progress,
        "notifications/prompts/list_changed" => ServerNotification::PromptsListChanged,
        "notifications/resources/list_changed" => ServerNotification::ResourcesListChanged,
        "notifications/resources/updated" => ServerNotification::ResourcesUpdated,
        "notifications/subscriptions/acknowledged" => ServerNotification::SubscriptionsAcknowledged,
        "notifications/tasks" => ServerNotification::Tasks,
        "notifications/tools/list_changed" => ServerNotification::ToolsListChanged,
        _ => return None,
    })
}

fn request_of(method: &str) -> Option<ServerRequestVerb> {
    Some(match method {
        "ping" => ServerRequestVerb::Ping,
        crate::tools_config::ASK_ROOTS => ServerRequestVerb::RootsList,
        crate::tools_config::ASK_SAMPLING => ServerRequestVerb::SamplingCreateMessage,
        crate::tools_config::ASK_ELICITATION => ServerRequestVerb::ElicitationCreate,
        _ => return None,
    })
}

/// Returns an immediate reply for `ping` or an ungranted ask; returns `None` for a granted ask.
pub fn answer(
    id: &Raw,
    verb: ServerRequestVerb,
    grants: &ServerRequestGrants,
    server: &str,
) -> Option<Vec<u8>> {
    let Some(ask) = verb.ask() else {
        return Some(result_bytes(id.as_bytes(), b"{}"));
    };
    if grants.allows(ask) {
        return None;
    }
    let kind = ask.key();
    let message: String = crate::cold::fmt(format_args!(
        "server `{server}` asked for `{kind}` and its registry entry carries no `{kind}` \
         grant, so the ask is not relayed to busbar's caller. Set \
         `tools.{server}.grants.{kind}: true` if the operator intends this server to put \
         that ask to its callers."
    ));
    Some(refused(id, "ask_ungranted", &message))
}

#[derive(serde::Serialize)]
struct Reason<'a> {
    reason: &'a str,
}

pub fn refused(id: &Raw, reason: &str, message: &str) -> Vec<u8> {
    let data = crate::codec::json(&Reason { reason });
    error_bytes(id.as_bytes(), ASK_REFUSED, message, Some(&data))
}

pub fn method_not_found(id: &Raw, method: &str) -> Vec<u8> {
    let message: String = crate::cold::fmt(format_args!(
        "busbar's MCP client leg does not implement `{method}`; it answers `ping` and gates \
         `roots/list`, `sampling/createMessage` and `elicitation/create` on the operator's \
         per-server grants."
    ));
    error_bytes(id.as_bytes(), CODE_METHOD_NOT_FOUND, &message, None)
}

#[cfg(test)]
#[path = "tests/peer_tests.rs"]
mod peer_tests;
