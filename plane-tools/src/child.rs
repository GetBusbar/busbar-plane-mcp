// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Handling of server-initiated requests from stdio child processes.

use crate::client::peer::{self, ServerMessage};
use crate::tools_config::McpServerDefCfg;

pub(crate) const UNATTRIBUTED: &str = "ask_unattributed";

// Host demux fallback size limit.
const FALLBACK_MAX: usize = 4_096;

pub(crate) const NO_OWNER: &str = "child_continuation_unavailable";
pub(crate) const NO_OWNER_MESSAGE: &str =
    "The host cannot resume the original child request on another admission.";

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reaction {
    Reply(Vec<u8>),
    /// Standalone interactive request cannot be transferred to a different admission.
    NeedsOwner(crate::raw::Raw),
    Pass,
}

pub(crate) fn react(
    message: ServerMessage<'_>,
    bytes: &[u8],
    member: &str,
    def: Option<&McpServerDefCfg>,
    source: crate::registry::Revision,
) -> Reaction {
    let grants = def.map(|d| d.grants).unwrap_or_default();
    let bounds = def.map(|d| d.sampling_bounds).unwrap_or_default();
    match message {
        ServerMessage::Notification(_) | ServerMessage::UnknownNotification(_) => Reaction::Pass,
        ServerMessage::Request { id, verb } => match verb.ask() {
            Some(ask) if grants.allows(ask) => {
                if let Err(refusal) =
                    crate::call::judge_sampling_bounds(source, member, &bounds, [bytes])
                {
                    return Reaction::Reply(peer::refused(
                        &id,
                        refusal.audit_reason(),
                        &crate::cold::owned!("{refusal}"),
                    ));
                }
                Reaction::NeedsOwner(id)
            }
            _ => peer::answer(&id, verb, &grants, member).map_or(Reaction::Pass, Reaction::Reply),
        },
        ServerMessage::UnknownRequest { id, method } => {
            Reaction::Reply(peer::method_not_found(&id, &method))
        }
    }
}

/// busbar's reply to a request a member put on its `2024-11-05` stream; `None` for any other message.
/// That link carries no caller's continuation, so an ask the member is granted is refused as well.
pub(crate) fn link_reply(
    message: &[u8],
    member: &str,
    def: Option<&McpServerDefCfg>,
) -> Option<Vec<u8>> {
    let grants = def.map(|d| d.grants).unwrap_or_default();
    match peer::classify(message)? {
        ServerMessage::Request { id, verb } => match verb.ask() {
            Some(ask) if grants.allows(ask) => Some(peer::refused(
                &id,
                NO_OWNER,
                "busbar puts no request of a 2024-11-05 event stream to a caller.",
            )),
            _ => peer::answer(&id, verb, &grants, member),
        },
        ServerMessage::UnknownRequest { id, method } => Some(peer::method_not_found(&id, &method)),
        ServerMessage::Notification(_) | ServerMessage::UnknownNotification(_) => None,
    }
}

/// Demux fallback reply when no tool call is in flight; empty if non-request or over 4 KiB.
pub(crate) fn unowned(
    message: &crate::raw::Raw,
    member: &str,
    def: Option<&McpServerDefCfg>,
) -> Vec<u8> {
    unattributed(peer::classify(message.as_bytes()), member, def)
        .filter(|bytes| bytes.len() <= FALLBACK_MAX)
        .unwrap_or_default()
}

/// A request received with no tool caller. Only the host's demux fallback has the 4 KiB cap.
pub(crate) fn unattributed(
    message: Option<ServerMessage<'_>>,
    member: &str,
    def: Option<&McpServerDefCfg>,
) -> Option<Vec<u8>> {
    let grants = def.map(|d| d.grants).unwrap_or_default();
    match message {
        Some(ServerMessage::Request { id, verb }) => match verb.ask() {
            Some(ask) if grants.allows(ask) => {
                let kind = ask.key();
                let text = crate::cold::owned!(
                    "server `{member}` asked for `{kind}` while busbar was relaying it no call, and a \
                     request over stdio names no call it serves, so the ask has no caller to go to; it \
                     is refused rather than put to another caller."
                );
                Some(peer::refused(&id, UNATTRIBUTED, &text))
            }
            _ => peer::answer(&id, verb, &grants, member),
        },
        Some(ServerMessage::UnknownRequest { id, method }) => {
            Some(peer::method_not_found(&id, &method))
        }
        _ => None,
    }
}
