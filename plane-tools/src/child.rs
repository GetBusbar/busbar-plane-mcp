// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A STDIO MEMBER'S OWN REQUESTS while a call is outstanding (IF 8.6 DemuxRec DX_OUTSTANDING, MSG_ASK).
//!
//! A stdio child writes sampling, elicitation and roots requests of its own, under ids of its own, and `ping`.
//! Core's `demux` routing (this plane's `demux` answers DX_OUTSTANDING) hands one to the call at the head of the
//! channel's ask line, and writes this plane's [`unowned`] fallback when no call is outstanding. What the call
//! does with it ([`react`]):
//!
//! | the child sent | the plane |
//! |---|---|
//! | a granted ask within bounds | requires the original live owner ([`Reaction::NeedsOwner`]) |
//! | a granted `sampling/createMessage` past a bound | refuses it by name on the child's input |
//! | an ungranted ask | refuses it on the child's input (`ask_ungranted`) |
//! | `ping` | answers an empty result |
//! | a request it does not know | answers `-32601` |
//! | a notification, or a response | passes it over |

use crate::client::peer::{self, ServerMessage};
use crate::tools_config::McpServerDefCfg;

/// The audit word a child's ask that no call owns is refused under.
pub(crate) const UNATTRIBUTED: &str = "ask_unattributed";

/// The most a `demux` fallback may be (IF 8.6 DemuxRec).
const FALLBACK_MAX: usize = 4_096;

pub(crate) const NO_OWNER: &str = "child_continuation_unavailable";
pub(crate) const NO_OWNER_MESSAGE: &str =
    "The host cannot resume the original child request on another admission.";

/// What a call does with one message its member's child sent unbidden.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reaction {
    /// Written to the child's input at once: a `ping`'s empty result, a refusal, `-32601`.
    Reply(Vec<u8>),
    /// A standalone interactive request cannot be transferred to a new admission.
    NeedsOwner(crate::raw::Raw),
    /// Nothing to write and nothing to relay: a notification, or a message that is not a request.
    Pass,
}

/// The reaction to `message`, a message member `member`'s child sent, under that registration's grants and bounds.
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

/// What core writes to the child when it sent `message` and no call is outstanding (the DEMUX tail): a granted
/// ask has no caller to go to and is refused rather than put to another caller; `ping`, an ungranted ask and an
/// unknown request are answered as ever. Empty (no fallback: core drops and counts) for what is not a request
/// and for an answer over the 4,096-byte bound.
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
