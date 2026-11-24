// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A STDIO MEMBER'S OWN REQUESTS while a call is outstanding (IF 8.6 DemuxRec DX_OUTSTANDING, MSG_ASK).
//!
//! A stdio child writes sampling, elicitation and roots requests of its own, under ids of its own, and `ping`.
//! Core's `demux` routing (this plane's `demux` answers DX_OUTSTANDING) hands one to the call at the head of the
//! channel's ask line, and writes this plane's [`unowned`] fallback when no call is outstanding. What the call
//! does with it ([`react_classified`]):
//!
//! | the child sent | the plane |
//! |---|---|
//! | a granted ask, within `sampling_bounds` | relays it to busbar's caller ([`Reaction::Relay`]); busbar writes nothing for it |
//! | a granted `sampling/createMessage` past a bound | refuses it by name on the child's input |
//! | an ungranted ask | refuses it on the child's input (`ask_ungranted`) |
//! | `ping` | answers an empty result |
//! | a request it does not know | answers `-32601` |
//! | a notification, or a response | passes it over |
//!
//! The caller's answers go back to the child under the child's own ids ([`child_replies`]), written without
//! `MSG_ASK` so they never queue behind the call that is waiting for them. The call that asked has already
//! answered its client, so it stays DETACHed under the exchange's key and hands what it settles to the call that
//! continues through one record ([`out_pack`]).

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Map, Value};

use crate::ask::ChildLeg;
use crate::call::AskRefusal;
use crate::client::peer::{self, ServerMessage};
use crate::tools_config::McpServerDefCfg;

/// The audit word a child's ask that no call owns is refused under.
pub(crate) const UNATTRIBUTED: &str = "ask_unattributed";

/// The most a `demux` fallback may be (IF 8.6 DemuxRec).
const FALLBACK_MAX: usize = 4_096;

/// One request of a child's own, for busbar's caller to answer: its id (the answer goes back under it) and the
/// request as the child sent it, less its envelope.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ChildAsk {
    /// The child's request id, verbatim.
    pub(crate) id: Value,
    /// `{method, params}`, verbatim: the `inputRequests` entry the caller is handed.
    pub(crate) request: Value,
}

/// What a call does with one message its member's child sent unbidden.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reaction {
    /// Written to the child's input at once: a `ping`'s empty result, a refusal, `-32601`.
    Reply(Vec<u8>),
    /// A granted ask: busbar's caller answers it.
    Relay(ChildAsk),
    /// Nothing to write and nothing to relay: a notification, or a message that is not a request.
    Pass,
}

/// The reaction to `message`, a message member `member`'s child sent, under that registration's grants and bounds.
#[cfg(test)]
pub(crate) fn react(message: &Value, member: &str, def: Option<&McpServerDefCfg>) -> Reaction {
    let bytes = crate::codec::json(message);
    react_classified(&bytes, peer::classify(&bytes), member, def, None)
}

/// React using the classification already read from the channel bytes. Only a granted ask
/// needs a tree; notices and local replies do not parse or serialize their payload again.
pub(crate) fn react_classified(
    bytes: &[u8],
    class: Option<ServerMessage<'_>>,
    member: &str,
    def: Option<&McpServerDefCfg>,
    caller_capabilities: Option<&crate::raw::Raw>,
) -> Reaction {
    let grants = def.map(|d| d.grants).unwrap_or_default();
    let bounds = def.map(|d| d.sampling_bounds).unwrap_or_default();
    match class {
        None | Some(ServerMessage::Notification(_) | ServerMessage::UnknownNotification(_)) => {
            Reaction::Pass
        }
        Some(ServerMessage::Request { id, verb }) => match verb.ask() {
            Some(ask) if grants.allows(ask) => {
                if caller_capabilities.is_some_and(|caps| {
                    !crate::checks::member(caps.as_bytes(), ask.key()).is_some_and(|v| v != b"null")
                }) {
                    return Reaction::Reply(peer::refused(
                        &id,
                        "ask_no_declared_capability",
                        "The caller did not declare support for this request.",
                    ));
                }
                if let Err(refusal) = crate::call::judge_sampling_bounds(member, &bounds, [bytes]) {
                    return Reaction::Reply(peer::refused(
                        &id,
                        refusal.audit_reason(),
                        &refusal.to_string(),
                    ));
                }
                let Ok(message) = crate::codec::wire_json::parse(bytes) else {
                    return Reaction::Pass;
                };
                let mut request = message.as_object().cloned().unwrap_or_default();
                request.remove(&"jsonrpc");
                request.remove(&"id");
                Reaction::Relay(ChildAsk {
                    id: id.to_value(),
                    request: Value::from(request),
                })
            }
            _ => peer::answer(&id, verb, &grants, member).map_or(Reaction::Pass, Reaction::Reply),
        },
        Some(ServerMessage::UnknownRequest { id, method }) => {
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
    let grants = def.map(|d| d.grants).unwrap_or_default();
    let reply = match peer::classify(message.as_bytes()) {
        Some(ServerMessage::Request { id, verb }) => match verb.ask() {
            Some(ask) if grants.allows(ask) => {
                let kind = ask.key();
                let text = format!(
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
    };
    reply
        .filter(|bytes| bytes.len() <= FALLBACK_MAX)
        .unwrap_or_default()
}

/// THE CHILD'S ASKS AS THE CALLER IS HANDED THEM: an `input_required` result whose `inputRequests` carries each
/// request verbatim, keyed by the child's own id (a string id as it is, any other as its JSON), and the keys
/// paired with the ids the answers go back under.
#[must_use]
pub(crate) fn relayed_asks(asks: &[ChildAsk]) -> (Value, Vec<(String, crate::raw::Raw)>) {
    let mut requests = Map::new();
    let mut keys = Vec::new();
    for ask in asks {
        let base = ask
            .id
            .as_str()
            .map_or_else(|| ask.id.to_string(), str::to_owned);
        let mut key = base.clone();
        let mut n = 1;
        while requests.contains_key(&key) {
            n += 1;
            key = format!("{base}#{n}");
        }
        requests.insert(&key, ask.request.clone());
        keys.push((key, crate::raw::Raw::of(&ask.id)));
    }
    let result = json!({
        "resultType": crate::codec::RESULT_TYPE_INPUT_REQUIRED,
        "inputRequests": requests,
    });
    (result, keys)
}

/// THE CALLER'S ANSWERS, AS THE CHILD IS WRITTEN THEM: one JSON-RPC response per request it asked, under the
/// child's own id, its `result` the caller's answer verbatim. A key the caller did not answer has no reply
/// (`ask::decide` refuses such a retry before it gets here).
#[must_use]
pub(crate) fn child_replies(child: &ChildLeg, responses: Option<&Value>) -> Vec<Vec<u8>> {
    child
        .asks
        .iter()
        .filter_map(|(key, id)| {
            let answer = responses?.get(key)?;
            Some(busbar_contract::jsonrpc::result_bytes(
                id.as_bytes(),
                &crate::codec::json(answer),
            ))
        })
        .collect()
}

/// The caller's answers judged by the bytes that would be written to the child
/// (`sampling_bounds.max_input_response_bytes`): over the cap is the named refusal and nothing is written.
///
/// # Errors
///
/// [`AskRefusal::SamplingBound`] when the replies together exceed the registration's bound.
pub(crate) fn judge_replies(
    member: &str,
    def: Option<&McpServerDefCfg>,
    replies: &[Vec<u8>],
) -> Result<(), AskRefusal> {
    let bounds = def.map(|d| d.sampling_bounds).unwrap_or_default();
    crate::call::judge_input_response(member, &bounds, replies.iter().map(Vec::len).sum())
}

/// The key of what the call that asked leaves for the call that continues: exchange `exchange`, state `state`.
pub(crate) fn out_key(exchange: &str, state: &str) -> String {
    format!("ask/{exchange}/out/{state}")
}

/// The key the continuing call registers under (DETACH) and the call that asked SIGNALs: told apart from the
/// exchange's own key, under which the call that asked is registered.
pub(crate) fn waiter_key(exchange: &str) -> String {
    format!("{exchange}.w")
}

/// One record: the status, four bytes big-endian, then the body the client is answered with.
pub(crate) fn out_pack(status: u32, body: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(4 + body.len());
    record.extend_from_slice(&status.to_be_bytes());
    record.extend_from_slice(body);
    record
}

/// The status and body of a record [`out_pack`] wrote; `None` for a cut record.
pub(crate) fn out_unpack(record: &[u8]) -> Option<(u32, &[u8])> {
    let (status, body) = record.split_first_chunk::<4>()?;
    Some((u32::from_be_bytes(*status), body))
}
