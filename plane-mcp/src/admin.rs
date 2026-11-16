// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OPERATOR TRUST VERBS, PURE: what `connect`, `changes` and `health` read and write, and how a
//! quarantined tool is hidden. The plane keeps no state of its own between requests: the kernel's trust
//! book holds the approvals, every verdict and the last sighting, and answers `TRUST(TRUST_STATE)`; a
//! listing fetched from a member is [`listing_sighting`], and what the trust book is told is
//! [`sight_payload`]. The `Plane` impl (`session`) drives these between its intents.

use std::collections::BTreeMap;

use busbar_plugin_abi::plane::{self, tag, TrustAns, TrustItemState};
use busbar_plugin_abi::records::Records;
use serde_json::Value;

use crate::client::jsonrpc::{parse_response_id, RpcOutcome};
use crate::describe::id;
use crate::tools_config::McpServerDefCfg;
use crate::trust::{self, KernelItem, Observation, Sighting};

/// The JSON-RPC id of the listing an operator `connect` and a probe send a member.
pub(crate) const LISTING_ID: u64 = 1;

/// The three admin verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    /// Fetch the member's live tool list, tell the trust book, answer the trust view.
    Connect,
    /// The trust view off the trust book's state; contacts nothing.
    Changes,
    /// The smaller view: does the server serve.
    Health,
}

/// The verb an admin route id is.
pub(crate) fn verb_of(route: u32) -> Option<Verb> {
    match route {
        id::ADMIN_CONNECT => Some(Verb::Connect),
        id::ADMIN_CHANGES => Some(Verb::Changes),
        id::ADMIN_HEALTH => Some(Verb::Health),
        _ => None,
    }
}

/// The registered server a verb's path names: `.../tools/{name}/{verb}`.
pub(crate) fn subject(path: &str) -> Option<&str> {
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let _verb = parts.next()?;
    let name = parts.next().filter(|n| !n.is_empty())?;
    (parts.next() == Some("tools")).then_some(name)
}

/// The digest `sha256:<64 hex>` as the 32 bytes the trust book keeps.
pub(crate) fn digest_bytes(digest: &str) -> Option<[u8; 32]> {
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(7 + bytes.len() * 2);
    text.push_str("sha256:");
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// What the trust book answered a `TRUST_STATE` with: its items as the views read them and the digests it
/// last saw each offered at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StateRead {
    /// One per tool the trust book knows, as the views read the kernel's state.
    pub items: Vec<KernelItem>,
    /// `tool -> digest` of the last sighting; empty = nothing sighted.
    pub sighted: BTreeMap<String, String>,
}

impl StateRead {
    /// The last contact: a failure the plane recorded (`failure`, from `contact_key`) is the latest word, since a
    /// successful contact deletes it; otherwise what the trust book remembers.
    pub(crate) fn sighting_after(&self, failure: Option<String>) -> Sighting {
        match failure {
            Some(reason) => Sighting::Failed(reason),
            None => self.sighting(),
        }
    }

    /// The last contact, as far as the trust book remembers it: nothing sighted is `Never`. The trust book does
    /// not remember a failed contact: that is [`Self::sighting_after`]'s record.
    pub(crate) fn sighting(&self) -> Sighting {
        if self.sighted.is_empty() {
            Sighting::Never
        } else {
            Sighting::Seen(Observation {
                capabilities: self.sighted.clone(),
            })
        }
    }
}

/// How long a failed contact is remembered: the plane holds no state, so a failure is a shared record, and a
/// later successful contact deletes it.
pub(crate) const CONTACT_TTL_S: u64 = 7 * 24 * 3600;

/// The most of a failure's reason the record keeps.
const CONTACT_REASON_MAX: usize = 2_048;

/// The record that holds the last failed contact with server `name`.
pub(crate) fn contact_key(name: &str) -> String {
    format!("contact/{name}")
}

/// The record's value for a failure: its reason, bounded.
pub(crate) fn contact_value(reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(CONTACT_REASON_MAX);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.as_bytes()[..end].to_vec()
}

/// The reason a record's value holds, `None` for an empty or unreadable one.
pub(crate) fn contact_failure(value: &[u8]) -> Option<String> {
    std::str::from_utf8(value)
        .ok()
        .filter(|reason| !reason.is_empty())
        .map(str::to_owned)
}

/// The failed contact among the records core answered a LOOKUP with: the hit at `key`.
pub(crate) fn read_contact(bytes: &[u8], key: &str) -> Option<String> {
    for rec in Records::new(bytes).flatten() {
        if rec.tag != tag::LOOKUP_HIT {
            continue;
        }
        let Ok((head, tail)) = rec.pod_tail::<plane::LookupHit>() else {
            continue;
        };
        let Some((name, value)) = usize::try_from(head.key_len)
            .ok()
            .and_then(|n| tail.split_at_checked(n))
        else {
            continue;
        };
        if name == key.as_bytes() {
            return contact_failure(value);
        }
    }
    None
}

/// The `TRUST_ANS` for `check` among the records core answered with, read as a [`StateRead`].
pub(crate) fn read_state(bytes: &[u8], check: u32) -> Option<StateRead> {
    for rec in Records::new(bytes).flatten() {
        if rec.tag != tag::TRUST_ANS {
            continue;
        }
        let Ok((ans, tail)) = rec.pod_tail::<TrustAns>() else {
            continue;
        };
        if ans.check != check {
            continue;
        }
        let mut state = StateRead::default();
        for item in Records::new(tail).flatten() {
            if item.tag != tag::TR_ITEM_STATE {
                continue;
            }
            let Ok((head, tail)) = item.pod_tail::<TrustItemState>() else {
                continue;
            };
            let Some(name) = usize::try_from(head.name_len)
                .ok()
                .and_then(|n| tail.get(..n))
                .and_then(|n| std::str::from_utf8(n).ok())
            else {
                continue;
            };
            let mut rest = &tail[name.len()..];
            let mut digest = |present: bool| -> Option<String> {
                if !present {
                    return None;
                }
                let (taken, more) = rest.split_at_checked(32)?;
                rest = more;
                Some(hex_digest(taken))
            };
            let approved = digest(head.flags & plane::TS_APPROVED != 0);
            let sighted = digest(head.flags & plane::TS_SIGHTED != 0);
            let word = match head.verdict {
                plane::DISTRUST_CHANGED => "drifted",
                plane::DISTRUST_QUARANTINED => "quarantined",
                plane::DISTRUST_NONE if approved.is_some() => {
                    if ans.verdict == plane::DISTRUST_QUARANTINED {
                        "quarantined"
                    } else {
                        "approved"
                    }
                }
                _ => "new",
            };
            if let Some(sighted) = sighted {
                state.sighted.insert(name.to_owned(), sighted);
            }
            state.items.push(KernelItem {
                item: name.to_owned(),
                word: word.to_owned(),
                approved,
            });
        }
        return Some(state);
    }
    None
}

/// A member's `tools/list` answer, as the sighting it is: the observation, or the reason there is none.
pub(crate) fn listing_sighting(status: u32, raw: &[u8], sse: bool, sent_id: &Value) -> Sighting {
    if (300..400).contains(&status) {
        return Sighting::Failed(format!(
            "the upstream answered HTTP {status}, a redirect; busbar never follows one, and nothing \
             it carried is read"
        ));
    }
    let body = crate::call::answer_body(raw, sse, sent_id);
    match parse_response_id(&body, sent_id) {
        RpcOutcome::Result(value) if value.get("nextCursor").is_some_and(|c| !c.is_null()) => {
            Sighting::Failed(
                "the tool list is paginated (it names a nextCursor); this build reads one page, and a first page is not the whole catalogue"
                    .to_owned(),
            )
        }
        RpcOutcome::Result(value) => match trust::observe(&value) {
            Ok(observation) => Sighting::Seen(observation),
            Err(reason) => Sighting::Failed(reason),
        },
        RpcOutcome::Error { code, message } => Sighting::Failed(format!(
            "the upstream answered JSON-RPC error {code}: {message}"
        )),
        RpcOutcome::InputRequired { kind } => Sighting::Failed(format!(
            "the upstream answered `tools/list` with an input-required result asking for `{}`; a \
             tool list is not a dispatch and busbar has no round to meter that ask against, so it \
             is refused here",
            kind.key()
        )),
        RpcOutcome::Malformed(reason) => Sighting::Failed(format!(
            "the upstream returned HTTP {status} and a body that is not a JSON-RPC response: {reason}"
        )),
        RpcOutcome::Uncorrelated(reason) => Sighting::Failed(format!(
            "the upstream returned HTTP {status} and a JSON-RPC response busbar cannot correlate to \
             this refresh: {reason}"
        )),
    }
}

/// What a sighting tells the trust book: the whole listing's hash and each tool's digest, name order.
pub(crate) fn sight_payload(
    observation: &Observation,
) -> Option<([u8; 32], Vec<(String, [u8; 32])>)> {
    let catalogue = digest_bytes(&trust::catalogue_hash(observation))?;
    let items = observation
        .capabilities
        .iter()
        .map(|(name, digest)| Some((name.clone(), digest_bytes(digest)?)))
        .collect::<Option<Vec<_>>>()?;
    Some((catalogue, items))
}

/// The body a verb answers with.
pub(crate) fn view(
    verb: Verb,
    name: &str,
    def: &McpServerDefCfg,
    sighting: &Sighting,
    items: &[KernelItem],
) -> String {
    match verb {
        Verb::Health => trust::health_view(name, sighting, items),
        Verb::Connect | Verb::Changes => trust::trust_view(name, def, sighting, items),
    }
}

/// Whether the trust book's verdict on a tool hides it from a listing: a tool quarantined, or offered at
/// another digest than approved, is not shown (its call is refused the same way, `TRUST_SERVES`).
pub(crate) fn hides(verdict: u64) -> bool {
    verdict == u64::from(plane::DISTRUST_QUARANTINED)
        || verdict == u64::from(plane::DISTRUST_CHANGED)
}
