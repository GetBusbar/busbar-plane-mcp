// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! State for the session GET's single physical signal registration and retained events.

use std::collections::BTreeMap;
use std::io::Write as _;

use crate::stream_quota::Slot;
use crate::subscribe::{Standing, KEEPALIVE_NS};

/// The key produced by demux from the actual channel member and the notification URI.
pub(crate) fn signal_key(server: &str, uri: &str) -> String {
    crate::cold::fmt(format_args!("{server}\n{uri}"))
}

/// The shared signal key `demux` broadcasts upstream `*/list_changed` notifications under.
/// Begins with NUL and carries no newline, so it cannot alias a `<server>\n<uri>` resource key
/// or a hex session ID.
pub(crate) const LIST_CHANGED_SIGNAL_KEY: &str = "\0mcp-list-changed";

pub(crate) const REPLAY_MAX: usize = 64;
pub(crate) const REPLAY_TTL_S: u64 = 300;
const MAX_SIGNAL_KEY: usize = 128;
const RESOURCE_V1: u8 = 1;

pub(crate) fn parse_event_id(text: &str) -> Option<(String, u64)> {
    let (nonce, n) = text.trim().split_once('-')?;
    if !crate::sessions::valid_id(nonce)
        || n.starts_with('0')
        || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((crate::cold::text(nonce), n.parse().ok()?))
}

pub(crate) fn replay_prefix(session: &str, nonce: &str) -> String {
    crate::cold::fmt(format_args!("sev/{session}/{nonce}/"))
}

pub(crate) fn event_key(session: &str, nonce: &str, n: u64) -> String {
    crate::cold::fmt(format_args!("sev/{session}/{nonce}/{n:020}"))
}

/// A physical registration with exactly one separator. It cannot alias another pair or a hex session ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resource {
    server: String,
    uri: String,
}

impl Resource {
    fn new(server: &str, uri: &str) -> Option<Self> {
        if server.is_empty()
            || uri.is_empty()
            || server.contains('\n')
            || uri.contains('\n')
            || server.len().saturating_add(uri.len()) >= MAX_SIGNAL_KEY
        {
            return None;
        }
        Some(Self {
            server: crate::cold::text(server),
            uri: crate::cold::text(uri),
        })
    }

    pub(crate) fn key(&self) -> String {
        signal_key(&self.server, &self.uri)
    }

    pub(crate) fn first(
        subs: &crate::sessions::Subs,
        watchable: &BTreeMap<String, Option<String>>,
    ) -> Option<Self> {
        subs.first_where(|uri| Self::new(watchable.get(uri)?.as_deref()?, uri))
    }

    pub(crate) fn allowed(
        &self,
        subs: &crate::sessions::Subs,
        watchable: &BTreeMap<String, Option<String>>,
    ) -> bool {
        subs.contains(&self.uri)
            && watchable.get(&self.uri).and_then(Option::as_deref) == Some(self.server.as_str())
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![RESOURCE_V1];
        bytes.extend_from_slice(self.key().as_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let key = bytes.strip_prefix(&[RESOURCE_V1])?;
        if key.len() > MAX_SIGNAL_KEY {
            return None;
        }
        let (server, uri) = std::str::from_utf8(key).ok()?.split_once('\n')?;
        Self::new(server, uri)
    }

    pub(crate) fn event_bytes(&self, id: Option<(&str, u64)>) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some((nonce, n)) = id {
            writeln!(out, "id: {nonce}-{n}").ok();
        }
        out.extend_from_slice(b"event: message\ndata: ");
        out.extend_from_slice(&crate::codec::json(&crate::cold::resource_updated(
            &self.uri,
        )));
        out.extend_from_slice(b"\n\n");
        out
    }
}

/// Values from older writers contain bare SSE and carry no source. Only versioned pairs are retained for delivery.
pub(crate) fn replayed<'a>(
    hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    prefix: &str,
    after: u64,
) -> BTreeMap<u64, Resource> {
    let mut found = BTreeMap::new();
    for (key, value) in hits {
        let Some(n) = key
            .strip_prefix(prefix.as_bytes())
            .filter(|n| n.len() == 20 && n.iter().all(u8::is_ascii_digit))
            .and_then(|n| std::str::from_utf8(n).ok()?.parse::<u64>().ok())
            .filter(|n| *n > after)
        else {
            continue;
        };
        if found.contains_key(&n) {
            continue;
        }
        if let Some(resource) = Resource::decode(value) {
            if found.len() == REPLAY_MAX {
                if found.last_key_value().is_some_and(|(last, _)| n >= *last) {
                    continue;
                }
                found.pop_last();
            }
            found.insert(n, resource);
        }
    }
    found
}

/// Whether a caller's permission still stands: a principal that held grants (`had_grants`) and now holds none
/// has stopped resolving live. The ABI has no standing question of its own; the grants the caller was asked
/// about each tick are the live resolution of its principal.
pub(crate) fn standing(had_grants: bool, who: &str, entitled: &crate::session::Grants) -> Standing {
    if had_grants && !crate::session::any_granted(entitled) {
        Standing::Lapsed {
            message: crate::cold::fmt(format_args!(
                "`{who}` is no longer live, so the standing decision it was admitted under no longer applies"
            )),
            reason: crate::cold::owned!("{}", busbar_plugin_sdk::audit_vocab::REASON_IDENTITY_NOT_LIVE),
        }
    } else {
        Standing::Live
    }
}

#[derive(Debug)]
pub(crate) struct Held {
    _slot: Slot,
    last_write_ns: u64,
    had_grants: bool,
    pub(crate) nonce: String,
    next_event: Option<u64>,
    /// The sole resource DETACH sent at open. The host never installs subsequent registrations.
    watch: Option<Resource>,
    heard: bool,
}

impl Held {
    pub(crate) fn new(slot: Slot, now_ns: u64, nonce: String) -> Self {
        Self {
            _slot: slot,
            last_write_ns: now_ns,
            had_grants: false,
            nonce,
            next_event: Some(1),
            watch: None,
            heard: false,
        }
    }

    /// Called once, in the answer opening the modern response.
    pub(crate) fn register(
        &mut self,
        subs: &crate::sessions::Subs,
        watchable: &BTreeMap<String, Option<String>>,
    ) -> Option<String> {
        self.watch = Resource::first(subs, watchable);
        self.watch.as_ref().map(Resource::key)
    }

    pub(crate) fn hear(&mut self, uri: &str) {
        self.heard |= self.watch.as_ref().is_some_and(|r| r.uri == uri);
    }

    /// Coalesce only messages already received when we start asking about this delivery.
    pub(crate) fn pending(&mut self) -> Option<Resource> {
        std::mem::take(&mut self.heard)
            .then(|| self.watch.clone())
            .flatten()
    }

    pub(crate) fn stamp(&mut self) -> Option<(u64, Option<u64>)> {
        let n = self.next_event?;
        self.next_event = n.checked_add(1);
        Some((n, n.checked_sub(REPLAY_MAX as u64).filter(|old| *old != 0)))
    }

    pub(crate) fn standing(&mut self, who: &str, entitled: &crate::session::Grants) -> Standing {
        self.had_grants |= crate::session::any_granted(entitled);
        standing(self.had_grants, who, entitled)
    }

    pub(crate) fn wrote(&mut self, now_ns: u64) {
        self.last_write_ns = now_ns;
    }

    pub(crate) fn keepalive_due(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.last_write_ns) >= KEEPALIVE_NS
    }
}

#[cfg(test)]
#[path = "tests/held_tests.rs"]
mod tests;
