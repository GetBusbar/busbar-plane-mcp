// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SESSION'S HELD STREAM, PURE: what a `2025-06-18` / `2025-11-25` session's `GET` stream (and the
//! `2024-11-05` event stream, for the part that is not its mailbox) says on its own. Its one job is the
//! resource updates of the resources the session subscribed to (`resources/subscribe`, kept on the session
//! record): an upstream's `notifications/resources/updated` is broadcast under the key `<server>\n<uri>`, the
//! stream is registered under the key of each uri its session subscribes to, hears the announcement, and
//! says it when the uri is still subscribed and still one this caller is entitled to read from the announcing
//! server. What its grants stand for is re-asked on every
//! tick, so no bound on the stream is needed for authorisation; it says it is alive when quiet and ends when
//! its permission lapses or its session is gone.
//!
//! The `Plane` impl (`session::held`) drives it: each tick it re-asks the grants and reads the session record.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::stream_quota::Slot;
use crate::subscribe::{Standing, KEEPALIVE_NS};

/// The most announcements one stream holds until its next step (the oldest give way).
pub(crate) const MAX_PENDING_UPDATES: usize = 64;

/// The key an announcement of `uri` from `server` is broadcast under, and a stream registers under.
pub(crate) fn signal_key(server: &str, uri: &str) -> String {
    format!("{server}\n{uri}")
}

/// Whether a caller's permission still stands: a principal that held grants (`had_grants`) and now holds none
/// has stopped resolving live. The ABI has no standing question of its own; the grants the caller was asked
/// about each tick are the live resolution of its principal.
pub(crate) fn standing(had_grants: bool, who: &str, entitled: &BTreeMap<String, bool>) -> Standing {
    if had_grants && !entitled.values().any(|granted| *granted) {
        Standing::Lapsed {
            message: format!(
                "`{who}` is no longer live, so the standing decision it was admitted under no longer applies"
            ),
            reason: busbar_contract::vocab::REASON_IDENTITY_NOT_LIVE.to_owned(),
        }
    } else {
        Standing::Live
    }
}

/// What one step of a held stream comes to.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Tick {
    /// Frames to write, in order.
    pub frames: Vec<Value>,
    /// Nothing happened for a keepalive's while: say the stream is alive.
    pub keepalive: bool,
    /// The keys to register the stream under now (uris newly subscribed).
    pub register: Vec<String>,
    /// The stream is over.
    pub end: bool,
}

/// A held session stream.
#[derive(Debug)]
pub(crate) struct Held {
    /// Its place in the owner's quota, released when the stream's session ends.
    _slot: Slot,
    last_write_ns: u64,
    registered: BTreeSet<String>,
    updates: Vec<String>,
    /// The principal held at least one grant when the stream opened.
    had_grants: bool,
}

impl Held {
    /// A stream opened at `now_ns` in `slot`.
    pub(crate) fn new(slot: Slot, now_ns: u64) -> Self {
        Held {
            _slot: slot,
            last_write_ns: now_ns,
            registered: BTreeSet::new(),
            updates: Vec::new(),
            had_grants: false,
        }
    }

    /// An announcement of `uri` was heard.
    pub(crate) fn hear(&mut self, uri: &str) {
        if self.updates.len() >= MAX_PENDING_UPDATES {
            self.updates.remove(0);
        }
        if !self.updates.iter().any(|u| u == uri) {
            self.updates.push(uri.to_owned());
        }
    }

    /// Whether the caller stands on any grant yet: the first answer that grants one records it.
    pub(crate) fn note_grants(&mut self, entitled: &BTreeMap<String, bool>) {
        if entitled.values().any(|granted| *granted) {
            self.had_grants = true;
        }
    }

    /// Whether the caller's permission still stands (see [`standing`]).
    pub(crate) fn standing(&self, who: &str, entitled: &BTreeMap<String, bool>) -> Standing {
        standing(self.had_grants, who, entitled)
    }

    /// THE NEXT STEP at `now_ns`: `subs` are the uris the session subscribes to (read from its record),
    /// `watchable` maps each uri this caller may read to the one server that publishes it (`None` = two
    /// servers publish it, so it is watched under neither).
    pub(crate) fn step(
        &mut self,
        now_ns: u64,
        subs: &[String],
        watchable: &BTreeMap<String, Option<String>>,
        standing: &Standing,
    ) -> Tick {
        if *standing != Standing::Live {
            return Tick {
                end: true,
                ..Tick::default()
            };
        }
        let mut tick = Tick::default();
        for uri in subs {
            let Some(Some(server)) = watchable.get(uri) else {
                continue;
            };
            let key = signal_key(server, uri);
            if (1..=128).contains(&key.len()) && self.registered.insert(key.clone()) {
                tick.register.push(key);
            }
        }
        for uri in std::mem::take(&mut self.updates) {
            let wanted = subs.iter().any(|s| *s == uri);
            if wanted && matches!(watchable.get(&uri), Some(Some(_))) {
                tick.frames.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": uri },
                }));
            }
        }
        if !tick.frames.is_empty() {
            self.last_write_ns = now_ns;
        } else if now_ns.saturating_sub(self.last_write_ns) >= KEEPALIVE_NS {
            self.last_write_ns = now_ns;
            tick.keepalive = true;
        }
        tick
    }
}

#[cfg(test)]
#[path = "tests/held_tests.rs"]
mod tests;
