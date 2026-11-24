// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SESSION'S HELD STREAM, PURE: what a `2025-06-18` / `2025-11-25` session's `GET` stream (and the
//! `2024-11-05` event stream, for the part that is not its mailbox) says on its own. Its one job is the
//! resource updates of the resources the session subscribed to (`resources/subscribe`, kept on the session
//! record): an upstream's `notifications/resources/updated` is broadcast under its member/URI key, the
//! stream is registered under the key of each uri its session subscribes to, hears the announcement, and
//! says it when the uri is still subscribed and still one this caller is entitled to read from the announcing
//! server. What its grants stand for is re-asked on every
//! tick, so no bound on the stream is needed for authorisation; it says it is alive when quiet and ends when
//! its permission lapses or its session is gone.
//!
//! The `Plane` impl (`session::held`) drives it: each tick it re-asks the grants and reads the session record.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write as _;

use busbar_plugin_abi::fail::Fail;

use crate::stream_quota::Slot;
use crate::subscribe::{Standing, KEEPALIVE_NS};

/// The most announcements one stream holds until its next step (the oldest give way).
pub(crate) const MAX_PENDING_UPDATES: usize = 64;

/// The key an announcement of `uri` from `server` is broadcast under, and a stream registers under.
pub(crate) fn signal_key(server: &str, uri: &str) -> String {
    let key = crate::cold::fmt(format_args!("{server}\n{uri}"));
    if key.len() <= 128 {
        key
    } else {
        // A digest has no newline and cannot collide with the readable short-key form.
        busbar_contract::redacted::sha256_hex(key.as_bytes())
    }
}

/// How many of a held stream's events are kept to be replayed to a client that reconnects with
/// `Last-Event-ID` (the oldest give way).
pub(crate) const REPLAY_MAX: u64 = 64;

/// How long a held stream's event is kept for a replay.
pub(crate) const REPLAY_TTL_S: u64 = 300;

/// The longest stream nonce an event id may carry.
const NONCE_MAX: usize = 32;

/// A `Last-Event-ID` this plane wrote, read back: the stream's nonce and the last event the client saw.
/// Anything else (another server's id, a tampered one) names no stream, and nothing is replayed for it.
pub(crate) fn parse_event_id(text: &str) -> Option<(String, u64)> {
    let (nonce, n) = event_id_parts(text)?;
    Some((crate::cold::text(nonce), n))
}

fn event_id_parts(text: &str) -> Option<(&str, u64)> {
    let (nonce, n) = text.trim().rsplit_once('-')?;
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= NONCE_MAX
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let (root, epoch) = nonce
        .split_once('.')
        .map_or((nonce, None), |(root, epoch)| (root, Some(epoch)));
    if !valid(root)
        || epoch.is_some_and(|s| s.len() != NONCE_MAX || !valid(s))
        || n.is_empty()
        || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((nonce, n.parse().ok()?))
}

/// The original GET's identifier remains stable across retention epochs.
pub(crate) fn stream_root(nonce: &str) -> &str {
    nonce.split_once('.').map_or(nonce, |(root, _)| root)
}

/// The first line is the ID this server wrote into a retained SSE event.
pub(crate) fn wire_id(event: &[u8]) -> Option<(&str, u64)> {
    let line = event
        .split(|byte| *byte == b'\n')
        .next()?
        .strip_prefix(b"id: ")?;
    event_id_parts(std::str::from_utf8(line).ok()?)
}

/// The key prefix of the events of stream `nonce` of session `session` (in the caller's scope).
pub(crate) fn replay_prefix(session: &str, nonce: &str) -> String {
    crate::cold::fmt(format_args!("sev/{session}/{nonce}/"))
}

/// The record key of event `n` of that stream: ordered by `n`.
pub(crate) fn event_key(session: &str, nonce: &str, n: u64) -> String {
    crate::cold::fmt(format_args!("sev/{session}/{nonce}/{n:020}"))
}

/// The latest real event: eight bytes of expiry in Unix seconds, followed by its original SSE bytes.
pub(crate) fn event_record(
    uri: &str,
    nonce: &str,
    n: u64,
    expires_at: u64,
) -> Result<Vec<u8>, Fail> {
    #[derive(serde::Serialize)]
    struct Params<'a> {
        uri: &'a str,
    }
    #[derive(serde::Serialize)]
    struct Notification<'a> {
        jsonrpc: &'static str,
        method: &'static str,
        params: Params<'a>,
    }
    let frame = Notification {
        jsonrpc: "2.0",
        method: "notifications/resources/updated",
        params: Params { uri },
    };
    let mut out = Vec::new();
    out.extend_from_slice(&expires_at.to_be_bytes());
    write!(out, "id: {nonce}-{n}\nevent: message\ndata: ").ok();
    busbar_contract::json::to_writer(&mut out, &frame).map_err(|_| Fail::unsupported())?;
    out.extend_from_slice(b"\n\n");
    Ok(out)
}

/// Numbered event records from `hits` (key, value), ordered by sequence. A key under another prefix, or one whose number does not read, is not replayed.
pub(crate) fn replay_records<'a>(
    hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    prefix: &str,
) -> BTreeMap<u64, &'a [u8]> {
    let mut found: BTreeMap<u64, &[u8]> = BTreeMap::new();
    for (key, value) in hits {
        let Some(n) = key.strip_prefix(prefix.as_bytes()) else {
            continue;
        };
        let Some(n) = std::str::from_utf8(n)
            .ok()
            .and_then(|n| n.parse::<u64>().ok())
        else {
            continue;
        };
        if n > 0 {
            found.entry(n).or_insert(value);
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
            reason: crate::cold::owned!("{}", busbar_contract::vocab::REASON_IDENTITY_NOT_LIVE),
        }
    } else {
        Standing::Live
    }
}

/// What one step of a held stream comes to.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Tick {
    /// Authorized URIs to announce, in order.
    pub updates: Vec<String>,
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
    updates: VecDeque<String>,
    /// The principal held at least one grant when the stream opened.
    had_grants: bool,
    /// The stream's nonce, which its event ids carry (empty = its events carry none).
    nonce: String,
    /// The number of its next event.
    next_event: u64,
}

impl Held {
    /// A stream opened at `now_ns` in `slot`.
    pub(crate) fn new(slot: Slot, now_ns: u64) -> Self {
        Held {
            _slot: slot,
            last_write_ns: now_ns,
            registered: BTreeSet::new(),
            updates: VecDeque::new(),
            had_grants: false,
            nonce: String::new(),
            next_event: 1,
        }
    }

    /// The stream numbers its events under `nonce`, from `next` on: a fresh stream from 1, a resumed one from the
    /// event after the last its client saw, so a later reconnection resumes it again.
    pub(crate) fn numbered(mut self, nonce: String, next: u64) -> Self {
        self.resume_numbering(nonce, next);
        self
    }

    /// Adopt the durable sequence after a reconnect reads the retained stream.
    pub(crate) fn resume_numbering(&mut self, nonce: String, next: u64) {
        self.nonce = nonce;
        self.next_event = next.max(1);
    }

    /// The stream's nonce (empty = its events carry no id).
    pub(crate) fn nonce(&self) -> &str {
        &self.nonce
    }

    /// The number of the next event, taken: `(n, the event n - REPLAY_MAX that now gives way)`.
    pub(crate) fn stamp(&mut self) -> (u64, Option<u64>) {
        let n = self.next_event;
        self.next_event = n.saturating_add(1);
        (n, n.checked_sub(REPLAY_MAX).filter(|old| *old > 0))
    }

    /// An announcement of `uri` was heard.
    pub(crate) fn hear(&mut self, uri: &str) {
        if uri.len() > crate::sessions::MAX_URI_BYTES || self.updates.iter().any(|u| u == uri) {
            return;
        }
        if self.updates.len() >= MAX_PENDING_UPDATES {
            self.updates.pop_front();
        }
        self.updates.push_back(crate::cold::text(uri));
    }

    /// Whether the caller stands on any grant yet: the first answer that grants one records it.
    pub(crate) fn note_grants(&mut self, entitled: &crate::session::Grants) {
        if crate::session::any_granted(entitled) {
            self.had_grants = true;
        }
    }

    /// Whether the caller's permission still stands (see [`standing`]).
    pub(crate) fn standing(&self, who: &str, entitled: &crate::session::Grants) -> Standing {
        standing(self.had_grants, who, entitled)
    }

    /// THE NEXT STEP at `now_ns`: `subs` are the uris the session subscribes to (read from its record),
    /// `watchable` maps each uri this caller may read to the one server that publishes it (`None` = two
    /// servers publish it, so it is watched under neither).
    pub(crate) fn step(
        &mut self,
        now_ns: u64,
        subs: &[String],
        watchable: &BTreeMap<&str, Option<&str>>,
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
            let Some(Some(server)) = watchable.get(uri.as_str()) else {
                continue;
            };
            let key = signal_key(server, uri);
            if (1..=128).contains(&key.len()) && self.registered.insert(key.clone()) {
                tick.register.push(key);
            }
        }
        for uri in self.updates.drain(..) {
            let wanted = subs.contains(&uri);
            if wanted && matches!(watchable.get(uri.as_str()), Some(Some(_))) {
                tick.updates.push(uri);
            }
        }
        if !tick.updates.is_empty() {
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
