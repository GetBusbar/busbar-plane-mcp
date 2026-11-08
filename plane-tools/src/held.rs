// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What upstream servers announced last, and the state of a session GET with its retained events.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Mutex;

use crate::stream_quota::Slot;
use crate::subscribe::{Standing, KEEPALIVE_NS};

/// The announcements upstream servers made to this instance: the number of the latest one, by server
/// and subject. Every held stream reads it at its own step, whatever number of subjects it watches.
/// A core signal could not serve them: a session has one registration, and a broadcast hands on the
/// message without the server it came from.
///
/// It holds the configured servers and the uris they publish, and never grows: an announcement of
/// anything else is dropped.
#[derive(Debug, Default)]
pub(crate) struct Announced {
    book: Mutex<Book>,
}

#[derive(Debug, Default)]
struct Book {
    last: u64,
    servers: BTreeMap<String, ByServer>,
}

#[derive(Debug, Default)]
struct ByServer {
    /// `[tools, prompts, resources]`.
    lists: [u64; 3],
    uris: BTreeMap<String, u64>,
}

impl Announced {
    /// A book of `servers` and the resources `catalogue` publishes, with nothing announced yet.
    pub(crate) fn of<'a>(
        servers: impl Iterator<Item = &'a String>,
        catalogue: &crate::catalogue::Catalogue,
    ) -> Self {
        let mut book = Book::default();
        for server in servers {
            book.servers.insert(server.clone(), ByServer::default());
        }
        for entry in catalogue.resources.values() {
            if let Some(heard) = book.servers.get_mut(&entry.server) {
                heard.uris.insert(entry.uri.clone(), 0);
            }
        }
        Self {
            book: Mutex::new(book),
        }
    }

    fn book<R>(&self, f: impl FnOnce(&mut Book) -> R) -> R {
        f(&mut self.book.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn record(&self, server: &str, at: impl FnOnce(&mut ByServer) -> Option<&mut u64>) {
        self.book(|book| {
            if let Some(n) = book.servers.get_mut(server).and_then(at) {
                book.last = book.last.saturating_add(1);
                *n = book.last;
            }
        });
    }

    /// `server` announced that list `slot` changed (`0` = tools, `1` = prompts, `2` = resources).
    pub(crate) fn list_changed(&self, server: &str, slot: usize) {
        self.record(server, |heard| heard.lists.get_mut(slot));
    }

    /// `server` announced that its resource at `uri` changed.
    pub(crate) fn updated(&self, server: &str, uri: &str) {
        self.record(server, |heard| heard.uris.get_mut(uri));
    }

    /// The number of the latest announcement.
    pub(crate) fn last(&self) -> u64 {
        self.book(|book| book.last)
    }

    /// Which lists changed after announcement `after`, on the servers `granted` reaches.
    pub(crate) fn lists_since(&self, after: u64, granted: impl Fn(&str) -> bool) -> [bool; 3] {
        self.book(|book| {
            let mut changed = [false; 3];
            for (server, heard) in &book.servers {
                if heard.lists.iter().all(|n| *n <= after) || !granted(server) {
                    continue;
                }
                for (on, n) in changed.iter_mut().zip(heard.lists) {
                    *on |= n > after;
                }
            }
            changed
        })
    }

    /// Whether `server` announced its resource at `uri` after announcement `after`.
    pub(crate) fn updated_since(&self, after: u64, server: &str, uri: &str) -> bool {
        self.book(|book| {
            book.servers
                .get(server)
                .and_then(|heard| heard.uris.get(uri))
                .is_some_and(|n| *n > after)
        })
    }
}

pub(crate) const REPLAY_MAX: usize = 64;
pub(crate) const REPLAY_TTL_S: u64 = 300;
/// Updates one round retains and delivers: three record operations each, under the host's 64.
pub(crate) const BATCH: usize = 16;
/// A retained row's server and uri. A session subscribes to no longer uri than
/// [`crate::sessions::MAX_URI_BYTES`].
const MAX_RESOURCE_BYTES: usize = 2 * crate::sessions::MAX_URI_BYTES;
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

/// The event that leaves the replay window when event `n` is retained.
pub(crate) fn outlived(n: u64) -> Option<u64> {
    n.checked_sub(REPLAY_MAX as u64).filter(|old| *old != 0)
}

/// One published resource. A retained row joins the pair with a newline, which neither part may hold.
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
            || server.len().saturating_add(uri.len()) >= MAX_RESOURCE_BYTES
        {
            return None;
        }
        Some(Self {
            server: crate::cold::text(server),
            uri: crate::cold::text(uri),
        })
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
        bytes.extend_from_slice(self.server.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(self.uri.as_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let key = bytes.strip_prefix(&[RESOURCE_V1])?;
        if key.len() > MAX_RESOURCE_BYTES {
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

/// Decode only versioned `RESOURCE_V1` rows; older bare-SSE rows lack source identity.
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

/// Detect principal liveness lapse: a caller that previously held grants and now holds none.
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
    /// The last announcement already gathered into `due`.
    heard_to: u64,
    /// Announced updates still to deliver, oldest first, each resource once.
    due: Vec<Resource>,
}

impl Held {
    /// A stream told of what is announced after `heard_to`.
    pub(crate) fn new(slot: Slot, now_ns: u64, nonce: String, heard_to: u64) -> Self {
        Self {
            _slot: slot,
            last_write_ns: now_ns,
            had_grants: false,
            nonce,
            next_event: Some(1),
            heard_to,
            due: Vec::new(),
        }
    }

    /// Number this stream's events after `last`, the highest its nonce has used: the caller's last
    /// event ID then stays a cursor into one stream across every reconnect.
    pub(crate) fn resume(&mut self, last: u64) {
        self.next_event = last.checked_add(1);
    }

    /// Queue every subscribed resource its one server announced since the last gathering. `upto` is
    /// the latest announcement when this round's permission was asked for; a later one is heard
    /// again next round.
    pub(crate) fn gather(
        &mut self,
        announced: &Announced,
        subs: &crate::sessions::Subs,
        watchable: &BTreeMap<String, Option<String>>,
        upto: u64,
    ) {
        let after = std::mem::replace(&mut self.heard_to, upto);
        let due = &mut self.due;
        subs.each(|uri| {
            let Some(server) = watchable.get(uri).and_then(Option::as_deref) else {
                return;
            };
            if !announced.updated_since(after, server, uri) {
                return;
            }
            if let Some(resource) = Resource::new(server, uri).filter(|r| !due.contains(r)) {
                due.push(resource);
            }
        });
    }

    /// The next updates to deliver, at most [`BATCH`].
    pub(crate) fn batch(&mut self) -> Vec<Resource> {
        let rest = self.due.split_off(self.due.len().min(BATCH));
        std::mem::replace(&mut self.due, rest)
    }

    /// Number the next `count` events: the first one's number.
    pub(crate) fn stamp(&mut self, count: usize) -> Option<u64> {
        let n = self.next_event?;
        let next = n.checked_add(u64::try_from(count).ok()?);
        self.next_event = next;
        next.map(|_| n)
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
