// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory state per stdio line carrier (negotiated revision, live asks, and subscriptions),
//! bounded and dropped on `ADMIN_CARRIER_END`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use busbar_plugin_sdk::json::Value;

use crate::catalogue::Catalogue;
use crate::line::{self, LiveAsk, Reply};
use crate::revision::Revision;
use crate::subscribe::{Listen, Standing, Step};

pub const MAX_LIVE_ASKS: usize = 64;

pub const MAX_SUBSCRIPTIONS: usize = 16;

pub const MAX_CARRIERS: usize = 1_024;

#[derive(Debug)]
struct Subscription {
    listen: Box<Listen>,
    grants: Arc<crate::session::Grants>,
    hidden: crate::catalogue::Verdicts,
    standing: Standing,
}

#[derive(Debug, Default)]
struct Carrier {
    revision: Option<Revision>,
    asks: BTreeMap<u64, LiveAsk>,
    /// Expiry index `(deadline_ns, ask_id)` kept in sync with `asks`.
    due: BTreeSet<(u64, u64)>,
    next: u64,
    subs: BTreeMap<u64, Subscription>,
}

impl Carrier {
    fn number(&mut self) -> u64 {
        self.next = self.next.wrapping_add(1);
        self.next
    }

    fn hold(&mut self, n: u64, ask: LiveAsk) {
        self.due.insert((ask.deadline_ns, n));
        self.asks.insert(n, ask);
    }

    fn take(&mut self, n: u64) -> Option<LiveAsk> {
        let ask = self.asks.remove(&n)?;
        self.due.remove(&(ask.deadline_ns, n));
        Some(ask)
    }
}

#[derive(Debug, PartialEq)]
pub enum Live {
    Nothing,
    Ask(Vec<u8>),
    Retry(Value, u32),
    /// Ask expired or errored; return the original `input_required` result to the caller.
    Fallback(Vec<u8>),
}

#[derive(Debug, Default)]
pub struct Carriers {
    table: Mutex<BTreeMap<u64, Carrier>>,
}

impl Carriers {
    fn make<R>(&self, id: u64, f: impl FnOnce(&mut Carrier) -> R) -> Option<R> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if !table.contains_key(&id) && table.len() >= MAX_CARRIERS {
            return None;
        }
        Some(f(table.entry(id).or_default()))
    }

    fn peek<R>(&self, id: u64, f: impl FnOnce(&mut Carrier) -> R) -> Option<R> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.get_mut(&id).map(f)
    }

    #[must_use]
    pub fn revision(&self, id: u64) -> Option<Revision> {
        self.peek(id, |c| c.revision).flatten()
    }

    #[must_use]
    pub fn set_revision(&self, id: u64, revision: Revision) -> bool {
        self.make(id, |c| c.revision = Some(revision)).is_some()
    }

    /// Converts an `input_required` answer into the first outbound ask line, or `None` if capped or un-livenable.
    #[must_use]
    pub fn liven(
        &self,
        id: u64,
        (original, fallback, round): (crate::raw::Raw, crate::raw::Raw, u32),
        now_ns: u64,
    ) -> Option<Vec<u8>> {
        if round >= line::MAX_LIVE_ASK_ROUNDS {
            return None;
        }
        let mut ask = LiveAsk::of(original, fallback, round)?;
        self.make(id, |c| {
            if c.asks.len() >= MAX_LIVE_ASKS {
                return None;
            }
            let n = c.number();
            let first = ask.issue(n)?;
            ask.arm(now_ns);
            c.hold(n, ask);
            Some(first)
        })
        .flatten()
    }

    #[must_use]
    pub fn replied(&self, id: u64, reply: Reply, now_ns: u64) -> Live {
        self.peek(id, |c| {
            let n = match &reply {
                Reply::Answered(n, _) | Reply::Failed(n) => *n,
            };
            let Some(mut ask) = c.take(n) else {
                return Live::Nothing;
            };
            if ask.lapsed(now_ns) {
                return Live::Fallback(ask.fallback.into_bytes());
            }
            match reply {
                Reply::Failed(_) => Live::Fallback(ask.fallback.into_bytes()),
                Reply::Answered(_, response) => {
                    ask.answered(response);
                    let next = c.number();
                    match ask.issue(next) {
                        Some(line) => {
                            ask.arm(now_ns);
                            c.hold(next, ask);
                            Live::Ask(line)
                        }
                        None => match ask.retry() {
                            Some(request) => Live::Retry(request, ask.round.saturating_add(1)),
                            None => Live::Fallback(ask.fallback.into_bytes()),
                        },
                    }
                }
            }
        })
        .unwrap_or(Live::Nothing)
    }

    pub fn cancel(&self, id: u64, request: &Value) -> bool {
        self.peek(id, |c| {
            let mut dropped = false;
            loop {
                let named = c
                    .asks
                    .iter()
                    .find_map(|(n, ask)| ask.continues(request).then_some(*n));
                let Some(n) = named else {
                    break;
                };
                dropped |= c.take(n).is_some();
            }
            dropped
        })
        .unwrap_or(false)
    }

    #[must_use]
    pub fn subscribe_watched(
        &self,
        id: u64,
        listen: Box<Listen>,
        grants: Arc<crate::session::Grants>,
        hidden: crate::catalogue::Verdicts,
    ) -> Option<u64> {
        self.make(id, |c| {
            if c.subs.len() >= MAX_SUBSCRIPTIONS {
                return None;
            }
            let n = c.number();
            c.subs.insert(
                n,
                Subscription {
                    listen,
                    grants,
                    hidden,
                    standing: Standing::Live,
                },
            );
            Some(n)
        })
        .flatten()
    }

    /// Updates a subscription's grants, trust verdicts, and caller standing from its detached watcher
    /// (which can query core, unlike `tick`); returns `false` if ended.
    pub fn regrant(
        &self,
        id: u64,
        sub: u64,
        grants: Arc<crate::session::Grants>,
        hidden: crate::catalogue::Verdicts,
        standing: Standing,
    ) -> bool {
        self.peek(id, |c| {
            let Some(held) = c.subs.get_mut(&sub) else {
                return false;
            };
            held.grants = grants;
            held.hidden = hidden;
            held.standing = standing;
            true
        })
        .unwrap_or(false)
    }

    /// Advances all carriers at `now_ns`, returning `(carrier_id, newline_delimited_lines)` for lapsed asks,
    /// subscription updates, and keepalives.
    pub fn tick(
        &self,
        now_ns: u64,
        catalogue: &Catalogue,
        hidden: &impl Fn(&crate::catalogue::ToolEntry) -> bool,
    ) -> Vec<(u64, Vec<u8>)> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let mut owed = Vec::new();
        for (id, carrier) in table.iter_mut() {
            let mut lines = Lines::default();
            while let Some(&(deadline, n)) = carrier.due.first() {
                if now_ns < deadline {
                    break;
                }
                carrier.due.pop_first();
                if let Some(ask) = carrier.asks.remove(&n) {
                    lines.push(ask.fallback.as_bytes());
                }
            }
            let mut pings = 0;
            for (n, mut sub) in std::mem::take(&mut carrier.subs) {
                let grants = sub.grants.clone();
                let admit =
                    move |kind: &str, name: &str| crate::session::granted(&grants, kind, name);
                let held_hidden = &sub.hidden;
                let hides = |entry: &crate::catalogue::ToolEntry| {
                    hidden(entry)
                        || held_hidden
                            .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                            .is_some_and(|verdict| crate::admin::hides(*verdict))
                };
                let standing = sub.standing.clone();
                let keep =
                    match sub
                        .listen
                        .step_visible(catalogue, &admit, &hides, &standing, &[], now_ns)
                    {
                        Step::Frames => {
                            lines.frames(sub.listen.frames());
                            true
                        }
                        Step::Keepalive => {
                            pings += 1;
                            true
                        }
                        Step::End => {
                            lines.frames(sub.listen.frames());
                            false
                        }
                        Step::Quiet => true,
                        Step::Closed => false,
                    };
                if keep {
                    carrier.subs.insert(n, sub);
                }
            }
            for _ in 0..pings {
                let n = carrier.number();
                lines.ping(n);
            }
            if lines.count != 0 {
                owed.push((*id, lines.bytes));
            }
        }
        owed
    }

    pub fn end(&self, id: u64) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

#[derive(Default)]
struct Lines {
    bytes: Vec<u8>,
    count: usize,
}

impl Lines {
    fn next(&mut self) {
        if self.count != 0 {
            self.bytes.push(b'\n');
        }
        self.count += 1;
    }

    fn push(&mut self, line: &[u8]) {
        self.next();
        self.bytes.extend_from_slice(line);
    }

    fn frames(&mut self, frames: &[crate::raw::Raw]) {
        for frame in frames {
            self.next();
            let start = self.bytes.len();
            if busbar_plugin_sdk::json::to_writer(&mut self.bytes, frame).is_err() {
                self.bytes.truncate(start);
            }
        }
    }

    fn ping(&mut self, n: u64) {
        self.next();
        let _ = std::io::Write::write_fmt(
            &mut self.bytes,
            format_args!(
                "{{\"jsonrpc\":\"2.0\",\"id\":\"{}{n}\",\"method\":\"ping\"}}",
                line::ASK_ID_PREFIX
            ),
        );
    }
}

#[cfg(test)]
#[path = "tests/carrier_tests.rs"]
mod tests;
