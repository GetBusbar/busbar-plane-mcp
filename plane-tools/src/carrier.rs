// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory state per stdio line carrier (negotiated revision, live asks, and subscriptions),
//! bounded and dropped on `ADMIN_CARRIER_END`. Timed output is written by the detached line session
//! that owns it: core writes the lines a session's piece emits, never those of `ADMIN_TICK`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use crate::line::{self, LiveAsk, Reply};
use crate::raw::Raw;
use crate::revision::Revision;
use crate::subscribe::Listen;

/// Each live ask and each subscription keeps one line session detached, and the host allows 64 of them.
pub const MAX_LIVE_ASKS: usize = 40;

pub const MAX_SUBSCRIPTIONS: usize = 16;

pub const MAX_CARRIERS: usize = 1_024;

/// How long an entry outlives the last moment its line session should have touched it. A session that
/// core ended early leaves its entry behind; this gives the place back.
const ABANDONED_NS: u64 = line::ASK_TIMEOUT_NS;

#[derive(Debug)]
struct Subscription {
    listen: Box<Listen>,
    stepped_ns: u64,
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

#[derive(Debug, PartialEq, Eq)]
pub enum Live {
    Nothing,
    Ask(Vec<u8>),
    Retry(Raw, u32),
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
            while let Some((_, n)) = c
                .due
                .first()
                .copied()
                .filter(|(deadline, _)| now_ns.saturating_sub(*deadline) >= ABANDONED_NS)
            {
                if c.take(n).is_none() {
                    c.due.pop_first();
                }
            }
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

    pub fn cancel(&self, id: u64, request: &Raw) -> bool {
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
            while let Some(n) = c
                .subs
                .iter()
                .find_map(|(n, sub)| (sub.listen.id == *request).then_some(*n))
            {
                dropped |= c.subs.remove(&n).is_some();
            }
            dropped
        })
        .unwrap_or(false)
    }

    /// Hold one subscription for the line session that steps it.
    #[must_use]
    pub fn subscribe(&self, id: u64, listen: Box<Listen>, now_ns: u64) -> Option<u64> {
        self.make(id, |c| {
            while let Some(n) = c.subs.iter().find_map(|(n, sub)| {
                (now_ns.saturating_sub(sub.stepped_ns) >= ABANDONED_NS).then_some(*n)
            }) {
                c.subs.remove(&n);
            }
            if c.subs.len() >= MAX_SUBSCRIPTIONS {
                return None;
            }
            let n = c.number();
            c.subs.insert(
                n,
                Subscription {
                    listen,
                    stepped_ns: now_ns,
                },
            );
            Some(n)
        })
        .flatten()
    }

    /// One step of subscription `sub`, taken by its line session, with a fresh number for a request
    /// it may write; the step says whether the subscription is over. `None`: it was cancelled.
    pub fn advance<R>(
        &self,
        id: u64,
        sub: u64,
        now_ns: u64,
        step: impl FnOnce(&mut Listen, u64) -> (bool, R),
    ) -> Option<R> {
        self.peek(id, |c| {
            let n = c.number();
            let held = c.subs.get_mut(&sub)?;
            held.stepped_ns = now_ns;
            let (over, told) = step(&mut held.listen, n);
            if over {
                c.subs.remove(&sub);
            }
            Some(told)
        })
        .flatten()
    }

    /// Where ask `n` stands at `now_ns`, for the line session that waits on it.
    pub fn waited(&self, id: u64, n: u64, now_ns: u64) -> Waited {
        self.peek(id, |c| {
            let lapsed = c.asks.get(&n).map(|ask| ask.lapsed(now_ns));
            if lapsed == Some(false) {
                return Waited::Pending;
            }
            c.take(n).map_or(Waited::Over, |ask| {
                Waited::Lapsed(ask.fallback.into_bytes())
            })
        })
        .unwrap_or(Waited::Over)
    }

    pub fn end(&self, id: u64) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

/// An ask as the line session waiting on it finds it.
#[derive(Debug, PartialEq, Eq)]
pub enum Waited {
    Pending,
    /// Its time ran out: the caller is owed the original `input_required` result.
    Lapsed(Vec<u8>),
    /// It was answered or cancelled, or its carrier ended.
    Over,
}

/// Write the `ping` numbered `n` into the reused `buf`.
pub(crate) fn ping_into(buf: &mut Vec<u8>, n: u64) {
    buf.clear();
    let _ = std::io::Write::write_fmt(
        buf,
        format_args!(
            "{{\"jsonrpc\":\"2.0\",\"id\":\"{}{n}\",\"method\":\"ping\"}}",
            line::ASK_ID_PREFIX
        ),
    );
}

#[cfg(test)]
#[path = "tests/carrier_tests.rs"]
mod tests;
