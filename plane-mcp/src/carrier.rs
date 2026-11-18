// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT THE PLANE KEEPS PER LINE CARRIER (IF 12.23 rule 6). A line carrier is the process's own stdin and
//! stdout: it cannot span replicas or survive a restart, so the state a conversation on it needs lives in the
//! plane instance's memory, keyed by the core-minted carrier id, and is dropped when core says the carrier
//! ended (`admin(ADMIN_CARRIER_END)`). Everything else a plane keeps is a core record.
//!
//! - **The revision** a carrier negotiated on its `initialize` line: each following line is raised into the
//!   stateless shape and its answer lowered.
//! - **Live asks**: an `input_required` answer on a line is not answered; busbar writes its own requests on
//!   the carrier (`busbar:<n>`, EMIT, no response line) and the caller's answers, which arrive as lines, lead to
//!   the retry, whose answer line is the caller's own request's. An ask nobody answers lapses on the tick, and
//!   the caller is handed the `input_required` result itself.
//! - **Subscriptions** (`subscriptions/listen`): acknowledged on the line, then stepped by the tick, which
//!   emits what changed, a `ping` at its keepalive and its last frame. The tick cannot ask core, so each
//!   subscription has a watcher: the line's own session, DETACHed, which re-asks its caller's grants and the
//!   trust book's verdicts every round and hands them over ([`Carriers::regrant`]); the tick steps on the last
//!   round's answers, and a caller whose permission lapsed is ended on the next tick, saying so.
//!
//! The table is bounded: a carrier holds at most [`MAX_LIVE_ASKS`] asks and [`MAX_SUBSCRIPTIONS`]
//! subscriptions, and the instance at most [`MAX_CARRIERS`] carriers; a request past a bound is handed back as
//! it is, never evicting another's.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use busbar_contract::json::{json, JsonValueTrait as _, Value};

use crate::catalogue::Catalogue;
use crate::line::{self, LiveAsk, Reply};
use crate::revision::Revision;
use crate::subscribe::{Listen, Standing, Step};

/// The most live asks one carrier holds at once.
pub const MAX_LIVE_ASKS: usize = 64;

/// The most subscriptions one carrier holds at once.
pub const MAX_SUBSCRIPTIONS: usize = 16;

/// The most carriers one instance keeps state for.
pub const MAX_CARRIERS: usize = 1_024;

/// One subscription a carrier holds.
#[derive(Debug)]
struct Subscription {
    /// Its number on the carrier, which its watcher names it by.
    id: u64,
    listen: Box<Listen>,
    /// The grants it watches under, `kind:name` -> granted: its opening's, then each round its watcher read.
    grants: BTreeMap<String, bool>,
    /// The tools the trust book held quarantined or changed when its watcher last asked.
    hidden: BTreeSet<(String, String)>,
    /// Whether its caller's permission still stood when its watcher last asked.
    standing: Standing,
}

/// What one carrier keeps.
#[derive(Debug, Default)]
struct Carrier {
    revision: Option<Revision>,
    /// The asks in flight, by the number busbar spelled into the id of the request it wrote.
    asks: BTreeMap<u64, LiveAsk>,
    next: u64,
    subs: Vec<Subscription>,
}

impl Carrier {
    /// The next number for a request of busbar's own.
    fn number(&mut self) -> u64 {
        self.next = self.next.wrapping_add(1);
        self.next
    }
}

/// What a reply line, answering one of busbar's own requests, leads to.
#[derive(Debug, PartialEq)]
pub enum Live {
    /// A line that answers nothing busbar holds (a `ping`'s answer, an ask already lapsed): nothing follows.
    Nothing,
    /// The next ask of the round, as the line to write.
    Ask(Vec<u8>),
    /// Every ask is answered: the request, retried with the answers, and the round it is.
    Retry(Value, u32),
    /// The ask failed (the caller answered it with an error): the caller is handed the `input_required`
    /// result as the answer of the request it asked for.
    Fallback(Vec<u8>),
}

/// The per-carrier table of one plane instance.
#[derive(Debug, Default)]
pub struct Carriers {
    table: Mutex<BTreeMap<u64, Carrier>>,
}

impl Carriers {
    /// Run `f` over carrier `id`'s state, making it when the instance has room; `None` = it has none.
    fn make<R>(&self, id: u64, f: impl FnOnce(&mut Carrier) -> R) -> Option<R> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if !table.contains_key(&id) && table.len() >= MAX_CARRIERS {
            return None;
        }
        Some(f(table.entry(id).or_default()))
    }

    /// Run `f` over carrier `id`'s state if it has any: a read never makes a carrier.
    fn peek<R>(&self, id: u64, f: impl FnOnce(&mut Carrier) -> R) -> Option<R> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.get_mut(&id).map(f)
    }

    /// The revision carrier `id` negotiated, if it did.
    #[must_use]
    pub fn revision(&self, id: u64) -> Option<Revision> {
        self.peek(id, |c| c.revision).flatten()
    }

    /// Carrier `id` negotiated `revision`.
    pub fn set_revision(&self, id: u64, revision: Revision) {
        self.make(id, |c| c.revision = Some(revision));
    }

    /// An `input_required` result on carrier `id` for `original`, whose answer would have been `fallback`:
    /// livened, the first line to write; `None` = the result is handed to the caller as it is (it names no ask
    /// busbar can write, or the carrier holds all it may).
    #[must_use]
    pub fn liven(
        &self,
        id: u64,
        (original, fallback, round): (Value, Vec<u8>, u32),
        result: &Value,
        now_ns: u64,
    ) -> Option<Vec<u8>> {
        if round >= line::MAX_LIVE_ASK_ROUNDS {
            return None;
        }
        let mut ask = LiveAsk::of(original, fallback, result, round)?;
        self.make(id, |c| {
            if c.asks.len() >= MAX_LIVE_ASKS {
                return None;
            }
            let n = c.number();
            let first = ask.issue(n)?;
            ask.arm(now_ns);
            c.asks.insert(n, ask);
            Some(first)
        })
        .flatten()
    }

    /// A line of carrier `id` that answers one of busbar's own requests.
    #[must_use]
    pub fn replied(&self, id: u64, reply: Reply, now_ns: u64) -> Live {
        self.peek(id, |c| {
            let n = match &reply {
                Reply::Answered(n, _) | Reply::Failed(n) => *n,
            };
            let Some(mut ask) = c.asks.remove(&n) else {
                return Live::Nothing;
            };
            match reply {
                Reply::Failed(_) => Live::Fallback(ask.fallback),
                Reply::Answered(_, response) => {
                    ask.answered(response);
                    let next = c.number();
                    match ask.issue(next) {
                        Some(line) => {
                            ask.arm(now_ns);
                            c.asks.insert(next, ask);
                            Live::Ask(line)
                        }
                        None => match ask.retry() {
                            Some(request) => Live::Retry(request, ask.round.saturating_add(1)),
                            None => Live::Fallback(ask.fallback),
                        },
                    }
                }
            }
        })
        .unwrap_or(Live::Nothing)
    }

    /// The caller cancelled request `request`: the asks it was waiting on are dropped. Whether any were.
    pub fn cancel(&self, id: u64, request: &Value) -> bool {
        let key = line::id_key(request);
        self.peek(id, |c| {
            let before = c.asks.len();
            c.asks.retain(|_, ask| {
                ask.original
                    .get("id")
                    .is_none_or(|i| line::id_key(i) != key)
            });
            c.asks.len() != before
        })
        .unwrap_or(false)
    }

    /// Hold a subscription on carrier `id`, entitled under `grants`. Whether it was held.
    #[must_use]
    pub fn subscribe(&self, id: u64, listen: Box<Listen>, grants: BTreeMap<String, bool>) -> bool {
        self.subscribe_watched(id, listen, grants, BTreeSet::new())
            .is_some()
    }

    /// Hold a subscription on carrier `id`, entitled under `grants` and hiding `hidden` (the trust book's
    /// verdicts its opening read): its number, which its watcher re-grants it by, or `None` past a bound.
    #[must_use]
    pub fn subscribe_watched(
        &self,
        id: u64,
        listen: Box<Listen>,
        grants: BTreeMap<String, bool>,
        hidden: BTreeSet<(String, String)>,
    ) -> Option<u64> {
        self.make(id, |c| {
            if c.subs.len() >= MAX_SUBSCRIPTIONS {
                return None;
            }
            let n = c.number();
            c.subs.push(Subscription {
                id: n,
                listen,
                grants,
                hidden,
                standing: Standing::Live,
            });
            Some(n)
        })
        .flatten()
    }

    /// THE WATCHER'S ROUND (the line subscription's own session asks core what the tick cannot): subscription
    /// `sub` of carrier `id` steps from now on under `grants`, hiding `hidden`, with its caller's `standing`.
    /// Whether the subscription is still held (`false` = it ended, or its carrier did: the watcher stops).
    pub fn regrant(
        &self,
        id: u64,
        sub: u64,
        grants: BTreeMap<String, bool>,
        hidden: BTreeSet<(String, String)>,
        standing: Standing,
    ) -> bool {
        self.peek(id, |c| {
            let Some(held) = c.subs.iter_mut().find(|s| s.id == sub) else {
                return false;
            };
            held.grants = grants;
            held.hidden = hidden;
            held.standing = standing;
            true
        })
        .unwrap_or(false)
    }

    /// THE TICK: what each carrier is owed at `now_ns`, `(carrier, lines)`. A lapsed ask hands its caller the
    /// `input_required` result; a subscription takes its next step over `catalogue`, hiding the tools `hidden`
    /// names (the trust book's) from its change detection; the lines are `\n` separated, in the order they are due.
    pub fn tick(
        &self,
        now_ns: u64,
        catalogue: &Catalogue,
        hidden: &impl Fn(&crate::catalogue::ToolEntry) -> bool,
    ) -> Vec<(u64, Vec<u8>)> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let mut owed = Vec::new();
        for (id, carrier) in table.iter_mut() {
            let mut lines: Vec<Vec<u8>> = Vec::new();
            let lapsed: Vec<u64> = carrier
                .asks
                .iter()
                .filter(|(_, ask)| ask.lapsed(now_ns))
                .map(|(n, _)| *n)
                .collect();
            for n in lapsed {
                if let Some(ask) = carrier.asks.remove(&n) {
                    lines.push(ask.fallback);
                }
            }
            let mut pings = 0;
            carrier.subs.retain_mut(|sub| {
                let grants = sub.grants.clone();
                let admit = move |kind: &str, name: &str| {
                    grants
                        .get(&format!("{kind}:{name}"))
                        .copied()
                        .unwrap_or(false)
                };
                let held_hidden = sub.hidden.clone();
                let hides = |entry: &crate::catalogue::ToolEntry| {
                    hidden(entry)
                        || held_hidden.contains(&(entry.server.clone(), entry.tool.clone()))
                };
                let standing = sub.standing.clone();
                match sub
                    .listen
                    .step_visible(catalogue, &admit, &hides, &standing, &[], now_ns)
                {
                    Step::Frames(frames) => {
                        lines.extend(frames.iter().map(crate::codec::json));
                        true
                    }
                    Step::Keepalive => {
                        pings += 1;
                        true
                    }
                    Step::End(frames) => {
                        lines.extend(frames.iter().map(crate::codec::json));
                        false
                    }
                    Step::Quiet => true,
                    Step::Closed => false,
                }
            });
            for _ in 0..pings {
                let n = carrier.number();
                lines.push(ping(n));
            }
            if !lines.is_empty() {
                owed.push((*id, lines.join(&b'\n')));
            }
        }
        owed
    }

    /// Carrier `id` ended: everything it held is dropped.
    pub fn end(&self, id: u64) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
    }
}

/// Busbar's own `ping`, as one line: its answer is a line of the caller's, which is how a quiet carrier shows
/// it is read.
fn ping(n: u64) -> Vec<u8> {
    crate::codec::json(&json!({
        "jsonrpc": "2.0",
        "id": format!("{}{n}", line::ASK_ID_PREFIX),
        "method": "ping",
    }))
}

#[cfg(test)]
#[path = "tests/carrier_tests.rs"]
mod tests;
