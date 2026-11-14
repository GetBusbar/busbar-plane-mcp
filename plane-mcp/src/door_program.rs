// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stdio servers' leg, in the door: a
//! `transport: stdio` registration is a member of the program need ([`statement::NEED_PROGRAM`]); the
//! host keeps one long-lived child per member, and every exchange the door has with it is
//! correlated by id ([`crate::tool_program`]).
//!
//! * Before a call is relayed to a stdio member, its child's generation is GREETED once
//!   ([`ready`]): an exchange that only opens a lease, reads the generation and, for one the door
//!   has not greeted, runs `initialize` and its acknowledgement.
//! * The relayed `tools/call` goes over the kernel's walk on the member's route like any other
//!   member's; its answer is the message carrying the unit's id among everything the child writes
//!   ([`far`]), and a request of the child's own read on the way is answered on a lease of its own
//!   (`ping`, an unknown method, an ungranted ask) or, a granted authority ask, handed up as busbar's
//!   caller's to answer ([`Far::Asked`]) — the caller of the call FIRST IN THE CHILD'S
//!   LINE ([`Relaying`]): calls to a member whose grants let its asks be relayed reach its child one
//!   at a time, in arrival order, each holding its place until its answer is read (across a relayed
//!   ask's round trip, until its retry or the ask's state lapses); a call behind it waits its turn
//!   within its own deadline ([`in_line`]). An ask raised while no such call is open is refused. The
//!   caller's answer comes back on a retry of the call ([`ProgramRelay::retrying`]): written to the
//!   child under its own request id, and the call the child still owes read on.
//! * Verify-on-call's `tools/list` ([`tools_listed`]), an operator's `connect`, and a further round reach the
//!   same child the same way.

use super::*;
use crate::tool_program::{
    first_in_line, list_id, unit_list_id, AskOwner, Correlator, Exchanged, Peer, ProgramExchange,
};
use std::task::Poll;

/// THE LINE OF CALLS RELAYED TO STDIO CHILDREN, by serial (arrival order): every
/// relayed call is entered before its request could reach the kernel's walk and leaves when its
/// relay is dropped (or, holding its place across a relayed ask's round trip, when that lapses).
/// For a member whose asks may be relayed, only the call first in its line is sent ([`in_line`]),
/// so the child serves one such call at a time and its ask is that call's ([`first_in_line`]).
pub(super) type Relaying = Arc<Keyed<u64, InLine>>;

/// One call in a stdio member's line.
#[derive(Debug, Clone)]
pub(super) struct InLine {
    member: String,
    /// The generation its lease reached; `0` before its head.
    generation: u64,
    /// The id the call carries on the child.
    call: Value,
    /// The ticket of its unit while it waits its turn: woken when the call ahead of it leaves.
    ticket: Option<Ticket>,
    /// Held across a relayed ask's round trip until this instant of the host's monotonic clock
    /// (ms): the child still serves the call, so its place is kept for the retry. `0` = a live
    /// relay.
    held_until: u64,
}

/// Whether member `def`'s calls wait their turn on its child: its grants let a child's ask be
/// relayed to a caller (a call whose asks are all refused may share the child freely).
pub(super) fn serialised(def: &crate::tools_config::McpServerDefCfg) -> bool {
    let g = def.grants;
    g.sampling || g.elicitation || g.roots
}

/// The sentence a call answers when its deadline passed while another call held the child.
pub(super) const BUSY: &str = "the stdio MCP child was serving another call whose asks are \
                               relayed to its own caller, and this call's deadline passed while it \
                               waited its turn; it was never sent";

/// Where the door's own program exchanges number their host services on a unit's ticket: the
/// greeting before each attempt, [`crate::tool_program::EXCHANGE_SERVICES`] apart per attempt.
const READY_SEQ: u32 = 1 << 31;

/// Where the replies a relayed call owes its child number theirs: one exchange per reply batch,
/// [`crate::tool_program::EXCHANGE_SERVICES`] apart.
const REPLY_SEQ: u32 = (1 << 31) + (1 << 30);

/// The most requests of a child's own the door remembers having answered or put to a call (per
/// member and generation, by id), so two exchanges reading one request decide it once.
const MAX_ANSWERED: usize = 4096;

/// Whether `def` is a `transport: stdio` registration: a member of the program need.
pub(super) fn is_program(def: &crate::tools_config::McpServerDefCfg) -> bool {
    def.transport
        .is_some_and(crate::tools_config::ServerTransport::spawns_child)
}

/// What a door exchange is doing with a unit's program lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    /// Greeting the member's child before the attempt's call.
    Ready,
}

/// A relayed call to a stdio member, as its far pieces arrive.
pub(super) struct ProgramRelay {
    /// The id the round in flight carries.
    pub(super) wait: Value,
    /// The generation of the child the walk's lease reached.
    pub(super) generation: u64,
    pub(super) head_seen: bool,
    pub(super) corr: Correlator,
    /// The exchange writing the replies the child is owed, while it pends.
    replying: Option<ProgramExchange>,
    /// How many reply exchanges this call made.
    replies: u32,
    /// The answer (or why there is none), held while the replies are written.
    settled: Option<Result<Vec<u8>, String>>,
    /// A retry answering the child's own requests: the generation that asked, which is the only one
    /// its answers and its wait mean anything to.
    expect: Option<u64>,
    /// Its place in the line ([`Relaying`]), left when it is dropped.
    open: (Relaying, u64),
    /// The host's wake, for the call behind it when it leaves the line.
    wake: Option<busbar_contract::abi::sdk::StaticWake>,
    /// Its asks went to its caller: dropped, it holds its place until this instant (ms).
    hold: u64,
}

impl Drop for ProgramRelay {
    fn drop(&mut self) {
        let (line, serial) = &self.open;
        let hold = self.hold;
        let next = line.with_all(|m| {
            if hold != 0 {
                let member = {
                    let entry = m.get_mut(serial)?;
                    entry.held_until = hold;
                    entry.member.clone()
                };

                return m
                    .iter()
                    .filter(|(at, entry)| **at > *serial && entry.member == member)
                    .find_map(|(_, entry)| entry.ticket);
            }
            let gone = m.remove(serial)?;
            if m.range(..*serial).any(|(_, e)| e.member == gone.member) {
                return None;
            }
            m.values()
                .filter(|entry| entry.member == gone.member)
                .find_map(|entry| entry.ticket)
        });
        if let (Some(wake), Some(ticket)) = (self.wake, next) {
            wake.wake(ticket);
        }
    }
}

impl ProgramRelay {
    /// The relay of a call to member `member` whose round carries `wait`: entered at the end of
    /// the member's line.
    pub(super) fn waiting(plane: &McpDoor, member: &str, wait: impl Into<Value>) -> Self {
        let wait = wait.into();
        let serial = plane.relaying.with_all(|line| {
            let serial = line.last_key_value().map_or(1, |(k, _)| k.wrapping_add(1));
            line.insert(
                serial,
                InLine {
                    member: member.to_string(),
                    generation: 0,
                    call: wait.clone(),
                    ticket: None,
                    held_until: 0,
                },
            );
            serial
        });
        ProgramRelay::at(plane, wait, serial)
    }

    fn at(plane: &McpDoor, wait: Value, serial: u64) -> Self {
        ProgramRelay {
            wait,
            generation: 0,
            head_seen: false,
            corr: Correlator::relaying(),
            replying: None,
            replies: 0,
            settled: None,
            expect: None,
            open: (Arc::clone(&plane.relaying), serial),
            wake: plane.wake,
            hold: 0,
        }
    }

    /// Its asks went to its caller: dropped, it keeps its place in the line until `until` (the
    /// host's monotonic clock, ms), for the retry that answers them.
    pub(super) fn hold(&mut self, until: u64) {
        self.hold = until;
    }

    /// THE RETRY OF A CHILD'S RELAYED ASK: the caller's answers after the first (which the walk's
    /// own lease carries) owed on the child of `generation`, and the call `wait` it still owes read
    /// on, on that generation only. It takes up the place in the line the call held while its
    /// caller answered.
    pub(super) fn retrying(
        plane: &McpDoor,
        member: &str,
        wait: impl Into<Value>,
        generation: u64,
        rest: Vec<Vec<u8>>,
    ) -> Self {
        let wait = wait.into();
        let held = plane.relaying.with_all(|line| {
            let (serial, e) = line
                .iter_mut()
                .find(|(_, e)| e.held_until != 0 && e.member == member && e.call == wait)?;
            e.held_until = 0;
            Some(*serial)
        });
        let mut relay = match held {
            Some(serial) => ProgramRelay::at(plane, wait, serial),
            None => ProgramRelay::waiting(plane, member, wait),
        };
        relay.expect = Some(generation);
        relay.corr.outbox.extend(rest);
        relay
    }
}

/// The sentence a retry fails with when the child that asked is gone.
pub(super) const RESTARTED: &str = "the stdio MCP child that asked was restarted before the \
                                    caller's answer reached it, so the call it was serving is gone";

/// WHETHER `relay`'s CALL IS FIRST IN ITS MEMBER'S LINE, so may be sent: a place held across a
/// relayed ask's round trip that lapsed by `now` (the host's monotonic clock, ms) is given up first.
/// One that is not waits its turn, its unit's `ticket` woken when the call ahead of it leaves.
pub(super) fn in_line(
    plane: &McpDoor,
    relay: &ProgramRelay,
    now: Option<u64>,
    ticket: Ticket,
) -> bool {
    let serial = relay.open.1;
    plane.relaying.with_all(|line| {
        let Some(member) = line.get(&serial).map(|e| e.member.clone()) else {
            return true;
        };
        if let Some(now) = now {
            line.retain(|_, e| e.member != member || e.held_until == 0 || e.held_until > now);
        }
        let first = line
            .iter()
            .find(|(_, e)| e.member == member)
            .is_none_or(|(s, _)| *s == serial);
        if let Some(e) = line.get_mut(&serial).filter(|_| !first) {
            e.ticket = Some(ticket);
        }
        first
    })
}

/// The earlier existing deadline a queued call must re-enter on: its own request deadline or a
/// held place ahead of it expiring. An unread clock or absent request deadline stays unchanged.
pub(super) fn queue_wake_at(
    plane: &McpDoor,
    relay: &ProgramRelay,
    deadline: u64,
    now: Option<u64>,
) -> u64 {
    let Some(now) = now.filter(|_| deadline != 0) else {
        return deadline;
    };
    let serial = relay.open.1;
    plane.relaying.with_all(|line| {
        let Some(member) = line.get(&serial).map(|entry| &entry.member) else {
            return deadline;
        };
        line.range(..serial)
            .filter(|(_, entry)| &entry.member == member && entry.held_until > now)
            .map(|(_, entry)| entry.held_until)
            .min()
            .unwrap_or(deadline)
            .min(deadline)
    })
}

/// The door, as an exchange with member `member`'s child needs it.
struct DoorPeer<'a> {
    plane: &'a McpDoor,
    member: &'a str,
    grants: crate::client::jsonrpc::ServerRequestGrants,
    def: &'a crate::tools_config::McpServerDefCfg,
}

impl DoorPeer<'_> {
    /// What became of the child's request `id` of `generation`: the call it was put to (`None` =
    /// busbar answered it), decided by `first` when this exchange is the first to read it (`true`).
    fn decide(
        &self,
        generation: u64,
        id: &Value,
        first: impl FnOnce() -> Option<Value>,
    ) -> (Option<Value>, bool) {
        let key = (
            self.member.to_string(),
            generation,
            busbar_contract::redacted::sha256_hex(&crate::codec::json(id)),
        );
        self.plane
            .answered
            .with_all(|m| m.entry(()).or_default().decide(key, first))
    }
}

/// A child's own request, as the memo keys it: its member, the child's generation and its id.
pub(super) type AnsweredKey = (String, u64, String);

/// THE MEMO OF A CHILD'S OWN REQUESTS THE DOOR DECIDED: the call each was put to (`None` = busbar
/// answered it), so two exchanges reading one request decide it once. Bounded at its cap by
/// forgetting the OLDEST decision of the member holding the MOST decisions first: the order a
/// decision was made in, never its key's order (which would forget the alphabetically-first
/// member's live decision), and never another member's while one member's child floods the memo.
#[derive(Debug)]
pub(super) struct Answered {
    cap: usize,
    /// The number the next decision is made under.
    next: u64,
    /// Each decision, and the number it was made under.
    by_key: BTreeMap<AnsweredKey, (u64, Option<Value>)>,
    /// Each decision's key, by the number it was made under: oldest first.
    by_age: BTreeMap<u64, AnsweredKey>,
    /// The numbers each member's decisions were made under: its oldest first.
    by_member: BTreeMap<String, std::collections::BTreeSet<u64>>,
    greetings: Arc<Keyed<(), GreetingBook>>,
}

#[derive(Debug, Default)]
struct GreetingBook {
    in_flight: BTreeMap<(String, u64), GreetingState>,
    latest: BTreeMap<String, u64>,
}

#[derive(Debug)]
struct GreetingState {
    owner: std::sync::Weak<()>,
    waiters: Vec<Ticket>,
}

impl Default for Answered {
    fn default() -> Self {
        Answered::with_cap(MAX_ANSWERED)
    }
}

impl Answered {
    /// An empty memo holding at most `cap` decisions.
    pub(super) fn with_cap(cap: usize) -> Self {
        Answered {
            cap,
            next: 0,
            by_key: BTreeMap::new(),
            by_age: BTreeMap::new(),
            by_member: BTreeMap::new(),
            greetings: Arc::default(),
        }
    }

    /// What became of request `key`: the decision already made (`false`), or `first`'s, remembered
    /// (`true`).
    pub(super) fn decide(
        &mut self,
        key: AnsweredKey,
        first: impl FnOnce() -> Option<Value>,
    ) -> (Option<Value>, bool) {
        if let Some((_, owner)) = self.by_key.get(&key) {
            return (owner.clone(), false);
        }
        while self.by_key.len() >= self.cap {
            let Some(age) = self.evictee() else {
                break;
            };
            if !self.forget(age) {
                break;
            }
        }
        let owner = first();
        let made = self.next;
        self.next = self.next.wrapping_add(1);
        self.by_age.insert(made, key.clone());
        self.by_member
            .entry(key.0.clone())
            .or_default()
            .insert(made);
        self.by_key.insert(key, (made, owner.clone()));
        (owner, true)
    }

    /// The decision forgotten next: the oldest of the member holding the most (of those holding
    /// equally many, the one whose oldest decision is oldest).
    fn evictee(&self) -> Option<u64> {
        self.by_member
            .values()
            .filter_map(|ages| Some((ages.len(), *ages.first()?)))
            .max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))
            .map(|(_, age)| age)
    }

    /// Forgets the decision made under `age`: whether there was one.
    fn forget(&mut self, age: u64) -> bool {
        let Some(key) = self.by_age.remove(&age) else {
            return false;
        };
        if let Some(ages) = self.by_member.get_mut(&key.0) {
            ages.remove(&age);
            if ages.is_empty() {
                self.by_member.remove(&key.0);
            }
        }
        self.by_key.remove(&key);
        true
    }
}

impl Peer for DoorPeer<'_> {
    fn program_generation(
        &mut self,
        need: u32,
        member: &str,
        status: u32,
        fields: &[u8],
    ) -> Result<u64, String> {
        if need != crate::statement::NEED_PROGRAM || member != self.member {
            return Err(crate::program_trust::UNTRUSTED.into());
        }
        let rooted = self.def.pin.mechanism == crate::tools_config::McpPinMechanism::LocalProgram;
        let observed = crate::program_trust::block(
            status,
            fields,
            self.def.command.as_deref().unwrap_or_default(),
            rooted,
        )?;
        self.plane
            .program_versions
            .with_all(|all| all.entry(()).or_default().stamp(self.member, observed))
    }

    fn greeting(&mut self, generation: u64, ticket: Ticket) -> Poll<crate::tool_program::Greeting> {
        let greetings = self
            .plane
            .answered
            .with_all(|m| Arc::clone(&m.entry(()).or_default().greetings));
        let member = self.member.to_string();
        let key = (member.clone(), generation);
        let token = Arc::new(());
        let mut woken = Vec::new();
        let start = greetings.with_all(|tables| {
            let book = tables.entry(()).or_default();
            if self.plane.greeted.get(&member) == Some(generation) {
                return Some(false);
            }
            if let Some(state) = book.in_flight.get_mut(&key) {
                if state.owner.upgrade().is_some() {
                    if !state.waiters.contains(&ticket) {
                        state.waiters.push(ticket);
                    }
                    return None;
                }
            }
            if let Some(old) = book.in_flight.remove(&key) {
                woken.extend(old.waiters);
            }
            book.latest.insert(member.clone(), generation);
            book.in_flight.insert(
                key.clone(),
                GreetingState {
                    owner: Arc::downgrade(&token),
                    waiters: Vec::new(),
                },
            );
            Some(true)
        });
        if let Some(wake) = self.plane.wake {
            for ticket in woken {
                wake.wake(ticket);
            }
        }
        match start {
            None => Poll::Pending,
            Some(false) => Poll::Ready(crate::tool_program::Greeting::Done),
            Some(true) => {
                let wake = self.plane.wake;
                let claim = crate::tool_program::GreetingLease::new(move |_complete| {
                    let woken = greetings.with_all(|tables| {
                        let Some(book) = tables.get_mut(&()) else {
                            return Vec::new();
                        };
                        if !book
                            .in_flight
                            .get(&key)
                            .and_then(|s| s.owner.upgrade())
                            .is_some_and(|owner| Arc::ptr_eq(&owner, &token))
                        {
                            return Vec::new();
                        }
                        book.in_flight
                            .remove(&key)
                            .map(|state| state.waiters)
                            .unwrap_or_default()
                    });
                    if let Some(wake) = wake {
                        for ticket in woken {
                            wake.wake(ticket);
                        }
                    }
                });
                Poll::Ready(crate::tool_program::Greeting::Start(Some(claim)))
            }
        }
    }

    fn greeted(&mut self, generation: u64) {
        let greetings = self
            .plane
            .answered
            .with_all(|m| Arc::clone(&m.entry(()).or_default().greetings));
        greetings.with_all(|tables| {
            let Some(book) = tables.get(&()) else {
                return;
            };
            if book.latest.get(self.member) == Some(&generation) {
                self.plane
                    .greeted
                    .insert(self.member.to_string(), generation);
            }
        });
    }

    fn grants(&self) -> crate::client::jsonrpc::ServerRequestGrants {
        self.grants
    }

    fn claim(&mut self, generation: u64, id: &Value) -> bool {
        self.decide(generation, id, || None).1
    }

    fn owner(&mut self, generation: u64, id: &Value) -> AskOwner {
        let member = self.member;
        let line = &self.plane.relaying;
        match self.decide(generation, id, || {
            line.with_all(|l| {
                first_in_line(
                    l.values()
                        .filter(|e| e.member == member)
                        .map(|e| (e.call.clone(), e.generation)),
                    generation,
                )
            })
        }) {
            (Some(call), _) => AskOwner::Call(call),
            (None, true) => AskOwner::Refuse,
            (None, false) => AskOwner::Refused,
        }
    }

    fn notice(&mut self) {
        let mut issued = 0;
        let now = clock(self.plane.services, Ticket::NONE, &mut issued)
            .map(|reading| reading.mono_ns / 1_000_000);
        super::door_sessions::list_changed(self.plane, self.member, now);
    }

    fn announced(&mut self, uri: &str) {
        super::door_sessions::announce(self.plane, self.member, uri);
    }
}

/// The host pair on the first own program-need head, scoped to this configured member.
pub(super) fn program_generation<'a>(
    plane: &McpDoor,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    status: u32,
    fields: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<u64, String> {
    let rooted = def.pin.mechanism == crate::tools_config::McpPinMechanism::LocalProgram;
    let observed = crate::program_trust::observe(
        status,
        fields,
        def.command.as_deref().unwrap_or_default(),
        rooted,
    )?;
    plane
        .program_versions
        .with_all(|all| all.entry(()).or_default().stamp(member, observed))
}

/// Drive `exchange` with member `member` on `ticket` from `base`: the door's greeting record kept.
fn exchange_child(
    plane: &McpDoor,
    host: &busbar_contract::abi::sdk::conn::Host<busbar_contract::plugin::markers::PlaneKind>,
    ticket: Ticket,
    base: u32,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    exchange: &mut ProgramExchange,
) -> Poll<Result<Exchanged, String>> {
    exchange_child_on(plane, host, ticket, base, member, def, exchange)
}

fn exchange_child_on(
    plane: &McpDoor,
    host: &dyn crate::tool_program::ProgramConn,
    ticket: Ticket,
    base: u32,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    exchange: &mut ProgramExchange,
) -> Poll<Result<Exchanged, String>> {
    let greeted = |g: u64| plane.greeted.get(&member.to_string()) == Some(g);
    let mut peer = DoorPeer {
        plane,
        member,
        grants: def.grants,
        def,
    };
    exchange.drive(host, ticket, base, &greeted, &mut peer)
}

/// GREET the member's child before the attempt's call ([`Purpose::Ready`]): once per attempt, a
/// lease that reads the generation and runs the handshake on one the door has not greeted. A child
/// that cannot be reached is the walk's to find: the call goes on and its open answers.
pub(super) fn ready(
    plane: &McpDoor,
    ticket: Ticket,
    unit: &mut CallUnit,
    held: &Held,
    member: &str,
) -> Looked {
    let Some(def) = held.section.servers.get(member).filter(|d| is_program(d)) else {
        return Looked::Fresh;
    };
    let Some(host) = plane.host.as_ref().filter(|h| h.lends_connector()) else {
        return Looked::Fresh;
    };
    if unit.readied == Some(unit.attempt) {
        return Looked::Fresh;
    }
    let mut exchange = match unit.program.take() {
        Some((Purpose::Ready, parked)) => parked,
        _ => ProgramExchange::new(member, statement::NEED_PROGRAM, Vec::new(), true),
    };
    let base = READY_SEQ.saturating_add(
        unit.attempt
            .saturating_mul(crate::tool_program::EXCHANGE_SERVICES),
    );
    match exchange_child(plane, host, ticket, base, member, def, &mut exchange) {
        Poll::Pending => {
            unit.program = Some((Purpose::Ready, exchange));
            Looked::Pending
        }
        Poll::Ready(result) => {
            match result {
                Ok(exchanged) => unit.program_ready = Some((unit.attempt, exchanged.generation)),
                Err(reason) => {
                    unit.program_ready = None;
                    if def.pin.mechanism == crate::tools_config::McpPinMechanism::LocalProgram {
                        publish(
                            plane,
                            &list_key(held, member),
                            crate::trust::Sighting::Failed(reason),
                        );
                    }
                }
            }
            unit.readied = Some(unit.attempt);
            Looked::Fresh
        }
    }
}

/// VERIFY-ON-CALL's fetch from a stdio member: its `tools/list`, on a lease
/// of its own, answered by id, the child greeted first where its generation is new. The answer as
/// the exchange SDK spells one (a child's answer is a success), or why it failed.
pub(super) fn tools_listed(
    plane: &McpDoor,
    ticket: Ticket,
    unit: &mut CallUnit,
    def: &crate::tools_config::McpServerDefCfg,
    server: &str,
    base: u32,
) -> Poll<Result<(busbar_contract::abi::sdk::exchange::ExchangeResponse, Value), String>> {
    let Some(host) = plane.host.as_ref() else {
        return Poll::Ready(Err(
            busbar_contract::abi::sdk::conn::ConnFailure::Unarmed.to_string()
        ));
    };
    let id = unit_list_id(unit.key, unit.attempt);
    let mut listing = unit
        .program_list
        .take()
        .filter(|listing| listing.root_id == id && listing.server == server)
        .unwrap_or_else(|| ProgramList::new(server, def, id.clone()));
    match listing.drive(plane, host, ticket, base, server, def) {
        Poll::Pending => {
            unit.program_list = Some(listing);
            Poll::Pending
        }
        Poll::Ready(answer) => Poll::Ready(answer.map(|body| {
            (
                busbar_contract::abi::sdk::exchange::ExchangeResponse {
                    status: 200,
                    reason: None,
                    fields: Vec::new(),
                    body,
                },
                id,
            )
        })),
    }
}

/// An operator's `connect` to a stdio member: its `tools/list` on the verb's own ticket (the
/// exchange parked on the instance while it pends), correlated by `id`.
pub(super) fn connect_child(
    instance: &Instance<'_, McpDoor, busbar_contract::plugin::markers::PlaneKind>,
    plane: &McpDoor,
    def: &crate::tools_config::McpServerDefCfg,
    server: &str,
) -> Poll<(Result<Vec<u8>, String>, Value)> {
    let ticket = instance.ticket();
    let id = list_id(
        (u64::from(ticket.slot) << 32) | u64::from(ticket.generation),
        0,
    );
    let Some(host) = plane.host.as_ref() else {
        return Poll::Ready((
            Err(busbar_contract::abi::sdk::conn::ConnFailure::Unarmed.to_string()),
            id,
        ));
    };
    let mut listing = match instance.resume::<ProgramList>() {
        Some(parked) => *parked,
        None => ProgramList::new(server, def, id.clone()),
    };
    match listing.drive(plane, host, ticket, 0, server, def) {
        Poll::Pending => {
            instance.park(listing);
            Poll::Pending
        }
        Poll::Ready(answer) => Poll::Ready((answer, id)),
    }
}

/// The `tools/list` exchange with stdio member `server`, under `id`, held to its `timeout:`.
fn list_exchange(
    server: &str,
    def: &crate::tools_config::McpServerDefCfg,
    id: Value,
) -> ProgramExchange {
    ProgramExchange::listing(server, statement::NEED_PROGRAM, id, true).timed(def.timeout_ms())
}

/// One complete stdio list, retaining page state across host suspension and separate leases.
#[derive(Debug)]
pub(super) struct ProgramList {
    server: String,
    exchange: ProgramExchange,
    pages: crate::client::jsonrpc::ToolPages,
    root_id: Value,
    page_id: Value,
    used: u32,
}

impl ProgramList {
    fn new(server: &str, def: &crate::tools_config::McpServerDefCfg, id: Value) -> Self {
        Self {
            server: server.to_string(),
            exchange: list_exchange(server, def, id.clone()),
            pages: Default::default(),
            root_id: id.clone(),
            page_id: id,
            used: 0,
        }
    }

    fn drive(
        &mut self,
        plane: &McpDoor,
        host: &busbar_contract::abi::sdk::conn::Host<busbar_contract::plugin::markers::PlaneKind>,
        ticket: Ticket,
        base: u32,
        server: &str,
        def: &crate::tools_config::McpServerDefCfg,
    ) -> Poll<Result<Vec<u8>, String>> {
        use crate::client::jsonrpc::{parse_response_id, Paged, RpcOutcome};
        loop {
            let Some(at) = base.checked_add(self.used) else {
                return Poll::Ready(Err(
                    "the tool-list service-handle range is exhausted".to_string()
                ));
            };
            let done =
                match exchange_child(plane, host, ticket, at, server, def, &mut self.exchange) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(error));
                    }
                    Poll::Ready(Ok(done)) => done,
                };
            let body = done.answer.unwrap_or_default();
            let result = match parse_response_id(&body, &self.page_id) {
                RpcOutcome::Result(result) => result,
                RpcOutcome::Error { code, message } => {
                    return Poll::Ready(Err(format!(
                        "the upstream answered JSON-RPC error {code}: {message}"
                    )));
                }
                RpcOutcome::InputRequired { .. } => {
                    return Poll::Ready(Err("tools/list cannot request caller input".to_string()));
                }
                RpcOutcome::Malformed(error) | RpcOutcome::Uncorrelated(error) => {
                    return Poll::Ready(Err(error));
                }
            };
            match self.pages.take(result) {
                Ok(Paged::Done(result)) => {
                    let bytes = if self.pages.pages() == 1 {
                        body
                    } else {
                        busbar_contract::jsonrpc::result_bytes(
                            &crate::codec::json(&self.root_id),
                            &crate::codec::json(&result),
                        )
                    };
                    return Poll::Ready(Ok(bytes));
                }
                Ok(Paged::Next(cursor)) => {
                    self.used =
                        match self.used.checked_add(self.exchange.services_used()) {
                            Some(used) if used < crate::tool_program::EXCHANGE_SERVICES => used,
                            _ => return Poll::Ready(Err(
                                "the complete tool list exceeds its existing service-handle range"
                                    .to_string(),
                            )),
                        };
                    self.page_id = Value::String(format!(
                        "busbar-list-page:{}:{}",
                        self.root_id,
                        self.pages.pages()
                    ));
                    self.exchange = ProgramExchange::listing_page(
                        server,
                        statement::NEED_PROGRAM,
                        self.page_id.clone(),
                        true,
                        Some(&cursor),
                    )
                    .timed(def.timeout_ms())
                    .within_services(crate::tool_program::EXCHANGE_SERVICES - self.used);
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

/// What a far piece of a stdio member's answer came to.
pub(super) enum Far {
    /// Read; nothing settled yet.
    Taken,
    /// A host service pended (a reply the child is owed): called again on its wake, the piece
    /// already read.
    Pending,
    /// The answer to the call's id, or why there is none.
    Settled(Result<Vec<u8>, String>),
    /// The child asked for something busbar's caller answers: its granted requests, in
    /// order, unanswered.
    Asked(Vec<crate::tool_program::ChildAsk>),
}

/// ONE FAR PIECE of a stdio member's answer: the head names the child's generation; each body
/// piece is read for the message carrying the round's id, the child's own requests answered on a
/// lease of their own (only to the same generation) and its progress kept; the end without an
/// answer fails the call with [`crate::tool_program::CLOSED`]. A failure writing the replies the
/// child is owed fails a call still unanswered, never one whose answer was already read.
/// The piece is `(head, bytes, last)`: the head's generation when this piece carries it, the body
/// bytes, and whether it ends the answer.
pub(super) fn far(
    plane: &McpDoor,
    ticket: Ticket,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    relay: &mut ProgramRelay,
    (head, bytes, last): (Option<u64>, &[u8], bool),
) -> Far {
    if relay.replying.is_none() && relay.settled.is_none() {
        if let Some(generation) = head {
            if relay.head_seen {
                return Far::Settled(Err(crate::program_trust::REPEATED.into()));
            }
            relay.head_seen = true;
            relay.generation = generation;
            plane.relaying.with(&relay.open.1, |e| {
                if let Some(e) = e {
                    e.generation = generation;
                }
            });

            if relay.expect.is_some_and(|g| g != generation) {
                relay.corr.outbox.clear();
                return Far::Settled(Err(RESTARTED.to_string()));
            }
        }
        if def.pin.mechanism == crate::tools_config::McpPinMechanism::LocalProgram
            && !relay.head_seen
        {
            return Far::Settled(Err(crate::program_trust::UNTRUSTED.into()));
        }
        let mut peer = DoorPeer {
            plane,
            member,
            grants: def.grants,
            def,
        };
        relay.hold = 0;
        match relay.corr.take(
            bytes,
            relay.wait.clone(),
            member,
            relay.generation,
            &mut peer,
        ) {
            Ok(Some(answer)) => relay.settled = Some(Ok(answer)),
            Ok(None) if last => relay.settled = Some(Err(crate::tool_program::CLOSED.to_string())),
            Ok(None) => {}
            Err(reason) => relay.settled = Some(Err(reason)),
        }
        owe(member, relay);
    }
    match replying(plane, ticket, member, def, relay) {
        Poll::Pending => return Far::Pending,
        Poll::Ready(Err(why)) => {
            if !matches!(relay.settled, Some(Ok(_))) {
                relay.settled = Some(Err(why));
            }
        }
        Poll::Ready(Ok(())) => {}
    }
    match relay.settled.take() {
        Some(settled) => Far::Settled(settled),
        None if !relay.corr.asks.is_empty() => Far::Asked(std::mem::take(&mut relay.corr.asks)),
        None => Far::Taken,
    }
}

/// The replies the child is owed, put on an exchange of their own (to its generation only).
fn owe(member: &str, relay: &mut ProgramRelay) {
    if !relay.corr.outbox.is_empty() {
        let owed: Vec<(Vec<u8>, Option<u64>)> =
            relay.corr.outbox.drain(..).map(|r| (r, None)).collect();
        relay.replying = Some(
            ProgramExchange::new(member, statement::NEED_PROGRAM, owed, false)
                .only_on(relay.generation),
        );
        relay.replies += 1;
    }
}

/// The replies' exchange driven to completion, preserving an actual send failure.
fn replying(
    plane: &McpDoor,
    ticket: Ticket,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    relay: &mut ProgramRelay,
) -> Poll<Result<(), String>> {
    if let Some(mut exchange) = relay.replying.take() {
        let Some(host) = plane.host.as_ref() else {
            return Poll::Ready(Err(
                busbar_contract::abi::sdk::conn::ConnFailure::Unarmed.to_string()
            ));
        };
        let base = REPLY_SEQ.saturating_add(
            relay
                .replies
                .saturating_mul(crate::tool_program::EXCHANGE_SERVICES),
        );
        match exchange_child(plane, host, ticket, base, member, def, &mut exchange) {
            Poll::Pending => {
                relay.replying = Some(exchange);
                return Poll::Pending;
            }
            Poll::Ready(Err(why)) => return Poll::Ready(Err(why)),
            Poll::Ready(Ok(_)) => {}
        }
    }
    Poll::Ready(Ok(()))
}

/// ASKS BUSBAR COULD NOT RELAY, refused on the child's input (`replies`, one per ask: the round
/// cap, or a relay the deployment cannot carry) so the child is never left waiting on an answer
/// nobody will give; the call it serves is read on. `Pending` while the replies are written.
pub(super) fn refuse_asks(
    plane: &McpDoor,
    ticket: Ticket,
    member: &str,
    def: &crate::tools_config::McpServerDefCfg,
    relay: &mut ProgramRelay,
    replies: Vec<Vec<u8>>,
) -> Far {
    relay.corr.outbox.extend(replies);
    if relay.replying.is_none() {
        owe(member, relay);
    }
    match replying(plane, ticket, member, def, relay) {
        Poll::Pending => Far::Pending,
        Poll::Ready(Err(why)) => Far::Settled(Err(why)),
        Poll::Ready(Ok(())) => Far::Taken,
    }
}

#[cfg(test)]
#[path = "tests/door_program_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/door_program_audit.rs"]
mod door_program_audit;
