// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HELD STREAMS of the `Plane` impl: a `2025-06-18` / `2025-11-25` session's `GET` stream, and, over the
//! `2024-11-05` event stream's own mailbox (`flows`), the resource updates every held session stream says.
//! The rules are [`crate::held`]; this writes the stream and asks core.
//!
//! A held stream is a DETACHed response. Each tick (its own timer) it says what it learned from the last
//! round, then begins the next: its grants are re-asked (the permission of its principal, live) and its
//! session record read again (the resources it subscribes to, and whether the session is still there). An
//! upstream's `notifications/resources/updated` reaches it as `P_SIGNAL | P_TEXT` under the key of a uri it
//! registered for, and is said when its session still subscribes to the uri and its caller may read it. A
//! round is never begun while the last is out, so a slow core slows the stream, never ends it.

use crate::tool_tasks::Ops as _;
use std::collections::{BTreeMap, VecDeque};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{self, tag, LookupHit};
use busbar_plugin_abi::records::{Out, Records, Writer};

use super::{wait, Call, Stage};
use crate::held::{self, Held};
use crate::sessions::{self, SessionRec};
use crate::wire;
use crate::Mcp;

/// How often a held stream takes a step, in nanoseconds.
const TICK_NS: u64 = 1_000_000_000;

/// What a call that is a held session stream keeps.
#[derive(Debug)]
pub(super) struct HeldCall {
    held: Held,
    /// The session's id.
    id: String,
    /// The `2024-11-05` stream: its mailbox and its end are `flows::stream_core`'s.
    legacy: bool,
    /// The uris the session subscribes to, as its record last said.
    subs: Vec<String>,
    /// Rounds of grants and session record begun: nothing is said before one has been answered.
    rounds: u32,
    /// A reconnection's replay is out: the events after this one, read back from their records.
    replay: Option<(String, u64)>,
    /// Sequence in the durable head at the last read or successful append.
    head: Option<u64>,
    /// On upgrade, guard the first append with the last numbered pre-head record.
    legacy_tail: Vec<u8>,
    /// Authorized frames from a single bounded tick, drained one commit at a time.
    frames: VecDeque<busbar_contract::json::Value>,
    /// Wire bytes awaiting acknowledgement of the atomic append.
    committing: Option<(u64, Vec<u8>)>,
}

impl HeldCall {
    /// A held stream of session `id` with `subs` its record named.
    pub(super) fn new(held: Held, id: String, legacy: bool, subs: Vec<String>) -> Self {
        HeldCall {
            held,
            id,
            legacy,
            subs,
            rounds: 0,
            replay: None,
            head: None,
            legacy_tail: Vec::new(),
            frames: VecDeque::new(),
            committing: None,
        }
    }
}

/// The scope kind `kind` names, as the constant a grant map is keyed by.
fn scope_kind(kind: &str) -> Option<&'static str> {
    [crate::statement::SCOPE, crate::statement::SCOPE_TOOL]
        .into_iter()
        .find(|scope| *scope == kind)
}

/// Take the grant answers and trust verdicts a piece carries.
pub(super) fn absorb(s: &mut Call, bytes: &[u8]) {
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            tag::ENTITLE_ANS => {
                if let Ok(ans) = rec.pod::<plane::EntitleAns>() {
                    let Some(grant) = usize::try_from(ans.check)
                        .ok()
                        .and_then(|i| s.grants.get_mut(i))
                    else {
                        continue;
                    };
                    // The grant was asked as `kind:name`: its name moves into the answers (no copy); the list
                    // keeps its place, so the check numbers after it stand.
                    let Some(kind) = grant.split_once(':').and_then(|(kind, _)| scope_kind(kind))
                    else {
                        continue;
                    };
                    let mut name = std::mem::take(grant);
                    name.drain(..=kind.len());
                    std::sync::Arc::make_mut(&mut s.entitled)
                        .entry(kind)
                        .or_default()
                        .insert(name, ans.granted == 1);
                }
            }
            tag::TRUST_ANS => {
                if let Ok(ans) = rec.pod::<plane::TrustAns>() {
                    if let Some(pair) = usize::try_from(ans.check)
                        .ok()
                        .and_then(|i| s.trusts.get(i))
                    {
                        std::sync::Arc::make_mut(&mut s.trusted)
                            .insert(pair.clone(), u64::from(ans.verdict));
                    }
                }
            }
            _ => {}
        }
    }
}

impl Mcp {
    /// Begin a round: forget the last round's answers and ask core for the caller's grants again (the live
    /// resolution of its principal) and, with `trust`, the trust book's verdict on every tool.
    pub(crate) fn reask(&self, s: &mut Call, out: &mut Out<'_>, trust: bool) -> Result<(), Fail> {
        s.grants.clear();
        s.pending_grants.clear();
        super::cleared(&mut s.entitled);
        s.trusts.clear();
        super::cleared(&mut s.trusted);
        for (kind, name) in self.catalogue.grants() {
            s.ask_grant(out, kind, name)?;
        }
        if trust {
            self.ask_all_trust(s, out)?;
        }
        Ok(())
    }

    /// Ask the trust book about every tool: a listing hides the ones it holds quarantined or changed.
    pub(crate) fn ask_all_trust(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for entry in self.catalogue.tools_for(&|_: &str, _: &str| true) {
            let check = u32::try_from(s.trusts.len()).map_err(|_| Fail::unsupported())?;
            wire::trust_serves(out, check, &entry.server, &entry.tool)?;
            s.trusts
                .push((entry.server.to_string(), entry.tool.clone()));
            s.waiting |= wait::TRUST;
        }
        Ok(())
    }

    /// The session's record was found and admitted on a `GET`: open its held stream, or refuse it past the
    /// owner's quota. The record's idle clock is renewed (a stream is the session being used).
    pub(super) fn stream_open(
        &self,
        h: &Host,
        s: &mut Call,
        id: &str,
        rec: &SessionRec,
        slot: crate::stream_quota::Slot,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // A fresh namespace also serves an unknown or expired cursor.
        let resumed = s.field("last-event-id").and_then(held::parse_event_id);
        let nonce = sessions::hex(&h.random::<16>().map_err(|_| Fail::unsupported())?);
        if resumed.as_ref().is_some_and(|(old, _)| old == &nonce) {
            return Err(Fail::unsupported());
        }
        wire::respond_stream(out)?;
        s.stage = Stage::Answered;
        s.responded = true;
        wire::detach(out, sessions::SESSION_TTL_S, id)?;
        wire::wake_at(out, h.mono_ns().saturating_add(TICK_NS))?;
        let mut hc = HeldCall::new(
            Held::new(slot, h.mono_ns()).numbered(nonce, 1),
            crate::cold::text(id),
            false,
            rec.subs.clone(),
        );
        if let Some((nonce, last)) = resumed {
            let limit = u32::try_from(held::REPLAY_MAX + 1).unwrap_or(u32::MAX);
            wire::lookup_prefix_caller(out, &held::replay_prefix(id, &nonce), limit)?;
            hc.replay = Some((nonce, last));
        }
        s.hold = Some(hc);
        Ok(())
    }

    /// The `2024-11-05` stream was opened: its resource updates are said by the same stream logic, its
    /// mailbox and end stay `flows`'.
    pub(super) fn stream_adopt(
        &self,
        s: &mut Call,
        slot: crate::stream_quota::Slot,
        id: String,
        now_ns: u64,
    ) {
        let held = Held::new(slot, now_ns);
        s.hold = Some(HeldCall::new(held, id, true, Vec::new()));
    }

    /// Core's pieces for a held session stream: the legacy stream's mailbox first (its own logic), then the
    /// announcements, the session record and the timer.
    pub(super) fn stream_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(legacy) = s.hold.as_ref().map(|hc| hc.legacy) else {
            return Ok(());
        };
        if legacy {
            self.stream_core(h, s, flags, bytes, out)?;
        }
        if flags & plane::P_CLIENT_GONE != 0 {
            // A session's stream ending leaves the session itself (the legacy stream's end is its session's).
            return if legacy { Ok(()) } else { wire::finish(out) };
        }
        if flags & plane::P_COMMITTED != 0 {
            let hc = s.hold.as_mut().ok_or_else(Fail::unsupported)?;
            if let Some((n, event)) = hc.committing.take() {
                let applied = Records::new(bytes).flatten().any(|rec| {
                    rec.tag == tag::COMMITTED
                        && rec.pod::<plane::CommittedRec>().is_ok_and(|done| {
                            done.check == APPEND_CHECK
                                && done.outcome == busbar_plugin_abi::records::commit::APPLIED
                        })
                });
                if !applied {
                    return end(out);
                }
                hc.head = Some(n);
                wire::body(out, &event)?;
                append_next(hc, &mut s.scratch, out)?;
            }
        }
        let id = s.hold.as_ref().map(|hc| hc.id.clone()).unwrap_or_default();
        if flags & plane::P_SIGNAL != 0 && flags & plane::P_TEXT != 0 {
            if let (Some(uri), Some(hc)) = (heard_uri(bytes), s.hold.as_mut()) {
                hc.held.hear(&uri);
            }
        }
        // A reconnection's replay: what followed the last event its client saw, in order, before anything new.
        if flags & plane::P_LOOKUP != 0 {
            if let Some((nonce, after)) = s.hold.as_mut().and_then(|hc| hc.replay.take()) {
                let prefix = held::replay_prefix(&id, &nonce);
                let hits = Records::new(bytes)
                    .flatten()
                    .filter(|hit| hit.tag == tag::LOOKUP_HIT)
                    .filter_map(|hit| {
                        let (head, tail) = hit.pod_tail::<LookupHit>().ok()?;
                        usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.split_at_checked(n))
                    });
                let mut head = None;
                let records = held::replay_records(
                    hits.filter(|(key, value)| {
                        if key.strip_prefix(prefix.as_bytes()) == Some(b"head".as_slice()) {
                            head = <[u8; 8]>::try_from(*value).ok().map(u64::from_be_bytes);
                            false
                        } else {
                            true
                        }
                    }),
                    &prefix,
                );
                // Older deployments retained numbered events without a head record.
                if let Some(last) = head.or_else(|| records.keys().next_back().copied()) {
                    if after <= last {
                        let hc = s.hold.as_mut().ok_or_else(Fail::unsupported)?;
                        hc.held.resume_numbering(
                            nonce,
                            last.checked_add(1).ok_or_else(Fail::unsupported)?,
                        );
                        hc.head = head;
                        if head.is_none() {
                            if let Some(event) = records.get(&last) {
                                hc.legacy_tail.extend_from_slice(event);
                            }
                        }
                        for (_, event) in records
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                        {
                            wire::body(out, event)?;
                        }
                    }
                }
                return Ok(());
            }
        }
        if flags & plane::P_LOOKUP != 0 {
            let key = sessions::session_key(&id);
            let mut record = None;
            for hit in Records::new(bytes).flatten() {
                if hit.tag != tag::LOOKUP_HIT {
                    continue;
                }
                let Ok((head, tail)) = hit.pod_tail::<LookupHit>() else {
                    continue;
                };
                if let Some((name, value)) = usize::try_from(head.key_len)
                    .ok()
                    .and_then(|n| tail.split_at_checked(n))
                {
                    if name == key.as_bytes() {
                        record = SessionRec::decode(value);
                    }
                }
            }
            match (record, legacy) {
                (Some(rec), _) => {
                    if let Some(hc) = s.hold.as_mut() {
                        hc.subs = rec.subs;
                    }
                }
                // The session is gone (its DELETE, or it expired): its stream has nothing left to say.
                (None, false) => return end(out),
                (None, true) => {}
            }
        }
        if flags & plane::P_TIMER != 0 {
            return self.stream_tick(h, s, out);
        }
        Ok(())
    }

    /// One timer step: say what the last round learned, then begin the next.
    fn stream_tick(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let now = h.mono_ns();
        let Some(legacy) = s.hold.as_ref().map(|hc| hc.legacy) else {
            return Ok(());
        };
        // The legacy stream's own timer is `stream_core`'s; a session's is armed here.
        if !legacy {
            wire::wake_at(out, now.saturating_add(TICK_NS))?;
        }
        if s.waiting & (wait::ENTITLE | wait::TRUST) != 0 {
            return Ok(());
        }
        let Some(hc) = s.hold.as_mut() else {
            return Ok(());
        };
        // Finish the replay before issuing another lookup or generating live events.
        if hc.replay.is_some() || hc.committing.is_some() {
            return Ok(());
        }
        let stepped = (hc.rounds > 0).then(|| {
            hc.held.note_grants(&s.entitled);
            let standing = hc.held.standing(&s.principal, &s.entitled);
            let watchable = if hc.subs.is_empty() || standing != crate::subscribe::Standing::Live {
                BTreeMap::new()
            } else {
                self.catalogue
                    .resource_servers(&|kind, name| super::granted(&s.entitled, kind, name))
            };
            hc.held.step(now, &hc.subs, &watchable, &standing)
        });
        let id = hc.id.clone();
        hc.rounds = hc.rounds.saturating_add(1);
        if let Some(tick) = stepped {
            for key in &tick.register {
                wire::detach(out, sessions::SESSION_TTL_S, key)?;
            }
            if legacy {
                for frame in &tick.frames {
                    wire::body(out, &crate::listen_flow::sse(frame))?;
                }
            } else {
                hc.frames.extend(tick.frames);
                append_next(hc, &mut s.scratch, out)?;
            }
            if tick.keepalive {
                wire::body(out, b": keepalive\n\n")?;
            }
            if tick.end {
                if legacy {
                    wire::delete_caller(out, &sessions::session_key(&id))?;
                }
                return end(out);
            }
        }
        // The next round: the grants again, and the session record.
        self.reask(s, out, false)?;
        wire::lookup_caller(out, &sessions::session_key(&id))
    }
}

const APPEND_CHECK: u32 = 0x5345;

/// Commit one event before handing its ID to the transport. A writer whose snapshot
/// another GET has advanced closes, so it can never deliver past an unseen event.
fn append_next(hc: &mut HeldCall, scratch: &mut Vec<u8>, out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(frame) = hc.frames.pop_front() else {
        return Ok(());
    };
    let (n, gone) = hc.held.stamp();
    if n == u64::MAX {
        return Err(Fail::unsupported());
    }
    let nonce = hc.held.nonce();
    let id = &hc.id;
    let event = held::event_bytes(&frame, nonce, n);
    let key = held::event_key(id, nonce, n);
    let mut writer = crate::commit_writer::CommitWriter::new(scratch);
    if let Some(head) = hc.head {
        writer.pred_equals(format_args!("sev/{id}/{nonce}/head"), &head.to_be_bytes())?;
    } else {
        writer.pred_absent(format_args!("sev/{id}/{nonce}/head"))?;
    }
    if !hc.legacy_tail.is_empty() {
        let previous = held::event_key(id, nonce, n - 1);
        writer.pred_equals(format_args!("{previous}"), &hc.legacy_tail)?;
        hc.legacy_tail.clear();
    }
    writer.pred_absent(format_args!("{key}"))?;
    writer.put(
        format_args!("sev/{id}/{nonce}/head"),
        &n.to_be_bytes(),
        sessions::SESSION_TTL_S,
    )?;
    writer.put(format_args!("{key}"), &event, held::REPLAY_TTL_S)?;
    if let Some(gone) = gone {
        writer.del(format_args!("{}", held::event_key(id, nonce, gone)))?;
    }
    writer.finish(out, APPEND_CHECK)?;
    hc.committing = Some((n, event));
    Ok(())
}

/// The uri an upstream's `notifications/resources/updated` names (`params.uri`), when the message is one
/// document the contract's reader accepts and that member is a string.
pub(super) fn heard_uri(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if !crate::codec::wire_json::valid(bytes) {
        return None;
    }
    let uri = crate::codec::wire_json::at(bytes, "/params/uri")?;
    crate::codec::wire_json::text(bytes, uri)
}

/// The stream is over: its response ends and its session with it.
fn end(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::END, &[])?;
    wire::finish(out)
}

#[cfg(test)]
#[path = "../tests/heard_uri_tests.rs"]
mod heard_uri_tests;
