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
    /// Last acknowledged or resumed snapshot used to compare the next append.
    previous: Previous,
    /// Authorized URIs moved from one bounded tick.
    frames: VecDeque<String>,
    /// The one notification waiting for its atomic append acknowledgement.
    committing: Option<(Update, Retry)>,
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
            previous: Previous::Empty,
            frames: VecDeque::new(),
            committing: None,
        }
    }
}

/// The original URI is at most 2 KiB. JSON escaping expands it only while encoding.
#[derive(Debug)]
struct Update {
    uri: String,
    sequence: u64,
    expires_at: u64,
}

impl Update {
    fn encode(&self, nonce: &str) -> Result<Vec<u8>, Fail> {
        held::event_record(&self.uri, nonce, self.sequence, self.expires_at)
    }
}

#[derive(Debug)]
enum Snapshot {
    Update(Update),
    Historical(Vec<u8>),
}

impl Snapshot {
    // Only discard historical bytes when today's encoder reproduces every byte.
    fn from_wire(bytes: &[u8], nonce: &str, sequence: u64, legacy: bool) -> Self {
        let compact = || {
            let (expires_at, event) = if legacy {
                (0, bytes)
            } else {
                let (expiry, event) = bytes.split_at_checked(8)?;
                (u64::from_be_bytes(expiry.try_into().ok()?), event)
            };
            let data = event
                .splitn(3, |byte| *byte == b'\n')
                .nth(2)?
                .strip_prefix(b"data: ")?;
            let uri = heard_uri(data)?;
            if uri.len() > sessions::MAX_URI_BYTES {
                return None;
            }
            let update = Update {
                uri: crate::cold::text(&uri),
                sequence,
                expires_at,
            };
            (update.encode(nonce).ok()?[8..] == *event).then_some(update)
        };
        if let Some(update) = compact() {
            Self::Update(update)
        } else {
            let mut raw = Vec::new();
            raw.extend_from_slice(bytes);
            Self::Historical(raw)
        }
    }

    fn with_bytes<R>(
        &self,
        nonce: &str,
        legacy: bool,
        f: impl FnOnce(&[u8]) -> Result<R, Fail>,
    ) -> Result<R, Fail> {
        match self {
            Self::Historical(raw) => f(raw),
            Self::Update(update) => {
                let raw = update.encode(nonce)?;
                f(if legacy { &raw[8..] } else { &raw })
            }
        }
    }
}

#[derive(Debug, Default)]
enum Previous {
    #[default]
    Empty,
    Head(Snapshot),
    Legacy(Snapshot),
}

#[derive(Debug, Clone, Copy)]
enum Retry {
    None,
    MissingHead,
    MissingLegacy(u64),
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
        // A GET without a usable cursor keeps its independently generated root.
        let resumed = s.field("last-event-id").and_then(held::parse_event_id);
        let nonce = sessions::hex(&h.random::<16>().map_err(|_| Fail::unsupported())?);
        if resumed
            .as_ref()
            .is_some_and(|(old, _)| held::stream_root(old) == nonce)
        {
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
            wire::lookup_prefix_caller(
                out,
                &held::replay_prefix(id, held::stream_root(&nonce)),
                limit,
            )?;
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
            if let Some((update, retry)) = hc.committing.take() {
                let outcome = Records::new(bytes).flatten().find_map(|rec| {
                    if rec.tag != tag::COMMITTED {
                        return None;
                    }
                    let done = rec.pod::<plane::CommittedRec>().ok()?;
                    (done.check == APPEND_CHECK).then_some(done.outcome)
                });
                if outcome == Some(busbar_plugin_abi::records::commit::APPLIED) {
                    wire::body(out, &update.encode(hc.held.nonce())?[8..])?;
                    hc.previous = Previous::Head(Snapshot::Update(update));
                    append_next(h, hc, &mut s.scratch, out, Retry::None)?;
                } else if outcome == Some(busbar_plugin_abi::records::commit::CONFLICT)
                    && !matches!(retry, Retry::None)
                {
                    hc.frames.push_front(update.uri);
                    append_next(h, hc, &mut s.scratch, out, retry)?;
                } else {
                    return end(out);
                }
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
                let hc = s.hold.as_mut().ok_or_else(Fail::unsupported)?;
                resume(h, hc, &nonce, after, bytes, out)?;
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
                for uri in &tick.updates {
                    wire::body(
                        out,
                        &crate::listen_flow::sse(&crate::cold::resource_updated(uri)),
                    )?;
                }
            } else {
                hc.frames.extend(tick.updates);
                append_next(h, hc, &mut s.scratch, out, Retry::None)?;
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

/// Start a new epoch only after the previous replay window is empty. The original
/// GET still names the storage prefix; the added random token prevents ID reuse.
fn new_epoch(h: &Host, hc: &mut HeldCall, root: &str) -> Result<(), Fail> {
    let epoch = sessions::hex(&h.random::<16>().map_err(|_| Fail::unsupported())?);
    hc.held
        .resume_numbering(crate::cold::fmt(format_args!("{root}.{epoch}")), 1);
    Ok(())
}

fn resume(
    h: &Host,
    hc: &mut HeldCall,
    cursor: &str,
    after: u64,
    bytes: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let root = held::stream_root(cursor);
    let prefix = held::replay_prefix(&hc.id, root);
    let hits = Records::new(bytes)
        .flatten()
        .filter(|hit| hit.tag == tag::LOOKUP_HIT)
        .filter_map(|hit| {
            let (head, tail) = hit.pod_tail::<LookupHit>().ok()?;
            tail.split_at_checked(usize::try_from(head.key_len).ok()?)
        });
    let mut head = None;
    let mut records = held::replay_records(
        hits.filter(|(key, value)| {
            if key.strip_prefix(prefix.as_bytes()) == Some(b"head".as_slice()) {
                head = Some(*value);
                false
            } else {
                true
            }
        }),
        &prefix,
    );
    let (epoch, last) = if let Some(raw) = head {
        if let Ok(number) = <[u8; 8]>::try_from(raw) {
            // Compatibility with an earlier sequence-only head.
            hc.previous = Previous::Head(Snapshot::Historical(Vec::from(number)));
            (crate::cold::text(root), u64::from_be_bytes(number))
        } else {
            let event = raw.get(8..).ok_or_else(Fail::unsupported)?;
            let (epoch, n) = held::wire_id(event).ok_or_else(Fail::unsupported)?;
            if held::stream_root(epoch) != root {
                return Err(Fail::unsupported());
            }
            hc.previous = Previous::Head(Snapshot::from_wire(raw, epoch, n, false));
            records.insert(n, event);
            (crate::cold::text(epoch), n)
        }
    } else if let Some((&last, event)) = records.last_key_value() {
        // Before cursor records, every event was stored directly at its numbered key.
        hc.previous = Previous::Legacy(Snapshot::from_wire(event, root, last, true));
        (crate::cold::text(root), last)
    } else {
        if sessions::valid_id(root) {
            return new_epoch(h, hc, root);
        }
        return Ok(());
    };
    for (n, event) in &records {
        if (epoch != cursor || *n > after)
            && held::wire_id(event).is_some_and(|(name, _)| name == epoch.as_str())
        {
            wire::body(out, event)?;
        }
    }
    hc.held
        .resume_numbering(epoch, last.checked_add(1).ok_or_else(Fail::unsupported)?);
    Ok(())
}

/// CAS the latest real event, archiving its predecessor with only its unexpired
/// lifetime. Each stream keeps at most 64 real events and has no metadata-only row.
fn append_next(
    h: &Host,
    hc: &mut HeldCall,
    scratch: &mut Vec<u8>,
    out: &mut Out<'_>,
    restart: Retry,
) -> Result<(), Fail> {
    let Some(uri) = hc.frames.pop_front() else {
        return Ok(());
    };
    let mut writer = crate::commit_writer::CommitWriter::new(scratch);
    if !matches!(restart, Retry::None) {
        let root = crate::cold::text(held::stream_root(hc.held.nonce()));
        if let Retry::MissingLegacy(last) = restart {
            writer.pred_absent(format_args!("sev/{}/{root}/{last:020}", hc.id))?;
        }
        new_epoch(h, hc, &root)?;
    }
    let (n, gone) = hc.held.stamp();
    let nonce = hc.held.nonce();
    let root = held::stream_root(nonce);
    let id = &hc.id;
    let now = h.now_s();
    let retry = match std::mem::take(&mut hc.previous) {
        Previous::Empty => {
            writer.pred_absent(format_args!("sev/{id}/{root}/head"))?;
            Retry::None
        }
        Previous::Legacy(snapshot) => {
            writer.pred_absent(format_args!("sev/{id}/{root}/head"))?;
            let last = n.checked_sub(1).ok_or_else(Fail::unsupported)?;
            snapshot.with_bytes(nonce, true, |raw| {
                writer.pred_equals(format_args!("sev/{id}/{root}/{last:020}"), raw)
            })?;
            Retry::MissingLegacy(last)
        }
        Previous::Head(snapshot) => {
            snapshot.with_bytes(nonce, false, |raw| -> Result<(), Fail> {
                writer.pred_equals(format_args!("sev/{id}/{root}/head"), raw)?;
                if raw.len() > 8 {
                    let expiry =
                        u64::from_be_bytes(raw[..8].try_into().map_err(|_| Fail::unsupported())?);
                    let ttl = expiry.saturating_sub(now).min(held::REPLAY_TTL_S);
                    if ttl > 0 {
                        let previous = held::event_key(id, root, n - 1);
                        writer.put(format_args!("{previous}"), &raw[8..], ttl)?;
                    }
                }
                Ok(())
            })?;
            Retry::MissingHead
        }
    };
    let update = Update {
        uri,
        sequence: n,
        expires_at: now.saturating_add(held::REPLAY_TTL_S),
    };
    let record = update.encode(nonce)?;
    if n == u64::MAX || record.len() > 64 * 1024 {
        return Err(Fail::unsupported());
    }
    writer.put(
        format_args!("sev/{id}/{root}/head"),
        &record,
        held::REPLAY_TTL_S,
    )?;
    drop(record);
    if let Some(gone) = gone {
        writer.del(format_args!("{}", held::event_key(id, root, gone)))?;
    }
    writer.finish(out, APPEND_CHECK)?;
    hc.committing = Some((update, retry));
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
