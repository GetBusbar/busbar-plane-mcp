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

use std::collections::BTreeMap;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{self, tag, LookupHit};
use busbar_plugin_abi::records::{Out, Records};
use serde_json::Value;

use super::{wait, Call, Stage};
use crate::held::Held;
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
        }
    }
}

/// Take the grant answers and trust verdicts a piece carries.
pub(super) fn absorb(s: &mut Call, bytes: &[u8]) {
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            tag::ENTITLE_ANS => {
                if let Ok(ans) = rec.pod::<plane::EntitleAns>() {
                    if let Some(grant) = usize::try_from(ans.check)
                        .ok()
                        .and_then(|i| s.grants.get(i))
                    {
                        s.entitled.insert(grant.clone(), ans.granted == 1);
                    }
                }
            }
            tag::TRUST_ANS => {
                if let Ok(ans) = rec.pod::<plane::TrustAns>() {
                    if let Some(pair) = usize::try_from(ans.check)
                        .ok()
                        .and_then(|i| s.trusts.get(i))
                    {
                        s.trusted.insert(pair.clone(), u64::from(ans.verdict));
                    }
                }
            }
            _ => {}
        }
    }
}

impl Mcp {
    /// The uris `entitled` lets a caller read, each with the one server that publishes it (`None` = two
    /// servers publish it, so it is watched under neither).
    pub(crate) fn watchable(
        &self,
        entitled: &BTreeMap<String, bool>,
    ) -> BTreeMap<String, Option<String>> {
        let admit = |kind: &str, name: &str| {
            entitled
                .get(&format!("{kind}:{name}"))
                .copied()
                .unwrap_or(false)
        };
        let mut servers: BTreeMap<String, Option<String>> = BTreeMap::new();
        for entry in self.catalogue.resources_for(&admit) {
            servers
                .entry(entry.uri.clone())
                .and_modify(|server| *server = None)
                .or_insert_with(|| Some(entry.server.clone()));
        }
        servers
    }

    /// Begin a round: forget the last round's answers and ask core for the caller's grants again (the live
    /// resolution of its principal) and, with `trust`, the trust book's verdict on every tool.
    pub(crate) fn reask(&self, s: &mut Call, out: &mut Out<'_>, trust: bool) -> Result<(), Fail> {
        s.grants.clear();
        s.entitled.clear();
        s.trusts.clear();
        s.trusted.clear();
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
            s.trusts.push((entry.server.clone(), entry.tool.clone()));
            s.waiting |= wait::TRUST;
        }
        Ok(())
    }

    /// Remember which tools the trust book holds hidden, as a full listing last saw them: the line carriers'
    /// subscriptions, stepped by a tick that cannot ask core, hide these from their change detection.
    pub(crate) fn note_distrust(&self, s: &Call) {
        if s.trusts.is_empty() {
            return;
        }
        let hidden = s
            .trusted
            .iter()
            .filter(|(_, verdict)| crate::admin::hides(**verdict))
            .map(|(pair, _)| pair.clone())
            .collect();
        *self.distrusted.lock().unwrap_or_else(|e| e.into_inner()) = hidden;
    }

    /// The session's record was found and admitted on a `GET`: open its held stream, or refuse it past the
    /// owner's quota. The record's idle clock is renewed (a stream is the session being used).
    pub(super) fn stream_open(
        &self,
        h: &Host,
        s: &mut Call,
        id: String,
        rec: &SessionRec,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(slot) = self.streams.hold(&s.principal) else {
            let refusal = crate::stream_quota::refusal(None);
            return s.direct(out, refusal.status, &refusal.body());
        };
        wire::store_caller(
            out,
            &sessions::session_key(&id),
            &rec.encode(),
            sessions::SESSION_TTL_S,
        )?;
        wire::respond_stream(out)?;
        s.stage = Stage::Answered;
        s.responded = true;
        wire::detach(out, sessions::SESSION_TTL_S, &id)?;
        wire::wake_at(out, h.mono_ns().saturating_add(TICK_NS))?;
        s.hold = Some(HeldCall::new(
            Held::new(slot, h.mono_ns()),
            id,
            false,
            rec.subs.clone(),
        ));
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
        let id = s.hold.as_ref().map(|hc| hc.id.clone()).unwrap_or_default();
        if flags & plane::P_SIGNAL != 0 && flags & plane::P_TEXT != 0 {
            let uri = crate::codec::wire_json::parse(bytes).ok().and_then(|m| {
                m.pointer("/params/uri")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
            if let (Some(uri), Some(hc)) = (uri, s.hold.as_mut()) {
                hc.held.hear(&uri);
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
        let watchable = self.watchable(&s.entitled);
        let principal = s.principal.clone();
        let entitled = std::mem::take(&mut s.entitled);
        let Some(hc) = s.hold.as_mut() else {
            return Ok(());
        };
        let stepped = (hc.rounds > 0).then(|| {
            hc.held.note_grants(&entitled);
            let standing = hc.held.standing(&principal, &entitled);
            hc.held.step(now, &hc.subs, &watchable, &standing)
        });
        let id = hc.id.clone();
        hc.rounds = hc.rounds.saturating_add(1);
        if let Some(tick) = stepped {
            for key in &tick.register {
                wire::detach(out, sessions::SESSION_TTL_S, key)?;
            }
            for frame in &tick.frames {
                wire::body(out, &crate::listen_flow::sse(frame))?;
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

/// The stream is over: its response ends and its session with it.
fn end(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::END, &[])?;
    wire::finish(out)
}
