// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Session GET streams renew their authorization before delivering retained or live resource events.
//! A modern GET reads what upstreams announced ([`crate::held::Announced`]) against its session's
//! current subscriptions at each refresh; the 2024 stream uses its registration for its RPC mailbox.
//! Live updates carry an ID only after the store confirms their append and prune and the session
//! still authorizes delivery. An unavailable store leaves subsequent updates on this GET id-less.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{self, tag, LookupHit};
use busbar_plugin_sdk::records::{commit, Out, Records, Writer};

use super::{wait, Call, Stage};
use crate::held::{self, Held};
use crate::revision::Revision;
use crate::sessions::{self, SessionRec};
use crate::tool_tasks::Ops as _;
use crate::wire;
use crate::Mcp;

const TICK_NS: u64 = 1_000_000_000;
/// Retention checks start above ordinary commits, idle renewals, heartbeats, and Apps cache maintenance.
const RESERVED_CHECKS: u32 = super::APPS_CACHE_CHECK;
/// The highest event number a caller may resume from. Its stream numbers on from there, and each
/// number is also a commit's 32-bit check; a cursor past it gets a stream of its own.
const RESUME_MAX: u64 = 1 << 31;

#[derive(Debug)]
enum Retention {
    Ready,
    Awaiting {
        resources: Vec<held::Resource>,
        stamp: Stamp,
        check: u32,
    },
    Unavailable,
}

#[derive(Debug)]
struct Stamp {
    /// The first resource's number; the rest follow in order.
    number: u64,
    /// Stop waiting after one keepalive interval, well inside the record's five-minute TTL.
    deadline_ns: u64,
}

/// Updates retained by one transaction and delivered together.
#[derive(Debug)]
struct Update {
    resources: Vec<held::Resource>,
    /// Present only after the host applied the corresponding retention transaction.
    saved: Option<Stamp>,
}

#[derive(Debug)]
pub(super) struct HeldCall {
    held: Held,
    id: String,
    closed: bool,
    /// Admitted modern session revision; `None` for the legacy 2024 mailbox stream.
    revision: Option<Revision>,
    /// Prefix lookup runs alone before the opening session and grant refresh.
    replay_from: Option<(String, u64)>,
    replay: Option<(String, BTreeMap<u64, held::Resource>)>,
    round: Option<Round>,
    retention: Retention,
}

impl HeldCall {
    fn retain(
        &self,
        scratch: &mut Vec<u8>,
        out: &mut Out<'_>,
        resources: &[held::Resource],
        first: u64,
        check: u32,
    ) -> Result<(), Fail> {
        let nonce = &self.held.nonce;
        crate::commit_writer::with_writer(scratch, |writer| {
            // A resumed stream continues its nonce, so the stream it replaces must not write over it.
            for (n, _) in (first..).zip(resources) {
                let key = held::event_key(&self.id, nonce, n);
                writer.pred_absent(format_args!("{key}"))?;
            }
            for (n, resource) in (first..).zip(resources) {
                let key = held::event_key(&self.id, nonce, n);
                writer.put(
                    format_args!("{key}"),
                    &resource.encode(),
                    held::REPLAY_TTL_S,
                )?;
                if let Some(old) = held::outlived(n) {
                    let key = held::event_key(&self.id, nonce, old);
                    writer.del(format_args!("{key}"))?;
                }
            }
            writer.finish(out, check)
        })
    }

    fn live(
        &mut self,
        now: u64,
        scratch: &mut Vec<u8>,
        out: &mut Out<'_>,
        update: Update,
        allowed: impl Fn(&held::Resource) -> bool,
    ) -> Result<(), Fail> {
        let first = if let Some(stamp) = update.saved {
            if now < stamp.deadline_ns {
                Some(stamp.number)
            } else {
                self.retention = Retention::Unavailable;
                None
            }
        } else {
            if matches!(self.retention, Retention::Ready) {
                let number = self.held.stamp(update.resources.len());
                let Some((number, check)) = number.and_then(|number| {
                    let check = u32::try_from(number).ok()?;
                    Some((number, check.checked_add(RESERVED_CHECKS)?))
                }) else {
                    self.closed = true;
                    return end(out);
                };
                if self
                    .retain(scratch, out, &update.resources, number, check)
                    .is_ok()
                {
                    self.retention = Retention::Awaiting {
                        resources: update.resources,
                        stamp: Stamp {
                            number,
                            deadline_ns: now.saturating_add(crate::subscribe::KEEPALIVE_NS),
                        },
                        check,
                    };
                    return Ok(());
                }
                self.retention = Retention::Unavailable;
            }
            None
        };
        for (offset, resource) in (0u64..).zip(&update.resources) {
            if allowed(resource) {
                let id = first.map(|n| (self.held.nonce.as_str(), n.saturating_add(offset)));
                wire::body(out, &resource.event_bytes(id))?;
            }
        }
        self.held.wrote(now);
        Ok(())
    }
}

impl Retention {
    /// Reauthorize the saved resources before releasing them. An uncertain write disables IDs for this GET.
    fn completed(&mut self, now: u64, flags: u32, bytes: &[u8]) -> Option<Update> {
        let Retention::Awaiting { stamp, check, .. } = &*self else {
            return None;
        };
        let timely = now < stamp.deadline_ns;
        if timely && flags & plane::P_COMMITTED == 0 {
            return None;
        }
        let applied = timely && flags & plane::P_COMMITTED != 0 && retention_applied(bytes, *check);
        let next = if applied {
            Retention::Ready
        } else {
            Retention::Unavailable
        };
        let Retention::Awaiting {
            resources, stamp, ..
        } = std::mem::replace(self, next)
        else {
            return None;
        };
        Some(Update {
            resources,
            saved: applied.then_some(stamp),
        })
    }
}

/// The pending write has exactly one well-formed, successful acknowledgement for its unique check.
fn retention_applied(bytes: &[u8], check: u32) -> bool {
    let mut found = false;
    for rec in Records::new(bytes) {
        let Ok(rec) = rec else { return false };
        if rec.tag != tag::COMMITTED {
            continue;
        }
        let Ok(done) = rec.pod::<plane::CommittedRec>() else {
            return false;
        };
        if done.check == check {
            if found || done.status != 0 || done.outcome != commit::APPLIED {
                return false;
            }
            found = true;
        }
    }
    found
}

#[derive(Debug)]
struct Round {
    /// Exact bytes of the second lookup, for the opening response's conditional idle renewal.
    renewal: Option<Vec<u8>>,
    subs: Option<sessions::Subs>,
    update: Option<Update>,
    /// The latest announcement when this round's permission was asked for.
    upto: u64,
}

pub(super) fn lookup_rows(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    Records::new(bytes).flatten().filter_map(|hit| {
        if hit.tag != tag::LOOKUP_HIT {
            return None;
        }
        let (head, tail) = hit.pod_tail::<LookupHit>().ok()?;
        tail.split_at_checked(usize::try_from(head.key_len).ok()?)
    })
}

pub(super) fn absorb(s: &mut Call, bytes: &[u8]) {
    absorb_access(s, bytes, 0, wait::ENTITLE | wait::TRUST);
}

pub(super) fn absorb_access(s: &mut Call, bytes: &[u8], start: u32, classes: u8) {
    let index = |check: u32| usize::try_from(check.checked_sub(start)?).ok();
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            tag::ENTITLE_ANS if classes & wait::ENTITLE != 0 => {
                if let Ok(ans) = rec.pod::<plane::EntitleAns>() {
                    let Some(grant) = index(ans.check).and_then(|i| s.grants.get_mut(i)) else {
                        continue;
                    };
                    let Some((kind, name)) = grant.split_once(':') else {
                        continue;
                    };
                    if let Some(value) = std::sync::Arc::make_mut(&mut s.entitled)
                        .get_mut(kind)
                        .and_then(|names| names.get_mut(name))
                    {
                        *value = ans.granted == 1;
                        // Keep its check position while releasing the completed wire key.
                        *grant = String::new();
                    }
                }
            }
            tag::TRUST_ANS if classes & wait::TRUST != 0 => {
                if let Ok(ans) = rec.pod::<plane::TrustAns>() {
                    if let Some(pair) = index(ans.check).and_then(|i| s.trusts.get(i)) {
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
    /// Watchable URIs for `entitled`; `None` marks URIs published by multiple servers (ambiguous, not watched).
    pub(crate) fn watchable(&self, entitled: &super::Grants) -> BTreeMap<String, Option<String>> {
        let admit = |kind: &str, name: &str| super::granted(entitled, kind, name);
        let mut servers: BTreeMap<String, Option<String>> = BTreeMap::new();
        for entry in self.catalogue.resources_for(&admit) {
            servers
                .entry(entry.uri.clone())
                .and_modify(|server| *server = None)
                .or_insert_with(|| Some(entry.server.clone()));
        }
        servers
    }

    pub(crate) fn reask(&self, s: &mut Call, out: &mut Out<'_>, trust: bool) -> Result<(), Fail> {
        s.clear_access_checks();
        for (kind, name) in self.catalogue.grant_names() {
            s.ask_grant(out, kind, name)?;
        }
        if trust {
            self.ask_all_trust(s, out)?;
        }
        Ok(())
    }

    pub(crate) fn ask_all_trust(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for entry in self.catalogue.all_tools() {
            let check = u32::try_from(s.trusts.len()).map_err(|_| Fail::unsupported())?;
            wire::trust_serves(out, check, &entry.server, &entry.tool, None)?;
            s.trusts.push(crate::catalogue::TrustKey::of(entry));
            s.waiting |= wait::TRUST;
        }
        Ok(())
    }

    pub(super) fn stream_open(
        &self,
        h: &Host,
        s: &mut Call,
        id: &str,
        revision: Revision,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.output {
            return super::refuse_unscreened(s, out);
        }
        let Some(slot) = self.streams.hold(&s.principal) else {
            let refusal = self.streams.refusal_for(&s.principal, None);
            return s.direct(out, refusal.status, &refusal.body());
        };
        let replay_from = s
            .field("last-event-id")
            .and_then(held::parse_event_id)
            .filter(|(_, last)| *last < RESUME_MAX);
        // A resumed stream is the one its cursor names, so that cursor outlives another disconnection.
        let nonce = if let Some((nonce, _)) = &replay_from {
            wire::lookup_prefix_caller(
                out,
                &held::replay_prefix(id, nonce),
                held::REPLAY_MAX as u32,
            )?;
            crate::cold::owned!("{nonce}")
        } else {
            sessions::hex(&h.random::<16>().map_err(|_| Fail::unsupported())?)
        };
        let reading_replay = replay_from.is_some();
        s.hold = Some(HeldCall {
            held: Held::new(slot, h.mono_ns(), nonce, self.announced.last()),
            id: crate::cold::text(id),
            closed: false,
            revision: Some(revision),
            replay_from,
            replay: None,
            round: None,
            retention: Retention::Ready,
        });
        if reading_replay {
            Ok(())
        } else {
            self.stream_refresh(s, out, None)
        }
    }

    pub(super) fn stream_adopt(
        &self,
        s: &mut Call,
        slot: crate::stream_quota::Slot,
        id: String,
        now_ns: u64,
    ) {
        s.hold = Some(HeldCall {
            held: Held::new(slot, now_ns, String::new(), 0),
            id,
            closed: false,
            revision: None,
            replay_from: None,
            replay: None,
            round: None,
            retention: Retention::Ready,
        });
    }

    /// Ask again for the session and its grants. What is announced meanwhile is heard again by the
    /// next refresh.
    fn stream_refresh(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        completed: Option<Update>,
    ) -> Result<(), Fail> {
        let Some(hc) = s.hold.as_mut() else {
            return Ok(());
        };
        let subs = if hc.revision.is_none() {
            // This revision's sessions subscribe to nothing: the stream carries its mailbox alone.
            Some(sessions::Subs::default())
        } else {
            wire::lookup_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", sessions::SessionKey(&hc.id)),
            )?;
            None
        };
        hc.round = Some(Round {
            renewal: None,
            subs,
            update: completed,
            upto: self.announced.last(),
        });
        self.reask(s, out, false)
    }

    pub(super) fn stream_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(legacy) = s
            .hold
            .as_ref()
            .filter(|hc| !hc.closed)
            .map(|hc| hc.revision.is_none())
        else {
            return Ok(());
        };
        if legacy {
            self.stream_core(h, s, flags, bytes, out)?;
        }
        if flags & plane::P_CLIENT_GONE != 0 {
            if let Some(hc) = s.hold.as_mut() {
                hc.closed = true;
            }
            return if legacy { Ok(()) } else { wire::finish(out) };
        }
        if flags & plane::P_ENTITLE != 0 && s.waiting & wait::ENTITLE != 0 {
            absorb_access(s, bytes, 0, wait::ENTITLE);
            // An omitted decision can hide a second publisher. The host returns this round in one piece.
            if s.grants.iter().any(|grant| !grant.is_empty()) {
                super::cleared(&mut s.entitled);
            }
            s.waiting &= !wait::ENTITLE;
        }
        let Some(hc) = s.hold.as_mut() else {
            return Ok(());
        };
        let now = h.mono_ns();
        if !legacy && flags & plane::P_TIMER != 0 {
            wire::wake_at(out, now.saturating_add(TICK_NS))?;
        }
        if matches!(hc.retention, Retention::Awaiting { .. }) {
            if let Some(update) = hc.retention.completed(now, flags, bytes) {
                return self.stream_refresh(s, out, Some(update));
            }
            if flags & plane::P_TIMER != 0 && hc.held.keepalive_due(now) {
                wire::body(out, b": keepalive\n\n")?;
                hc.held.wrote(now);
            }
            return Ok(());
        }
        if !legacy && flags & plane::P_LOOKUP != 0 {
            if let Some((nonce, after)) = hc.replay_from.take() {
                let prefix = held::replay_prefix(&hc.id, &nonce);
                let replay = held::replayed(lookup_rows(bytes), &prefix, after);
                hc.held
                    .resume(replay.last_key_value().map_or(after, |(last, _)| *last));
                hc.replay = Some((nonce, replay));
                return self.stream_refresh(s, out, None);
            }
            if let Some(round) = hc.round.as_mut().filter(|r| r.subs.is_none()) {
                let key = sessions::SessionKey(&hc.id);
                let Some((rec, value)) = lookup_rows(bytes)
                    .find(|(name, _)| key.names(name))
                    .and_then(|(_, value)| SessionRec::decode(value).map(|rec| (rec, value)))
                    .filter(|(rec, _)| !rec.legacy && rec.revision() == hc.revision)
                else {
                    hc.closed = true;
                    return if s.responded {
                        end(out)
                    } else {
                        self.session_refused(s, sessions::STATUS_NOT_FOUND, out)
                    };
                };
                if !s.responded {
                    round.renewal = Some(Vec::from(value));
                }
                round.subs = Some(rec.subs);
            }
        }
        if flags & plane::P_TIMER != 0 && hc.round.is_none() && hc.replay_from.is_none() {
            self.stream_refresh(s, out, None)?;
        }
        self.stream_deliver(now, s, out)
    }

    /// Deliver only after the session and grant answers have both arrived, including a round with zero grants.
    fn stream_deliver(&self, now: u64, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(hc) = s.hold.as_mut() else {
            return Ok(());
        };
        if s.waiting & wait::ENTITLE != 0 {
            return Ok(());
        }
        let Some(Round {
            renewal,
            subs: Some(subs),
            update,
            upto,
        }) = hc.round.take_if(|r| r.subs.is_some())
        else {
            return Ok(());
        };
        if hc.held.standing(&s.principal, &s.entitled) != crate::subscribe::Standing::Live {
            hc.closed = true;
            if hc.revision.is_none() {
                wire::delete_caller_at(
                    out,
                    &mut s.scratch,
                    format_args!("{}", sessions::SessionKey(&hc.id)),
                )?;
            }
            return end(out);
        }
        if hc.revision.is_some() {
            let watchable = self.watchable(&s.entitled);
            if !s.responded {
                wire::respond_stream(out)?;
                wire::detach(out, sessions::SESSION_TTL_S, &hc.id)?;
                wire::wake_at(out, now.saturating_add(TICK_NS))?;
                s.stage = Stage::Answered;
                s.responded = true;
            }
            if let Some((nonce, replay)) = hc.replay.take() {
                for (n, resource) in replay {
                    if resource.allowed(&subs, &watchable) {
                        wire::body(out, &resource.event_bytes(Some((&nonce, n))))?;
                        hc.held.wrote(now);
                    }
                }
            }
            let allowed = |resource: &held::Resource| resource.allowed(&subs, &watchable);
            hc.held.gather(&self.announced, &subs, &watchable, upto);
            if let Some(update) = update {
                hc.live(now, &mut s.scratch, out, update, allowed)?;
            }
            // One retention at a time: the rest waits for its receipt.
            while !hc.closed && !matches!(hc.retention, Retention::Awaiting { .. }) {
                let resources = hc.held.batch();
                if resources.is_empty() {
                    break;
                }
                let update = Update {
                    resources,
                    saved: None,
                };
                hc.live(now, &mut s.scratch, out, update, allowed)?;
            }
            if hc.closed {
                return Ok(());
            }
        }
        if hc.held.keepalive_due(now) {
            wire::body(out, b": keepalive\n\n")?;
            hc.held.wrote(now);
        }
        // The paid-route admission screen must see only reads until the response is ready.
        if let Some(row) = renewal {
            super::flows::renew_session(&mut s.scratch, out, &hc.id, &row);
        }
        Ok(())
    }
}

fn end(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(tag::END, &[])?;
    wire::finish(out)
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    #[test]
    fn a_grant_reply_changes_only_its_pending_check() {
        use busbar_plugin_sdk::records::Reply;
        let mut call = Call::new(false, String::new());
        let scope = crate::statement::SCOPE_TOOL;
        let mut pending = Reply::new();
        for name in ["one", "two:sub", "one", "two:sub"] {
            call.ask_grant_at(&mut pending, scope, name, 20).unwrap();
        }
        assert_eq!(Records::new(pending.as_bytes()).count(), 2);
        let mut answers = Reply::new();
        for (check, granted) in [(21, 1), (21, 0), (22, 1)] {
            answers
                .put_pod(tag::ENTITLE_ANS, &plane::EntitleAns { check, granted })
                .unwrap();
        }
        absorb_access(&mut call, answers.as_bytes(), 20, wait::ENTITLE);
        assert!(!super::super::granted(&call.entitled, scope, "one"));
        assert!(super::super::granted(&call.entitled, scope, "two:sub"));
        assert!(!call.grants[0].is_empty());
        assert!(call.grants[1].is_empty());
    }

    fn awaiting() -> Retention {
        let subs = sessions::Subs::of(&["file:///a"]);
        let grants = BTreeMap::from([("file:///a".to_owned(), Some("fs".to_owned()))]);
        Retention::Awaiting {
            resource: held::Resource::first(&subs, &grants).unwrap(),
            stamp: Stamp {
                number: 1,
                deadline_ns: 100,
            },
            check: RESERVED_CHECKS + 1,
        }
    }

    #[test]
    fn a_timeout_ambiguous_ack_or_stale_check_cannot_publish_an_id() {
        let mut ack = busbar_plugin_sdk::records::Reply::new();
        let applied = plane::CommittedRec {
            check: RESERVED_CHECKS + 1,
            outcome: commit::APPLIED,
            failed: 0,
            status: 0,
        };
        ack.put_pod(tag::COMMITTED, &applied).unwrap();
        let mut pending = awaiting();
        assert!(pending.completed(99, plane::P_TIMER, &[]).is_none());
        let expired = pending.completed(100, plane::P_TIMER, &[]).unwrap();
        assert!(expired.saved.is_none() && matches!(pending, Retention::Unavailable));
        assert!(pending
            .completed(101, plane::P_COMMITTED, ack.as_bytes())
            .is_none());
        assert!(!retention_applied(ack.as_bytes(), RESERVED_CHECKS + 2));
        ack.put_pod(tag::COMMITTED, &applied).unwrap();
        let uncertain = awaiting()
            .completed(99, plane::P_COMMITTED, ack.as_bytes())
            .unwrap();
        assert!(uncertain.saved.is_none());
    }
}

#[cfg(test)]
#[path = "../tests/heard_uri_tests.rs"]
mod heard_uri_tests;
