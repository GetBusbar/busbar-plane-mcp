// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream session ladder and `2024-11-05` legacy stream exchange orchestration (`UP_NEW`/`CHANNEL`).

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{self, tag, ChanRec, UpNew};
use busbar_plugin_sdk::records::{tag as generic, Out, Records, Reply, U32Rec, Writer};

use super::{read_head, Call, SendGate, ANSWER_MAX};
use crate::ladder::{self, Answer, Exchange, Ladder, Next, Rung};
use crate::link::{self, LinkStep};
use crate::Mcp;

const EVENT_STREAM: &[u8] = b"text/event-stream";

/// Distinct check ID for opportunistic kept-session cache commits.
pub(super) const KEPT_CHECK: u32 = 0x4000_0000;

impl Mcp {
    pub(super) fn answered(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        raw: Vec<u8>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let (status, sse) = (s.status, s.sse);
        if s.sse_ask_reply.is_some() {
            return self.settle(h, s, status, &raw, sse, out);
        }
        let kind = if Self::looking(s) || s.listing_member().is_some() {
            "list"
        } else {
            "call"
        };
        if exchange == 0 && s.ladder.as_ref().is_some_and(Ladder::resumed) {
            let Some(climb) = s.ladder.as_mut() else {
                return Ok(());
            };
            if status == 404 && s.apps.is_none() {
                let next_id = s.http_ids.next(kind, || h.random::<16>().ok())?;
                climb
                    .bind_member_id(&next_id)
                    .ok_or_else(Fail::unsupported)?;
            }
            let next = climb.called(Answer { status, raw, sse }, &s.texts);
            if climb.rung() == Rung::Initializing {
                if let Some(cache) = s.apps.as_mut().and_then(|job| job.cache.as_mut()) {
                    cache.update(&mut s.scratch, out, None)?;
                } else {
                    Self::update_kept(s, None, out)?;
                }
                s.kept = None;
            }
            return self.after(h, s, next, out);
        }
        if exchange == 0 && s.ladder.is_none() {
            let sent = s
                .apps
                .as_ref()
                .and_then(|job| job.sent.as_ref())
                .or(s.http_sent.as_ref())
                .ok_or_else(Fail::unsupported)?;
            if ladder::begins_on(status, &raw, sse, sent) {
                if let Some(mut template) = s.template.take() {
                    if s.apps.is_none() {
                        let next_id = s.http_ids.next(kind, || h.random::<16>().ok())?;
                        template
                            .bind_member_id(&next_id)
                            .ok_or_else(Fail::unsupported)?;
                    }
                    let first = Answer { status, raw, sse };
                    let asked = s
                        .admitted
                        .as_ref()
                        .and_then(|a| self.section.servers.get(&*a.entry.server))
                        .filter(|d| crate::tools_config::server_match_caller_session(d))
                        .and(s.revision)
                        .filter(|r| r.has_sessions())
                        .unwrap_or(crate::ladder::ASKED);
                    let (climb, initialize) = Ladder::start_with_asked(template, first, asked)
                        .map_err(super::unrepresentable)?;
                    let log_level = s.log_level();
                    let climb = climb.keeping().with_log_level(log_level);
                    s.ladder = Some(climb);
                    return self.send_rung(h, s, &initialize, out);
                }
            }
        }
        if exchange == ladder::exchange::CALL {
            if let Some(climb) = s.ladder.as_mut() {
                let next = climb.called(Answer { status, raw, sse }, &s.texts);
                return self.after(h, s, next, out);
            }
        }
        self.settle(h, s, status, &raw, sse, out)
    }

    pub(super) fn piece_from_rung(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if !s.ladder.as_ref().is_some_and(|climb| {
            matches!(
                (climb.rung(), exchange),
                (Rung::Initializing, ladder::exchange::INITIALIZE)
                    | (Rung::Initialized, ladder::exchange::INITIALIZED)
                    | (Rung::SettingLogLevel, ladder::exchange::LOG_LEVEL)
                    | (Rung::Closing, ladder::exchange::CLOSE)
            ) || (climb.rung() == Rung::Initializing && climb.zero_init() && exchange == 0)
                || (climb.rung() == Rung::SettingLogLevel && climb.resumed() && exchange == 0)
        }) {
            return Ok(());
        }
        let body_bytes = if flags & plane::P_HEAD != 0 {
            let (head_bytes, body_bytes) = crate::wire::split_head_body(flags, bytes)?;
            s.rung_status = 0;
            s.rung_session = None;
            s.rung_sse = false;
            s.raw.clear();
            let mut retry_after = 0;
            for rec in Records::new(head_bytes).flatten() {
                match rec.tag {
                    generic::H_STATUS => {
                        s.rung_status = rec.pod::<U32Rec>().map_or(0, |r| r.value);
                    }
                    generic::PAIR => {
                        if let Ok((name, value)) = rec.pair() {
                            let value = String::from_utf8_lossy(value);
                            if name.eq_ignore_ascii_case(crate::registry::H_SESSION_ID) {
                                s.rung_session = Some(s.texts.hold(&value));
                            } else if name.eq_ignore_ascii_case("retry-after") {
                                retry_after = super::retry_delay(value.trim(), s.wall_ns);
                            } else if name.eq_ignore_ascii_case("content-type") {
                                s.rung_sse = value
                                    .as_bytes()
                                    .get(..EVENT_STREAM.len())
                                    .is_some_and(|head| head.eq_ignore_ascii_case(EVENT_STREAM));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if exchange != ladder::exchange::CLOSE
                && matches!(s.rung_status, 401 | 403)
                && !s.operation_sent
                && !s.responded
            {
                let status = s.rung_status;
                s.failed = true;
                crate::wire::member_refusal(out, head_bytes)?;
                return crate::wire::attempt(
                    out,
                    plane::ATT_HARD,
                    plane::FC_AUTH,
                    retry_after,
                    &crate::cold::owned!("the member handshake answered {status}"),
                );
            }
            if exchange != ladder::exchange::CLOSE {
                s.rung_backoff =
                    matches!(s.rung_status, 429 | 503).then_some((s.rung_status, retry_after));
            }
            if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
                return Ok(());
            }
            body_bytes
        } else {
            bytes
        };
        if flags & plane::P_ERROR != 0 {
            return self.rung_failed(h, s, out);
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(body_bytes.len()) > ANSWER_MAX {
                return self.rung_failed(h, s, out);
            }
            s.raw.extend_from_slice(body_bytes);
        }
        if flags & plane::P_END != 0 {
            let answer = Answer {
                status: s.rung_status,
                raw: std::mem::take(&mut s.raw),
                sse: s.rung_sse,
            };
            let session = s.rung_session.take();
            let kind = if Self::looking(s) || s.listing_member().is_some() {
                "list"
            } else {
                "call"
            };
            let no_apps = s.apps.is_none();
            let mut reset_kept = false;
            let next = {
                let Some(climb) = s.ladder.as_mut() else {
                    return Ok(());
                };
                match climb.rung() {
                    Rung::Initializing => climb.initialized(&answer, session, &s.texts),
                    Rung::Initialized => match climb.notified(answer.status, &answer.raw, &s.texts)
                    {
                        Some(Ok(exchange)) => Next::Send(exchange),
                        Some(Err(error)) => climb.refused_operation(error, &s.texts),
                        None => climb.close(Answer::failure(answer.status), &s.texts),
                    },
                    Rung::SettingLogLevel => {
                        if exchange == 0 && climb.resumed() && answer.status == 404 && no_apps {
                            let next_id = s.http_ids.next(kind, || h.random::<16>().ok())?;
                            climb
                                .bind_member_id(&next_id)
                                .ok_or_else(Fail::unsupported)?;
                            let next = climb.called(answer, &s.texts);
                            reset_kept = climb.rung() == Rung::Initializing;
                            next
                        } else {
                            match climb.log_level_set(&s.texts) {
                                Some(Ok(exchange)) => Next::Send(exchange),
                                Some(Err(error)) => climb.refused_operation(error, &s.texts),
                                None => climb.close(Answer::failure(answer.status), &s.texts),
                            }
                        }
                    }
                    Rung::Closing => Next::Settle(climb.closed().unwrap_or_else(|| climb.first())),
                    Rung::Calling | Rung::Failed => return Ok(()),
                }
            };
            if reset_kept {
                Self::update_kept(s, None, out)?;
                s.kept = None;
            }
            return self.after(h, s, next, out);
        }
        Ok(())
    }

    fn rung_failed(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(climb) = s.ladder.as_mut() else {
            return Ok(());
        };
        // A body or carrier failure after an HTTP refusal retains the member's status.
        let status = if (300..600).contains(&s.rung_status) {
            s.rung_status
        } else {
            502
        };
        let next = match climb.rung() {
            Rung::Closing => Next::Settle(climb.closed().unwrap_or_else(|| climb.first())),
            Rung::Initialized => {
                climb.reject_notification();
                climb.close(Answer::failure(status), &s.texts)
            }
            Rung::SettingLogLevel => match climb.log_level_set(&s.texts) {
                Some(Ok(exchange)) => Next::Send(exchange),
                Some(Err(error)) => climb.refused_operation(error, &s.texts),
                None => climb.close(Answer::failure(status), &s.texts),
            },
            Rung::Failed => return Ok(()),
            Rung::Initializing => {
                let first = climb.first();
                climb.reject_notification();
                Next::Settle(if ladder::listed(first.status, &first.raw, first.sse) {
                    first
                } else {
                    Answer::failure(status)
                })
            }
            Rung::Calling => return Ok(()),
        };
        self.after(h, s, next, out)
    }

    pub(super) fn after(
        &self,
        h: &Host,
        s: &mut Call,
        next: Next,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match next {
            Next::Send(exchange) => self.send_rung(h, s, &exchange, out),
            // The native walk drains each response before it sends any queued exchange.
            // Opening the legacy GET here would leave its companion POST waiting on that GET.
            // The internal 503 becomes HTTP 200 / JSON-RPC -32030 on a negotiated downstream session.
            Next::Link(_) if s.apps.is_some() => Self::apps_error(
                s,
                out,
                503,
                crate::codec::CODE_UPSTREAM_UNAVAILABLE,
                "This UI resource requires an unavailable legacy upstream transport.",
            ),
            Next::Link(exchange) => {
                Self::open_legacy_link(s);
                self.hold_link(h, s, &exchange, out)
            }
            Next::Settle(answer) => {
                // Core's retry verdict restarts the whole member attempt. A handshake that verifies
                // the tool or opens the call's session precedes dispatch; a refused business request
                // already went out.
                if let Some((status, delay)) = s.rung_backoff.take().filter(|(status, _)| {
                    *status == answer.status
                        && !s.operation_sent
                        && !s.responded
                        && s.admitted.is_some()
                        && s.apps.is_none()
                }) {
                    s.failed = true;
                    if let Some(climb) = s.ladder.as_mut() {
                        climb.reject_notification();
                    }
                    let class = if status == 429 {
                        plane::FC_RATE_LIMIT
                    } else {
                        plane::FC_OVERLOADED
                    };
                    return crate::wire::attempt(
                        out,
                        plane::ATT_RETRY,
                        class,
                        delay,
                        &crate::cold::owned!("the member handshake answered {status}"),
                    );
                }
                let logging = s.ladder.as_ref().is_some_and(Ladder::upstream_logging);
                if let (Some(_), Some((revision, session))) = (
                    s.kept_cache.as_ref(),
                    s.ladder.as_ref().and_then(Ladder::kept),
                ) {
                    let value = ladder::kept_record(revision, s.texts.get(session), logging);
                    Self::update_kept(s, Some(value), out)?;
                }
                if Self::looking(s) {
                    s.kept = s.ladder.as_ref().and_then(Ladder::kept);
                    s.kept_logging = logging;
                }
                s.single_piece_body = false;
                s.status = answer.status;
                s.sse = answer.sse;
                self.settle(h, s, answer.status, &answer.raw, answer.sse, out)
            }
        }
    }

    pub(super) fn open_legacy_link(s: &mut Call) {
        let keep = Self::looking(s) || s.listing_member().is_some();
        s.link_fallback_id.clone_from(&s.http_sent);
        s.link = s.ladder.as_ref().map(Ladder::link).map(
            |link| {
                if keep {
                    link.keeping()
                } else {
                    link
                }
            },
        );
    }

    fn update_kept(s: &mut Call, next: Option<Vec<u8>>, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(cache) = &mut s.kept_cache else {
            return Ok(());
        };
        s.defer_close = true;
        crate::commit_writer::with_writer(&mut s.scratch, |w| {
            cache.change_scoped(w, s.kept_scope, next.as_deref())?;
            w.finish(out, KEPT_CHECK)
        })?;
        cache.previous = next;
        Ok(())
    }

    pub(super) fn send_rung(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: &Exchange,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let scope = match s.send_gate(h.mono_ns()) {
            SendGate::Stopped => return self.task_send_stopped(s, out),
            SendGate::Open(scope) => scope,
        };
        exchange_head(out, exchange)?;
        if let Some(scope) = scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        s.defer_close = true;
        for (name, value) in &exchange.call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        if exchange.exchange == ladder::exchange::CALL && s.apps.is_none() {
            s.http_sent = Some(super::emitted_id(&exchange.call.body)?);
            s.http_target = Some(s.texts.hold(&exchange.call.target));
            // The same rung carries a listing while the tool is verified or a member is listed.
            if !Self::looking(s) && s.listing_member().is_none() {
                s.operation_sent = true;
            }
        }
        out.put(tag::UP_BODY, &exchange.call.body)?;
        s.progress.sent_http(&exchange.call, s.revision);
        s.raw.clear();
        s.rung_status = 0;
        s.rung_sse = false;
        s.rung_session = None;
        if exchange.exchange != ladder::exchange::CLOSE {
            s.rung_backoff = None;
        }
        Ok(())
    }

    /// Answer the member's own requests among `notices` on the link that carried them. The replies
    /// leave the state of the call's own exchanges alone.
    fn answer_member(
        &self,
        h: &Host,
        s: &mut Call,
        notices: &link::Notices,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        for notice in notices.iter() {
            let Some(member) = s.link_member() else {
                return Ok(());
            };
            let def = self.section.servers.get(member);
            let Some(reply) = crate::child::link_reply(notice, member, def) else {
                continue;
            };
            let Some(exchange) = s.link.as_mut().and_then(|link| link.reply(reply)) else {
                return Ok(());
            };
            let SendGate::Open(scope) = s.send_gate(h.mono_ns()) else {
                return Ok(());
            };
            exchange_head(out, &exchange)?;
            if let Some(scope) = scope {
                out.put_text(tag::UP_SCOPE, scope)?;
            }
            for (name, value) in &exchange.call.fields {
                out.put_pair(generic::PAIR, name, value.as_bytes())?;
            }
            out.put(tag::UP_BODY, &exchange.call.body)?;
            s.defer_close = true;
        }
        Ok(())
    }
}

/// Open `exchange` on core: its number, method and path.
fn exchange_head(out: &mut Out<'_>, exchange: &Exchange) -> Result<(), Fail> {
    out.put_pod(
        tag::UP_NEW,
        &UpNew {
            exchange: exchange.exchange,
            carrier: plane::CARRIER_DEFAULT,
            outbound: plane::OUTBOUND_DEFAULT,
            _r: 0,
        },
    )?;
    out.put_text(generic::H_METHOD, exchange.call.verb)?;
    out.put_text(generic::H_PATH, &exchange.call.target)?;
    if exchange.origin {
        out.put(tag::UP_ORIGIN_PATH, &[])?;
    }
    Ok(())
}

impl Mcp {
    /// Core's held `CHANNEL` head carries no `UP_SCOPE`, so scoped calls refuse via
    /// [`Self::link_unscopable`] rather than issuing an unscoped GET.
    fn hold_link(
        &self,
        h: &Host,
        s: &mut Call,
        open: &Exchange,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match s.send_gate(h.mono_ns()) {
            SendGate::Stopped => return self.task_send_stopped(s, out),
            SendGate::Open(Some(_)) => return self.link_unscopable(s, out),
            SendGate::Open(None) => {}
        }
        let nonce = h.random::<16>().map_err(|_| Fail::unsupported())?;
        let mut tail = Reply::new();
        tail.put_text(
            generic::TEXT,
            link::channel_key_into(&mut s.scratch, &nonce),
        )?;
        tail.put_text(generic::H_METHOD, open.call.verb)?;
        tail.put_text(generic::H_PATH, &open.call.target)?;
        for (name, value) in &open.call.fields {
            tail.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put_pod_tail(
            tag::CHANNEL,
            &ChanRec {
                exchange: link::LINK,
                carrier: plane::CARRIER_DEFAULT,
                flags: 0,
                framing: plane::CH_FRAME_SSE,
            },
            tail.as_bytes(),
        )?;
        s.held_link = true;
        s.defer_close = true;
        Ok(())
    }

    /// Refuse a scoped legacy link without inspecting or logging the scope value.
    fn link_unscopable(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        s.link = None;
        s.failed = true;
        let looked = Self::looking(s);
        if !looked {
            if let Some(member) = s.listing_member() {
                crate::describe::count_legacy_unscopable(out, member)?;
                return self.listing_done(
                    s,
                    crate::trust::Sighting::Failed(crate::cold::text(
                        crate::call::LEGACY_TRANSPORT_UNSCOPABLE,
                    )),
                    out,
                );
            }
        }
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        crate::describe::count_legacy_unscopable(out, &admitted.entry.server)?;
        if looked {
            self.look_outcome(s);
            if let Some(look) = s.look.as_mut() {
                look.step = super::LookStep::Done;
            }
        }
        let (refusal, line) = crate::call::legacy_unscopable(&admitted, looked);
        self.refuse_before_dispatch(s, &refusal, line.as_ref(), out)
    }

    pub(super) fn link_from_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(link) = s.link.as_mut().filter(|link| !link.over()) else {
            return Ok(());
        };
        let step = if flags & plane::P_ERROR != 0 {
            link.broken()
        } else {
            LinkStep::Wait
        };
        self.link_step(h, s, step, out)
    }

    pub(super) fn piece_from_link(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(link) = s.link.as_mut().filter(|link| !link.over()) else {
            return Ok(());
        };
        let step = if exchange == link::LINK {
            if flags & plane::P_ERROR != 0 {
                link.broken()
            } else if flags & plane::P_TEXT != 0 {
                link.message(bytes)
            } else {
                LinkStep::Wait
            }
        } else {
            if flags & plane::P_HEAD != 0 {
                let (head_bytes, _) = crate::wire::split_head_body(flags, bytes)?;
                let (status, _, _) = read_head(head_bytes, s.wall_ns);
                link.post_head(exchange, status.unwrap_or(0));
            }
            if flags & plane::P_ERROR != 0 {
                link.posted(exchange, 502)
            } else if flags & plane::P_END != 0 {
                link.post_end(exchange)
            } else {
                LinkStep::Wait
            }
        };
        let notices = s
            .link
            .as_mut()
            .map(link::Link::take_notices)
            .unwrap_or_default();
        if !notices.is_empty() {
            self.answer_member(h, s, &notices, out)?;
        }
        let relayed = (!notices.is_empty() && !Self::looking(s)).then(|| {
            let answered = s.responded;
            notices
                .iter()
                .try_for_each(|notice| super::relay_message(s, notice, out))
                .map(|()| !answered && s.responded)
        });
        if let Some(link) = s.link.as_mut() {
            link.give_back(notices);
        }
        if relayed.transpose()? == Some(true) {
            // Output gate refused a relayed message; cut the link so no further events settle.
            if let Some(link) = s.link.as_mut() {
                let _abandoned = link.broken();
            }
            return Ok(());
        }
        self.link_step(h, s, step, out)
    }

    fn link_step(
        &self,
        h: &Host,
        s: &mut Call,
        step: LinkStep<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match step {
            LinkStep::Wait => Ok(()),
            LinkStep::Send(exchange) => self.send_rung(h, s, &exchange, out),
            LinkStep::Settle(answer) => {
                s.status = answer.status;
                s.sse = answer.sse;
                self.settle(h, s, answer.status, &answer.raw, answer.sse, out)
            }
            LinkStep::Answered(raw) => {
                s.status = 200;
                s.sse = false;
                self.settle(h, s, 200, raw, false, out)
            }
            LinkStep::Abandon => {
                // Partial listing must fail rather than fall back to an earlier stateless result.
                if s.pages.read() > 0 && (Self::looking(s) || s.listing_member().is_some()) {
                    return self.listing_done(
                        s,
                        crate::trust::Sighting::Failed(crate::cold::owned!(
                            "the member stream ended before the listing was complete"
                        )),
                        out,
                    );
                }
                // A call riding a verification stream has no stateless fallback of its own.
                if !Self::looking(s) && s.link.as_ref().is_some_and(link::Link::carried) {
                    return self.fail_streaming(
                        h,
                        s,
                        "the member's 2024-11-05 stream failed before it answered the call",
                        out,
                    );
                }
                let Some(first) = s.link.as_ref().map(link::Link::first) else {
                    return Ok(());
                };
                s.http_sent = s.link_fallback_id.take();
                s.status = first.status;
                s.sse = first.sse;
                self.settle_member(
                    h,
                    s,
                    crate::call::MemberReply {
                        revision: crate::revision::Revision::R2026_07_28,
                        status: first.status,
                        raw: &first.raw,
                        sse: first.sse,
                    },
                    out,
                )
            }
        }
    }
}

#[cfg(test)]
mod send_gate_tests {
    use super::super::{Call, SendGate};
    use crate::task_flow::TaskCall;
    use crate::tool_tasks::RUN_LEASE_MS;

    #[test]
    fn one_gate_stops_every_send_of_a_task_that_may_no_longer_send() {
        let mut call = Call::new(false, String::new());
        assert!(matches!(call.send_gate(1), SendGate::Open(None)));
        call.up_scope = Some(String::from("fs_read_file"));
        assert!(matches!(
            call.send_gate(1),
            SendGate::Open(Some("fs_read_file"))
        ));
        let sent = 900_000_000_000;
        call.task = Some(TaskCall::live_for_test(sent));
        assert!(matches!(
            call.send_gate(sent + 1),
            SendGate::Open(Some("fs_read_file"))
        ));
        assert!(
            matches!(
                call.send_gate(sent + RUN_LEASE_MS * 1_000_000),
                SendGate::Stopped
            ),
            "a task whose lease ran out sends nothing more, the held link included"
        );
        if let Some(task) = call.task.as_mut() {
            task.settling = true;
        }
        assert!(
            matches!(call.send_gate(sent + 1), SendGate::Stopped),
            "a settled task sends nothing more, the held link included"
        );
    }

    #[test]
    fn a_stopped_task_holds_no_stream_scoped_or_not() {
        let sent = 900_000_000_000;
        for scope in [None, Some(String::from("fs_read_file"))] {
            let mut call = Call::new(false, String::new());
            call.up_scope = scope.clone();
            call.task = Some(TaskCall::live_for_test(sent));
            assert!(
                matches!(
                    call.send_gate(sent + RUN_LEASE_MS * 1_000_000),
                    SendGate::Stopped
                ),
                "scope={scope:?}: a task whose lease ran out holds no stream"
            );
            if let Some(task) = call.task.as_mut() {
                task.settling = true;
            }
            assert!(
                matches!(call.send_gate(sent + 1), SendGate::Stopped),
                "scope={scope:?}: a settled task holds no stream"
            );
        }
    }
}
