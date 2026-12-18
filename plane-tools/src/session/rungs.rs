// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM SESSION LADDER's exchanges: what each answered, and the next one asked of core (`UP_NEW`).
//! The rules (which answer moves the ladder, what is sent on each rung) are `ladder`.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{self, tag, ChanRec, UpNew};
use busbar_plugin_sdk::records::{tag as generic, Out, Records, Reply, U32Rec, Writer};

use super::{read_head, Call, SendGate, ANSWER_MAX};
use crate::ladder::{self, Answer, Exchange, Ladder, Next, Rung};
use crate::link::{self, LinkStep};
use crate::Mcp;

/// A content type that starts an event stream, compared without regard to case.
const EVENT_STREAM: &[u8] = b"text/event-stream";

/// Optional cache maintenance has its own check, independent of calls and tasks.
pub(super) const KEPT_CHECK: u32 = 0x4000_0000;

impl Mcp {
    /// A whole answer on exchange `exchange` of the call's own conversation: the stateless attempt's, which
    /// may start the ladder, the lowered call's, which closes the session first, or any other, which settles.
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
        // The call went out in the session kept from the caller's last call: its answer, or (the member no
        // longer knows the session) a fresh climb, the stale record dropped.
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
                    let climb = climb
                        .keeping()
                        .with_log_level(crate::call::requested_log_level(s.params.as_ref()));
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

    /// Core's pieces on one of the ladder's own exchanges (`initialize`, the notification, the DELETE).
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
        if flags & plane::P_HEAD != 0 {
            s.rung_status = 0;
            s.rung_session = None;
            s.rung_sse = false;
            s.raw.clear();
            let mut retry_after = 0;
            for rec in Records::new(bytes).flatten() {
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
                crate::wire::member_refusal(out, bytes)?;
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
            return Ok(());
        }
        if flags & plane::P_ERROR != 0 {
            // The conversation broke: before the call went out the stateless answer stands, after it the
            // call's own answer does.
            return self.rung_failed(h, s, out);
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(bytes.len()) > ANSWER_MAX {
                return self.rung_failed(h, s, out);
            }
            s.raw.extend_from_slice(bytes);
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

    /// An exchange of the ladder failed: the answer it held back is the call's.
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

    /// What the ladder came to: the next exchange to carry, or the answer that is the call's.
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
                // Core's retry verdict restarts the whole member attempt. A verification
                // handshake precedes dispatch; a refused business request already went out.
                if let Some((status, delay)) = s.rung_backoff.take().filter(|(status, _)| {
                    *status == answer.status
                        && !s.operation_sent
                        && !s.responded
                        && Self::looking(s)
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
                if let (Some(_), Some((revision, session))) = (
                    s.kept_cache.as_ref(),
                    s.ladder.as_ref().and_then(Ladder::kept),
                ) {
                    let value = ladder::kept_value(revision, s.texts.get(session));
                    Self::update_kept(s, Some(value), out)?;
                }
                if Self::looking(s) {
                    // The look opened (or rode) the member's session: its further pages and the call go in it.
                    // The call keeps the climb's own held id: the same text, never a second copy.
                    s.kept = s.ladder.as_ref().and_then(Ladder::kept);
                }
                s.status = answer.status;
                s.sse = answer.sse;
                self.settle(h, s, answer.status, &answer.raw, answer.sse, out)
            }
        }
    }

    /// A listing keeps the old transport through its final page. A verification also carries the call.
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

    /// The call rode a session the ladder keeps: its record (in the caller's scope) is written, or its idle
    /// clock renewed, for the caller's next call to the member.
    fn update_kept(s: &mut Call, next: Option<Vec<u8>>, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(cache) = &mut s.kept_cache else {
            return Ok(());
        };
        crate::commit_writer::with_writer(&mut s.scratch, |w| {
            cache.change_scoped(w, s.kept_scope, next.as_deref())?;
            w.finish(out, KEPT_CHECK)
        })?;
        cache.previous = next;
        Ok(())
    }

    /// Ask core to carry one exchange on the call's member: its head, the scope its token is asked for
    /// and its body. The credential, the pin and the dial are core's on every exchange.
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
        // A `2024-11-05` link's message goes to a path on the member's origin (plane revision 2).
        if exchange.origin {
            out.put(tag::UP_ORIGIN_PATH, &[])?;
        }
        if let Some(scope) = scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        for (name, value) in &exchange.call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        if exchange.exchange == ladder::exchange::CALL && s.apps.is_none() {
            s.http_sent = Some(super::emitted_id(&exchange.call.body)?);
            s.http_target = Some(s.texts.hold(&exchange.call.target));
        }
        out.put(tag::UP_BODY, &exchange.call.body)?;
        s.progress.sent_http(&exchange.call, s.revision);
        s.sent_bytes = s.sent_bytes.saturating_add(exchange.call.body.len() as u64);
        s.raw.clear();
        s.rung_status = 0;
        s.rung_sse = false;
        s.rung_session = None;
        if exchange.exchange != ladder::exchange::CLOSE {
            s.rung_backoff = None;
        }
        Ok(())
    }
}

impl Mcp {
    /// The link's GET (`open`, as [`link::open_request`] builds it), held as the session's channel on
    /// [`link::LINK`]: core sends it to the member the walk chose (its credential and pin are core's), keeps it open
    /// and delivers each event as `piece(FROM_UPSTREAM, LINK, P_TEXT | P_FIN)` while the POSTs go out as ordinary
    /// exchanges, one at a time. The key is minted for this call, so the channel is this session's alone, and is
    /// let go when the session ends.
    ///
    /// The GET is a send like any other: it passes the call's one send gate ([`Call::send_gate`]) first. Core's
    /// held CHANNEL head carries no `UP_SCOPE` (method, path and pairs only), so a call whose credential is asked
    /// for a per-caller scope never holds the stream: the GET would reach the member under a credential the call
    /// was not asked under ([`Self::link_unscopable`]). Unscoped, the GET and the POSTs ride the one shared
    /// credential, so the GET reaches nothing the POSTs do not.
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
        Ok(())
    }

    /// A link the call's scope cannot ride ([`Self::hold_link`]): nothing is held and nothing more is sent, and the
    /// refusal is counted (`mcp_legacy_transport_unscopable_total{server}`). A listing (connect, probe) fails its
    /// sighting with the stated reason; a look fails its sighting so and refuses the call unsent; a call is refused
    /// before dispatch. Both refusals carry the published reason word
    /// ([`crate::call::REASON_LEGACY_TRANSPORT_UNSCOPABLE`]) and name the operator's server name only: the scope the
    /// gate stated is matched, never read, so nothing of it (or of the caller's credential) reaches the text, the
    /// counter's label or the audit row (the refused call's own: its tool, rejected).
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

    /// Core's word on the link's channel (`piece(FROM_CORE, LINK)`): attached (`P_CHANNEL`), the stream is open and
    /// its first event is awaited; failed or ended (`P_ERROR`), the link is broken.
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

    /// Core's pieces on the `2024-11-05` link: the stream's head and events (the address, then each answer),
    /// and the POSTs' own endings, whose answers say nothing but whether they were taken.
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
        // The held stream's events arrive on [`link::LINK`] as channel messages; the POSTs' replies on their own
        // exchanges, whose answers say nothing but whether they were taken.
        let step = if exchange == link::LINK {
            if flags & plane::P_ERROR != 0 {
                link.broken()
            } else if flags & plane::P_TEXT != 0 {
                link.message(bytes)
            } else {
                LinkStep::Wait
            }
        } else if flags & plane::P_HEAD != 0 {
            let (status, _, _) = read_head(bytes, s.wall_ns);
            link.post_head(exchange, status.unwrap_or(0));
            LinkStep::Wait
        } else if flags & plane::P_ERROR != 0 {
            link.posted(exchange, 502)
        } else if flags & plane::P_END != 0 {
            link.post_end(exchange)
        } else {
            LinkStep::Wait
        };
        // The member's own messages ahead of the call's answer (its progress): relayed to the caller as a
        // stdio member's are. A look's listing carries no token of the caller's, so nothing of it is.
        let notices = s
            .link
            .as_mut()
            .map(link::Link::take_notices)
            .unwrap_or_default();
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
            // The output gate refused a relayed message: that refusal is the call's answer, and nothing
            // more the link reads is (its stream was cut with the refusal).
            if let Some(link) = s.link.as_mut() {
                let _abandoned = link.broken();
            }
            return Ok(());
        }
        self.link_step(h, s, step, out)
    }

    /// What a piece of the link came to: the next POST, the call's answer, or the stateless answer that stands.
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
                // The channel is let go when the session ends, which the call's answer ends.
                // A partial listing cannot be replaced with the first page or the previous stateless result.
                if s.pages.read() > 0 && (Self::looking(s) || s.listing_member().is_some()) {
                    return self.listing_done(
                        s,
                        crate::trust::Sighting::Failed(crate::cold::owned!(
                            "the member stream ended before the listing was complete"
                        )),
                        out,
                    );
                }
                // A call carried on the stream a look held has no stateless answer of its own: its failure is
                // the call's answer. (A look's page that fails falls back to the look's own first answer.)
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

    /// Every upstream send of a call passes the one gate, `Call::send_gate`: an exchange (`Mcp::send_rung`)
    /// and the held `2024-11-05` link (`Mcp::hold_link`) alike, with no second check beside it. A task that may
    /// no longer send (its lease run out, or settled) stops every send; otherwise the send carries the scope the
    /// call's credential is asked for, the same one for an exchange and for the link.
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

    /// A stopped task holds nothing: with no scope the gate would let `hold_link` hold the stream
    /// (`Open(None)`), but a task whose lease ran out, or that settled, is `Stopped` first, scoped or not, so no
    /// CHANNEL is asked for and no GET goes out (`hold_link` answers `task_send_stopped`, which sends nothing).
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
