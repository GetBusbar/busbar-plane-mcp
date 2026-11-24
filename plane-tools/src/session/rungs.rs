// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM SESSION LADDER's exchanges: what each answered, and the next one asked of core (`UP_NEW`).
//! The rules (which answer moves the ladder, what is sent on each rung) are `ladder`.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::plane::{self, tag, UpNew};
use busbar_plugin_abi::records::{tag as generic, Out, Records, U32Rec, Writer};

use super::{read_head, Call, ANSWER_MAX};
use crate::ladder::{self, Answer, Exchange, Ladder, Next, Rung};
use crate::link::{self, LinkStep};
use crate::Mcp;

/// A content type that starts an event stream, compared without regard to case.
const EVENT_STREAM: &[u8] = b"text/event-stream";

/// A rejected or lost notification cannot turn an earlier page into a completed sighting.
fn refused_notification(status: u32) -> Answer {
    Answer {
        status: if (400..600).contains(&status) {
            status
        } else {
            502
        },
        raw: Vec::new(),
        sse: false,
    }
}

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
        // The call went out in the session kept from the caller's last call: its answer, or (the member no
        // longer knows the session) a fresh climb, the stale record dropped.
        if exchange == 0 && s.ladder.as_ref().is_some_and(Ladder::resumed) {
            let Some(climb) = s.ladder.as_mut() else {
                return Ok(());
            };
            let next = climb.called(Answer { status, raw, sse });
            if climb.rung() == Rung::Initializing {
                if let Some(cache) = s.apps.as_mut().and_then(|job| job.cache.as_mut()) {
                    cache.update(&mut s.scratch, out, None)?;
                } else if let Some(admitted) = s.admitted.as_ref() {
                    crate::wire::delete_caller(out, &ladder::kept_key(&admitted.entry.server))?;
                }
            }
            return self.after(h, s, next, out);
        }
        let needs_session = || match s.apps.as_ref().and_then(|job| job.sent.as_ref()) {
            Some(id) => ladder::begins(status, &crate::call::answer_body(&raw, sse, id)),
            None => ladder::begins(status, &raw),
        };
        if exchange == 0 && s.ladder.is_none() && needs_session() {
            if let Some(template) = s.template.clone() {
                let first = Answer { status, raw, sse };
                let (climb, initialize) = Ladder::start(template, first);
                // The session it opens is kept for the caller's next call to this member.
                s.ladder = Some(climb.keeping());
                return self.send_rung(h, s, &initialize, out);
            }
        }
        if exchange == ladder::exchange::CALL {
            if let Some(climb) = s.ladder.as_mut() {
                let next = climb.called(Answer { status, raw, sse });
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
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.ladder
            .as_ref()
            .is_some_and(|climb| climb.rung() == Rung::Failed)
        {
            return Ok(());
        }
        if flags & plane::P_HEAD != 0 {
            s.rung_status = 0;
            s.rung_session = None;
            s.rung_sse = false;
            s.raw.clear();
            for rec in Records::new(bytes).flatten() {
                match rec.tag {
                    generic::H_STATUS => {
                        s.rung_status = rec.pod::<U32Rec>().map_or(0, |r| r.value);
                    }
                    generic::PAIR => {
                        if let Ok((name, value)) = rec.pair() {
                            let value = String::from_utf8_lossy(value);
                            if name.eq_ignore_ascii_case(crate::adapt::H_SESSION_ID) {
                                s.rung_session = Some(crate::cold::text(&value));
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
            let Some(climb) = s.ladder.as_mut() else {
                return Ok(());
            };
            let next = match climb.rung() {
                Rung::Initializing => climb.initialized(&answer, session.as_deref()),
                Rung::Initialized => match climb.notified(answer.status, &answer.raw) {
                    Some(call) => Next::Send(call),
                    None => Next::Settle(refused_notification(answer.status)),
                },
                Rung::Closing => Next::Settle(climb.closed().unwrap_or_else(|| climb.first())),
                Rung::Calling | Rung::Failed => return Ok(()),
            };
            return self.after(h, s, next, out);
        }
        Ok(())
    }

    /// An exchange of the ladder failed: the answer it held back is the call's.
    fn rung_failed(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(climb) = s.ladder.as_mut() else {
            return Ok(());
        };
        let answer = match climb.rung() {
            Rung::Closing => climb.closed().unwrap_or_else(|| climb.first()),
            Rung::Initialized => {
                climb.reject_notification();
                refused_notification(502)
            }
            Rung::Failed => return Ok(()),
            _ => climb.first(),
        };
        self.settle(h, s, answer.status, &answer.raw, answer.sse, out)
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
                self.send_rung(h, s, &exchange, out)
            }
            Next::Settle(answer) => {
                Self::keep_session(s, out)?;
                if Self::looking(s) {
                    // The look opened (or rode) the member's session: its further pages and the call go in it.
                    s.kept = s
                        .ladder
                        .as_ref()
                        .and_then(Ladder::kept)
                        .map(|(revision, session)| (revision, crate::cold::text(session)));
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
    fn keep_session(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some((revision, session)) = s.ladder.as_ref().and_then(Ladder::kept) else {
            return Ok(());
        };
        if let Some(admitted) = s.admitted.as_ref() {
            crate::wire::store_caller(
                out,
                &mut s.scratch,
                &ladder::kept_key(&admitted.entry.server),
                &ladder::kept_value(revision, session),
                ladder::KEPT_TTL_S,
            )?;
        }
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
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
        {
            return self.task_send_stopped(s, out);
        }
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
        let scope = if Self::looking(s) || s.listing_member().is_some() {
            &s.listing_scope
        } else {
            &s.up_scope
        };
        if let Some(scope) = scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        for (name, value) in &exchange.call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &exchange.call.body)?;
        s.progress.sent(&exchange.call.body);
        s.sent_bytes = s.sent_bytes.saturating_add(exchange.call.body.len() as u64);
        s.raw.clear();
        Ok(())
    }
}

impl Mcp {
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
        let step = if flags & plane::P_HEAD != 0 {
            let (status, content_type, _) = read_head(bytes, s.wall_ns);
            let status = status.unwrap_or(0);
            if exchange == link::LINK {
                link.opened(status, content_type.starts_with("text/event-stream"))
            } else {
                s.rung_status = status;
                LinkStep::Wait
            }
        } else if flags & plane::P_ERROR != 0 {
            link.broken()
        } else if flags & plane::P_BODY != 0 {
            if exchange == link::LINK {
                link.feed(bytes)
            } else {
                LinkStep::Wait
            }
        } else if flags & plane::P_END != 0 {
            if exchange == link::LINK {
                link.broken()
            } else {
                link.posted(exchange, s.rung_status)
            }
        } else {
            LinkStep::Wait
        };
        self.link_step(h, s, step, out)
    }

    /// What a piece of the link came to: the next POST, the call's answer, or the stateless answer that stands.
    fn link_step(
        &self,
        h: &Host,
        s: &mut Call,
        step: LinkStep,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match step {
            LinkStep::Wait => Ok(()),
            LinkStep::Send(exchange) => self.send_rung(h, s, &exchange, out),
            LinkStep::Settle(answer) => {
                // A held stream stays open for the message that follows (a look's call); any other is cut.
                if !s.link.as_ref().is_some_and(link::Link::held) {
                    crate::wire::up_cut(out)?;
                }
                s.status = answer.status;
                s.sse = answer.sse;
                self.settle(h, s, answer.status, &answer.raw, answer.sse, out)
            }
            LinkStep::Abandon => {
                crate::wire::up_cut(out)?;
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
                s.status = first.status;
                s.sse = first.sse;
                self.settle(h, s, first.status, &first.raw, first.sse, out)
            }
        }
    }
}
