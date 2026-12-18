// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM SESSION LADDER: a member that refuses the stateless revision (an unrecognised 400, 404
//! or 405, or a "not initialized" answer) is reached by opening a session with it: `initialize`,
//! `notifications/initialized`, the call lowered into the negotiated revision. The `Plane` impl keeps that
//! session for the caller's next call to the member (a record in the caller's scope, [`KeptKey`]): the next
//! call goes out in it at once ([`Ladder::resume`]), and a member that no longer knows it is climbed to
//! afresh. A ladder that does not keep its session closes it with a DELETE after the call.
//! Each rung is one upstream exchange the plane asks core to carry (`UP_NEW`); the credential, the pin
//! and the dial are core's on every one. Pure: it reads what each exchange answered and says what is sent
//! next, or which answer is the call's.

use crate::call::{answer_body, OutboundCall};
use crate::client::compat;
use crate::client::jsonrpc::OutboundRequest;
use crate::revision::{Revision, StepOutcome};

/// The revision `initialize` asks for first: the latest session revision. The member counters with
/// one of its own, and the ladder speaks that one when it is a session revision this plane carries.
pub(crate) const ASKED: Revision = Revision::R2025_11_25;

/// The version string busbar's `initialize` names as the client's own.
pub(crate) const CLIENT_VERSION: &str = "1.6.0";

/// The exchange numbers of the rungs (0 is the stateless attempt that moved the ladder).
pub(crate) mod exchange {
    /// `initialize`.
    pub(crate) const INITIALIZE: u32 = 1;
    /// `notifications/initialized`.
    pub(crate) const INITIALIZED: u32 = 2;
    /// The call, lowered.
    pub(crate) const CALL: u32 = 3;
    /// The session's DELETE.
    pub(crate) const CLOSE: u32 = 4;
    /// Upstream `logging/setLevel` before dispatching the call.
    pub(crate) const LOG_LEVEL: u32 = 5;
    /// Base exchange id for SEP-1699 `GET` SSE reconnects (`6..=8`).
    pub(crate) const SSE_RESUME_BASE: u32 = 6;
}

/// How long a session the ladder opened is kept for the caller's next call to the same member.
pub(crate) const KEPT_TTL_S: u64 = 600;

/// The host accepts record values up to 64 KiB, including the revision and separating space.
const KEPT_RECORD_MAX: usize = 64 * 1024;

/// The record (in the caller's scope, `ups/<member>`) that keeps the session the ladder opened with `member`,
/// written where it is used.
#[cfg(test)]
pub(crate) struct KeptKey<'a>(pub &'a str);

#[cfg(test)]
impl KeptKey<'_> {
    /// Whether `key` (a record key as read back) is exactly this member's key.
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"ups/") == Some(self.0.as_bytes())
    }
}

#[cfg(test)]
impl std::fmt::Display for KeptKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ups/{}", self.0)
    }
}

/// Optional per-caller-session suffix key for kept upstream sessions (`ups/<member>@<rev>#<ses>`).
pub(crate) struct KeptScopedKey<'a>(
    pub &'a str,
    pub Option<(Revision, crate::sessions::SessionId)>,
);

impl KeptScopedKey<'_> {
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        let Some(rest) = key.strip_prefix(b"ups/") else {
            return false;
        };
        let Some(rest) = rest.strip_prefix(self.0.as_bytes()) else {
            return false;
        };
        match self.1 {
            None => rest.is_empty(),
            Some((rev, ses)) => {
                let Some(rest) = rest.strip_prefix(b"@") else {
                    return false;
                };
                let Some(rest) = rest.strip_prefix(rev.wire().as_bytes()) else {
                    return false;
                };
                let Some(rest) = rest.strip_prefix(b"#") else {
                    return false;
                };
                rest == ses.as_bytes()
            }
        }
    }
}

impl std::fmt::Display for KeptScopedKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.1 {
            None => write!(f, "ups/{}", self.0),
            Some((rev, ses)) => write!(f, "ups/{}@{}#{}", self.0, rev.wire(), ses),
        }
    }
}

/// The exact caller record selected for this admission, including older unreadable values.
#[derive(Debug)]
pub(crate) struct KeptCache {
    /// The member whose kept-session record this is ([`KeptKey`]).
    pub(crate) member: std::sync::Arc<str>,
    pub(crate) previous: Option<Vec<u8>>,
}

impl KeptCache {
    #[cfg(test)]
    pub(crate) fn change(
        &self,
        w: &mut impl crate::tool_tasks::Ops,
        next: Option<&[u8]>,
    ) -> Result<(), busbar_plugin_sdk::fail::Fail> {
        self.change_scoped(w, None, next)
    }

    pub(crate) fn change_scoped(
        &self,
        w: &mut impl crate::tool_tasks::Ops,
        scope: Option<(Revision, crate::sessions::SessionId)>,
        next: Option<&[u8]>,
    ) -> Result<(), busbar_plugin_sdk::fail::Fail> {
        let key = KeptScopedKey(&self.member, scope);
        if let Some(bytes) = &self.previous {
            w.pred_equals(format_args!("{key}"), bytes)?;
        } else {
            w.pred_absent(format_args!("{key}"))?;
        }
        match next {
            None => w.del(format_args!("{key}")),
            Some(bytes) => w.put(format_args!("{key}"), bytes, KEPT_TTL_S),
        }
    }
}

/// A kept session's record value: the revision it speaks and its id.
pub(crate) fn kept_value(revision: Revision, session: &str) -> Vec<u8> {
    use std::io::Write as _;
    let mut value = Vec::new();
    // Writing into a Vec cannot fail.
    let _ = write!(value, "{} {session}", revision.wire());
    value
}

/// A kept session read back: `None` for anything this plane did not write (a revision it does not speak, one
/// without sessions, an id that is empty, too long or not visible ASCII).
pub(crate) fn kept_of(value: &[u8]) -> Option<(Revision, &str)> {
    let text = std::str::from_utf8(value).ok()?;
    let (wire, session) = text.split_once(' ')?;
    let revision = Revision::parse(wire).filter(|r| r.has_sessions())?;
    let fits = value.len() <= KEPT_RECORD_MAX && valid_session(session);
    fits.then_some((revision, session))
}

/// The text a call holds across its events: the member session ids it reads from host buffers that are gone
/// by the next event (a kept session's record, an answer's `Mcp-Session-Id`). Each is appended to the one
/// buffer the call owns and read back by its [`TextId`]: a call's held ids are one growing buffer, never a
/// String each, and a climb and the call share an id by its span.
#[derive(Debug, Default)]
pub(crate) struct Texts(String);

/// Where one held text lies in the call's [`Texts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TextId {
    start: usize,
    end: usize,
}

impl Texts {
    /// `text` held: appended, and named by where it lies.
    pub(crate) fn hold(&mut self, text: &str) -> TextId {
        let start = self.0.len();
        self.0.push_str(text);
        TextId {
            start,
            end: self.0.len(),
        }
    }

    /// The text `id` names.
    pub(crate) fn get(&self, id: TextId) -> &str {
        self.0.get(id.start..id.end).unwrap_or_default()
    }
}

fn valid_session(session: &str) -> bool {
    !session.is_empty() && session.bytes().all(|b| b.is_ascii_graphic())
}

/// One far-end answer, whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The HTTP status.
    pub status: u32,
    /// The body as it came.
    pub raw: Vec<u8>,
    /// The body is an event stream.
    pub sse: bool,
}

impl Answer {
    pub(crate) fn unrepresentable(body: &[u8], error: crate::ir::Error) -> Self {
        Self {
            status: 400,
            raw: compat::lowering_refusal(body, error),
            sse: false,
        }
    }

    /// A handshake or POST failed. Its body is not an answer to the original operation.
    pub(crate) fn failure(status: u32) -> Self {
        Self {
            status: if (400..600).contains(&status) {
                status
            } else {
                502
            },
            raw: Vec::new(),
            sse: false,
        }
    }
}

/// What the ladder asks core to carry next: one request on exchange `exchange`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exchange {
    /// The exchange number.
    pub exchange: u32,
    /// The request.
    pub call: OutboundCall,
    /// Its target is a path on the member's ORIGIN, not under its url: the address a `2024-11-05` stream's
    /// `endpoint` event named as a path. Stated as `UP_ORIGIN_PATH` right after its `H_PATH` (plane revision 2,
    /// 2A-sec DESIGN-RULING XD-MCP-4); core then sends it to the member's own origin and nowhere else.
    pub origin: bool,
}

/// What an answer moves the ladder to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Carry this exchange.
    Send(Exchange),
    /// The member refused `initialize` as one that may speak `2024-11-05`: open its event stream.
    Link(Exchange),
    /// This answer is the call's.
    Settle(Answer),
}

/// Where the ladder stands: the exchange it waits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rung {
    /// `initialize` is out.
    Initializing,
    /// `notifications/initialized` is out.
    Initialized,
    /// `logging/setLevel` is out before dispatching the call.
    SettingLogLevel,
    /// The lowered call is out: its head and body are the call's own (classified as any attempt is).
    Calling,
    /// The DELETE is out.
    Closing,
    /// The exchange failed or cleanup finished. Later transport pieces are ignored.
    Failed,
}

/// One call's climb.
#[derive(Debug)]
pub(crate) struct Ladder {
    rung: Rung,
    /// The stateless request, as the dialect builds it.
    template: OutboundCall,
    revision: Option<Revision>,
    /// The member session, held in the call's [`Texts`].
    session: Option<TextId>,
    /// The stateless answer that moved the ladder: the call's answer when the ladder cannot be climbed.
    first: Answer,
    /// The call's answer, held until the session is closed.
    held: Option<Answer>,
    /// The session is kept open for the caller's next call (and its record written), not closed.
    keep: bool,
    /// This climb began on a kept session: the call was sent in it as the first exchange.
    resumed: bool,
    /// `initialize` was sent directly on exchange 0 (`match_caller_session`).
    zero_init: bool,
    /// Revision `initialize` asks for on this climb.
    asked: Revision,
    /// Minimum log level requested for this call, if any.
    log_level: Option<crate::ir::Severity>,
    /// Whether the upstream `initialize` answer declared `capabilities.logging`.
    upstream_logging: bool,
}

/// Whether the stateless attempt's answer says the member needs a session.
pub(crate) fn begins(status: u32, raw: &[u8]) -> bool {
    u16::try_from(status)
        .is_ok_and(|status| compat::stateless_outcome(status, raw) == StepOutcome::Refused4xx)
}

/// Normalize an HTTP event stream against the ID of the operation that produced it.
pub(crate) fn begins_on(
    status: u32,
    raw: &[u8],
    sse: bool,
    sent_id: &impl serde::Serialize,
) -> bool {
    if !sse {
        return begins(status, raw);
    }
    let body = answer_body(raw, true, sent_id);
    // answer_body can return the last uncorrelated event for diagnostics. Only a response
    // to this operation can establish the member's revision.
    if crate::client::jsonrpc::read_answer(&body, &crate::raw::Raw::of(sent_id)).is_ok() {
        begins(status, &body)
    } else {
        begins(status, &[])
    }
}

/// A correlated, successful first listing. An operator connect also discovers session support:
/// older peers may answer tools/list before initialization, so success alone does not identify
/// their revision. Refusals and malformed answers never authorize this discovery.
pub(crate) fn listed(status: u32, raw: &[u8], sse: bool) -> bool {
    if !(200..300).contains(&status) {
        return false;
    }
    let id = crate::raw::Raw::of(&crate::admin::LISTING_ID);
    let body = crate::call::answer_body(raw, sse, &id);
    let Ok(crate::client::jsonrpc::Answer::Result(result)) =
        crate::client::jsonrpc::read_answer(&body, &id)
    else {
        return false;
    };
    crate::ir::Json::read(result.of(&body))
        .ok()
        .and_then(|result| result.member("tools"))
        .is_some_and(|tools| tools.bytes().starts_with(b"["))
}

fn call_of(verb: &'static str, request: OutboundRequest) -> OutboundCall {
    OutboundCall {
        verb,
        target: std::borrow::Cow::Owned(request.url),
        fields: request.headers.into_rows(),
        body: request.body,
    }
}

/// A request the plane asks of the member itself (a look's `tools/list`, a further page of it) as the call
/// the ladder and the link climb with: POSTed to the path and query of its URL.
pub(crate) fn posted(request: OutboundRequest) -> OutboundCall {
    call_of(
        "POST",
        OutboundRequest {
            url: crate::call::into_path(request.url),
            ..request
        },
    )
}

/// `call` lowered into the open session `session` that speaks `revision`: a further request in it (the call
/// after a look, a look's next page), sent as its own exchange.
pub(crate) fn in_session(
    call: &OutboundCall,
    revision: Revision,
    session: &str,
) -> Result<OutboundCall, crate::ir::Error> {
    let mut lowered = OutboundRequest::default();
    compat::lower_request(
        &mut lowered,
        call,
        &call.target,
        revision,
        Some(session),
        None,
    )?;
    Ok(call_of("POST", lowered))
}

impl Ladder {
    /// Begin the climb from the stateless attempt `first` of `template`: the `initialize` to send.
    #[cfg(test)]
    pub(crate) fn start(
        template: OutboundCall,
        first: Answer,
    ) -> Result<(Self, Exchange), crate::ir::Error> {
        Self::start_with_asked(template, first, ASKED)
    }

    /// Begin the climb from `first`, asking for `asked` in `initialize`.
    pub(crate) fn start_with_asked(
        template: OutboundCall,
        first: Answer,
        asked: Revision,
    ) -> Result<(Self, Exchange), crate::ir::Error> {
        let mut request = OutboundRequest::default();
        compat::initialize_session_request(
            &mut request,
            &template,
            &template.target,
            asked,
            CLIENT_VERSION,
        )?;
        let send = Exchange {
            exchange: exchange::INITIALIZE,
            call: call_of("POST", request),
            origin: false,
        };
        let ladder = Ladder {
            rung: Rung::Initializing,
            template,
            revision: None,
            session: None,
            first,
            held: None,
            keep: false,
            resumed: false,
            zero_init: false,
            asked,
            log_level: None,
            upstream_logging: false,
        };
        Ok((ladder, send))
    }

    /// Open a session upfront on exchange 0 matching the caller's session revision (`asked`),
    /// falling back to the stateless `template` if the upstream rejects `initialize`.
    pub(crate) fn start_asked(
        template: OutboundCall,
        asked: Revision,
    ) -> Result<(Self, Exchange), crate::ir::Error> {
        let mut request = OutboundRequest::default();
        compat::initialize_session_request(
            &mut request,
            &template,
            &template.target,
            asked,
            CLIENT_VERSION,
        )?;
        let send = Exchange {
            exchange: 0,
            call: call_of("POST", request),
            origin: false,
        };
        let ladder = Ladder {
            rung: Rung::Initializing,
            template,
            revision: None,
            session: None,
            first: Answer {
                status: 0,
                raw: Vec::new(),
                sse: false,
            },
            held: None,
            keep: true,
            resumed: false,
            zero_init: true,
            asked,
            log_level: None,
            upstream_logging: false,
        };
        Ok((ladder, send))
    }

    pub(crate) fn with_log_level(mut self, level: Option<crate::ir::Severity>) -> Self {
        self.log_level = level;
        self
    }

    /// The climb keeps the session it opens for the caller's next call instead of closing it after this one.
    pub(crate) fn keeping(mut self) -> Self {
        self.keep = true;
        self
    }

    /// A climb that begins on a session kept from an earlier call (`revision`, `session`): the call, lowered into
    /// it, is the first exchange. A member that no longer knows the session (`404`) is climbed to afresh.
    pub(crate) fn resume(
        template: OutboundCall,
        revision: Revision,
        session: TextId,
        texts: &Texts,
    ) -> Result<(Self, OutboundCall), crate::ir::Error> {
        Self::resume_with_log(template, revision, session, texts, None)
    }

    pub(crate) fn resume_with_log(
        template: OutboundCall,
        revision: Revision,
        session: TextId,
        texts: &Texts,
        log_level: Option<crate::ir::Severity>,
    ) -> Result<(Self, OutboundCall), crate::ir::Error> {
        if let Some(level) = log_level.filter(|_| revision.has_sessions()) {
            let mut request = OutboundRequest::default();
            compat::logging_set_level_request(
                &mut request,
                &template,
                &template.target,
                revision,
                Some(texts.get(session)),
                level,
            );
            let ladder = Ladder {
                rung: Rung::SettingLogLevel,
                template,
                revision: Some(revision),
                session: Some(session),
                first: Answer {
                    status: 0,
                    raw: Vec::new(),
                    sse: false,
                },
                held: None,
                keep: true,
                resumed: true,
                zero_init: false,
                asked: revision,
                log_level: Some(level),
                upstream_logging: true,
            };
            return Ok((ladder, call_of("POST", request)));
        }
        let lowered = in_session(&template, revision, texts.get(session))?;
        let ladder = Ladder {
            rung: Rung::Calling,
            template,
            revision: Some(revision),
            session: Some(session),
            first: Answer {
                status: 0,
                raw: Vec::new(),
                sse: false,
            },
            held: None,
            keep: true,
            resumed: true,
            zero_init: false,
            asked: revision,
            log_level,
            upstream_logging: false,
        };
        Ok((ladder, lowered))
    }

    /// Whether `initialize` was sent directly on exchange 0.
    pub(crate) fn zero_init(&self) -> bool {
        self.zero_init
    }

    /// The member session ID opened by this ladder, if any.
    pub(crate) fn session_id(&self) -> Option<TextId> {
        self.session
    }

    /// Rebind the next operation after a cached session expires. Its original 404 still
    /// belongs to the previous wire ID until the next application request actually goes out.
    pub(crate) fn bind_member_id(&mut self, id: &crate::raw::Raw) -> Option<()> {
        self.template.bind_member_id(id)
    }

    /// Whether the call went out in a kept session and its answer is still to come.
    pub(crate) fn resumed(&self) -> bool {
        self.resumed
    }

    /// The session to keep for the caller's next call, once the call rode it: its revision and id.
    pub(crate) fn kept(&self) -> Option<(Revision, TextId)> {
        if !self.keep || self.rung != Rung::Calling {
            return None;
        }
        Some((self.revision?, self.session?))
    }

    /// The exchange the ladder waits on.
    pub(crate) fn rung(&self) -> Rung {
        self.rung
    }

    /// The revision that carried the operation once the handshake finished, including
    /// idless sessions and replies held through DELETE.
    pub(crate) fn operation_revision(&self) -> Option<Revision> {
        matches!(self.rung, Rung::Calling | Rung::Closing)
            .then_some(self.revision)
            .flatten()
    }

    /// The operation following a verification also uses the confirmed revision when no ID was issued.
    pub(crate) fn lower_idless(&self, call: &OutboundCall) -> Option<OutboundCall> {
        if self.rung != Rung::Calling || self.session.is_some() {
            return None;
        }
        let revision = self.revision?;
        let mut lowered = OutboundRequest::default();
        compat::lower_request(&mut lowered, call, &call.target, revision, None, None).ok()?;
        Some(call_of("POST", lowered))
    }

    /// A further page of this operation, carried in the session already negotiated for it.
    pub(crate) fn lower(
        &self,
        request: OutboundRequest,
        texts: &Texts,
    ) -> Result<OutboundRequest, crate::ir::Error> {
        let Some(revision) = self.revision else {
            return Ok(request);
        };
        let mut lowered = OutboundRequest::default();
        compat::lower_request(
            &mut lowered,
            &request,
            &request.url,
            revision,
            self.session.map(|id| texts.get(id)),
            None,
        )?;
        Ok(lowered)
    }

    /// `initialize` was answered (`session` = the `Mcp-Session-Id` its head carried): the member's
    /// revision when it is one this plane speaks, else the stateless answer is the call's.
    pub(crate) fn initialized(
        &mut self,
        answer: &Answer,
        session: Option<TextId>,
        texts: &Texts,
    ) -> Next {
        let body = answer_body(&answer.raw, answer.sse, &compat::INITIALIZE_ID);
        let offered = (200..300)
            .contains(&answer.status)
            .then(|| compat::offered_revision(&body))
            .flatten();
        let Some(revision) = offered else {
            if std::mem::take(&mut self.zero_init) && matches!(answer.status, 400 | 404 | 405) {
                self.keep = false;
                self.rung = Rung::Calling;
                self.revision = None;
                return Next::Send(Exchange {
                    exchange: exchange::CALL,
                    call: self.template.clone(),
                    origin: false,
                });
            }
            // A successful listing already established this HTTP endpoint. A peer that does
            // not offer a session keeps that answer; it is not a reason to open a legacy stream.
            if listed(self.first.status, &self.first.raw, self.first.sse) {
                return Next::Settle(self.first.clone());
            }
            if crate::link::tries(answer.status, &body) {
                return Next::Link(crate::link::open_request(&self.template));
            }
            return Next::Settle(if (300..600).contains(&answer.status) {
                Answer::failure(answer.status)
            } else {
                self.first.clone()
            });
        };
        self.zero_init = false;
        self.upstream_logging = crate::ir::Json::read(&body)
            .ok()
            .and_then(|d| d.member("result"))
            .and_then(|r| r.member("capabilities"))
            .and_then(|c| c.member("logging"))
            .is_some_and(|v| v.bytes() != b"null");
        self.revision = Some(revision);
        let text = session.map(|id| texts.get(id));
        if text.is_some_and(|id| !valid_session(id)) {
            self.rung = Rung::Failed;
            return Next::Settle(Answer::failure(502));
        }
        let too_long =
            text.is_some_and(|id| id.len() > KEPT_RECORD_MAX - revision.wire().len() - 1);
        // The id the head carried, as the call holds it.
        self.session = session;
        if self.keep && too_long {
            return self.close(Answer::failure(502), texts);
        }
        self.rung = Rung::Initialized;
        let mut request = OutboundRequest::default();
        if let Err(error) = compat::initialized_notification(
            &mut request,
            &self.template,
            &self.template.target,
            revision,
            text,
        ) {
            return self.refused_operation(error, texts);
        }
        Next::Send(Exchange {
            exchange: exchange::INITIALIZED,
            call: call_of("POST", request),
            origin: false,
        })
    }

    pub(crate) fn reject_notification(&mut self) {
        self.rung = Rung::Failed;
    }

    /// Accept the HTTP acknowledgement before sending an operation in the negotiated dialect.
    /// `None`: the acknowledgement was refused (the ladder failed). `Some(Err)`: the call cannot be
    /// lowered to the negotiated revision (the caller ends it with `refused_operation`).
    pub(crate) fn notified(
        &mut self,
        status: u32,
        body: &[u8],
        texts: &Texts,
    ) -> Option<Result<Exchange, crate::ir::Error>> {
        if self.rung != Rung::Initialized {
            return None;
        }
        if status != 202 || !body.is_empty() {
            self.reject_notification();
            return None;
        }
        let Some(revision) = self.revision else {
            return Some(Err(crate::ir::Error("protocolVersion")));
        };
        if self.upstream_logging && revision.has_sessions() {
            if let Some(level) = self.log_level {
                let mut request = OutboundRequest::default();
                compat::logging_set_level_request(
                    &mut request,
                    &self.template,
                    &self.template.target,
                    revision,
                    self.session.map(|id| texts.get(id)),
                    level,
                );
                self.rung = Rung::SettingLogLevel;
                return Some(Ok(Exchange {
                    exchange: exchange::LOG_LEVEL,
                    call: call_of("POST", request),
                    origin: false,
                }));
            }
        }
        self.send_lowered(texts)
    }

    pub(crate) fn log_level_set(
        &mut self,
        texts: &Texts,
    ) -> Option<Result<Exchange, crate::ir::Error>> {
        if self.rung != Rung::SettingLogLevel {
            return None;
        }
        self.resumed = false;
        self.send_lowered(texts)
    }

    fn send_lowered(&mut self, texts: &Texts) -> Option<Result<Exchange, crate::ir::Error>> {
        let Some(revision) = self.revision else {
            return Some(Err(crate::ir::Error("protocolVersion")));
        };
        let mut request = OutboundRequest::default();
        if let Err(error) = compat::lower_request(
            &mut request,
            &self.template,
            &self.template.target,
            revision,
            self.session.map(|id| texts.get(id)),
            None,
        ) {
            return Some(Err(error));
        }
        self.rung = Rung::Calling;
        Some(Ok(Exchange {
            exchange: exchange::CALL,
            call: call_of("POST", request),
            origin: false,
        }))
    }

    /// A local lowering refusal ends the call and closes any session just opened for it.
    pub(crate) fn refused_operation(&mut self, error: crate::ir::Error, texts: &Texts) -> Next {
        let answer = Answer::unrepresentable(&self.template.body, error);
        self.keep = false;
        self.called(answer, texts)
    }

    /// The lowered call was answered: the session is closed, then the answer is the call's.
    pub(crate) fn called(&mut self, answer: Answer, texts: &Texts) -> Next {
        if self.resumed {
            self.resumed = false;
            if answer.status != 404 {
                return Next::Settle(answer);
            }
            // The member no longer knows the kept session: climb afresh, and if the climb fails this answer
            // is the call's.
            let mut request = OutboundRequest::default();
            if let Err(error) = compat::initialize_session_request(
                &mut request,
                &self.template,
                &self.template.target,
                self.asked,
                CLIENT_VERSION,
            ) {
                return self.refused_operation(error, texts);
            }
            self.revision = None;
            self.session = None;
            self.first = answer;
            self.rung = Rung::Initializing;
            return Next::Send(Exchange {
                exchange: exchange::INITIALIZE,
                call: call_of("POST", request),
                origin: false,
            });
        }
        if self.keep {
            // Kept for the caller's next call: nothing is closed, the answer is the call's now.
            return Next::Settle(answer);
        }
        self.close(answer, texts)
    }

    /// Release an issued ID, even if the initialized notification failed before the operation.
    pub(crate) fn close(&mut self, answer: Answer, texts: &Texts) -> Next {
        let (Some(revision), Some(session)) = (self.revision, self.session.map(|id| texts.get(id)))
        else {
            return Next::Settle(answer);
        };
        let mut request = OutboundRequest::default();
        compat::session_envelope(
            &mut request,
            &self.template,
            &self.template.target,
            Vec::new(),
            Some(revision),
            Some(session),
        );
        request.headers.remove("content-type");
        self.held = Some(answer);
        self.rung = Rung::Closing;
        Next::Send(Exchange {
            exchange: exchange::CLOSE,
            call: call_of("DELETE", request),
            origin: false,
        })
    }

    /// The DELETE was answered, or failed (a member may refuse it: sessions may be undeletable): the
    /// held answer is the call's.
    pub(crate) fn closed(&mut self) -> Option<Answer> {
        self.rung = Rung::Failed;
        self.held.take()
    }

    /// The link a refused `initialize` leads to, for this call.
    pub(crate) fn link(&self) -> crate::link::Link {
        crate::link::Link::new(self.template.clone(), self.first.clone())
    }

    /// The ladder's stateless answer, for a rung that failed before the call was sent.
    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }
}

#[cfg(test)]
#[path = "tests/ladder.rs"]
mod tests;
