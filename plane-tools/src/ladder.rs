// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream session negotiation ladder for members that reject stateless requests.
//! Caches negotiated sessions per caller in `ups/<member>` records and re-climbs on 404.

use crate::call::{answer_body, OutboundCall};
use crate::client::compat;
use crate::client::jsonrpc::OutboundRequest;
use crate::revision::{Revision, StepOutcome};

pub(crate) const ASKED: Revision = Revision::R2025_11_25;

pub(crate) const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exchange IDs for ladder rungs (0 is the initial stateless attempt).
pub(crate) mod exchange {
    pub(crate) const INITIALIZE: u32 = 1;
    pub(crate) const INITIALIZED: u32 = 2;
    pub(crate) const CALL: u32 = 3;
    pub(crate) const CLOSE: u32 = 4;
    pub(crate) const LOG_LEVEL: u32 = 5;
    /// Base exchange id for SEP-1699 `GET` SSE reconnects (`6..=8`).
    pub(crate) const SSE_RESUME_BASE: u32 = 6;
}

pub(crate) const KEPT_TTL_S: u64 = 600;

/// Host record value limit (64 KiB), including the revision prefix and space.
const KEPT_RECORD_MAX: usize = 64 * 1024;

#[cfg(test)]
pub(crate) struct KeptKey<'a>(pub &'a str);

#[cfg(test)]
impl KeptKey<'_> {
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

/// Caller record snapshot for CAS updates, including older unreadable values.
#[derive(Debug)]
pub(crate) struct KeptCache {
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

/// Trailing marker of a kept record whose member declared the `logging` capability.
const KEPT_LOGGING: &str = " logging";

#[cfg(test)]
pub(crate) fn kept_value(revision: Revision, session: &str) -> Vec<u8> {
    kept_record(revision, session, false)
}

pub(crate) fn kept_record(revision: Revision, session: &str, logging: bool) -> Vec<u8> {
    use std::io::Write as _;
    let marker = if logging { KEPT_LOGGING } else { "" };
    let mut value = Vec::new();
    let _ = write!(value, "{} {session}{marker}", revision.wire());
    value
}

pub(crate) fn kept_of(value: &[u8]) -> Option<(Revision, &str)> {
    kept_parts(value).map(|(revision, session, _)| (revision, session))
}

/// Whether the kept record says its member accepts `logging/setLevel`; a record without the marker
/// does not.
pub(crate) fn kept_logging(value: &[u8]) -> bool {
    kept_parts(value).is_some_and(|(_, _, logging)| logging)
}

fn kept_parts(value: &[u8]) -> Option<(Revision, &str, bool)> {
    let text = std::str::from_utf8(value).ok()?;
    let (wire, rest) = text.split_once(' ')?;
    let revision = Revision::parse(wire).filter(|r| r.has_sessions())?;
    let (session, logging) = rest
        .strip_suffix(KEPT_LOGGING)
        .map_or((rest, false), |session| (session, true));
    let fits = value.len() <= KEPT_RECORD_MAX && valid_session(session);
    fits.then_some((revision, session, logging))
}

/// Single append-only string buffer holding transient host strings (e.g. session IDs) by span.
#[derive(Debug, Default)]
pub(crate) struct Texts(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TextId {
    start: usize,
    end: usize,
}

impl Texts {
    pub(crate) fn hold(&mut self, text: &str) -> TextId {
        let start = self.0.len();
        self.0.push_str(text);
        TextId {
            start,
            end: self.0.len(),
        }
    }

    pub(crate) fn get(&self, id: TextId) -> &str {
        self.0.get(id.start..id.end).unwrap_or_default()
    }
}

fn valid_session(session: &str) -> bool {
    !session.is_empty() && session.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: u32,
    pub raw: Vec<u8>,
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

    /// Handshake/POST failure without carrying its body as an operation answer.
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exchange {
    pub exchange: u32,
    pub call: OutboundCall,
    /// Origin-relative path from a `2024-11-05` endpoint event; emitted as `UP_ORIGIN_PATH`.
    pub origin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    Send(Exchange),
    Link(Exchange),
    Settle(Answer),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rung {
    Initializing,
    Initialized,
    SettingLogLevel,
    Calling,
    Closing,
    Failed,
}

#[derive(Debug)]
pub(crate) struct Ladder {
    rung: Rung,
    template: OutboundCall,
    revision: Option<Revision>,
    session: Option<TextId>,
    first: Answer,
    held: Option<Answer>,
    keep: bool,
    resumed: bool,
    zero_init: bool,
    /// The member refused the opening `initialize` and was sent the stateless request instead: refusing
    /// that too leaves the 2024-11-05 event stream.
    stateless_fallback: bool,
    asked: Revision,
    log_level: Option<crate::ir::Severity>,
    upstream_logging: bool,
}

pub(crate) fn begins(status: u32, raw: &[u8]) -> bool {
    u16::try_from(status)
        .is_ok_and(|status| compat::stateless_outcome(status, raw) == StepOutcome::Refused4xx)
}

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
    // answer_body may return an uncorrelated diagnostic event; only a correlated response establishes revision.
    if crate::client::jsonrpc::read_answer(&body, &crate::raw::Raw::of(sent_id)).is_ok() {
        begins(status, &body)
    } else {
        begins(status, &[])
    }
}

/// Older peers may answer `tools/list` before initialization, so success alone does not identify revision.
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

pub(crate) fn posted(request: OutboundRequest) -> OutboundCall {
    call_of(
        "POST",
        OutboundRequest {
            url: crate::call::into_path(request.url),
            ..request
        },
    )
}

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
    #[cfg(test)]
    pub(crate) fn start(
        template: OutboundCall,
        first: Answer,
    ) -> Result<(Self, Exchange), crate::ir::Error> {
        Self::start_with_asked(template, first, ASKED)
    }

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
            stateless_fallback: false,
            asked,
            log_level: None,
            upstream_logging: false,
        };
        Ok((ladder, send))
    }

    /// Open a session on exchange 0 (`match_caller_session`), falling back to `template` on 400/404/405.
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
            stateless_fallback: false,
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

    /// Carry what the kept record says of the member's `logging` capability through a resume, so
    /// the record is rewritten with the same marker.
    pub(crate) fn with_upstream_logging(mut self, declared: bool) -> Self {
        self.upstream_logging = declared;
        self
    }

    /// Whether the member declared `logging`, in this climb or in the record it resumed.
    pub(crate) fn upstream_logging(&self) -> bool {
        self.upstream_logging
    }

    pub(crate) fn keeping(mut self) -> Self {
        self.keep = true;
        self
    }

    pub(crate) fn resume(
        template: OutboundCall,
        revision: Revision,
        session: TextId,
        texts: &Texts,
    ) -> Result<(Self, OutboundCall), crate::ir::Error> {
        Self::resume_with_log(template, revision, session, texts, None)
    }

    /// Resume a kept session, first setting the caller's log level under `logging`'s own id: the session
    /// outlives this call, and it may not see one id twice.
    pub(crate) fn resume_with_log(
        template: OutboundCall,
        revision: Revision,
        session: TextId,
        texts: &Texts,
        logging: Option<(crate::ir::Severity, crate::raw::Raw)>,
    ) -> Result<(Self, OutboundCall), crate::ir::Error> {
        if let Some((level, id)) = logging.filter(|_| revision.has_sessions()) {
            let mut request = OutboundRequest::default();
            compat::logging_set_level_request(
                &mut request,
                &template,
                &template.target,
                (revision, Some(texts.get(session))),
                id.as_bytes(),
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
                stateless_fallback: false,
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
            stateless_fallback: false,
            asked: revision,
            log_level: None,
            upstream_logging: false,
        };
        Ok((ladder, lowered))
    }

    pub(crate) fn zero_init(&self) -> bool {
        self.zero_init
    }

    pub(crate) fn session_id(&self) -> Option<TextId> {
        self.session
    }

    /// Rebind the next operation ID after a cached session expires with 404.
    pub(crate) fn bind_member_id(&mut self, id: &crate::raw::Raw) -> Option<()> {
        self.template.bind_member_id(id)
    }

    pub(crate) fn resumed(&self) -> bool {
        self.resumed
    }

    /// Disarms the cached-session 404 re-climb once the original POST returned 200.
    pub(crate) fn accept_resumed(&mut self) {
        self.resumed = false;
    }

    pub(crate) fn kept(&self) -> Option<(Revision, TextId)> {
        if !self.keep || self.rung != Rung::Calling {
            return None;
        }
        Some((self.revision?, self.session?))
    }

    pub(crate) fn rung(&self) -> Rung {
        self.rung
    }

    /// Negotiated revision for the active operation, including idless sessions and replies held through DELETE.
    pub(crate) fn operation_revision(&self) -> Option<Revision> {
        matches!(self.rung, Rung::Calling | Rung::Closing)
            .then_some(self.revision)
            .flatten()
    }

    pub(crate) fn lower_idless(&self, call: &OutboundCall) -> Option<OutboundCall> {
        if self.rung != Rung::Calling || self.session.is_some() {
            return None;
        }
        let revision = self.revision?;
        let mut lowered = OutboundRequest::default();
        compat::lower_request(&mut lowered, call, &call.target, revision, None, None).ok()?;
        Some(call_of("POST", lowered))
    }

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
            let method_not_found = answer.status == 200
                && matches!(
                    crate::client::jsonrpc::read_answer(
                        &body,
                        &crate::raw::Raw::of(&compat::INITIALIZE_ID),
                    ),
                    Ok(crate::client::jsonrpc::Answer::Error(err))
                        if crate::client::jsonrpc::error_code(&body, err) == Some(-32601)
                );
            if std::mem::take(&mut self.zero_init)
                && (matches!(answer.status, 400 | 404 | 405) || method_not_found)
            {
                self.keep = false;
                self.stateless_fallback = true;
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
            // Status 0 marks a ladder that opened with initialize: there is no first answer to keep.
            let unanswered = self.first.status == 0;
            return Next::Settle(if (300..600).contains(&answer.status) || unanswered {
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
        let marker = if self.upstream_logging {
            KEPT_LOGGING.len()
        } else {
            0
        };
        let too_long =
            text.is_some_and(|id| id.len() > KEPT_RECORD_MAX - revision.wire().len() - 1 - marker);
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

    /// Advance after `notifications/initialized` (`202` empty body); `None` if ack refused.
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
                    (revision, self.session.map(|id| texts.get(id))),
                    // The session was opened by this call, so nothing has used the id in it.
                    br#""busbar-log-0""#,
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

    pub(crate) fn refused_operation(&mut self, error: crate::ir::Error, texts: &Texts) -> Next {
        let answer = Answer::unrepresentable(&self.template.body, error);
        self.keep = false;
        self.called(answer, texts)
    }

    pub(crate) fn called(&mut self, answer: Answer, texts: &Texts) -> Next {
        if std::mem::take(&mut self.stateless_fallback) && begins(answer.status, &answer.raw) {
            self.first = answer;
            return Next::Link(crate::link::open_request(&self.template));
        }
        if self.resumed {
            self.resumed = false;
            if answer.status != 404 {
                return Next::Settle(answer);
            }
            // Cached session expired: re-climb afresh, falling back to this 404 if initialize fails.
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
            return Next::Settle(answer);
        }
        self.close(answer, texts)
    }

    /// Issue DELETE for an open session, even if the handshake failed before dispatch.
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

    /// Release the held call answer after DELETE completes or fails (servers may refuse DELETE).
    pub(crate) fn closed(&mut self) -> Option<Answer> {
        self.rung = Rung::Failed;
        self.held.take()
    }

    pub(crate) fn link(&self) -> crate::link::Link {
        crate::link::Link::new(self.template.clone(), self.first.clone())
    }

    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }
}

#[cfg(test)]
#[path = "tests/ladder.rs"]
mod tests;
