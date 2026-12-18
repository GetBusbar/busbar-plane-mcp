// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION FLOWS of the `Plane` impl: `initialize` opening a session record, a request found in its
//! session, the session's DELETE, the legacy `2024-11-05` event stream (a detached response that collects
//! its answers from a mailbox of records). The rules and words are `sessions`; this writes the records.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{
    self, tag, DetachRec, LookupHit, PlaneReq, Respond, SignalRec, WakeAt,
};
use busbar_plugin_sdk::records::{commit, tag as generic, Out, Records, U32Rec, Writer};

use super::{wait, Call, Stage};
use crate::answer::STATUS_ACCEPTED;
use crate::raw::Raw;
use crate::revision::Revision;
use crate::sessions::{self, Arrival, Carriage, SessionRec, Step, Then};
use crate::tool_arrival::Refusal;
use crate::tool_tasks::Ops as _;
use crate::wire;
use crate::Mcp;

/// The best-effort renewal's acknowledgement is independent of an awaited COMMIT (check 1).
pub(super) const SESSION_TOUCH_CHECK: u32 = 2;

/// The handshake a session answer waits on: `initialize`, answered from the discovery document.
#[derive(Debug)]
struct Opening {
    id: Raw,
    revision: Revision,
    /// The existing record on the legacy message address. Endpoint initialization mints a record.
    legacy: Option<(SessionRec, Vec<u8>)>,
    /// The capabilities the client declared, as written, kept on the session it opens.
    caps: Option<Raw>,
}

/// The response or continuation that a successful session edit releases.
#[derive(Debug)]
enum SessionNext {
    Message(Step),
    Answer(Result<Vec<u8>, Refusal>),
}

/// A legacy stream held open: whether its poll timer is set.
#[derive(Debug)]
struct Stream {
    armed: bool,
}

/// What a call knows of its session.
#[derive(Debug)]
pub(super) struct Ses {
    id: sessions::SessionId,
    carriage: Carriage,
    header: crate::revision::VersionHeader,
    then: Then,
    /// The message the session record is being read for, as written.
    message: Option<Raw>,
    opening: Option<Opening>,
    after_write: Option<(SessionNext, SessionRec)>,
    write_retries: u8,
    /// The exact admitted row for one conditional idle renewal at the dispatch decision.
    pub(super) session_touch: Option<Vec<u8>>,
    /// The record was found and this is its message: answers are lowered into the revision's shape.
    serving: bool,
    /// Answers go to the legacy stream's mailbox, not to this request's response.
    to_mailbox: bool,
    salt: String,
    seq: u32,
    now_ns: u64,
    stream: Option<Stream>,
}

impl Ses {
    /// A request in a session, as `progress_to` sees it (tests).
    #[cfg(test)]
    pub(super) fn in_session() -> Self {
        Ses {
            id: sessions::SessionId::default(),
            carriage: Carriage::Endpoint,
            header: crate::revision::VersionHeader::Absent,
            then: Then::Message,
            message: None,
            opening: None,
            after_write: None,
            write_retries: 0,
            session_touch: None,
            serving: true,
            to_mailbox: false,
            salt: String::new(),
            seq: 0,
            now_ns: 0,
            stream: None,
        }
    }

    /// A message posted to a `2024-11-05` stream's address, as `progress_to` sees it (tests).
    #[cfg(test)]
    pub(super) fn in_legacy_session() -> Self {
        Ses {
            to_mailbox: true,
            ..Self::in_session()
        }
    }

    fn new(h: &Host, now_ns: u64) -> Self {
        Ses {
            id: sessions::SessionId::default(),
            carriage: Carriage::Endpoint,
            header: crate::revision::VersionHeader::Absent,
            then: Then::Message,
            message: None,
            opening: None,
            after_write: None,
            write_retries: 0,
            session_touch: None,
            serving: false,
            to_mailbox: false,
            salt: h
                .random::<4>()
                .map(|b| sessions::hex(&b))
                .unwrap_or_default(),
            seq: 0,
            now_ns,
            stream: None,
        }
    }

    /// Whether this request's answers are the session's (lowered, and a legacy message's sent to its stream).
    pub(super) fn serving(&self) -> bool {
        self.serving
    }

    pub(super) fn delivers_to_mailbox(&self) -> bool {
        self.serving && self.to_mailbox
    }

    /// Whether the handshake still waits on core's grants.
    pub(super) fn opening(&self) -> bool {
        self.opening.is_some()
    }

    /// One answer to the client: lowered into the session revision's shape, and either this request's
    /// response or, for a message posted to the legacy address, an entry in the stream's mailbox (the
    /// stream collects it; the POST is accepted).
    pub(super) fn deliver(
        &mut self,
        out: &mut Out<'_>,
        buf: &mut Vec<u8>,
        status: u32,
        body: &[u8],
        tool_revision: Option<Revision>,
    ) -> Result<(), Fail> {
        let (status, body) = sessions::lowered(status, body, tool_revision);
        if !self.to_mailbox {
            return wire::respond(out, status, "application/json", &body);
        }
        self.post(out, buf, &body)?;
        wire::respond(out, STATUS_ACCEPTED, "application/json", &[])
    }

    /// One message, as the session's client is written it, as the next entry of the legacy stream's
    /// mailbox (a relayed progress message ahead of the answer, or the answer itself); the stream is
    /// signalled to collect it.
    pub(super) fn post(
        &mut self,
        out: &mut Out<'_>,
        buf: &mut Vec<u8>,
        message: &[u8],
    ) -> Result<(), Fail> {
        let key = sessions::MailboxKey {
            id: &self.id,
            now_ns: self.now_ns,
            salt: &self.salt,
            seq: self.seq,
        };
        self.seq = self.seq.saturating_add(1);
        sessions::message_event(message, |event| {
            wire::store_caller_at(
                out,
                buf,
                format_args!("{key}"),
                event,
                sessions::MAILBOX_TTL_S,
            )
        })?;
        out.put_pod_tail(
            tag::SIGNAL,
            &SignalRec {
                flags: plane::LK_CALLER,
                _r: 0,
            },
            self.id.as_bytes(),
        )?;
        Ok(())
    }

    pub(super) fn id_val(&self) -> sessions::SessionId {
        self.id
    }
}

/// Extend the lifetime of an admitted session only while its exact row still exists.
pub(super) fn renew_session(scratch: &mut Vec<u8>, out: &mut Out<'_>, id: &str, expected: &[u8]) {
    let _ = crate::commit_writer::with_writer(scratch, |writer| {
        writer.pred_equals(format_args!("ses/{id}"), expected)?;
        writer.put(format_args!("ses/{id}"), expected, sessions::SESSION_TTL_S)?;
        writer.finish(out, SESSION_TOUCH_CHECK)
    });
}

impl Call {
    /// Append a best-effort renewal after the complete local result or FORWARD is in the reply.
    pub(crate) fn touch_session(&mut self, out: &mut Out<'_>) {
        let Some(ses) = self.ses.as_mut() else {
            return;
        };
        let Some(expected) = ses.session_touch.take() else {
            return;
        };
        renew_session(&mut self.scratch, out, &ses.id, &expected);
    }

    /// Answer this request itself, whatever its session says (a refusal of the session, a notice).
    pub(super) fn direct(
        &mut self,
        out: &mut Out<'_>,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        wire::respond(out, status, "application/json", body)
    }

    /// The message's answers are the session's from here on.
    fn serve(&mut self, to_mailbox: bool) {
        if let Some(ses) = self.ses.as_mut() {
            ses.serving = true;
            ses.to_mailbox = to_mailbox;
        }
    }

    /// The id the message in hand carries, to echo in a refusal.
    fn message_id(&self) -> Option<Raw> {
        self.ses
            .as_ref()?
            .message
            .as_ref()?
            .at("/id")
            .filter(|id| id.as_bytes() != b"null")
    }
}

/// The refusal of a session that cannot serve this request.
fn session_refusal(status: u32, id: Option<Raw>) -> Refusal {
    if status == sessions::STATUS_BAD_REQUEST {
        Refusal {
            status,
            id,
            code: crate::codec::CODE_HEADER_MISMATCH,
            message: "The `MCP-Protocol-Version` header does not name this session's revision."
                .into(),
            data: None,
        }
    } else {
        Refusal {
            status: sessions::STATUS_NOT_FOUND,
            id,
            code: crate::codec::CODE_INVALID_REQUEST,
            message: "No such session: it is unknown, ended or expired.".into(),
            data: None,
        }
    }
}

impl Mcp {
    /// Read an arrival on the endpoint as a session's: `true` when it was answered or is waiting on
    /// core, `false` when it is the stateless revision's and carries on as before.
    pub(super) fn session_arrival(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        call: &mut Call,
        body: &[u8],
        raw: &mut Option<Raw>,
        out: &mut Out<'_>,
    ) -> Result<bool, Fail> {
        let (arrival, written) = sessions::arrive_body(
            req.method.get(),
            req.query.get().trim_start_matches('?'),
            call.fields
                .iter()
                .filter(|(name, _)| name == "accept")
                .map(|(_, value)| value.as_str()),
            call.field(crate::adapt::H_SESSION_ID),
            call.fields
                .iter()
                .filter(|(name, _)| name == crate::codec::H_PROTOCOL_VERSION)
                .map(|(_, value)| value.as_str()),
            body,
        );
        *raw = written;
        let value = &*raw;
        match arrival {
            Arrival::Stateless => return Ok(false),
            Arrival::NotAllowed => {
                call.direct(
                    out,
                    sessions::STATUS_METHOD_NOT_ALLOWED,
                    crate::statement::method_not_allowed_body(),
                )?;
            }
            Arrival::Unknown => {
                let id = value
                    .as_ref()
                    .and_then(|v| v.at("/id"))
                    .filter(|id| id.as_bytes() != b"null");
                call.direct(
                    out,
                    sessions::STATUS_NOT_FOUND,
                    &session_refusal(sessions::STATUS_NOT_FOUND, id).body(),
                )?;
            }
            Arrival::Rejected(refusal)
                if refusal.id.is_none()
                    && refusal.code == crate::codec::CODE_UNSUPPORTED_PROTOCOL_VERSION =>
            {
                call.direct(out, refusal.status, &[])?;
            }
            Arrival::Rejected(refusal) => call.refuse(out, &refusal)?,
            Arrival::Notice => call.direct(out, STATUS_ACCEPTED, &[])?,
            Arrival::Open { id, revision } => {
                let mut ses = Ses::new(h, call.wall_ns);
                ses.opening = Some(Opening {
                    id: Raw::of(&id),
                    revision,
                    legacy: None,
                    caps: value.as_ref().and_then(sessions::initialize_caps_written),
                });
                call.ses = Some(ses);
                self.gather_open(h, call, out)?;
            }
            Arrival::OpenStream => self.open_stream(h, req, call, out)?,
            Arrival::Session {
                id,
                carriage,
                header,
                then,
            } => {
                let ses = Ses {
                    id,
                    carriage,
                    header,
                    then,
                    message: value.clone(),
                    ..Ses::new(h, call.wall_ns)
                };
                // The session id is the anonymous caller's caller reference: its records are
                // looked up under it (a foreign or guessed id finds nothing: 404).
                wire::handle(out, &ses.id)?;
                wire::lookup_caller_at(
                    out,
                    &mut call.scratch,
                    format_args!("{}", sessions::SessionKey(&ses.id)),
                )?;
                if call.project
                    && then == Then::Message
                    && value.as_ref().and_then(|v| v.text_at("/method")).as_deref()
                        == Some(crate::codec::METHOD_TOOLS_CALL)
                {
                    // Core accepts the conversation only here, before it answers the session lookup.
                    // The message is read in the revision its header names (none: `2024-11-05`).
                    let revision = ses.header.revision().unwrap_or(Revision::R2024_11_05);
                    let params = ses
                        .message
                        .as_ref()
                        .filter(|message| {
                            matches!(
                                crate::tool_arrival::request(message),
                                Ok(crate::tool_arrival::Envelope::Request { .. })
                            )
                        })
                        .and_then(|message| crate::adapt::raise(message, revision).ok())
                        .and_then(|raised| raised.at("/params"));
                    Self::project(params.as_ref(), out)?;
                }
                call.ses = Some(ses);
                call.stage = Stage::Session;
                call.waiting |= wait::SESSION;
            }
        }
        Ok(true)
    }

    /// The handshake asks core what the caller is entitled to, to answer from the discovery document.
    fn gather_open(&self, h: &Host, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        call.stage = Stage::Gathering;
        for (kind, name) in self.catalogue.grant_names() {
            call.ask_grant(out, kind, name)?;
        }
        if call.waiting == 0 {
            return self.finish_open(h, call, out);
        }
        Ok(())
    }

    /// The grants are in: answer `initialize` at the negotiated revision, opening a session record for it
    /// when it is the endpoint's.
    pub(super) fn finish_open(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(opening) = s.ses.as_mut().and_then(|ses| ses.opening.take()) else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| super::granted(&entitled, kind, name);
        let discovery = crate::answer::discover(&self.catalogue, &Raw::null(), &admit);
        let (mut rec, expected) = match opening.legacy {
            Some((rec, expected)) => (rec, Some(expected)),
            None => (SessionRec::new(opening.revision, false), None),
        };
        let initializing = rec.apps_mime_types.is_none();
        let apps = rec.initialize(
            opening.caps,
            self.section.servers.values().map(|def| &def.apps),
        );
        let Some(body) =
            sessions::initialize_answer(&opening.id, &discovery, opening.revision, apps)
        else {
            return Self::unavailable(s, out, Some(opening.id));
        };
        if let Some(expected) = expected {
            let fields: &[&str] = if initializing {
                &["caps", "apps_mime_types"]
            } else {
                &[]
            };
            return Self::session_store(
                s,
                out,
                rec,
                &expected,
                fields,
                SessionNext::Answer(Ok(body)),
            );
        }
        let Ok(raw) = h.random::<16>() else {
            return Self::unavailable(s, out, Some(opening.id));
        };
        let id = sessions::hex(&raw);
        wire::handle(out, &id)?;
        wire::store_caller_at(
            out,
            &mut s.scratch,
            format_args!("{}", sessions::SessionKey(&id)),
            &rec.encode(),
            sessions::SESSION_TTL_S,
        )?;
        s.stage = Stage::Answered;
        s.responded = true;
        out.put_pod(
            tag::RESPOND,
            &Respond {
                status: 200,
                flags: 0,
            },
        )?;
        out.put_pair(generic::PAIR, "content-type", b"application/json")?;
        out.put_pair(generic::PAIR, crate::adapt::H_SESSION_ID, id.as_bytes())?;
        out.put(tag::BODY, &body)?;
        out.put(tag::END, &[])?;
        Ok(())
    }

    /// A session that could not be opened.
    fn unavailable(s: &mut Call, out: &mut Out<'_>, id: Option<Raw>) -> Result<(), Fail> {
        let refusal = Refusal {
            status: 503,
            id,
            code: crate::codec::CODE_INTERNAL,
            message: "A session could not be opened.".into(),
            data: None,
        };
        s.refuse(out, &refusal)
    }

    /// The `2024-11-05` client's GET: a session record, then a response that stays open, whose first event
    /// names the message address, held by DETACH under the session's key and woken to read its mailbox.
    fn open_stream(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        call: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if call.output {
            return super::refuse_unscreened(call, out);
        }
        let Ok(raw) = h.random::<16>() else {
            return Self::unavailable(call, out, None);
        };
        if call.principal == crate::ask::UNGOVERNED
            && !self
                .ungoverned_stream_noted
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            h.log_error(
                busbar_plugin_sdk::host::level::WARN,
                sessions::UNGOVERNED_STREAM,
                "an MCP 2024-11-05 event stream opened on the ungoverned chain: every caller is one owner, so a session id isolates nothing between callers",
            );
        }
        let Some(slot) = self.streams.hold(&call.principal) else {
            let refusal = self.streams.refusal_for(&call.principal, None);
            return call.direct(out, refusal.status, &refusal.body());
        };
        let id = sessions::hex(&raw);
        let rec = SessionRec::new(Revision::R2024_11_05, true);
        wire::handle(out, &id)?;
        wire::store_caller_at(
            out,
            &mut call.scratch,
            format_args!("{}", sessions::SessionKey(&id)),
            &rec.encode(),
            sessions::SESSION_TTL_S,
        )?;
        out.put_pod(
            tag::RESPOND,
            &Respond {
                status: 200,
                flags: 0,
            },
        )?;
        out.put_pair(generic::PAIR, "content-type", b"text/event-stream")?;
        out.put_pair(generic::PAIR, "cache-control", b"no-cache")?;
        let mount = req.path.get().split('?').next().unwrap_or_default();
        sessions::opening_event(mount, &id, |event| out.put(tag::BODY, event))?;
        out.put_pod_tail(
            tag::DETACH,
            &DetachRec {
                ttl_s: sessions::SESSION_TTL_S,
                flags: 0,
                _r: 0,
            },
            id.as_bytes(),
        )?;
        out.put_pod(
            tag::WAKE_AT,
            &WakeAt {
                mono_ns: h.mono_ns().saturating_add(sessions::POLL_NS),
            },
        )?;
        let mut ses = Ses::new(h, call.wall_ns);
        ses.id = sessions::SessionId::new(&id).ok_or_else(Fail::unsupported)?;
        self.stream_adopt(call, slot, id, h.mono_ns());
        ses.stream = Some(Stream { armed: true });
        call.ses = Some(ses);
        call.stage = Stage::Answered;
        call.responded = true;
        Ok(())
    }

    /// Core's answer to the session record's LOOKUP, or to the DELETE's COMMIT.
    pub(super) fn session_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        committed: Option<u32>,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let id = ses_id(s);
        let mut found = None;
        for rec in Records::new(bytes).flatten() {
            if rec.tag != tag::LOOKUP_HIT {
                continue;
            }
            if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                if let Some((name, value)) = usize::try_from(head.key_len)
                    .ok()
                    .and_then(|n| tail.split_at_checked(n))
                {
                    if sessions::SessionKey(&id).names(name) {
                        found = SessionRec::decode(value).map(|rec| (rec, value));
                    }
                }
            }
        }
        if flags & plane::P_COMMITTED != 0 {
            s.waiting &= !wait::COMMIT;
            if let Some((next, rec)) = s.ses.as_mut().and_then(|ses| ses.after_write.take()) {
                match committed {
                    Some(commit::APPLIED) => {
                        return match next {
                            SessionNext::Message(step) => self.session_step(h, s, step, &rec, out),
                            SessionNext::Answer(Ok(body)) => s.answer(out, 200, &body),
                            SessionNext::Answer(Err(refusal)) => s.refuse(out, &refusal),
                        };
                    }
                    Some(commit::CONFLICT) => {
                        // A concurrent write changed the record. Retry from the current record.
                        if let Some(ses) = s.ses.as_mut().filter(|ses| ses.write_retries < 3) {
                            ses.write_retries += 1;
                            s.waiting |= wait::SESSION;
                            return wire::lookup_caller_at(
                                out,
                                &mut s.scratch,
                                format_args!("{}", sessions::SessionKey(&id)),
                            );
                        }
                    }
                    _ => {}
                }
                let refusal = Refusal {
                    status: 503,
                    id: s.message_id(),
                    code: crate::codec::CODE_INTERNAL,
                    message: "The session update could not be committed.".into(),
                    data: None,
                };
                return if rec.legacy {
                    s.refuse(out, &refusal)
                } else {
                    s.direct(out, refusal.status, &refusal.body())
                };
            }
            // A DELETE applied, or the session was already gone.
            return if committed == Some(commit::APPLIED) {
                s.direct(out, 200, &[])
            } else {
                self.session_refused(s, sessions::STATUS_NOT_FOUND, out)
            };
        }
        if flags & plane::P_LOOKUP == 0 {
            return Ok(());
        }
        s.waiting &= !wait::SESSION;
        let Some((rec, expected)) = found else {
            return self.session_refused(s, sessions::STATUS_NOT_FOUND, out);
        };
        let Some((carriage, header, then)) = s.ses.as_ref().map(|x| (x.carriage, x.header, x.then))
        else {
            return Ok(());
        };
        let revision = match sessions::admits(&rec, carriage, header) {
            Ok(revision) => revision,
            Err(status) => return self.session_refused(s, status, out),
        };
        match then {
            Then::Delete => {
                crate::commit_writer::key_into(
                    &mut s.scratch,
                    format_args!("{}", sessions::SessionKey(&id)),
                )?;
                let key = std::str::from_utf8(&s.scratch).map_err(|_| Fail::unsupported())?;
                wire::commit_redeem(out, super::COMMIT_CHECK, key, None)?;
                s.waiting |= wait::COMMIT;
                Ok(())
            }
            Then::Message => self.session_message(h, s, rec, expected, revision, out),
            Then::Stream => self.stream_open(h, s, &id, revision, out),
        }
    }

    /// A session that cannot serve this request answers it plainly (never through the session's shape).
    pub(super) fn session_refused(
        &self,
        s: &mut Call,
        status: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let refusal = session_refusal(status, s.message_id());
        s.direct(out, status, &refusal.body())
    }

    /// Apply an edit only to the session bytes used to compute it.
    fn session_store(
        s: &mut Call,
        out: &mut Out<'_>,
        rec: SessionRec,
        expected: &[u8],
        fields: &[&'static str],
        next: SessionNext,
    ) -> Result<(), Fail> {
        let Some(ses) = s.ses.as_mut() else {
            return Ok(());
        };
        let value = rec
            .edit_fields(expected, fields)
            .ok_or_else(Fail::unsupported)?;
        let mut writer = crate::commit_writer::CommitWriter::new(&mut s.scratch);
        writer.pred_equals(format_args!("ses/{}", ses.id), expected)?;
        writer.put(
            format_args!("ses/{}", ses.id),
            &value,
            sessions::SESSION_TTL_S,
        )?;
        writer.finish(out, super::COMMIT_CHECK)?;
        ses.after_write = Some((next, rec));
        s.stage = Stage::Session;
        s.waiting |= wait::COMMIT;
        Ok(())
    }

    /// The session's message, found in its session. Process it under the loaded record and renew
    /// that record's idle clock.
    fn session_message(
        &self,
        h: &Host,
        s: &mut Call,
        mut rec: SessionRec,
        expected: &[u8],
        revision: Revision,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let step = sessions::step(
            s.ses.as_ref().and_then(|ses| ses.message.as_ref()),
            rec.legacy,
            revision,
        );
        match step {
            Step::Refuse(refusal)
                if !rec.legacy && revision == Revision::R2025_11_25 && refusal.id.is_none() =>
            {
                s.direct(out, refusal.status, &sessions::unidentified_error(&refusal))
            }
            Step::Initialize { id, caps } if rec.legacy => {
                s.serve(true);
                if let Some(ses) = s.ses.as_mut() {
                    ses.opening = Some(Opening {
                        id: Raw::of(&id),
                        revision,
                        legacy: Some((rec, Vec::from(expected))),
                        caps,
                    });
                }
                self.gather_open(h, s, out)
            }
            Step::State { id, method, params } => {
                s.serve(rec.legacy);
                let (fields, answer) =
                    match sessions::state_verb(&mut rec, &id, method, params.as_ref()) {
                        Ok([]) if !rec.legacy => {
                            if let Some(ses) = s.ses.as_mut() {
                                ses.session_touch = Some(Vec::from(expected));
                            }
                            return s.answer(out, 200, &sessions::empty_result(&id));
                        }
                        Ok(fields) => (fields, Ok(sessions::empty_result(&id))),
                        Err(refusal) if !rec.legacy => return s.refuse(out, &refusal),
                        Err(refusal) => (&[][..], Err(refusal)),
                    };
                Self::session_store(s, out, rec, expected, fields, SessionNext::Answer(answer))
            }
            step if rec.legacy && !matches!(step, Step::Dispatch(_)) => {
                Self::session_store(s, out, rec, expected, &[], SessionNext::Message(step))
            }
            step => {
                if let Some(ses) = s.ses.as_mut() {
                    ses.session_touch = Some(Vec::from(expected));
                }
                self.session_step(h, s, step, &rec, out)
            }
        }
    }

    fn session_step(
        &self,
        h: &Host,
        s: &mut Call,
        step: Step,
        rec: &SessionRec,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let legacy = rec.legacy;
        if let Some(ses) = s.ses.as_mut() {
            ses.message = None;
        }
        match step {
            Step::Accepted => s.direct(out, STATUS_ACCEPTED, &[]),
            Step::RootsChanged => {
                s.rotate_roots(h, out)?;
                s.direct(out, STATUS_ACCEPTED, &[])
            }
            Step::Ping(id) => {
                s.serve(legacy);
                s.answer(out, 200, &sessions::empty_result(&id))
            }
            Step::State { .. } => Err(Fail::unsupported()),
            Step::Refuse(refusal) => {
                s.serve(legacy);
                s.refuse(out, &refusal)
            }
            Step::Dispatch(value) => {
                s.revision = rec.revision();
                s.serve(legacy);
                s.apps_session = rec.apps_session(ses_id(s));
                s.session_caps.clone_from(&rec.caps);
                let mut value = *value;
                if let Some(caps) = rec.caps.as_ref() {
                    sessions::with_session_caps(&mut value, caps);
                }
                if let Some(level) = rec.log.as_deref() {
                    sessions::with_session_log_level(&mut value, level);
                }
                self.dispatch_in_session(h, s, &Raw::of(&value), out)
            }
            Step::AskReply { id, body } => {
                s.revision = rec.revision();
                s.serve(legacy);
                let ses_key = ses_id(s);
                s.sse_ask_reply = Some(super::SseAskReply {
                    id,
                    body,
                    pending: None,
                });
                s.stage = Stage::AskReply;
                s.waiting |= wait::LOOKUP;
                wire::lookup_caller_at(
                    out,
                    &mut s.scratch,
                    format_args!("{}", sessions::AskReplyKey(&ses_key, &id)),
                )
            }
            Step::Initialize { .. } => Err(Fail::unsupported()),
        }
    }

    /// A raised message goes to the one dispatch. A session client sends none of the head fields the
    /// stateless revision mirrors, so its own are dropped and the message's are stated from the message.
    fn dispatch_in_session(
        &self,
        h: &Host,
        s: &mut Call,
        message: &Raw,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.fields.truncate(s.mirrored_at);
        if message.text_at("/method").as_deref() == Some(crate::codec::METHOD_TOOLS_CALL) {
            let name = message.text_at("/params/name");
            let schema = name
                .and_then(|name| self.projected_tool(s, &name))
                .and_then(|entry| entry.input_raw.as_ref());
            crate::adapt::param_mirror(
                schema,
                message.at("/params/arguments").as_ref(),
                |suffix, text| {
                    let mut name = crate::cold::owned!("mcp-param-{suffix}");
                    name.make_ascii_lowercase();
                    let mut value = String::new();
                    crate::client::jsonrpc::write_sentinel(&mut value, text);
                    s.fields.push((name, value));
                },
            );
        }
        self.proceed(h, s, Some(message), out)
    }

    /// Core's pieces for a held legacy stream: a signal or the timer reads the mailbox, the mailbox's
    /// entries are written to the stream in order and dropped, and the client going ends the session.
    pub(super) fn stream_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let id = ses_id(s);
        let Some(armed) = s
            .ses
            .as_mut()
            .and_then(|ses| ses.stream.as_mut())
            .map(|stream| &mut stream.armed)
        else {
            return Ok(());
        };
        if flags & plane::P_CLIENT_GONE != 0 {
            wire::delete_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", sessions::SessionKey(&id)),
            )?;
            out.put(tag::FINISH, &[])?;
            return Ok(());
        }
        if flags & plane::P_LOOKUP != 0 {
            let mut taken = 0u32;
            for rec in Records::new(bytes).flatten() {
                if rec.tag != tag::LOOKUP_HIT {
                    continue;
                }
                let Ok((head, tail)) = rec.pod_tail::<LookupHit>() else {
                    continue;
                };
                let Some((key, frame)) = usize::try_from(head.key_len)
                    .ok()
                    .and_then(|n| tail.split_at_checked(n))
                else {
                    continue;
                };
                if !sessions::MailboxPrefix(&id).holds(key) {
                    continue;
                }
                taken += 1;
                out.put(tag::BODY, frame)?;
                out.put_pod_tail(
                    tag::DELETE,
                    &U32Rec {
                        value: plane::LK_CALLER,
                        _r: 0,
                    },
                    key,
                )?;
            }
            // A full poll may have left more behind: look again at once, otherwise a tick away.
            if !*armed || taken >= sessions::POLL_LIMIT {
                *armed = true;
                let wait_ns = if taken >= sessions::POLL_LIMIT {
                    0
                } else {
                    sessions::POLL_NS
                };
                out.put_pod(
                    tag::WAKE_AT,
                    &WakeAt {
                        mono_ns: h.mono_ns().saturating_add(wait_ns),
                    },
                )?;
            }
            return Ok(());
        }
        if flags & plane::P_TIMER != 0 {
            *armed = false;
        }
        if flags & (plane::P_SIGNAL | plane::P_TIMER) != 0 {
            wire::lookup_prefix_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", sessions::MailboxPrefix(&id)),
                sessions::POLL_LIMIT,
            )?;
        }
        Ok(())
    }
}

/// The id of the session a call is in (empty when it is in none).
pub(super) fn ses_id(s: &Call) -> sessions::SessionId {
    s.ses.as_ref().map(|x| x.id).unwrap_or_default()
}
