// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Session lifecycle flows: `initialize`, session lookup/commit, `DELETE`, and detached `2024-11-05` SSE mailboxes.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{
    self, tag, CommittedRec, DetachRec, PlaneReq, Respond, SignalRec, WakeAt,
};
use busbar_plugin_sdk::records::{commit, tag as generic, Out, U32Rec, Writer};

use super::streams::lookup_rows;
use super::{wait, Call, Stage};
use crate::answer::STATUS_ACCEPTED;
use crate::raw::Raw;
use crate::revision::Revision;
use crate::sessions::{self, Arrival, Carriage, SessionRec, Step, Then};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tool_ops::OP_TOOL_CALL;
use crate::tool_tasks::Ops as _;
use crate::wire;
use crate::Mcp;

/// Distinct commit check id so best-effort idle renewal does not collide with awaited commits (check 1).
pub(super) const SESSION_TOUCH_CHECK: u32 = 2;

#[derive(Debug)]
struct Opening {
    id: Raw,
    revision: Revision,
    /// Present on the legacy message address; endpoint initialization mints a new record.
    legacy: Option<(SessionRec, Vec<u8>)>,
    caps: Option<Raw>,
}

#[derive(Debug)]
enum SessionNext {
    Message(Step),
    Answer(Result<Vec<u8>, Refusal>),
    /// The new session's record is stored: its `initialize` is answered with its id.
    Opened {
        id: Raw,
        body: Vec<u8>,
    },
    /// The new `2024-11-05` session's record is stored: its stream opens at this mount path.
    Stream {
        slot: crate::stream_quota::Slot,
        mount: String,
    },
}

#[derive(Debug)]
struct Stream {
    armed: bool,
    /// Events in parts, whose parts have been asked for.
    parted: Vec<Parted>,
}

/// One mailbox event too large for a record.
#[derive(Debug)]
struct Parted {
    prefix: String,
    count: usize,
    /// What the caller is told when not every part is there.
    lost: String,
}

/// How the host settled the commit an answer waited on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    Applied,
    Conflict,
    /// The host keeps this instance's records in memory, where no commit runs.
    NoStore,
    Failed,
}

impl Settled {
    fn of(done: Option<CommittedRec>) -> Self {
        match done.map(|done| (done.status, done.outcome)) {
            Some((0, commit::APPLIED)) => Settled::Applied,
            Some((0, commit::CONFLICT)) => Settled::Conflict,
            Some((busbar_plugin_sdk::fail::refused::R_UNSUPPORTED, _)) => Settled::NoStore,
            _ => Settled::Failed,
        }
    }
}

#[derive(Debug)]
pub(super) struct Ses {
    id: sessions::SessionId,
    carriage: Carriage,
    header: crate::revision::VersionHeader,
    then: Then,
    message: Option<Raw>,
    opening: Option<Opening>,
    after_write: Option<(SessionNext, SessionRec)>,
    write_retries: u8,
    /// Exact admitted record bytes for conditional idle renewal at dispatch.
    pub(super) session_touch: Option<Vec<u8>>,
    serving: bool,
    to_mailbox: bool,
    salt: String,
    seq: u32,
    now_ns: u64,
    stream: Option<Stream>,
}

impl Ses {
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

    pub(super) fn serving(&self) -> bool {
        self.serving
    }

    pub(super) fn delivers_to_mailbox(&self) -> bool {
        self.serving && self.to_mailbox
    }

    pub(super) fn opening(&self) -> bool {
        self.opening.is_some()
    }

    pub(super) fn has_open_work(&self) -> bool {
        self.stream.is_some() || self.after_write.is_some() || self.opening.is_some()
    }

    pub(super) fn deliver(
        &mut self,
        out: &mut impl Writer,
        buf: &mut Vec<u8>,
        status: u32,
        body: &[u8],
        tool_revision: Option<Revision>,
        upstream_body: Option<&[u8]>,
    ) -> Result<(), Fail> {
        let (status, body) = sessions::lowered(status, body, tool_revision);
        if !self.to_mailbox {
            if upstream_body.is_some_and(|up| !up.is_empty() && up == body.as_ref()) {
                return wire::respond_unchanged(out, status, "application/json");
            }
            return wire::respond(out, status, "application/json", &body);
        }
        self.post(out, buf, &body)?;
        wire::respond(out, STATUS_ACCEPTED, "application/json", &[])
    }

    pub(super) fn post(
        &mut self,
        out: &mut impl Writer,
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
        let mut store = |key: std::fmt::Arguments<'_>, value: &[u8]| {
            wire::store_caller_at(out, buf, key, value, sessions::MAILBOX_TTL_S)
        };
        sessions::message_event(message, |event| {
            if event.len() <= sessions::RECORD_MAX {
                return store(format_args!("{key}"), event);
            }
            let lost = sessions::undelivered(message);
            let parts = event.chunks(sessions::MAILBOX_PART);
            let count = parts.len();
            if count > sessions::MAILBOX_PARTS as usize {
                return store(format_args!("{key}"), lost.as_bytes());
            }
            for (n, part) in parts.enumerate() {
                store(format_args!("{}{n:04}", sessions::PartsPrefix(&key)), part)?;
            }
            // Last, so that a stream which finds it finds every part.
            store(
                format_args!("{key}"),
                sessions::parts_notice(count, &lost).as_bytes(),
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

/// Conditionally renews session TTL only while the exact admitted record bytes still match.
pub(super) fn renew_session(scratch: &mut Vec<u8>, out: &mut Out<'_>, id: &str, expected: &[u8]) {
    let _ = crate::commit_writer::with_writer(scratch, |writer| {
        writer.pred_equals(format_args!("ses/{id}"), expected)?;
        writer.put(format_args!("ses/{id}"), expected, sessions::SESSION_TTL_S)?;
        writer.finish(out, SESSION_TOUCH_CHECK)
    });
}

impl Call {
    pub(crate) fn touch_session(&mut self, out: &mut Out<'_>) {
        let Some(ses) = self.ses.as_mut() else {
            return;
        };
        let Some(expected) = ses.session_touch.take() else {
            return;
        };
        self.defer_close = true;
        renew_session(&mut self.scratch, out, &ses.id, &expected);
    }

    pub(super) fn direct(
        &mut self,
        out: &mut impl Writer,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        wire::respond(out, status, "application/json", body)
    }

    fn serve(&mut self, to_mailbox: bool) {
        if let Some(ses) = self.ses.as_mut() {
            ses.serving = true;
            ses.to_mailbox = to_mailbox;
        }
    }

    fn message_id(&self) -> Option<Raw> {
        self.ses
            .as_ref()?
            .message
            .as_ref()?
            .at("/id")
            .filter(|id| id.as_bytes() != b"null")
    }
}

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
    /// Handles session-bearing arrivals; returns `false` for stateless requests.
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
                .filter(|(name, _)| name.as_ref() == "accept")
                .map(|(_, value)| value.as_str()),
            call.field(crate::adapt::H_SESSION_ID),
            call.fields
                .iter()
                .filter(|(name, _)| name.as_ref() == crate::codec::H_PROTOCOL_VERSION)
                .map(|(_, value)| value.as_str()),
            body,
        );
        *raw = written;
        let value = &*raw;
        match arrival {
            Arrival::Stateless => return Ok(false),
            Arrival::NotAllowed => {
                call.stage = Stage::Answered;
                call.responded = true;
                out.put_pod(
                    tag::RESPOND,
                    &Respond {
                        status: sessions::STATUS_METHOD_NOT_ALLOWED,
                        flags: 0,
                    },
                )?;
                out.put_pair(generic::PAIR, "allow", b"GET, POST, DELETE")?;
                out.put_pair(generic::PAIR, "content-type", b"application/json")?;
                out.put(tag::BODY, crate::statement::method_not_allowed_body())?;
                out.put(tag::END, &[])?;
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
                    id,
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
                // Bind anonymous caller scope to the session id so guessed/foreign ids miss (404).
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
                    // Core only accepts projection before the session lookup reply; parse with header revision (default 2024-11-05).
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
        if rec.encode().len() > sessions::RECORD_MAX {
            let refusal = Refusal {
                status: sessions::STATUS_BAD_REQUEST,
                id: Some(opening.id),
                code: crate::codec::CODE_INVALID_PARAMS,
                message: "`params.capabilities` is larger than a session can keep.".into(),
                data: None,
            };
            return s.refuse(out, &refusal);
        }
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
        let next = SessionNext::Opened {
            id: opening.id,
            body,
        };
        Self::session_create(s, out, &sessions::hex(&raw), rec, next)
    }

    /// Stores a new session's record; `next` happens once the host says it is there.
    fn session_create(
        s: &mut Call,
        out: &mut Out<'_>,
        id: &str,
        rec: SessionRec,
        next: SessionNext,
    ) -> Result<(), Fail> {
        let Some(ses) = s.ses.as_mut() else {
            return Ok(());
        };
        ses.id = sessions::SessionId::new(id).ok_or_else(Fail::unsupported)?;
        wire::handle(out, id)?;
        crate::commit_writer::with_writer(&mut s.scratch, |writer| {
            writer.pred_absent(format_args!("ses/{id}"))?;
            writer.put(
                format_args!("ses/{id}"),
                &rec.encode(),
                sessions::SESSION_TTL_S,
            )?;
            writer.finish(out, super::COMMIT_CHECK)
        })?;
        ses.after_write = Some((next, rec));
        s.stage = Stage::Session;
        s.waiting |= wait::COMMIT;
        s.defer_close = true;
        Ok(())
    }

    /// How the record of a new session settled. Without a store there is no commit, and the record
    /// lives in this process as an ordinary write.
    fn session_created(
        s: &mut Call,
        out: &mut Out<'_>,
        rec: &SessionRec,
        settled: Settled,
    ) -> Result<bool, Fail> {
        if settled == Settled::NoStore {
            let id = ses_id(s);
            s.defer_close = true;
            wire::store_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", sessions::SessionKey(&id)),
                &rec.encode(),
                sessions::SESSION_TTL_S,
            )?;
            return Ok(true);
        }
        Ok(settled == Settled::Applied)
    }

    fn session_opened(s: &mut Call, out: &mut Out<'_>, body: &[u8]) -> Result<(), Fail> {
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
        out.put_pair(
            generic::PAIR,
            crate::adapt::H_SESSION_ID,
            ses_id(s).as_bytes(),
        )?;
        out.put(tag::BODY, body)?;
        out.put(tag::END, &[])?;
        Ok(())
    }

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
        let mount = req.path.get().split('?').next().unwrap_or_default();
        let next = SessionNext::Stream {
            slot,
            mount: crate::cold::owned!("{mount}"),
        };
        call.ses = Some(Ses::new(h, call.wall_ns));
        let rec = SessionRec::new(Revision::R2024_11_05, true);
        Self::session_create(call, out, &sessions::hex(&raw), rec, next)
    }

    /// Open the `2024-11-05` stream of a session whose record is stored.
    fn stream_opened(
        &self,
        h: &Host,
        call: &mut Call,
        slot: crate::stream_quota::Slot,
        mount: &str,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let id = crate::cold::owned!("{}", ses_id(call).as_str());
        out.put_pod(
            tag::RESPOND,
            &Respond {
                status: 200,
                flags: 0,
            },
        )?;
        out.put_pair(generic::PAIR, "content-type", b"text/event-stream")?;
        out.put_pair(generic::PAIR, "cache-control", b"no-cache")?;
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
        let now_ns = h.mono_ns();
        out.put_pod(
            tag::WAKE_AT,
            &WakeAt {
                mono_ns: now_ns.saturating_add(sessions::POLL_NS),
            },
        )?;
        self.stream_adopt(call, slot, id, now_ns);
        if let Some(ses) = call.ses.as_mut() {
            ses.stream = Some(Stream {
                armed: true,
                parted: Vec::new(),
            });
        }
        call.stage = Stage::Answered;
        call.responded = true;
        Ok(())
    }

    /// What waited on a session record's commit goes on, or is refused, as the host settled it.
    fn session_settled(
        &self,
        h: &Host,
        s: &mut Call,
        settled: Settled,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let id = ses_id(s);
        let Some((next, rec)) = s.ses.as_mut().and_then(|ses| ses.after_write.take()) else {
            return self.session_deleted(s, &id, settled, out);
        };
        let next = match next {
            SessionNext::Opened { id, body } => {
                return if Self::session_created(s, out, &rec, settled)? {
                    Self::session_opened(s, out, &body)
                } else {
                    Self::unavailable(s, out, Some(id))
                };
            }
            SessionNext::Stream { slot, mount } => {
                return if Self::session_created(s, out, &rec, settled)? {
                    self.stream_opened(h, s, slot, &mount, out)
                } else {
                    Self::unavailable(s, out, None)
                };
            }
            SessionNext::Message(step)
                if settled == Settled::Applied || Self::session_created(s, out, &rec, settled)? =>
            {
                return self.session_step(h, s, step, &rec, out);
            }
            SessionNext::Message(_) => None,
            SessionNext::Answer(answer) => Some(answer),
        };
        if settled == Settled::NoStore
            && next.is_some()
            && Self::session_created(s, out, &rec, settled)?
        {
            if let Some(answer) = next {
                return match answer {
                    Ok(body) => s.answer(out, 200, &body),
                    Err(refusal) => s.refuse(out, &refusal),
                };
            }
        }
        match (settled, next) {
            (Settled::Applied, Some(Ok(body))) => return s.answer(out, 200, &body),
            (Settled::Applied, Some(Err(refusal))) => return s.refuse(out, &refusal),
            (Settled::Conflict, _) => {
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
        if rec.legacy {
            s.refuse(out, &refusal)
        } else {
            s.direct(out, refusal.status, &refusal.body())
        }
    }

    /// Answer `DELETE`: only a record that was no longer there is a session not found.
    fn session_deleted(
        &self,
        s: &mut Call,
        id: &str,
        settled: Settled,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match settled {
            Settled::Applied => s.direct(out, 200, &[]),
            Settled::Conflict => self.session_refused(s, sessions::STATUS_NOT_FOUND, out),
            Settled::NoStore => {
                s.defer_close = true;
                wire::delete_caller_at(
                    out,
                    &mut s.scratch,
                    format_args!("{}", sessions::SessionKey(id)),
                )?;
                s.direct(out, 200, &[])
            }
            Settled::Failed => {
                let refusal = Refusal {
                    status: 503,
                    id: None,
                    code: crate::codec::CODE_INTERNAL,
                    message: "The session could not be ended. It is still open.".into(),
                    data: None,
                };
                s.direct(out, refusal.status, &refusal.body())
            }
        }
    }

    pub(super) fn session_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        committed: Option<CommittedRec>,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_COMMITTED != 0 {
            s.waiting &= !wait::COMMIT;
            return self.session_settled(h, s, Settled::of(committed), out);
        }
        if flags & plane::P_LOOKUP == 0 {
            return Ok(());
        }
        s.waiting &= !wait::SESSION;
        let id = ses_id(s);
        let found = lookup_rows(bytes)
            .filter(|(name, _)| sessions::SessionKey(&id).names(name))
            .last()
            .and_then(|(_, value)| SessionRec::decode(value).map(|rec| (rec, value)));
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

    pub(super) fn session_refused(
        &self,
        s: &mut Call,
        status: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let refusal = session_refusal(status, s.message_id());
        s.direct(out, status, &refusal.body())
    }

    /// Conditionally writes the updated session only if `expected` still matches.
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
        s.defer_close = true;
        Ok(())
    }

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
                        id,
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
            Step::Dispatch(mut value) => {
                s.revision = rec.revision();
                s.serve(legacy);
                s.apps_session = rec.apps_session(ses_id(s));
                // The capabilities its `initialize` declared travel beside the message, not in it.
                s.session_caps.clone_from(&rec.caps);
                if let Some(level) = rec.log.as_deref() {
                    sessions::with_session_log_level(&mut value, level);
                }
                self.dispatch_in_session(h, s, &value, out)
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

    /// Drops client-supplied stateless mirror headers and synthesizes them from the raised session message.
    fn dispatch_in_session(
        &self,
        h: &Host,
        s: &mut Call,
        message: &Raw,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.fields.truncate(s.mirrored_at);
        if message.text_at("/method").as_deref() == Some(crate::codec::METHOD_TOOLS_CALL) {
            let arguments = message.at("/params/arguments");
            self.mirror_arguments(s, message.text_at("/params/name"), arguments.as_ref());
        }
        self.proceed(h, s, Some(message), out)
    }

    /// The parameter headers of a tool call that arrived with none of its own.
    pub(crate) fn mirror_params(&self, s: &mut Call) {
        if !matches!(&s.disposition, Some(Disposition::Request { row, .. }) if row.op == OP_TOOL_CALL)
        {
            return;
        }
        let params = s.params.take();
        self.mirror_params_of(s, params.as_ref());
        s.params = params;
    }

    /// Replace the call's parameter headers with those `params` mirrors into.
    pub(crate) fn mirror_params_of(&self, s: &mut Call, params: Option<&Raw>) {
        s.fields.truncate(s.mirrored_at);
        if let Some(params) = params {
            let arguments = params.at("/arguments");
            self.mirror_arguments(s, params.text_at("/name"), arguments.as_ref());
        }
    }

    fn mirror_arguments(
        &self,
        s: &mut Call,
        name: Option<std::borrow::Cow<'_, str>>,
        arguments: Option<&Raw>,
    ) {
        let schema = name
            .and_then(|name| self.projected_tool(s, &name))
            .and_then(|entry| entry.input_raw.as_ref());
        crate::adapt::param_mirror(schema, arguments, |suffix, text| {
            let mut name = crate::cold::owned!("mcp-param-{suffix}");
            name.make_ascii_lowercase();
            let mut value = String::new();
            crate::client::jsonrpc::write_sentinel(&mut value, text);
            s.fields.push((std::borrow::Cow::Owned(name), value));
        });
    }

    pub(super) fn stream_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let id = ses_id(s);
        let Some(stream) = s.ses.as_mut().and_then(|ses| ses.stream.as_mut()) else {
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
            // The parts asked for last time are all in this answer, each event's in order.
            for parted in std::mem::take(&mut stream.parted) {
                let parts = || {
                    lookup_rows(bytes).filter(|(key, _)| key.starts_with(parted.prefix.as_bytes()))
                };
                if parts().count() == parted.count {
                    for (_, part) in parts() {
                        out.put(tag::BODY, part)?;
                    }
                } else if !parted.lost.is_empty() {
                    out.put(tag::BODY, parted.lost.as_bytes())?;
                }
                for (key, _) in parts() {
                    drop_row(out, key)?;
                }
            }
            let mut taken = 0u32;
            for (key, event) in lookup_rows(bytes) {
                if !sessions::MailboxPrefix(&id).holds(key) {
                    continue;
                }
                taken += 1;
                let parted = sessions::read_parts_notice(event)
                    .and_then(|notice| Some((sessions::parts_prefix(key)?, notice)));
                if let Some((prefix, (count, lost))) = parted {
                    wire::lookup_prefix_caller(out, &prefix, sessions::MAILBOX_PARTS)?;
                    stream.parted.push(Parted {
                        prefix,
                        count,
                        lost: crate::cold::owned!("{lost}"),
                    });
                } else {
                    out.put(tag::BODY, event)?;
                }
                drop_row(out, key)?;
            }
            // A full poll may have left more behind: look again at once, otherwise a tick away.
            if !stream.armed || taken >= sessions::POLL_LIMIT {
                stream.armed = true;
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
            stream.armed = false;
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

/// Delete one record of the caller's by its key as written.
fn drop_row(out: &mut Out<'_>, key: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::DELETE,
        &U32Rec {
            value: plane::LK_CALLER,
            _r: 0,
        },
        key,
    )?;
    Ok(())
}

pub(super) fn ses_id(s: &Call) -> sessions::SessionId {
    s.ses.as_ref().map(|x| x.id).unwrap_or_default()
}
