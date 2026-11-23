// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION FLOWS of the `Plane` impl: `initialize` opening a session record, a request found in its
//! session, the session's DELETE, the legacy `2024-11-05` event stream (a detached response that collects
//! its answers from a mailbox of records). The rules and words are `sessions`; this writes the records.

use busbar_contract::json::{self, JsonValueTrait as _, Value};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, CommittedRec, DetachRec, LookupHit, LookupRec, PlaneReq, Respond, SignalRec, WakeAt,
};
use busbar_plugin_abi::records::{commit, tag as generic, Out, Records, U32Rec, Writer};

use super::{wait, Call, Stage};
use crate::answer::STATUS_ACCEPTED;
use crate::raw::Raw;
use crate::revision::{self, Revision};
use crate::sessions::{self, Arrival, Carriage, SessionRec, Step, Then};
use crate::tool_arrival::Refusal;
use crate::wire;
use crate::Mcp;

/// The handshake a session answer waits on: `initialize`, answered from the discovery document.
#[derive(Debug)]
struct Opening {
    id: Raw,
    revision: Revision,
    /// A new session is opened for it (the endpoint), rather than the legacy session it arrived in.
    mint: bool,
    /// The capabilities the client declared, as written, kept on the session it opens.
    caps: Option<Raw>,
}

/// A legacy stream held open: whether its poll timer is set.
#[derive(Debug)]
struct Stream {
    armed: bool,
}

/// What a call knows of its session.
#[derive(Debug)]
pub(super) struct Ses {
    id: String,
    carriage: Carriage,
    header: Option<String>,
    then: Then,
    /// The message the session record is being read for, as written.
    message: Option<Raw>,
    opening: Option<Opening>,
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
            id: String::new(),
            carriage: Carriage::Endpoint,
            header: None,
            then: Then::Message,
            message: None,
            opening: None,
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
            id: String::new(),
            carriage: Carriage::Endpoint,
            header: None,
            then: Then::Message,
            message: None,
            opening: None,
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

    pub(super) fn mailbox(&self) -> bool {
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
    ) -> Result<(), Fail> {
        let (status, body) = sessions::lowered(status, body);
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
        let key = sessions::mailbox_key(&self.id, self.now_ns, &self.salt, self.seq);
        self.seq = self.seq.saturating_add(1);
        sessions::message_event(message, |event| {
            wire::store_caller(out, buf, &key, event, sessions::MAILBOX_TTL_S)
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
}

impl Call {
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
        let message = self.ses.as_ref()?.message.as_ref()?.as_bytes();
        let busbar_contract::spans::Resolved::Found(span) =
            busbar_contract::spans::resolve_pointer(message, "/id")
        else {
            return None;
        };
        let id = span.of(message);
        (id != b"null").then(|| Raw::of(&crate::codec::wire_json::parse(id).ok()))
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
        value: &Option<Value>,
        out: &mut Out<'_>,
    ) -> Result<bool, Fail> {
        let arrival = sessions::arrive(
            req.method.get(),
            req.query.get().trim_start_matches('?'),
            call.field("accept"),
            call.field(crate::adapt::H_SESSION_ID),
            call.field(crate::codec::H_PROTOCOL_VERSION),
            value.as_ref(),
        );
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
                    .and_then(|v| v.get("id"))
                    .filter(|id| !id.is_null())
                    .map(Raw::of);
                call.direct(
                    out,
                    sessions::STATUS_NOT_FOUND,
                    &session_refusal(sessions::STATUS_NOT_FOUND, id).body(),
                )?;
            }
            Arrival::Rejected(refusal) => call.refuse(out, &refusal)?,
            Arrival::Notice => call.direct(out, STATUS_ACCEPTED, &[])?,
            Arrival::Open { id, requested } => {
                let mut ses = Ses::new(h, call.wall_ns);
                ses.opening = Some(Opening {
                    id: Raw::of(&id),
                    revision: revision::negotiate(requested.as_deref()),
                    mint: true,
                    caps: value
                        .as_ref()
                        .and_then(|v| json::pointer(v, "/params/capabilities"))
                        .filter(|c| c.is_object())
                        .map(Raw::of),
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
                let mut ses = Ses::new(h, call.wall_ns);
                ses.id = id;
                ses.carriage = carriage;
                ses.header = header;
                ses.then = then;
                ses.message = value.as_ref().map(Raw::of);
                // The session id is the anonymous caller's caller reference: its records are
                // looked up under it (a foreign or guessed id finds nothing: 404).
                wire::handle(out, &ses.id)?;
                wire::lookup_caller(out, &sessions::session_key(&ses.id))?;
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
        for (kind, name) in self.catalogue.grants() {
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
        let Some(body) = sessions::initialize_answer(&opening.id, &discovery, opening.revision)
        else {
            return Self::unavailable(s, out, Some(opening.id));
        };
        if !opening.mint {
            return s.answer(out, 200, &body);
        }
        let Ok(raw) = h.random::<16>() else {
            return Self::unavailable(s, out, Some(opening.id));
        };
        let id = sessions::hex(&raw);
        let mut rec = SessionRec::new(opening.revision, false);
        rec.caps = opening.caps;
        wire::handle(out, &id)?;
        wire::store_caller(
            out,
            &mut s.scratch,
            &sessions::session_key(&id),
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
                busbar_plugin_abi::host::level::WARN,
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
        wire::store_caller(
            out,
            &mut call.scratch,
            &sessions::session_key(&id),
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
        self.stream_adopt(call, slot, id.clone(), h.mono_ns());
        let mut ses = Ses::new(h, call.wall_ns);
        ses.id = id;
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
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut found = None;
        let mut committed = None;
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::LOOKUP_HIT => {
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        let value = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(n..));
                        found = value.and_then(SessionRec::decode);
                    }
                }
                tag::COMMITTED => {
                    if let Ok(done) = rec.pod::<CommittedRec>() {
                        committed = Some(done.outcome == commit::APPLIED);
                    }
                }
                _ => {}
            }
        }
        if flags & plane::P_COMMITTED != 0 {
            s.waiting &= !wait::COMMIT;
            // APPLIED = this call ended it; CONFLICT = it was already gone.
            return if committed == Some(true) {
                s.direct(out, 200, &[])
            } else {
                self.session_refused(s, sessions::STATUS_NOT_FOUND, out)
            };
        }
        if flags & plane::P_LOOKUP == 0 {
            return Ok(());
        }
        s.waiting &= !wait::SESSION;
        let Some(rec) = found else {
            return self.session_refused(s, sessions::STATUS_NOT_FOUND, out);
        };
        let Some((carriage, header, then, id)) = s
            .ses
            .as_ref()
            .map(|x| (x.carriage, x.header.clone(), x.then, x.id.clone()))
        else {
            return Ok(());
        };
        let revision = match sessions::admits(&rec, carriage, header.as_deref()) {
            Ok(revision) => revision,
            Err(status) => return self.session_refused(s, status, out),
        };
        match then {
            Then::Delete => {
                wire::commit_redeem(out, 1, &sessions::session_key(&id))?;
                s.waiting |= wait::COMMIT;
                Ok(())
            }
            Then::Message => self.session_message(h, s, rec, revision, out),
            Then::Stream => self.stream_open(h, s, &id, &rec, out),
        }
    }

    /// A session that cannot serve this request answers it plainly (never through the session's shape).
    fn session_refused(&self, s: &mut Call, status: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        let refusal = session_refusal(status, s.message_id());
        s.direct(out, status, &refusal.body())
    }

    /// The session's message, found in its session: the record's idle clock renewed, then read.
    fn session_message(
        &self,
        h: &Host,
        s: &mut Call,
        rec: SessionRec,
        revision: Revision,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some((message, id)) = s
            .ses
            .as_mut()
            .map(|ses| (ses.message.take(), ses.id.clone()))
        else {
            return Ok(());
        };
        let legacy = rec.legacy;
        wire::store_caller(
            out,
            &mut s.scratch,
            &sessions::session_key(&id),
            &rec.encode(),
            sessions::SESSION_TTL_S,
        )?;
        match sessions::step(message, revision, legacy) {
            Step::Accepted => s.direct(out, STATUS_ACCEPTED, &[]),
            Step::Ping(id) => {
                s.serve(legacy);
                s.answer(out, 200, &sessions::empty_result(&id))
            }
            Step::Initialize { id } => {
                s.serve(legacy);
                if let Some(ses) = s.ses.as_mut() {
                    ses.opening = Some(Opening {
                        id: Raw::of(&id),
                        revision,
                        mint: false,
                        caps: None,
                    });
                }
                self.gather_open(h, s, out)
            }
            Step::State { id, method, params } => {
                s.serve(legacy);
                let mut rec = rec;
                match sessions::state_verb(&mut rec, &id, &method, params.as_ref()) {
                    Ok(body) => {
                        let key = sessions::session_key(&ses_id(s));
                        wire::store_caller(
                            out,
                            &mut s.scratch,
                            &key,
                            &rec.encode(),
                            sessions::SESSION_TTL_S,
                        )?;
                        s.answer(out, 200, &body)
                    }
                    Err(refusal) => s.refuse(out, &refusal),
                }
            }
            Step::Refuse(refusal) => {
                s.serve(legacy);
                s.refuse(out, &refusal)
            }
            Step::Dispatch(value) => {
                s.serve(legacy);
                // A progress message relayed to this client is written in the session's revision.
                s.revision = Some(revision);
                let mut value = *value;
                if let Some(caps) = rec.caps.as_ref() {
                    sessions::with_session_caps(&mut value, caps);
                }
                self.dispatch_in_session(h, s, &Raw::of(&value), out)
            }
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
                .and_then(|name| self.catalogue.tool(&name))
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
            out.put_pod_tail(
                tag::DELETE,
                &U32Rec {
                    value: plane::LK_CALLER,
                    _r: 0,
                },
                sessions::session_key(&id).as_bytes(),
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
                if !key.starts_with(sessions::mailbox_prefix(&id).as_bytes()) {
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
            out.put_pod_tail(
                tag::LOOKUP,
                &LookupRec {
                    flags: plane::LK_CALLER | plane::LK_PREFIX,
                    limit: sessions::POLL_LIMIT,
                },
                sessions::mailbox_prefix(&id).as_bytes(),
            )?;
        }
        Ok(())
    }
}

/// The id of the session a call is in (empty when it is in none).
fn ses_id(s: &Call) -> String {
    s.ses.as_ref().map(|x| x.id.clone()).unwrap_or_default()
}
