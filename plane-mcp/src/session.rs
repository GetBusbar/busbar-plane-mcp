// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Plane` impl: one MCP request is one [`Call`]. The flow, in IF 8.6's terms:
//!
//! 1. `request` reads the message (the POST body, or one line of the line carrier), decides it with the pure
//!    arrival rules (`tool_arrival`) and either answers it here (a refusal, a notice, a discovery document), or
//!    states what it needs core to answer first: `ENTITLE` the caller's grants, `TRUST` the tool, `LOOKUP` a
//!    presented `requestState`.
//! 2. `piece(FROM_CORE)` gathers those answers and goes on: the catalogue answers (`answer`), or the `tools/call`
//!    is admitted (`call::admit_trusted`). A completed ask is redeemed once (`COMMIT` on the record), every
//!    destination the argument guard extracts is judged (`JUDGE`), and only then `FORWARD` names the member.
//! 3. `upstream` encodes exchange 0 for core's chosen attempt (HTTP), or attaches the member's channel (stdio);
//!    `piece(FROM_UPSTREAM)` classifies the answer (`ATTEMPT`), settles it and relays it, reports `USAGE`.
//! 4. `demux` says which attachment of a member's channel an inbound message belongs to; `render` states a core
//!    refusal as a JSON-RPC error.
//!
//! busbar's own ask is never signed: its `requestState` is an opaque random id and the state is a record in
//! the asking caller's scope (`ask/<id>`, 300 s), redeemed once by a predicated `COMMIT`.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, ChanAttach, ChanRec, CommittedRec, DemuxRec, EntitleAns, ExMsg, JudgeAns, LookupHit,
    PlaneReq, RefusalRec, Target, TrustAns, UsageRec,
};
use busbar_plugin_abi::records::{commit, tag as generic, Out, Records, U32Rec, Writer};
use busbar_plugin_abi::types::{Bytes, Str};
use busbar_plugin_abi::Plane;
use serde_json::Value;

use crate::answer::{answer, Answer, STATUS_ACCEPTED};
use crate::ask::{AskDecision, AskState, Bind, Rejected, Retry, Seal};
use crate::call::{
    admit_trusted, judge_arguments, outbound, outbound_program, settle_call_as, Admission,
    AdmittedCall, CallLine, Settled, Trust,
};
use crate::catalogue::ToolEntry;
use crate::describe::id as route;
use crate::statement::{SCOPE, SCOPE_TOOL};
use crate::tool_arrival::{decide, Disposition, Refusal};
use crate::tool_ops::OP_TOOL_CALL;
use crate::tools_config::{McpServerDefCfg, ServerTransport};
use crate::wire;
use crate::Mcp;

mod flows;
mod rungs;

/// How long busbar's own ask state lives (`ask/<id>`).
const ASK_TTL_S: u64 = crate::ask::DEFAULT_TTL_SECS;
/// The most of a member's answer the plane holds.
const ANSWER_MAX: usize = 16 * 1024 * 1024;
/// The most a client message may be.
const BODY_MAX: usize = 4 * 1024 * 1024;
/// A destination longer than this is refused unjudged (core's JUDGE bound is 2,048 bytes).
const DEST_MAX: usize = 2_048;
/// The record key of one ask state.
fn ask_key(id: &str) -> String {
    format!("ask/{id}")
}

/// What a call is waiting on, one bit per kind of core answer.
mod wait {
    pub(super) const ENTITLE: u8 = 1;
    pub(super) const TRUST: u8 = 2;
    pub(super) const LOOKUP: u8 = 4;
    pub(super) const COMMIT: u8 = 8;
    pub(super) const JUDGE: u8 = 16;
    pub(super) const SESSION: u8 = 32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The client has its answer.
    Answered,
    /// Waiting on the first round of core answers (grants, trust, a presented state).
    Gathering,
    /// Waiting on the redeeming COMMIT of a completed ask.
    Redeeming,
    /// Waiting on the destination verdicts.
    Judging,
    /// FORWARD answered; core drives upstream attempts.
    Forwarded,
    /// Waiting on the session record (or the DELETE that ends it).
    Session,
}

/// Where an exchange with a stdio member's channel stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    None,
    Attaching,
    Greeting,
    Calling,
}

/// One MCP request in flight (the session type of IF 6.5).
#[derive(Debug)]
pub struct Call {
    stage: Stage,
    line: bool,
    principal: String,
    /// Head fields, lower-case names.
    fields: Vec<(String, String)>,
    disposition: Option<Disposition>,
    params: Option<Value>,
    waiting: u8,
    /// `ENTITLE` check number -> grant text.
    grants: Vec<String>,
    entitled: BTreeMap<String, bool>,
    /// `TRUST` check number -> (server, tool).
    trusts: Vec<(String, String)>,
    trusted: BTreeMap<(String, String), u64>,
    /// The ask state a presented `requestState` names, once looked up.
    loaded: Option<(String, AskState)>,
    /// What the seal minted or redeemed deciding this call.
    minted: Vec<(String, Vec<u8>, u64)>,
    redeemed: Option<String>,
    /// The admission that waits on the redeem or the verdicts.
    admission: Option<Admission>,
    dests: Vec<String>,
    judged: BTreeMap<String, u64>,
    admitted: Option<AdmittedCall>,
    round: u32,
    // The upstream answer.
    status: u32,
    sse: bool,
    raw: Vec<u8>,
    failed: bool,
    responded: bool,
    channel: Channel,
    slot: u64,
    sent_bytes: u64,
    now: u64,
    /// The session this request is in, or opens.
    ses: Option<flows::Ses>,
    /// The request sent to the member, as built for the stateless revision.
    template: Option<crate::call::OutboundCall>,
    /// The scope the member's token is asked for (every exchange of the call carries it).
    up_scope: Option<String>,
    /// The climb to a member that needs a session.
    ladder: Option<crate::ladder::Ladder>,
    /// What the ladder's current exchange answered in its head.
    rung_status: u32,
    rung_session: Option<String>,
    rung_sse: bool,
}

impl Call {
    fn new(line: bool, principal: String) -> Self {
        Call {
            stage: Stage::Answered,
            line,
            principal,
            fields: Vec::new(),
            disposition: None,
            params: None,
            waiting: 0,
            grants: Vec::new(),
            entitled: BTreeMap::new(),
            trusts: Vec::new(),
            trusted: BTreeMap::new(),
            loaded: None,
            minted: Vec::new(),
            redeemed: None,
            admission: None,
            dests: Vec::new(),
            judged: BTreeMap::new(),
            admitted: None,
            round: 1,
            status: 0,
            sse: false,
            raw: Vec::new(),
            failed: false,
            responded: false,
            channel: Channel::None,
            slot: 0,
            sent_bytes: 0,
            now: 0,
            ses: None,
            template: None,
            up_scope: None,
            ladder: None,
            rung_status: 0,
            rung_session: None,
            rung_sse: false,
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Write `body` to the client as this request's one answer.
    fn answer(&mut self, out: &mut Out<'_>, status: u32, body: &[u8]) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        if self.line {
            wire::respond_line(out, body)
        } else if let Some(ses) = self.ses.as_mut().filter(|s| s.serving()) {
            ses.deliver(out, status, body)
        } else {
            wire::respond(out, status, "application/json", body)
        }
    }

    fn refuse(&mut self, out: &mut Out<'_>, refusal: &Refusal) -> Result<(), Fail> {
        self.answer(out, refusal.status, &refusal.body())
    }

    /// The grants this call has asked core about, so a repeat is not asked twice.
    fn ask_grant(&mut self, out: &mut Out<'_>, kind: &str, name: &str) -> Result<(), Fail> {
        let grant = format!("{kind}:{name}");
        if self.grants.contains(&grant) {
            return Ok(());
        }
        let check = u32::try_from(self.grants.len()).map_err(|_| Fail::unsupported())?;
        wire::entitle(out, check, &grant)?;
        self.grants.push(grant);
        self.waiting |= wait::ENTITLE;
        Ok(())
    }
}

/// The principal a request is for: the auth answer's subject, or the ungoverned chain's.
fn principal_of(identity: &[u8]) -> String {
    for rec in Records::new(identity).flatten() {
        if rec.tag == generic::ID_SUBJECT {
            if let Ok(subject) = rec.text() {
                if !subject.is_empty() {
                    return subject.to_owned();
                }
            }
        }
    }
    crate::ask::UNGOVERNED.to_owned()
}

/// busbar's own ask state, as records: every operation is recorded here and written by the call.
struct RecordSeal<'a> {
    h: &'a Host,
    loaded: Option<&'a (String, AskState)>,
    minted: Vec<(String, Vec<u8>, u64)>,
    redeemed: Option<String>,
}

impl Seal for RecordSeal<'_> {
    fn mint(&mut self, state: &AskState) -> Option<String> {
        let id = URL_SAFE_NO_PAD.encode(self.h.random::<16>().ok()?);
        let value = serde_json::to_vec(state).ok()?;
        self.minted.push((id.clone(), value, state.ttl_secs));
        Some(id)
    }

    fn open(&mut self, blob: &str) -> Result<AskState, Rejected> {
        match self.loaded {
            Some((id, state)) if id == blob => Ok(state.clone()),
            // A miss is unknown, spent or expired: one refusal, as before.
            _ => Err(Rejected::AlreadySpent),
        }
    }

    fn nonce(&mut self) -> Option<String> {
        Some(URL_SAFE_NO_PAD.encode(self.h.random::<16>().ok()?))
    }

    fn redeem(&mut self, _nonce: &str, _expires_at: u64, _now: u64) -> bool {
        // Redeemed once by the COMMIT the call writes next: APPLIED = ours, CONFLICT = spent elsewhere.
        match self.loaded {
            Some((id, _)) => {
                self.redeemed = Some(id.clone());
                true
            }
            None => false,
        }
    }
}

/// The request whose message the `tools/call` carries: its tool entry, if the name is published.
fn called_entry<'a>(mcp: &'a Mcp, params: Option<&Value>) -> Option<&'a ToolEntry> {
    params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .and_then(|name| mcp.catalogue.tool(name))
}

/// The registration `member`, with the synthetic address its path rides on: the url is core's, so the plane
/// states only the path core joins onto it (`Target.base_path`).
fn member_def(mcp: &Mcp, member: &str, base_path: &str) -> Option<McpServerDefCfg> {
    let mut def = mcp.section.servers.get(member)?.clone();
    if def.transport != Some(ServerTransport::Stdio) {
        let path = if base_path.is_empty() { "/" } else { base_path };
        def.url = format!("https://upstream.invalid{path}");
    }
    Some(def)
}

impl Plane for Mcp {
    type Session = Call;

    fn request(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Call, Fail> {
        let line = req.route == route::LINE;
        let mut call = Call::new(line, principal_of(req.identity.get()));
        call.now = h.now_s();
        match req.route {
            route::METADATA => {
                let doc = self.protected_resource();
                wire::respond(out, 200, "application/json", &doc)?;
                return Ok(call);
            }
            route::MCP | route::LINE => {}
            route::TASK_RUN => {
                return self.unserved(
                    call,
                    out,
                    "the task continuation is not served by this build",
                );
            }
            _ => {
                return self.unserved(call, out, "this admin verb is not served by this build");
            }
        }
        for pair in req.headers.get() {
            call.fields.push((
                pair.name.get().to_ascii_lowercase(),
                String::from_utf8_lossy(pair.value.get()).into_owned(),
            ));
        }
        // The origin first: a browser origin neither loopback nor on the operator's list is refused (the
        // DNS-rebinding defence). A request with no `Origin` is not a browser's.
        let mut origins = call.fields.iter().filter(|(n, _)| n == "origin");
        let origin = origins.next().map(|(_, v)| v.clone());
        let repeated = origins.next().is_some();
        if repeated
            || origin.as_deref().is_some_and(|o| {
                !busbar_contract::jsonrpc::origin_admitted(o, &self.resource.allowed_origins)
            })
        {
            call.stage = Stage::Answered;
            call.responded = true;
            wire::respond(
                out,
                crate::statement::STATUS_FORBIDDEN_ORIGIN,
                "application/json",
                &crate::statement::forbidden_origin_body(),
            )?;
            return Ok(call);
        }
        let body = body.get();
        if body.len() > BODY_MAX {
            let refusal = Refusal {
                status: 413,
                id: None,
                code: crate::codec::CODE_INVALID_REQUEST,
                message: "the request body is larger than this deployment reads".to_owned(),
                data: None,
            };
            call.refuse(out, &refusal)?;
            return Ok(call);
        }
        let value: Option<Value> = if body.is_empty() {
            None
        } else {
            crate::codec::wire_json::parse(body).ok()
        };
        // The endpoint's session revisions: `initialize`, a request in a session, DELETE, the legacy stream.
        if !line && self.session_arrival(h, req, &mut call, &value, out)? {
            return Ok(call);
        }
        self.proceed(h, &mut call, value, out)?;
        Ok(call)
    }

    fn upstream(
        &self,
        _h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.failed = false;
        s.raw.clear();
        s.status = 0;
        s.ladder = None;
        s.template = None;
        s.up_scope = None;
        let Some(admitted) = s.admitted.clone() else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "this request names no member",
            );
        };
        let member = target.upstream.get();
        if admitted.entry.server != member {
            // Not the member this call names: core's walk moves on without dialling.
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the member this call names",
            );
        }
        let Some(def) = member_def(self, member, target.base_path.get()) else {
            return wire::attempt(out, plane::ATT_DECLINE, plane::FC_NONE, 0, "no such member");
        };
        let continuation = admitted.relay.as_ref().map(|r| r.continuation.clone());
        if def.transport == Some(ServerTransport::Stdio) {
            s.channel = Channel::Attaching;
            out.put_pod_tail(
                tag::CHANNEL,
                &ChanRec {
                    exchange: 1,
                    carrier: plane::CARRIER_STDIO,
                    flags: plane::CH_SERIAL,
                    framing: plane::CH_FRAME_NDJSON,
                },
                member.as_bytes(),
            )?;
            return Ok(());
        }
        let Some(call) = outbound(&admitted, member, &def, s.round, continuation.as_ref()) else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_CLIENT,
                0,
                "the request could not be built for this member",
            );
        };
        out.put_text(generic::H_METHOD, call.verb)?;
        out.put_text(generic::H_PATH, &call.target)?;
        // The scope this call asks the member's token for (round 22): derived, never configured.
        if crate::tool_scope::exchanges(&def, self.section.effective_upstream_credentials(member)) {
            let scope = crate::tool_scope::caller_downscope(
                &self.catalogue,
                member,
                &admitted.entry.namespaced,
                false,
                &|name| {
                    s.entitled
                        .get(&format!("{SCOPE_TOOL}:{name}"))
                        .copied()
                        .unwrap_or(false)
                },
            );
            out.put_text(tag::UP_SCOPE, &scope)?;
            s.up_scope = Some(scope);
        }
        for (name, value) in &call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &call.body)?;
        s.sent_bytes = s.sent_bytes.saturating_add(call.body.len() as u64);
        // A member that refuses the stateless revision is climbed to with this request as the template.
        s.template = Some(call);
        Ok(())
    }

    fn piece(
        &self,
        h: &Host,
        s: &mut Call,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let bytes = bytes.get();
        match from {
            plane::FROM_UPSTREAM => self.from_upstream(h, s, exchange, flags, bytes, out),
            plane::FROM_CORE => self.from_core(h, s, flags, bytes, out),
            _ => Ok(()),
        }
    }

    fn end(&self, _h: &Host, _s: Call, _out: &mut Out<'_>) -> Result<(), Fail> {
        // The call log, the audit row and the usage were written as the call settled.
        Ok(())
    }

    fn render(
        &self,
        _h: &Host,
        _req: &PlaneReq<'_>,
        what: u32,
        arg: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if what != plane::RENDER_REFUSAL {
            return Err(Fail::unsupported());
        }
        let (status, text) = refusal_of(arg.get());
        let refusal = Refusal {
            status,
            id: None,
            code: crate::codec::CODE_REFUSED,
            message: text,
            data: None,
        };
        wire::respond(out, status, "application/json", &refusal.body())
    }

    fn demux(
        &self,
        _h: &Host,
        key: Str<'_>,
        message: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(value) = crate::codec::wire_json::parse(message.get()).ok() else {
            return Ok(());
        };
        let method = value.get("method").and_then(Value::as_str);
        let id = value.get("id").filter(|v| !v.is_null());
        match (method, id) {
            // A server's request (sampling, elicitation, roots): its id is the server's, so it carries no
            // slot. It belongs to the call now asking; the fallback is the protocol's own refusal.
            (Some(method), Some(id)) => {
                let fallback = busbar_contract::jsonrpc::error_bytes(
                    &crate::codec::json(id),
                    crate::codec::CODE_METHOD_NOT_FOUND,
                    &format!("Method `{method}` is not available to this client."),
                    None,
                );
                let fallback = if fallback.len() <= 4_096 {
                    fallback
                } else {
                    Vec::new()
                };
                out.put_pod_tail(
                    tag::DEMUX,
                    &DemuxRec {
                        slot: 0,
                        flags: plane::DX_OUTSTANDING,
                        _r: 0,
                    },
                    &fallback,
                )?;
            }
            (Some("notifications/resources/updated"), None) => {
                let key = key.get();
                if (1..=128).contains(&key.len()) {
                    out.put_pod_tail(
                        tag::DEMUX,
                        &DemuxRec {
                            slot: 0,
                            flags: plane::DX_BROADCAST,
                            _r: 0,
                        },
                        key.as_bytes(),
                    )?;
                }
            }
            (Some("notifications/tools/list_changed"), None) => {
                out.put_pod(
                    tag::DEMUX,
                    &DemuxRec {
                        slot: 0,
                        flags: plane::DX_RESIGHT,
                        _r: 0,
                    },
                )?;
            }
            // A reply: its id is `<slot>.<n>`, the slot core numbered this attachment with.
            (None, Some(id)) => {
                if let Some(slot) = id
                    .as_str()
                    .and_then(|s| s.split_once('.'))
                    .and_then(|(slot, _)| slot.parse::<u64>().ok())
                    .filter(|slot| *slot != 0)
                {
                    out.put_pod(
                        tag::DEMUX,
                        &DemuxRec {
                            slot,
                            flags: plane::DX_FINAL,
                            _r: 0,
                        },
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn is_notification(value: &Value) -> bool {
    value.get("method").is_some() && value.get("id").is_none()
}

/// A REFUSAL record's status and text (a core decision, IF 8.6); 503 when the bytes are not one.
fn refusal_of(bytes: &[u8]) -> (u32, String) {
    for rec in Records::new(bytes).flatten() {
        if rec.tag == tag::REFUSAL {
            if let Ok((head, text)) = rec.pod_tail::<RefusalRec>() {
                return (
                    head.status.clamp(400, 599),
                    String::from_utf8_lossy(text).into_owned(),
                );
            }
        }
    }
    (503, "the request could not be served".to_owned())
}

impl Mcp {
    /// One message decided as the stateless dispatch decides it (a session's raised message too).
    fn proceed(
        &self,
        h: &Host,
        call: &mut Call,
        mut value: Option<Value>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let line = call.line;
        // The headers a message's own fields imply are decided under, ahead of the caller's.
        let mirrored = value
            .as_ref()
            .map(crate::codec::mirrored)
            .unwrap_or_default();
        let field = |name: &str| {
            call.field(name).or_else(|| {
                mirrored
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
            })
        };
        let disposition = decide(value.as_ref(), field);
        match &disposition {
            Disposition::Refused(refusal) => {
                // A notification is never answered on the line, refused or not.
                if line && value.as_ref().is_some_and(is_notification) {
                    call.stage = Stage::Answered;
                    call.responded = true;
                    wire::respond_line(out, &[])?;
                } else {
                    let refusal = refusal.clone();
                    call.refuse(out, &refusal)?;
                }
                return Ok(());
            }
            Disposition::Notice { .. } => {
                call.stage = Stage::Answered;
                call.responded = true;
                if line {
                    wire::respond_line(out, &[])?;
                } else {
                    wire::respond(out, STATUS_ACCEPTED, "application/json", &[])?;
                }
                return Ok(());
            }
            Disposition::Request { .. } => {}
        }
        call.params = value
            .as_mut()
            .and_then(|v| v.get_mut("params").map(Value::take));
        call.disposition = Some(disposition);
        self.gather(h, call, out)?;
        Ok(())
    }

    /// An admin or continuation route this build does not serve: a JSON answer in its own words.
    fn unserved(&self, mut call: Call, out: &mut Out<'_>, text: &str) -> Result<Call, Fail> {
        let body = serde_json::to_vec(&serde_json::json!({
            "error": "not_served",
            "error_description": text,
        }))
        .unwrap_or_default();
        call.answer(out, 501, &body)?;
        Ok(call)
    }

    /// The RFC 9728 protected-resource document: the resource is the public URL's endpoint.
    fn protected_resource(&self) -> Vec<u8> {
        let resource = self.public_url.as_deref().map(|base| {
            format!(
                "{}{}",
                base.trim_end_matches('/'),
                crate::tool_claims::DEFAULT_MOUNT
            )
        });
        serde_json::to_vec(&serde_json::json!({
            "resource": resource,
            "authorization_servers": self.resource.authorization_servers,
            "scopes_supported": self.resource.scopes_supported,
            "bearer_methods_supported": ["header"],
        }))
        .unwrap_or_default()
    }

    /// State what core must answer before the request can be: grants, trust, a presented ask state.
    fn gather(&self, h: &Host, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(Disposition::Request { row, .. }) = call.disposition.clone() else {
            return Ok(());
        };
        call.stage = Stage::Gathering;
        if row.op == OP_TOOL_CALL {
            let params = call.params.clone();
            if let Some(entry) = called_entry(self, params.as_ref()) {
                call.ask_grant(out, SCOPE, &entry.server)?;
                call.ask_grant(out, SCOPE_TOOL, &entry.namespaced)?;
                // A member bound to the token exchange states the scope its caller may reach: every tool
                // of the member the caller is granted.
                let def = self.section.servers.get(&entry.server);
                if def.is_some_and(|d| {
                    crate::tool_scope::exchanges(
                        d,
                        self.section.effective_upstream_credentials(&entry.server),
                    )
                }) {
                    for twin in self.catalogue.tools_of(&entry.server) {
                        call.ask_grant(out, SCOPE_TOOL, &twin.namespaced)?;
                    }
                }
                let check = u32::try_from(call.trusts.len()).map_err(|_| Fail::unsupported())?;
                wire::trust_serves(out, check, &entry.server, &entry.tool)?;
                call.trusts.push((entry.server.clone(), entry.tool.clone()));
                call.waiting |= wait::TRUST;
            }
            if let Some(state) = params
                .as_ref()
                .and_then(|p| p.get("requestState"))
                .and_then(Value::as_str)
            {
                wire::lookup_caller(out, &ask_key(state))?;
                call.loaded = Some((state.to_owned(), placeholder_state()));
                call.waiting |= wait::LOOKUP;
            }
        } else {
            for (kind, name) in self.catalogue.grants() {
                call.ask_grant(out, kind, name)?;
            }
        }
        if call.waiting == 0 {
            return self.evaluate(h, call, out);
        }
        Ok(())
    }

    /// Core's answers: lookup hits, entitlement answers, trust verdicts, the redeeming commit, destination verdicts.
    fn from_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.ses.as_ref().is_some_and(flows::Ses::streams) {
            return self.stream_core(h, s, flags, bytes, out);
        }
        if s.stage == Stage::Session {
            return self.session_core(h, s, flags, bytes, out);
        }
        if flags & plane::P_EXHAUSTED != 0 {
            let (status, text) = refusal_of(bytes);
            let refusal = Refusal {
                status,
                id: None,
                code: crate::codec::CODE_REFUSED,
                message: text,
                data: None,
            };
            return s.refuse(out, &refusal);
        }
        if flags & plane::P_CHANNEL != 0 {
            return self.channel_attached(h, s, bytes, out);
        }
        if flags & plane::P_ENTITLE != 0 {
            s.waiting &= !wait::ENTITLE;
        }
        if flags & plane::P_TRUST != 0 {
            s.waiting &= !wait::TRUST;
        }
        if flags & plane::P_LOOKUP != 0 {
            s.waiting &= !wait::LOOKUP;
        }
        if flags & plane::P_COMMITTED != 0 {
            s.waiting &= !wait::COMMIT;
        }
        if flags & plane::P_JUDGED != 0 {
            s.waiting &= !wait::JUDGE;
        }
        let mut miss_lookup = flags & plane::P_LOOKUP != 0;
        let mut committed: Option<bool> = None;
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::ENTITLE_ANS => {
                    if let Ok(ans) = rec.pod::<EntitleAns>() {
                        if let Some(grant) = usize::try_from(ans.check)
                            .ok()
                            .and_then(|i| s.grants.get(i))
                        {
                            s.entitled.insert(grant.clone(), ans.granted == 1);
                        }
                    }
                }
                tag::TRUST_ANS => {
                    if let Ok(ans) = rec.pod::<TrustAns>() {
                        if let Some(pair) = usize::try_from(ans.check)
                            .ok()
                            .and_then(|i| s.trusts.get(i))
                        {
                            s.trusted.insert(pair.clone(), u64::from(ans.verdict));
                        }
                    }
                }
                tag::LOOKUP_HIT => {
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        let value = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(n..));
                        if let (Some(value), Some((id, _))) = (value, s.loaded.as_ref()) {
                            if let Ok(state) = serde_json::from_slice::<AskState>(value) {
                                let id = id.clone();
                                s.loaded = Some((id, state));
                                miss_lookup = false;
                            }
                        }
                    }
                }
                tag::COMMITTED => {
                    if let Ok(done) = rec.pod::<CommittedRec>() {
                        committed = Some(done.outcome == commit::APPLIED);
                    }
                }
                tag::JUDGE_ANS => {
                    if let Ok(ans) = rec.pod::<JudgeAns>() {
                        if let Some(dest) =
                            usize::try_from(ans.check).ok().and_then(|i| s.dests.get(i))
                        {
                            s.judged.insert(dest.clone(), u64::from(ans.verdict));
                        }
                    }
                }
                _ => {}
            }
        }
        if miss_lookup {
            // The state is unknown, spent or expired: no hit leaves the placeholder, which opens to nothing.
            s.loaded = s.loaded.take().map(|(id, _)| (id, placeholder_state()));
        }
        if s.waiting != 0 {
            return Ok(());
        }
        match s.stage {
            Stage::Gathering => self.evaluate(h, s, out),
            Stage::Redeeming => {
                if committed == Some(true) {
                    self.judge_phase(s, out)
                } else {
                    // CONFLICT: spent by another call (or another replica) first.
                    let refusal = ask_refusal_for(s, Rejected::AlreadySpent);
                    s.refuse(out, &refusal)
                }
            }
            Stage::Judging => self.after_judge(s, out),
            _ => Ok(()),
        }
    }

    /// Everything core had to say first has been said: decide the request.
    fn evaluate(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.ses.as_ref().is_some_and(flows::Ses::opening) {
            return self.finish_open(h, s, out);
        }
        let Some(disposition) = s.disposition.clone() else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| {
            entitled
                .get(&format!("{kind}:{name}"))
                .copied()
                .unwrap_or(false)
        };
        let Disposition::Request { row, id } = &disposition else {
            return Ok(());
        };
        if row.op != OP_TOOL_CALL {
            return match answer(
                &disposition,
                s.params.as_ref(),
                &self.catalogue,
                &admit,
                |_| false,
            ) {
                Answer::Here { status, body } => s.answer(out, status, &body),
                Answer::Far => {
                    let refusal = Refusal {
                        status: 501,
                        id: Some(id.clone()),
                        code: crate::codec::CODE_METHOD_NOT_FOUND,
                        message: format!(
                            "Method `{}` is not served by this build of the MCP plane.",
                            row.method
                        ),
                        data: None,
                    };
                    s.refuse(out, &refusal)
                }
            };
        }
        let fields = s.fields.clone();
        let header = move |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let trusted = s.trusted.clone();
        let mut trust = |entry: &ToolEntry| {
            Trust::Verdict(
                trusted
                    .get(&(entry.server.clone(), entry.tool.clone()))
                    .copied()
                    .unwrap_or(u64::from(plane::DISTRUST_UNKNOWN)),
            )
        };
        let params = s.params.clone();
        let loaded = s.loaded.clone();
        let principal = s.principal.clone();
        let now = s.now;
        let mut seal_state = (Vec::new(), None);
        let admission = {
            let mut ask = |entry: &ToolEntry, digest: &str| {
                let mut seal = RecordSeal {
                    h,
                    loaded: loaded.as_ref(),
                    minted: Vec::new(),
                    redeemed: None,
                };
                let decision =
                    self.decide_ask(entry, params.as_ref(), digest, &principal, now, &mut seal);
                seal_state = (seal.minted, seal.redeemed);
                decision
            };
            admit_trusted(
                &self.catalogue,
                id,
                params.as_ref(),
                &header,
                &admit,
                &mut trust,
                &mut ask,
            )
        };
        s.minted = seal_state.0;
        s.redeemed = seal_state.1;
        match admission {
            Admission::Refused(refusal, line) => {
                if let Some(line) = line {
                    self.record_line(out, &line)?;
                }
                s.refuse(out, &refusal)
            }
            Admission::Asked(body, line) => {
                self.write_minted(s, out)?;
                self.record_line(out, &line)?;
                s.answer(out, 200, &body)
            }
            Admission::Unreached(body, line) => {
                self.record_line(out, &line)?;
                s.answer(out, 200, &body)
            }
            go @ Admission::Go(_) => {
                s.admission = Some(go);
                if let Some(state) = s.redeemed.clone() {
                    wire::commit_redeem(out, 1, &ask_key(&state))?;
                    s.waiting |= wait::COMMIT;
                    s.stage = Stage::Redeeming;
                    return Ok(());
                }
                self.judge_phase(s, out)
            }
        }
    }

    /// STORE the ask states the seal minted, in the asking caller's scope.
    fn write_minted(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for (id, value, ttl) in std::mem::take(&mut s.minted) {
            wire::store_caller(out, &ask_key(&id), &value, ttl.min(ASK_TTL_S).max(1))?;
        }
        Ok(())
    }

    /// busbar's own ask for one call: the pure decision, over records.
    fn decide_ask(
        &self,
        entry: &ToolEntry,
        params: Option<&Value>,
        args_digest: &str,
        principal: &str,
        now: u64,
        seal: &mut RecordSeal<'_>,
    ) -> AskDecision {
        let cap = self
            .section
            .servers
            .get(&entry.server)
            .and_then(|d| d.max_caller_ask_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_CALLER_ASK_ROUNDS);
        let null = Value::Null;
        let capabilities = params
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get(crate::codec::META_CLIENT_CAPABILITIES))
            .unwrap_or(&null);
        // With no local ask and no presented state, inputResponses is ordinary upstream data.
        let initial_upstream =
            entry.ask_caller.is_empty() && params.and_then(|p| p.get("requestState")).is_none();
        let retry = Retry {
            responses: if initial_upstream {
                None
            } else {
                params.and_then(|p| p.get("inputResponses"))
            },
            state: params
                .and_then(|p| p.get("requestState"))
                .and_then(Value::as_str),
        };
        let bind = Bind {
            principal,
            method: crate::codec::METHOD_TOOLS_CALL,
            capability: &entry.namespaced,
            generation: self.catalogue.generation(),
            now,
            roots_epoch: 0,
        };
        crate::ask::decide_digesting(
            &entry.ask_caller,
            cap,
            capabilities,
            retry,
            bind,
            &|| std::borrow::Cow::Borrowed(args_digest),
            Some(seal as &mut dyn Seal),
        )
    }

    /// The argument guard, first pass: collect every destination the arguments name.
    fn judge_phase(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.clone() else {
            return Ok(());
        };
        let mut found: Vec<String> = Vec::new();
        let _ = judge_arguments(admission, &mut |_, dest| {
            if !found.iter().any(|d| d == dest) {
                found.push(dest.to_owned());
            }
            Some(u64::from(plane::DEST_ALLOWED))
        });
        if found.is_empty() {
            return self.after_judge(s, out);
        }
        // The default egress class; private reach is refused unless the member allows it (never, in the
        // argument guard: a tool argument is content a caller or an upstream wrote, not operator config).
        for (i, dest) in found.iter().enumerate() {
            let check = u32::try_from(i).map_err(|_| Fail::unsupported())?;
            if dest.len() > DEST_MAX {
                s.judged
                    .insert(dest.clone(), u64::from(plane::DEST_NO_HOST));
                continue;
            }
            wire::judge(out, check, 0, plane::JUDGE_REFUSE_PRIVATE, dest)?;
        }
        s.dests = found;
        s.waiting |= wait::JUDGE;
        s.stage = Stage::Judging;
        if s.dests.iter().all(|d| s.judged.contains_key(d)) {
            s.waiting &= !wait::JUDGE;
            return self.after_judge(s, out);
        }
        Ok(())
    }

    /// The argument guard, second pass: the verdicts decide. A destination with no verdict is refused.
    fn after_judge(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.take() else {
            return Ok(());
        };
        let judged = s.judged.clone();
        let verdict = judge_arguments(admission, &mut |_, dest| judged.get(dest).copied());
        match verdict {
            Admission::Refused(refusal, line) => {
                if let Some(line) = line {
                    self.record_line(out, &line)?;
                }
                s.refuse(out, &refusal)
            }
            Admission::Go(admitted) => {
                self.write_minted(s, out)?;
                wire::forward(out, &admitted.entry.server, false)?;
                wire::audit(
                    out,
                    plane::AUDIT_APPLIED,
                    "mcp_tool.call",
                    &format!("mcp_tool:{}", admitted.entry.namespaced),
                )?;
                s.admitted = Some(admitted);
                s.stage = Stage::Forwarded;
                Ok(())
            }
            other => {
                // Asked and Unreached never reach here: the first pass answered them.
                let _ = other;
                Ok(())
            }
        }
    }

    /// One call-log line, appended to the host chain `call` (read back with LK_CHAIN).
    fn record_line(&self, out: &mut Out<'_>, line: &CallLine) -> Result<(), Fail> {
        let text = format!(
            "{} {} {} {}",
            line.server,
            line.tool,
            line.outcome,
            line.reason.as_str()
        );
        let key = crate::tool_claims::CALL_CHAIN;
        let mut tail = Vec::with_capacity(key.len() + text.len());
        tail.extend_from_slice(key.as_bytes());
        tail.extend_from_slice(text.as_bytes());
        out.put_pod_tail(
            tag::STORE,
            &plane::StoreRec {
                flags: plane::LK_CHAIN,
                key_len: u32::try_from(key.len()).map_err(|_| Fail::unsupported())?,
                ttl_s: 0,
            },
            &tail,
        )?;
        if let Some(row) = &line.audit {
            wire::audit(
                out,
                if row.applied {
                    plane::AUDIT_APPLIED
                } else {
                    plane::AUDIT_REJECTED
                },
                row.action,
                &row.resource,
            )?;
        }
        Ok(())
    }

    /// The channel attached (`P_CHANNEL`): greet it, or send the call.
    fn channel_attached(
        &self,
        _h: &Host,
        s: &mut Call,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut attach: Option<ChanAttach> = None;
        for rec in Records::new(bytes).flatten() {
            if rec.tag == tag::CH_ATTACH {
                attach = rec.pod::<ChanAttach>().ok();
            }
        }
        let Some(attach) = attach else {
            return wire::attempt(
                out,
                plane::ATT_RETRY,
                plane::FC_PROTOCOL,
                0,
                "the member's channel carried no attachment",
            );
        };
        s.slot = attach.slot;
        if attach.greet == 1 {
            s.channel = Channel::Greeting;
            let init = serde_json::json!({
                "jsonrpc": "2.0",
                "id": format!("{}.0", attach.slot),
                "method": "initialize",
                "params": {
                    "protocolVersion": crate::codec::PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": { "name": "busbar", "version": env!("CARGO_PKG_VERSION") },
                },
            });
            return self.channel_send(out, &init, plane::MSG_TEXT | plane::MSG_ASK);
        }
        self.channel_call(s, out)
    }

    fn channel_send(&self, out: &mut Out<'_>, message: &Value, flags: u32) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::EX_MSG,
            &ExMsg {
                exchange: 1,
                flags,
                stream: 0,
            },
            &crate::codec::json(message),
        )?;
        Ok(())
    }

    /// Send the admitted call on the attached channel, its id `<slot>.<round>`.
    fn channel_call(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let member = admitted.entry.server.clone();
        let Some(def) = member_def(self, &member, "") else {
            return Ok(());
        };
        let id = format!("{}.{}", s.slot, s.round);
        let continuation = admitted.relay.as_ref().map(|r| r.continuation.clone());
        let Some(call) =
            outbound_program(&admitted, &member, &def, continuation.as_ref(), id.clone())
        else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_CLIENT,
                0,
                "the request could not be built for this member",
            );
        };
        s.channel = Channel::Calling;
        s.sent_bytes = s.sent_bytes.saturating_add(call.body.len() as u64);
        out.put_pod_tail(
            tag::EX_MSG,
            &ExMsg {
                exchange: 1,
                flags: plane::MSG_TEXT | plane::MSG_ASK,
                stream: 0,
            },
            &call.body,
        )?;
        Ok(())
    }

    /// The member's answer, piece by piece (IF 8.6 attempt rule).
    fn from_upstream(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.channel != Channel::None {
            return self.from_channel(h, s, flags, bytes, out);
        }
        if s.ladder.is_some() && exchange != 0 && exchange != crate::ladder::exchange::CALL {
            return self.from_rung(h, s, flags, bytes, out);
        }
        if flags & plane::P_HEAD != 0 {
            let mut status = None;
            let mut content_type = String::new();
            let mut retry_after = 0u64;
            for rec in Records::new(bytes).flatten() {
                match rec.tag {
                    generic::H_STATUS => {
                        status = rec.pod::<U32Rec>().ok().map(|r| r.value);
                    }
                    generic::PAIR => {
                        if let Ok((name, value)) = rec.pair() {
                            let value = String::from_utf8_lossy(value);
                            if name.eq_ignore_ascii_case("content-type") {
                                content_type = value.to_ascii_lowercase();
                            } else if name.eq_ignore_ascii_case("retry-after") {
                                retry_after = value.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let Some(status) = status else {
                s.failed = true;
                return wire::attempt(
                    out,
                    plane::ATT_RETRY,
                    plane::FC_PROTOCOL,
                    0,
                    "the upstream head carried no status",
                );
            };
            s.status = status;
            s.sse = content_type.starts_with("text/event-stream");
            // 401 and 403 are the member refusing busbar's credential: hard. 429 and 503 say the call was not
            // taken: another attempt may carry it. Anything else a member answers is the call's own answer.
            let (verdict, class) = match status {
                401 | 403 => (plane::ATT_HARD, plane::FC_AUTH),
                429 => (plane::ATT_RETRY, plane::FC_RATE_LIMIT),
                503 => (plane::ATT_RETRY, plane::FC_OVERLOADED),
                500..=599 => (plane::ATT_HARD, plane::FC_SERVER),
                _ => (plane::ATT_OK, plane::FC_NONE),
            };
            if verdict != plane::ATT_OK {
                s.failed = true;
                return wire::attempt(
                    out,
                    verdict,
                    class,
                    retry_after,
                    &format!("the member answered {status}"),
                );
            }
            return Ok(());
        }
        if flags & plane::P_ERROR != 0 && !s.responded {
            s.failed = true;
            return wire::attempt(
                out,
                plane::ATT_RETRY,
                plane::FC_SERVER,
                0,
                "the exchange with the member failed",
            );
        }
        if s.failed {
            return Ok(());
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(bytes.len()) > ANSWER_MAX {
                s.failed = true;
                return wire::attempt(
                    out,
                    plane::ATT_HARD,
                    plane::FC_PROTOCOL,
                    0,
                    "the member's answer is larger than this deployment reads",
                );
            }
            s.raw.extend_from_slice(bytes);
        }
        if flags & plane::P_END != 0 {
            let raw = std::mem::take(&mut s.raw);
            return self.answered(h, s, exchange, raw, out);
        }
        Ok(())
    }

    /// An answer message from a stdio member's channel.
    fn from_channel(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_ERROR != 0 && !s.responded {
            s.failed = true;
            return wire::attempt(
                out,
                plane::ATT_RETRY,
                plane::FC_SERVER,
                0,
                "the member's channel failed",
            );
        }
        if flags & plane::P_TEXT == 0 {
            return Ok(());
        }
        match s.channel {
            Channel::Greeting => {
                // The initialize answer: acknowledge it, open the channel to the others, then ask.
                let ready = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": crate::adapt::METHOD_INITIALIZED,
                });
                self.channel_send(out, &ready, plane::MSG_TEXT)?;
                out.put(tag::CH_READY, bytes)?;
                self.channel_call(s, out)
            }
            Channel::Calling => self.settle(h, s, 200, bytes, false, out),
            _ => Ok(()),
        }
    }

    /// The call's answer, read as the engine reads it, then written to the client.
    fn settle(
        &self,
        h: &Host,
        s: &mut Call,
        status: u32,
        raw: &[u8],
        sse: bool,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let def = self.section.servers.get(&admitted.entry.server);
        let sent_id: Value = if s.channel == Channel::None {
            Value::from(crate::client::jsonrpc::dispatch_request_id(s.round))
        } else {
            Value::from(format!("{}.{}", s.slot, s.round))
        };
        let settled = settle_call_as(&admitted, def, status, raw, sse, s.round, sent_id);
        let bytes_in = raw.len() as u64;
        match settled {
            Settled::Answer { status, body, line } => {
                self.record_line(out, &line)?;
                s.answer(out, status, &body)?;
                self.usage(out, s.sent_bytes.saturating_add(bytes_in))
            }
            Settled::Relay {
                result,
                round,
                child,
            } => {
                // The member asks busbar's caller: its state is a record in the caller's scope.
                match self.relay_state(h, s, &admitted, &result, round, child) {
                    Ok(state) => {
                        self.write_minted(s, out)?;
                        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
                        s.answer(out, 200, &body)
                    }
                    Err(refusal) => {
                        if let Settled::Answer { status, body, line } =
                            crate::call::ask_refused(&admitted, &refusal)
                        {
                            self.record_line(out, &line)?;
                            s.answer(out, status, &body)
                        } else {
                            Ok(())
                        }
                    }
                }
            }
        }
    }

    /// Keep a member's ask: mint its state (a random id) and queue the record in the caller's scope.
    fn relay_state(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        result: &Value,
        round: u32,
        child: Option<crate::ask::ChildLeg>,
    ) -> Result<String, crate::call::AskRefusal> {
        let server = admitted.entry.server.clone();
        if child.is_some() {
            return Err(crate::call::AskRefusal::Malformed {
                server,
                reason: "a stdio member's own request cannot be relayed by this build".to_owned(),
            });
        }
        let leg = crate::ask::UpstreamLeg {
            member: server.clone(),
            state: result.get("requestState").cloned(),
            round: round.saturating_add(1),
            child: None,
            answers: crate::call::own_answers(admitted),
        };
        let mut seal = RecordSeal {
            h,
            loaded: None,
            minted: Vec::new(),
            redeemed: None,
        };
        let bind = Bind {
            principal: &s.principal,
            method: crate::codec::METHOD_TOOLS_CALL,
            capability: &admitted.entry.namespaced,
            generation: self.catalogue.generation(),
            now: s.now,
            roots_epoch: 0,
        };
        let state =
            crate::ask::relay_state_for(bind, &admitted.sent_digest, leg, ASK_TTL_S, &mut seal);
        s.minted.extend(seal.minted);
        state.ok_or(crate::call::AskRefusal::Malformed {
            server,
            reason: "the ask state could not be minted".to_owned(),
        })
    }

    /// The call's billable facts: one call, its bytes and the per-request fee.
    fn usage(&self, out: &mut Out<'_>, bytes: u64) -> Result<(), Fail> {
        for (class, amount) in [("tool_calls", 1u64), ("bytes", bytes), ("per_request", 1)] {
            out.put_pod_tail(
                tag::USAGE,
                &UsageRec {
                    amount,
                    scale: 0,
                    source: plane::SRC_REPORTED,
                },
                class.as_bytes(),
            )?;
        }
        Ok(())
    }
}

/// An ask state that opens to nothing: what a LOOKUP miss leaves in place of the state.
fn placeholder_state() -> AskState {
    AskState {
        principal: String::new(),
        method: String::new(),
        capability: String::new(),
        args_digest: String::new(),
        generation: 0,
        round: 0,
        nonce: String::new(),
        issued_at: 0,
        ttl_secs: 0,
        roots_epoch: None,
        upstream: None,
        answers: None,
    }
}

fn ask_refusal_for(s: &Call, why: Rejected) -> Refusal {
    let id = match &s.disposition {
        Some(Disposition::Request { id, .. }) => id.clone(),
        _ => Value::Null,
    };
    crate::ask::AskRefusal::StateRejected(why).refusal(&id)
}
