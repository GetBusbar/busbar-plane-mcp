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
//! 5. A stdio member's own request while a call is outstanding (sampling, elicitation, roots: `child.rs`) reaches
//!    that call as `FROM_UPSTREAM`. A granted one is relayed to the caller: the call answers its client
//!    `input_required` (the state is a record, as for any ask), stays DETACHed under the exchange's key and keeps
//!    reading the child. The caller's retry is a new call: it redeems the state, attaches to the same child,
//!    writes the answers to it under the child's own ids (`EX_MSG` without `MSG_ASK`, so they never queue behind
//!    the call waiting for them), registers under its own key, SIGNALs the call that asked and waits. What the
//!    call that asked settles (the member's answer, or the child's next ask) is one record under the state the
//!    retry redeemed, plus a SIGNAL: the retry answers its client with it.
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
use crate::child::{
    child_replies, judge_replies, out_key, out_pack, out_unpack, react, relayed_asks, unowned,
    waiter_key, ChildAsk, Reaction,
};
use crate::describe::id as route;
use crate::statement::{SCOPE, SCOPE_TOOL};
use crate::tool_arrival::{decide, Disposition, Refusal};
use crate::tool_ops::OP_TOOL_CALL;
use crate::tools_config::{McpServerDefCfg, ServerTransport};
use crate::wire;
use crate::Mcp;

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
}

/// Where an exchange with a stdio member's channel stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Channel {
    None,
    Attaching,
    Greeting,
    Calling,
    /// The call that continues a relayed exchange: its answers are written to the child, and it waits for what
    /// the call that asked settles.
    Replying,
}

/// The most asks a child may have waiting for a caller who has not come back.
const PENDING_ASKS_MAX: usize = 16;

/// The call whose stdio child asked busbar's caller: it answered its client with `input_required` and stays
/// DETACHed (under `exchange`) so the member's answer still has a session to reach. The call that continues
/// (the caller's retry) writes the answers to the child and waits; this call hands it what the member settles.
#[derive(Debug)]
struct Parked {
    /// The key this call is registered under: the exchange's, minted when the first ask was relayed.
    exchange: String,
    /// The state the latest relayed ask was minted under: what the continuing call redeems and reads under.
    state: String,
    /// The continuing call has written its answers and waits.
    waiter: bool,
    /// Asks the child sent after this call answered its client, for the continuing call.
    pending: Vec<ChildAsk>,
    /// The asks this call has relayed so far: rounds of the exchange beyond the one it began on.
    rounds: u32,
}

/// The call that continues a relayed exchange, waiting for the call that asked.
#[derive(Debug)]
struct Awaiting {
    exchange: String,
    state: String,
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
    /// The child generation this call's attachment is on.
    generation: u64,
    /// Set once this call relayed its stdio child's ask and answered its client.
    parked: Option<Parked>,
    /// Set once this call continues a relayed exchange.
    awaiting: Option<Awaiting>,
    sent_bytes: u64,
    now: u64,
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
            generation: 0,
            parked: None,
            awaiting: None,
            sent_bytes: 0,
            now: 0,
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
        if !line && req.method.get() != "POST" {
            call.responded = true;
            wire::respond(
                out,
                crate::statement::STATUS_METHOD_NOT_ALLOWED,
                "application/json",
                &crate::statement::method_not_allowed_body(),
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
        let mut value: Option<Value> = if body.is_empty() {
            None
        } else {
            crate::codec::wire_json::parse(body).ok()
        };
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
                return Ok(call);
            }
            Disposition::Notice { .. } => {
                call.stage = Stage::Answered;
                call.responded = true;
                if line {
                    wire::respond_line(out, &[])?;
                } else {
                    wire::respond(out, STATUS_ACCEPTED, "application/json", &[])?;
                }
                return Ok(call);
            }
            Disposition::Request { .. } => {}
        }
        call.params = value
            .as_mut()
            .and_then(|v| v.get_mut("params").map(Value::take));
        call.disposition = Some(disposition);
        self.gather(h, &mut call, out)?;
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
        }
        for (name, value) in &call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &call.body)?;
        s.sent_bytes = s.sent_bytes.saturating_add(call.body.len() as u64);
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
            (Some(_), Some(_)) => {
                // With no call outstanding core writes this to the child: the refusal the call would have
                // written, or none (core drops it and counts) when it is too large to be one.
                let fallback = unowned(&value, key.get(), self.section.servers.get(key.get()));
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
        if flags & plane::P_CLIENT_GONE != 0 {
            // The caller that continues a relayed exchange went away: nobody is left to answer.
            return if s.awaiting.is_some() {
                s.awaiting = None;
                wire::finish(out)
            } else {
                Ok(())
            };
        }
        if flags & plane::P_SIGNAL != 0 {
            // With P_TEXT it is a member's broadcast, for listening sessions (none here); otherwise the key.
            return if flags & plane::P_TEXT == 0 {
                self.signalled(h, s, bytes, out)
            } else {
                Ok(())
            };
        }
        if s.awaiting.is_some() && flags & plane::P_LOOKUP != 0 {
            return self.awaited(s, bytes, out);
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
                // A retry of a relayed ask is the next round of its exchange.
                if let Some(relay) = &admitted.relay {
                    s.round = relay.round;
                }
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
        h: &Host,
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
        s.generation = attach.generation;
        // The caller's retry of a relayed child ask: its answers go to the child that asked, not a call.
        let continuing = s
            .admitted
            .as_ref()
            .and_then(|a| a.relay.as_ref())
            .and_then(|r| r.child.clone());
        if let Some(child) = continuing {
            return self.channel_continue(h, s, &child, out);
        }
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
        self.channel_write(out, &crate::codec::json(message), flags)
    }

    /// One message to the child, as it is. Without `MSG_ASK` it is written at once and never waits its turn.
    fn channel_write(&self, out: &mut Out<'_>, message: &[u8], flags: u32) -> Result<(), Fail> {
        out.put_pod_tail(
            tag::EX_MSG,
            &ExMsg {
                exchange: 1,
                flags,
                stream: 0,
            },
            message,
        )?;
        Ok(())
    }

    /// The caller's retry of a relayed child ask, attached: the answers are written to the child, under its own
    /// ids and without `MSG_ASK`, and this call waits for what the call that asked settles. An answer is never
    /// written to another generation's child.
    fn channel_continue(
        &self,
        h: &Host,
        s: &mut Call,
        child: &crate::ask::ChildLeg,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let member = admitted.entry.server.clone();
        let def = self.section.servers.get(&member);
        let exchange = child
            .work
            .clone()
            .filter(|_| child.generation == s.generation);
        let Some(exchange) = exchange else {
            let settled = crate::call::upstream_failed(
                &admitted,
                "the member's program restarted while its ask was open, so the ask cannot be answered",
            );
            return self.conclude(h, s, &admitted, settled, 0, out);
        };
        let responses = admitted
            .relay
            .as_ref()
            .and_then(|r| r.continuation.get("inputResponses"))
            .cloned();
        let replies = child_replies(child, responses.as_ref());
        if let Err(refusal) = judge_replies(&member, def, &replies) {
            let settled = crate::call::ask_refused(&admitted, &refusal);
            return self.conclude(h, s, &admitted, settled, 0, out);
        }
        let state = s.redeemed.clone().unwrap_or_default();
        s.channel = Channel::Replying;
        // Registered before anything is written: what the call that asked settles can then only find us.
        wire::detach(out, ASK_TTL_S, &waiter_key(&exchange))?;
        for reply in &replies {
            self.channel_write(out, reply, plane::MSG_TEXT)?;
        }
        wire::signal_caller(out, &exchange)?;
        // The call that asked may have settled already.
        wire::lookup_caller(out, &out_key(&exchange, &state))?;
        s.awaiting = Some(Awaiting { exchange, state });
        Ok(())
    }

    /// A SIGNAL reached this session (its key).
    fn signalled(&self, h: &Host, s: &mut Call, key: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        if let Some(parked) = s.parked.as_mut() {
            if key == parked.exchange.as_bytes() {
                // The caller came back and has answered: what the child asks next goes to it.
                parked.waiter = true;
                if !parked.pending.is_empty() {
                    return self.relay_pending(h, s, out);
                }
            }
            return Ok(());
        }
        if let Some(awaiting) = &s.awaiting {
            if key == waiter_key(&awaiting.exchange).as_bytes() {
                // What the call that asked settled is a record under the state we redeemed.
                return wire::lookup_caller(out, &out_key(&awaiting.exchange, &awaiting.state));
            }
        }
        Ok(())
    }

    /// The hand-over record, looked up: the call that asked settled, so this call answers its client with it.
    fn awaited(&self, s: &mut Call, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(awaiting) = &s.awaiting else {
            return Ok(());
        };
        let key = out_key(&awaiting.exchange, &awaiting.state);
        for rec in Records::new(bytes).flatten() {
            if rec.tag != tag::LOOKUP_HIT {
                continue;
            }
            let Ok((head, tail)) = rec.pod_tail::<LookupHit>() else {
                continue;
            };
            let Some(n) = usize::try_from(head.key_len)
                .ok()
                .filter(|n| *n <= tail.len())
            else {
                continue;
            };
            let (hit, value) = tail.split_at(n);
            if hit != key.as_bytes() {
                continue;
            }
            let Some((status, body)) = out_unpack(value) else {
                continue;
            };
            s.awaiting = None;
            wire::delete_caller(out, &key)?;
            s.answer(out, status, body)?;
            return wire::finish(out);
        }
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
        _exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.channel != Channel::None {
            return self.from_channel(h, s, flags, bytes, out);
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
            return self.settle(h, s, s.status, &raw, s.sse, out);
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
        if flags & plane::P_ERROR != 0 && (s.parked.is_some() || s.awaiting.is_some()) {
            // The child died with a relayed exchange open: its call is lost, and its caller is told so.
            let Some(admitted) = s.admitted.clone() else {
                return Ok(());
            };
            let settled =
                crate::call::upstream_failed(&admitted, "the member's channel failed mid-call");
            return self.conclude(h, s, &admitted, settled, 0, out);
        }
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
            Channel::Calling => self.channel_message(h, s, bytes, out),
            _ => Ok(()),
        }
    }

    /// One message from the member's child while this call's own is outstanding: its answer settles the call;
    /// a request of its own is answered here or relayed to the caller (`child.rs`).
    fn channel_message(
        &self,
        h: &Host,
        s: &mut Call,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let message = crate::codec::wire_json::parse(bytes).ok();
        let Some(message) = message.filter(|m| crate::client::peer::classify(m).is_some()) else {
            return self.settle(h, s, 200, bytes, false, out);
        };
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let member = admitted.entry.server.clone();
        match react(&message, &member, self.section.servers.get(&member)) {
            Reaction::Pass => Ok(()),
            Reaction::Reply(reply) => self.channel_write(out, &reply, plane::MSG_TEXT),
            Reaction::Relay(ask) => self.child_asked(h, s, &admitted, ask, out),
        }
    }

    /// A granted ask of the child's own, for busbar's caller. The first answers the caller (`input_required`) and
    /// parks this call; one that comes later waits for the caller to come back and is handed to it.
    fn child_asked(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        ask: ChildAsk,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let cap = self
            .section
            .servers
            .get(&admitted.entry.server)
            .and_then(|d| d.max_input_required_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_INPUT_REQUIRED_ROUNDS);
        // The rounds this exchange has used: the retries that led here, and the asks this call already relayed.
        let used = s
            .round
            .saturating_add(s.parked.as_ref().map_or(0, |p| p.rounds));
        let over_cap = used >= cap;
        let waiting = s.parked.as_ref().map(|p| p.pending.len());
        if over_cap || waiting.is_some_and(|n| n >= PENDING_ASKS_MAX) {
            // Refused on the child's input, which goes on to its answer: the ask has nowhere to go.
            let refusal = if over_cap {
                let why = crate::call::AskRefusal::RoundCapExceeded {
                    server: admitted.entry.server.clone(),
                    cap,
                };
                crate::client::peer::refused(&ask.id, why.audit_reason(), why.to_string())
            } else {
                crate::client::peer::refused(
                    &ask.id,
                    crate::child::UNATTRIBUTED,
                    "the child has more asks waiting for its caller than are held".to_owned(),
                )
            };
            return self.channel_write(out, &crate::codec::json(&refusal), plane::MSG_TEXT);
        }
        if let Some(parked) = s.parked.as_mut() {
            parked.pending.push(ask);
            return if parked.waiter {
                self.relay_pending(h, s, out)
            } else {
                Ok(())
            };
        }
        self.relay_child(h, s, admitted, vec![ask], out)
    }

    /// The asks that waited for the caller, relayed now that it is back.
    fn relay_pending(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let (Some(admitted), Some(parked)) = (s.admitted.clone(), s.parked.as_mut()) else {
            return Ok(());
        };
        let asks = std::mem::take(&mut parked.pending);
        parked.waiter = false;
        self.relay_child(h, s, &admitted, asks, out)
    }

    /// Relay `asks` to busbar's caller: their requests verbatim under the child's own ids, the child's side kept
    /// in the ask state. The first answers the client and parks this call (DETACHed under the exchange's key,
    /// so the child's answer and the caller's retry still find a session); a later one is handed to the call
    /// that continues.
    fn relay_child(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        asks: Vec<ChildAsk>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let (result, keys) = relayed_asks(&asks);
        let exchange = match s.parked.as_ref() {
            Some(parked) => parked.exchange.clone(),
            None => URL_SAFE_NO_PAD.encode(h.random::<16>().map_err(|_| Fail::unsupported())?),
        };
        let leg = crate::ask::ChildLeg {
            launch: None,
            generation: s.generation,
            wait: Value::from(format!("{}.{}", s.slot, s.round)),
            asks: keys,
            work: Some(exchange.clone()),
        };
        let round = s
            .round
            .saturating_add(s.parked.as_ref().map_or(0, |p| p.rounds));
        let state = match self.relay_state(h, s, admitted, &result, round, Some(leg)) {
            Ok(state) => state,
            Err(refusal) => {
                let settled = crate::call::ask_refused(admitted, &refusal);
                return self.conclude(h, s, admitted, settled, 0, out);
            }
        };
        self.write_minted(s, out)?;
        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
        if s.parked.is_some() {
            self.hand_over(s, out, 200, &body)?;
            if let Some(parked) = s.parked.as_mut() {
                parked.state = state;
                parked.rounds = parked.rounds.saturating_add(1);
            }
            return Ok(());
        }
        s.answer(out, 200, &body)?;
        wire::detach(out, ASK_TTL_S, &exchange)?;
        s.parked = Some(Parked {
            exchange,
            state,
            waiter: false,
            pending: Vec::new(),
            rounds: 1,
        });
        Ok(())
    }

    /// What this call settled, left for the call that continues: one record under the state it redeemed, and a
    /// SIGNAL to wake it. The record is there even if the caller has not come back yet.
    fn hand_over(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        let Some(parked) = s.parked.as_mut() else {
            return Ok(());
        };
        parked.waiter = false;
        let key = out_key(&parked.exchange, &parked.state);
        wire::store_caller(out, &key, &out_pack(status, body), ASK_TTL_S)?;
        wire::signal_caller(out, &waiter_key(&parked.exchange))
    }

    /// The client's answer for this call: written to the client, or, for a call that already answered its
    /// client with a relayed ask, handed to the call that continues.
    fn deliver(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        if s.parked.is_some() {
            self.hand_over(s, out, status, body)
        } else {
            s.answer(out, status, body)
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
        self.conclude(h, s, &admitted, settled, bytes_in, out)
    }

    /// What the call settled to, said to whoever holds its client: the client itself, or, for a call that
    /// already answered its client with a relayed child ask, the call that continues (`deliver`). A parked
    /// call is over once it has delivered a final answer.
    fn conclude(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        settled: Settled,
        bytes_in: u64,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match settled {
            Settled::Answer { status, body, line } => {
                self.record_line(out, &line)?;
                if s.awaiting.take().is_some() {
                    // The caller's retry could not be carried to the child: its answer is this refusal.
                    s.answer(out, status, &body)?;
                    return wire::finish(out);
                }
                self.deliver(s, out, status, &body)?;
                self.usage(out, s.sent_bytes.saturating_add(bytes_in))?;
                if s.parked.is_some() {
                    return wire::finish(out);
                }
                Ok(())
            }
            Settled::Relay {
                result,
                round,
                child,
            } => {
                // The member asks busbar's caller: its state is a record in the caller's scope.
                match self.relay_state(h, s, admitted, &result, round, child) {
                    Ok(state) => {
                        self.write_minted(s, out)?;
                        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
                        self.deliver(s, out, 200, &body)?;
                        if let Some(parked) = s.parked.as_mut() {
                            parked.state = state;
                        }
                        Ok(())
                    }
                    Err(refusal) => {
                        let refused = crate::call::ask_refused(admitted, &refusal);
                        self.conclude(h, s, admitted, refused, bytes_in, out)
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
        let leg = crate::ask::UpstreamLeg {
            member: server.clone(),
            state: result.get("requestState").cloned(),
            round: round.saturating_add(1),
            child,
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
