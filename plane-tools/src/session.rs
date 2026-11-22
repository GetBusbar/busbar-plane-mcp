// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Plane` implementation: each MCP request runs as a [`Call`] through arrival, core checks,
//! upstream dispatch/relay, and channel demuxing. Ask state is stored as random-id records
//! (`ask/<id>`, 300s TTL) redeemed once via predicated `COMMIT`.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane::{
    self, tag, ChanRec, CommittedRec, DemuxRec, ExMsg, JudgeAns, LookupHit, PlaneReq, RefusalRec,
    Target, UpNew,
};
use busbar_plugin_sdk::records::{commit, tag as generic, Out, Records, U32Rec, Writer};
use busbar_plugin_sdk::types::{Bytes, Str};
use busbar_plugin_sdk::Plane;

use crate::admin::{self, Verb};
use crate::answer::{answer, Answer, STATUS_ACCEPTED};
use crate::ask::{AskDecision, AskState, AskStateRef, Bind, Rejected, Retry, Seal};
use crate::call::{
    admit_trusted, judge_arguments, judge_continuation, judge_input_response,
    judge_sampling_bounds, outbound_program, outbound_with_session, requested_log_level,
    settle_call_as, Admission, AdmittedCall, AskRefusal, CallLine, MemberReply, Settled, Trust,
};
use crate::catalogue::ToolEntry;
use crate::child::{react, unowned, Reaction};
use crate::describe::id as route;
use crate::projection;
use crate::raw::Raw;
use crate::roots::Observed as RootsEpoch;
use crate::statement::{SCOPE, SCOPE_TOOL};
use crate::tool_arrival::{decide, Disposition, Refusal};
use crate::tool_ops::{
    OP_DISCOVER, OP_PROMPT_GET, OP_RESOURCE_READ, OP_SUBSCRIPTIONS_LISTEN, OP_TASK_CANCEL,
    OP_TASK_GET, OP_TASK_UPDATE, OP_TOOLS_LIST, OP_TOOL_CALL,
};
use crate::tools_config::{McpServerDefCfg, ServerTransport};
use crate::trust::Sighting;
use crate::wire;
use crate::Mcp;

mod flows;
pub(crate) mod greeting;
use greeting::Greeting;
mod rungs;
mod streams;

fn unrepresentable(error: crate::ir::Error) -> Fail {
    Fail::refused_because(refused::R_INVALID, error.0)
}

const ASK_TTL_S: u64 = crate::ask::DEFAULT_TTL_SECS;
pub(crate) const ANSWER_MAX: usize = 16 * 1024 * 1024;
const BODY_MAX: usize = 4 * 1024 * 1024;
/// Destinations longer than core's JUDGE limit (2,048 bytes) are refused unjudged.
const DEST_MAX: usize = 2_048;
/// Maximum distinct destination hosts judged for one call or ask reply.
const MAX_JUDGED_HOSTS: usize = 256;
/// Audit action for operator `connect` (reads are not audited).
const CONNECT_ACTION: &str = "connect";

fn read_head(bytes: &[u8], wall_ns: u64) -> (Option<u32>, bool, u64) {
    let mut status = None;
    let mut sse = false;
    let mut retry_after = 0u64;
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            generic::H_STATUS => {
                status = rec.pod::<U32Rec>().ok().map(|r| r.value);
            }
            generic::PAIR => {
                if let Ok((name, value)) = rec.pair() {
                    if name.eq_ignore_ascii_case("content-type") {
                        sse = value.get(..17).is_some_and(|prefix| {
                            prefix.eq_ignore_ascii_case(b"text/event-stream")
                        });
                    } else if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = std::str::from_utf8(value)
                            .map_or(0, |text| retry_delay(text.trim(), wall_ns));
                    }
                }
            }
            _ => {}
        }
    }
    (status, sse, retry_after)
}

fn lower_header_name(name: &str) -> std::borrow::Cow<'static, str> {
    for known in [
        "accept",
        "content-type",
        "last-event-id",
        "origin",
        crate::adapt::H_SESSION_ID,
        crate::codec::H_PROTOCOL_VERSION,
    ] {
        if name.eq_ignore_ascii_case(known) {
            return std::borrow::Cow::Borrowed(known);
        }
    }
    let mut lowered = crate::cold::owned!("{name}");
    lowered.make_ascii_lowercase();
    std::borrow::Cow::Owned(lowered)
}

/// Single-pass header ingestion: enforces the DNS-rebinding `Origin` guard and stably partitions
/// `mcp-*` headers into the suffix starting at `*mirrored_at`. Returns `false` if `Origin` is
/// repeated or not in `allowed_origins`.
fn ingest_headers<'a>(
    headers: impl ExactSizeIterator<Item = (&'a str, &'a [u8])>,
    allowed_origins: &[String],
    fields: &mut Vec<(std::borrow::Cow<'static, str>, String)>,
    mirrored_at: &mut usize,
) -> bool {
    fields.reserve(headers.len());
    let mut seen_origin = false;
    for (raw_name, raw_value) in headers {
        let is_origin = raw_name.eq_ignore_ascii_case("origin");
        if is_origin {
            if seen_origin {
                return false;
            }
            seen_origin = true;
        }
        let value = match String::from_utf8_lossy(raw_value) {
            std::borrow::Cow::Borrowed(text) => {
                if is_origin && !busbar_plugin_sdk::jsonrpc::origin_admitted(text, allowed_origins)
                {
                    return false;
                }
                crate::cold::text(text)
            }
            std::borrow::Cow::Owned(text) => {
                if is_origin && !busbar_plugin_sdk::jsonrpc::origin_admitted(&text, allowed_origins)
                {
                    return false;
                }
                text
            }
        };
        let is_mirrored = raw_name
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mcp-"));
        let name = lower_header_name(raw_name);
        if is_mirrored {
            fields.push((name, value));
        } else {
            let at = *mirrored_at;
            fields.push((name, value));
            if at + 1 < fields.len() {
                fields[at..].rotate_right(1);
            }
            *mirrored_at = at + 1;
        }
    }
    true
}

fn head_verdict(status: u32) -> (u32, u32) {
    match status {
        401 | 403 => (plane::ATT_HARD, plane::FC_AUTH),
        429 => (plane::ATT_RETRY, plane::FC_RATE_LIMIT),
        503 => (plane::ATT_RETRY, plane::FC_OVERLOADED),
        500..=599 => (plane::ATT_HARD, plane::FC_SERVER),
        _ => (plane::ATT_OK, plane::FC_NONE),
    }
}

/// Never emit a retryable attempt verdict after an SSE reconnect fails: the original business
/// POST already returned HTTP 200 and may have executed its side effects.
fn sse_resume_attempt_verdict(is_sse_resume: bool, verdict: u32) -> u32 {
    if is_sse_resume && verdict == plane::ATT_RETRY {
        plane::ATT_HARD
    } else {
        verdict
    }
}

fn retry_delay(value: &str, wall_ns: u64) -> u64 {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().unwrap_or(u64::MAX);
    }
    if wall_ns == 0 {
        return 0;
    }
    httpdate::parse_http_date(value)
        .ok()
        .and_then(|date| date.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |date| {
            date.as_secs().saturating_sub(wall_ns / 1_000_000_000)
        })
}

const METHOD_PROMPTS_GET: &str = "prompts/get";

struct Asked<'a> {
    server: &'a str,
    capability: &'a str,
    rounds: &'a [crate::tools_config::AskRoundCfg],
    method: &'a str,
}

#[derive(Clone, Copy)]
struct Standing<'a> {
    principal: &'a str,
    now: u64,
    /// Task continuations are not bound to the configuration generation.
    task_mode: bool,
    roots_epoch: RootsEpoch,
}

/// JSON Pointer (RFC 6901, `/` escaped as `~1`) for client capabilities in `params`.
const CLIENT_CAPABILITIES_POINTER: &str = "/_meta/io.modelcontextprotocol~1clientCapabilities";

/// Two-level grant map (`scope_kind -> name -> granted`) to allow borrowed lookups without allocating keys.
pub(crate) type Grants = BTreeMap<&'static str, BTreeMap<String, bool>>;

pub(crate) fn granted(grants: &Grants, kind: &str, name: &str) -> bool {
    grants
        .get(kind)
        .and_then(|names| names.get(name))
        .copied()
        .unwrap_or(false)
}

pub(crate) fn any_granted(grants: &Grants) -> bool {
    grants
        .values()
        .any(|names| names.values().any(|granted| *granted))
}

pub(crate) fn cleared<K: Ord, V>(map: &mut std::sync::Arc<BTreeMap<K, V>>) {
    match std::sync::Arc::get_mut(map) {
        Some(map) => map.clear(),
        None => *map = std::sync::Arc::default(),
    }
}

/// Ask record key (`ask2/<id>` for v2 ids, `ask/<id>` otherwise).
#[derive(Clone, Copy)]
pub(crate) struct AskKey<'a>(pub(crate) &'a str);

impl AskKey<'_> {
    fn prefix(&self) -> &'static str {
        if self.0.starts_with("v2.") {
            "ask2/"
        } else {
            "ask/"
        }
    }

    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(self.prefix().as_bytes()) == Some(self.0.as_bytes())
    }
}

impl std::fmt::Display for AskKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.prefix(), self.0)
    }
}

/// The awaited commit's check. Optional session maintenance uses a separate check.
const COMMIT_CHECK: u32 = 1;
/// Optional publication, renewal or eviction of a negotiated Apps session.
const APPS_CACHE_CHECK: u32 = 5;
/// Checks from here to [`KEPT_CHECK`](rungs::KEPT_CHECK) store one relayed SSE ask each.
const SSE_ASK_CHECK: u32 = 0x2000_0000;

/// The check of the `round`-th ask a call relays.
fn sse_ask_check(round: u32) -> u32 {
    SSE_ASK_CHECK + round % SSE_ASK_CHECK
}

/// How the renewal of a runner's lease was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Heartbeat {
    Renewed,
    /// A predicate failed: the task or its lease is no longer the runner's.
    Moved,
    /// The store took no write, so nothing is known to have changed.
    Unanswered,
}

#[derive(Default)]
struct CommitBatch {
    awaited: Option<CommittedRec>,
    invalid_awaited: bool,
    touched: bool,
    heartbeat: Option<Heartbeat>,
    /// The relayed asks answered, by check, and whether each is stored.
    asks: BTreeMap<u32, bool>,
}

impl CommitBatch {
    fn maintenance_only(&self) -> bool {
        !self.invalid_awaited
            && self.awaited.is_none()
            && (self.touched || self.heartbeat.is_some() || !self.asks.is_empty())
    }
}

fn heartbeat_of(done: &CommittedRec) -> Heartbeat {
    match (done.status, done.outcome) {
        (0, commit::APPLIED) => Heartbeat::Renewed,
        (0, commit::CONFLICT) => Heartbeat::Moved,
        _ => Heartbeat::Unanswered,
    }
}

fn read_committed(bytes: &[u8]) -> CommitBatch {
    let mut batch = CommitBatch::default();
    for rec in Records::new(bytes) {
        let Ok(rec) = rec else {
            batch.invalid_awaited = true;
            break;
        };
        if rec.tag != tag::COMMITTED {
            continue;
        }
        let Ok(done) = rec.pod::<CommittedRec>() else {
            batch.invalid_awaited = true;
            continue;
        };
        match done.check {
            COMMIT_CHECK => {
                batch.invalid_awaited |= batch.awaited.is_some();
                batch.awaited = Some(done);
            }
            crate::tool_tasks::HEARTBEAT_CHECK => {
                batch.heartbeat = Some(match batch.heartbeat {
                    None => heartbeat_of(&done),
                    Some(_) => Heartbeat::Unanswered,
                });
            }
            flows::SESSION_TOUCH_CHECK | APPS_CACHE_CHECK | rungs::KEPT_CHECK => {
                batch.touched = true
            }
            check if (SSE_ASK_CHECK..rungs::KEPT_CHECK).contains(&check) => {
                let stored = done.status == 0 && done.outcome == commit::APPLIED;
                batch.asks.insert(check, stored);
            }
            _ => {}
        }
    }
    if batch.invalid_awaited {
        batch.awaited = None;
        if batch.heartbeat.is_some() {
            batch.heartbeat = Some(Heartbeat::Unanswered);
        }
    }
    batch
}

fn ask_redeemed(committed: Option<CommittedRec>, roots_bound: bool) -> Result<(), Rejected> {
    let Some(done) = committed.filter(|done| done.check == COMMIT_CHECK && done.status == 0) else {
        return Err(Rejected::Unavailable);
    };
    // The ask must be present first. A bound ask's roots predicate is next.
    match (done.outcome, done.failed) {
        (commit::APPLIED, _) => Ok(()),
        (commit::CONFLICT, 0) => Err(Rejected::AlreadySpent),
        (commit::CONFLICT, 1) if roots_bound => Err(Rejected::StaleRoots),
        _ => Err(Rejected::Unavailable),
    }
}

pub(crate) mod wait {
    pub(crate) const ENTITLE: u8 = 1;
    pub(crate) const TRUST: u8 = 2;
    pub(crate) const LOOKUP: u8 = 4;
    pub(crate) const COMMIT: u8 = 8;
    pub(crate) const JUDGE: u8 = 16;
    pub(crate) const SESSION: u8 = 32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Answered,
    Gathering,
    Redeeming {
        prompt: bool,
        roots_bound: bool,
    },
    Judging,
    AppsMap,
    AppsGrant,
    AppsForwarded,
    AppsRelease,
    AppsDone,
    Viewing,
    Forwarded,
    Session,
    AskReply,
    /// The destinations an SSE ask's reply names are being judged.
    AskReplyJudging,
    /// The commit that spends the pending ask an SSE reply answers is in flight.
    AskReplyRedeeming,
    TaskRead,
    TaskCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    None,
    Attaching,
    Greeting(Greeting),
    Listing,
    Idle,
    /// Host is applying `CH_READY` before scheduling the next carrier turn.
    Publishing(crate::revision::Revision),
    Failed,
    Calling,
}

impl Channel {
    fn negotiating(self) -> bool {
        matches!(self, Self::Greeting(_) | Self::Publishing(_))
    }
}

#[derive(Debug)]
struct AdminJob {
    verb: Verb,
    name: String,
    sighting: Sighting,
    trust_verdict: Option<u32>,
    trust_tail: Vec<u8>,
    failure: String,
}

#[derive(Debug)]
struct AppsJob {
    key: crate::apps_flow::RecordKey,
    published: String,
    mapping: Option<crate::apps_flow::Mapping>,
    pending: Option<(u32, Vec<u8>)>,
    /// Independent request ID used on the member's HTTP session.
    sent: Option<Raw>,
    cache: Option<AppsSessionCache>,
}

/// Only a read initialized with this effective declaration may publish or renew this row.
#[derive(Debug)]
struct AppsSessionCache {
    key: String,
    observed: Option<Vec<u8>>,
}

impl AppsSessionCache {
    /// Best-effort post-dispatch cache maintenance. A competing reader keeps its winning row.
    fn update(
        &mut self,
        buf: &mut Vec<u8>,
        out: &mut Out<'_>,
        value: Option<&[u8]>,
    ) -> Result<(), Fail> {
        use crate::tool_tasks::Ops;
        let key = &self.key;
        let expected = self.observed.take();
        crate::commit_writer::with_writer(buf, |writer| {
            match expected.as_deref() {
                Some(old) => writer.pred_equals(format_args!("{key}"), old)?,
                None if value.is_some() => writer.pred_absent(format_args!("{key}"))?,
                None => return Ok(()),
            }
            if let Some(value) = value {
                writer.put(format_args!("{key}"), value, crate::ladder::KEPT_TTL_S)?;
            } else {
                writer.del(format_args!("{key}"))?;
            }
            writer.finish(out, APPS_CACHE_CHECK)
        })
    }
}

/// Separate the release grant and trust check numbers from the initial checks.
const APPS_RELEASE_CHECK_START: u32 = 2;

#[derive(Debug)]
struct ProbeJob {
    name: String,
    /// True when core requested a trust sighting (`TGT_SIGHT`).
    sight: bool,
    outcome: Option<Sighting>,
}

/// Verify-on-call exchange IDs, kept above ladder rungs and `2024-11-05` link exchanges.
const LOOK_CALL: u32 = 0x100;
const LOOK_PAGES: u32 = 0x101;
/// Check numbers for freshly observed tool digests start above ordinary admission checks.
const LOOK_CHECK_BASE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookStep {
    Due,
    Listing,
    Judging,
    Passed,
    Done,
}

/// Verify-on-call state: fetches live `tools/list`, SIGHTs it, and requires `DISTRUST_NONE`
/// before dispatching the tool call.
#[derive(Debug)]
struct Look {
    server: std::sync::Arc<str>,
    tool: std::sync::Arc<str>,
    observation: Option<u64>,
    step: LookStep,
    base: String,
    at: u64,
}

fn looks_before_call(mcp: &Mcp, server: &str) -> bool {
    mcp.section.servers.contains_key(server)
}

/// Only served or drifted verdicts re-verify on call; unapproved/unknown require operator approval.
fn reverified_on_call(verdict: u64) -> bool {
    [
        plane::DISTRUST_NONE,
        plane::DISTRUST_CHANGED,
        plane::DISTRUST_QUARANTINED,
    ]
    .iter()
    .any(|v| u64::from(*v) == verdict)
}

/// Independent admissions sharing a cached member session need separate ID namespaces.
#[derive(Debug, Default)]
struct HttpOperationIds {
    nonce: Option<String>,
    sequence: u64,
}

impl HttpOperationIds {
    fn next(&mut self, kind: &str, random: impl FnOnce() -> Option<[u8; 16]>) -> Result<Raw, Fail> {
        if self.nonce.is_none() {
            self.nonce = Some(URL_SAFE_NO_PAD.encode(random().ok_or_else(Fail::unsupported)?));
        }
        let nonce = self.nonce.as_deref().ok_or_else(Fail::unsupported)?;
        self.sequence = self.sequence.checked_add(1).ok_or_else(Fail::unsupported)?;
        Ok(Raw::of(&crate::cold::owned!(
            "mcp.{nonce}.{kind}.{}",
            self.sequence
        )))
    }
}

fn emitted_id(body: &[u8]) -> Result<Raw, Fail> {
    crate::checks::member(body, "id")
        .map(Raw::from_written)
        .ok_or_else(Fail::unsupported)
}

#[derive(Debug)]
pub(super) struct SseAskReply {
    pub(super) id: crate::sessions::SessionId,
    pub(super) body: Raw,
    pub(super) pending: Option<crate::sessions::PendingSseAsk>,
}

/// An ask written to the caller only once the record its reply is matched by is stored: a caller may
/// answer as fast as it is asked.
#[derive(Debug)]
struct RelayedAsk {
    check: u32,
    frame: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct SseResume {
    last_event_id: crate::ladder::TextId,
    target: crate::ladder::TextId,
    revision: crate::revision::Revision,
    session: Option<crate::ladder::TextId>,
    origin_exchange: u32,
    exchange: u32,
    attempts: u8,
    retry_ms: u64,
    waiting_timer: bool,
    /// When the reconnect may be sent (the host's monotonic clock).
    due_ns: u64,
}

impl SseResume {
    /// Claim a waiting reconnect whose delay has passed. A runner's timer that fires earlier is
    /// its own tick and leaves the reconnect waiting.
    fn take_due(&mut self, now_ns: u64) -> bool {
        let due = self.waiting_timer && now_ns >= self.due_ns;
        if due {
            self.waiting_timer = false;
        }
        due
    }
}

pub(crate) enum SendGate<'a> {
    Stopped,
    Open(Option<&'a str>),
}

#[derive(Debug)]
pub struct Call {
    pub(crate) stage: Stage,
    /// Original host projection request (`RQ_PROJECT`), retained across callbacks.
    project: bool,
    pub(crate) output: bool,
    output_answer: Option<crate::output::Answer>,
    gated_stream: GatedStream,
    pub(crate) line: bool,
    pub(crate) principal: String,
    admin: Option<AdminJob>,
    probe: Option<ProbeJob>,
    look: Option<Look>,
    /// Monotonic check counter unique across attempts and re-admissions of this session.
    look_check: u32,
    checked_digest: Option<[u8; 32]>,
    apps: Option<AppsJob>,
    apps_session: Option<crate::apps_flow::Session>,
    pub(crate) roots_epoch: RootsEpoch,
    /// Lowercase headers with `mcp-*` mirror fields grouped from `mirrored_at` onward for truncation.
    pub(crate) fields: Vec<(std::borrow::Cow<'static, str>, String)>,
    pub(crate) mirrored_at: usize,
    pub(crate) disposition: Option<Disposition>,
    pub(crate) params: Option<Raw>,
    /// The log level `params` ask for, once read ([`Call::log_level`]).
    log_level: Option<Option<crate::ir::Severity>>,
    pub(crate) waiting: u8,
    pub(crate) grants: Vec<String>,
    pub(crate) entitled: std::sync::Arc<Grants>,
    pub(crate) trusts: Vec<crate::catalogue::TrustKey>,
    pub(crate) trusted: crate::catalogue::Verdicts,
    pub(crate) scratch: Vec<u8>,
    pub(crate) progress: crate::call::ProgressRelay,
    pub(crate) loaded: Option<(String, Option<AskState>)>,
    pub(crate) minted: Vec<Minted>,
    publication: Option<PendingAsk>,
    pub(crate) redeemed: Option<String>,
    pub(crate) admission: Option<Admission>,
    pub(crate) dests: indexmap::IndexSet<String>,
    pub(crate) judged: BTreeMap<String, u64>,
    pub(crate) admitted: Option<std::sync::Arc<AdmittedCall>>,
    pub(crate) round: u32,
    ask_rounds: u32,
    /// Asks whose records are being stored, in the order the member put them.
    relayed_asks: Vec<RelayedAsk>,
    pub(super) sse_ask_reply: Option<SseAskReply>,
    sse_ask_buf: Vec<u8>,
    sse_frame_buf: Vec<u8>,
    ses: Option<flows::Ses>,
    pub(super) session_caps: Option<Raw>,
    template: Option<crate::call::OutboundCall>,
    http_ids: HttpOperationIds,
    /// Exact ID on the last HTTP business or listing POST, independent of handshake traffic.
    http_sent: Option<Raw>,
    pub(super) http_target: Option<crate::ladder::TextId>,
    http_session: Option<crate::ladder::TextId>,
    /// The exchange whose event stream was cut once it carried the answer. Pieces of it already
    /// queued are not another answer.
    answered_exchange: Option<u32>,
    sse_resume: Option<SseResume>,
    link_fallback_id: Option<Raw>,
    up_scope: Option<String>,
    ladder: Option<crate::ladder::Ladder>,
    // Lets a verified tool reuse an idless negotiation after its listing ladder is released.
    idless_revision: Option<crate::revision::Revision>,
    kept: Option<(crate::revision::Revision, crate::ladder::TextId)>,
    /// Whether the record behind `kept` says its member accepts `logging/setLevel`.
    kept_logging: bool,
    pub(crate) texts: crate::ladder::Texts,
    kept_cache: Option<crate::ladder::KeptCache>,
    kept_scope: Option<(crate::revision::Revision, crate::sessions::SessionId)>,
    link: Option<crate::link::Link>,
    /// True while holding a `2024-11-05` link's GET channel until the call answers and FINISHes.
    held_link: bool,
    rung_status: u32,
    rung_session: Option<crate::ladder::TextId>,
    rung_sse: bool,
    /// Retryable verification-handshake status and delay held through session cleanup.
    rung_backoff: Option<(u32, u64)>,
    /// Once a tool operation has been sent, a later handshake cannot authorize replaying it.
    operation_sent: bool,
    pub(crate) status: u32,
    pub(crate) sse: bool,
    pub(crate) raw: Vec<u8>,
    pub(crate) failed: bool,
    pub(super) cut: bool,
    pub(crate) responded: bool,
    /// Accepted answers from a prompt's `ask_caller` rounds, bound into `prompts/get` rendering.
    prompt_answers: Option<Raw>,
    /// Set whenever the current callback emits a write or follow-up that prevents `FINISH_CLOSED`.
    pub(super) defer_close: bool,
    /// True when the full non-SSE upstream response body arrived in this single `piece` call.
    pub(super) single_piece_body: bool,
    pub(crate) channel: Channel,
    channel_revision: crate::registry::Revision,
    pub(crate) slot: u64,
    /// Host wall clock (Unix ns) captured once per callback entry for consistent reads within that op.
    pub(crate) wall_ns: u64,
    pub(crate) callback_mono_ns: u64,
    pub(crate) task: Option<crate::task_flow::TaskCall>,
    pub(crate) carrier: u64,
    pub(crate) original: Option<crate::raw::Raw>,
    pub(crate) live_round: u32,
    pub(crate) revision: Option<crate::revision::Revision>,
    pub(crate) listen: Option<crate::listen_flow::ListenCall>,
    hold: Option<streams::HeldCall>,
    pub(crate) watch: Option<crate::listen_flow::LineWatch>,
    pub(crate) ask_wait: Option<crate::line_flow::AskWait>,
    pages: admin::Pages,
    listing_url: String,
    listing_scope: Option<String>,
    listing_sighting: Option<Sighting>,
    child_revision: Option<crate::revision::Revision>,
    child_capabilities: Option<Raw>,
    child_features: greeting::Features,
    pub(crate) child_expected: Option<Raw>,
    child_ordinal: u64,
    child_finished: bool,
    child_joining: bool,
    pub(crate) runner_due: Option<u64>,
    child_deadline: Option<u64>,
}

impl Call {
    pub(crate) fn set_params(&mut self, params: Option<Raw>) {
        self.params = params;
        self.log_level = None;
    }

    /// The log level the caller asked for. The parameters can be megabytes and do not change while a
    /// member answers, so they are read once and not on every piece.
    fn log_level(&mut self) -> Option<crate::ir::Severity> {
        if self.log_level.is_none() {
            self.log_level = Some(requested_log_level(self.params.as_ref()));
        }
        self.log_level.flatten()
    }

    fn member_revision(&self) -> crate::revision::Revision {
        use crate::revision::Revision;
        if self.channel != Channel::None {
            return self.child_revision.unwrap_or(Revision::R2026_07_28);
        }
        if self.link.is_some() {
            return Revision::R2024_11_05;
        }
        self.ladder
            .as_ref()
            .and_then(crate::ladder::Ladder::operation_revision)
            .or(self.idless_revision)
            .unwrap_or(Revision::R2026_07_28)
    }

    fn caller_revision(&self) -> crate::revision::Revision {
        if self.task.as_ref().is_some_and(|task| task.runner) {
            return crate::revision::Revision::R2026_07_28;
        }
        self.revision
            .unwrap_or(crate::revision::Revision::R2026_07_28)
    }

    /// Native hook screening requests a projection. Journaling can set this flag as well.
    pub(crate) fn may_screen_task_writes(&self) -> bool {
        self.project
    }

    /// Gates every upstream send (ladder exchange and held link): blocks expired/settled tasks
    /// and selects the listing or call token scope.
    pub(crate) fn send_gate(&self, now_ns: u64) -> SendGate<'_> {
        if self
            .task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(now_ns))
        {
            return SendGate::Stopped;
        }
        let scope = if Mcp::looking(self) || self.listing_member().is_some() {
            &self.listing_scope
        } else {
            &self.up_scope
        };
        SendGate::Open(scope.as_deref())
    }

    fn release_channel(&mut self, next: Channel) {
        self.channel = next;
        self.child_features = Default::default();
        self.child_expected = None;
        self.child_ordinal = 0;
        self.child_joining = false;
        self.child_revision = None;
        self.child_capabilities = None;
        self.child_deadline = None;
        self.slot = 0;
    }

    fn next_child_id(&mut self) -> Result<Raw, Fail> {
        if self.slot == 0 || self.child_finished {
            return Err(Fail::unsupported());
        }
        self.child_ordinal = self
            .child_ordinal
            .checked_add(1)
            .ok_or_else(Fail::unsupported)?;
        let id = Raw::of(&crate::cold::owned!("{}.{}", self.slot, self.child_ordinal));
        self.child_expected = Some(id.clone());
        Ok(id)
    }

    pub(crate) fn finish(&mut self, out: &mut impl Writer) -> Result<(), Fail> {
        if self.child_finished {
            return Ok(());
        }
        self.child_finished = true;
        self.release_channel(Channel::Failed);
        self.runner_due = None;
        wire::finish(out)
    }

    /// Arm the runner's one timer: the earliest of `at`, its lease's end and a waiting SSE reconnect.
    pub(crate) fn arm_runner(&mut self, out: &mut impl Writer, at: u64) -> Result<(), Fail> {
        let at = self
            .task
            .as_ref()
            .filter(|t| t.live)
            .map_or(at, |t| t.limit_wake(at));
        let at = self
            .sse_resume
            .filter(|resume| resume.waiting_timer)
            .map_or(at, |resume| at.min(resume.due_ns));
        self.runner_due = Some(at);
        wire::wake_at(out, self.runner_wake(at))
    }

    fn greeting_expired(&self, now: u64) -> bool {
        self.child_deadline.is_none_or(|deadline| now >= deadline)
    }

    fn channel_member(&self) -> Option<&str> {
        self.listing_member()
            .or_else(|| self.admitted.as_ref().map(|a| a.entry.server.as_ref()))
    }

    fn channel_runner_live(&self) -> bool {
        self.task.as_ref().is_some_and(|t| t.live && !t.settling)
    }

    /// The runner and its greeting share the carrier's single wake time.
    pub(crate) fn runner_wake(&self, at: u64) -> u64 {
        if matches!(self.channel, Channel::Publishing(_)) {
            return 0;
        }
        self.child_deadline.map_or(at, |deadline| deadline.min(at))
    }

    fn greeting_wake(&self, now: u64) -> u64 {
        self.runner_due.map_or_else(
            || self.child_deadline.unwrap_or(now),
            |at| self.runner_wake(at),
        )
    }

    fn apps_scope(&self, generation: u64) -> crate::apps_flow::Scope<'_> {
        crate::apps_flow::Scope {
            session: self.apps_session.as_ref(),
            principal: &self.principal,
            generation,
        }
    }

    fn connection_refusal(&self, h: &Host, id: &Raw, server: &str, url: Option<&str>) -> Refusal {
        let Some(url) = url else {
            return crate::call::error(403, id, crate::codec::CODE_REFUSED,
                "This request needs an upstream connection. The consent address is unavailable. Retry later.", None);
        };
        // A legacy mailbox stores the reply. Only a direct reply can carry the URL.
        let direct = !self
            .ses
            .as_ref()
            .is_some_and(flows::Ses::delivers_to_mailbox);
        let nonce = if direct {
            h.random::<16>()
                .ok()
                .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        } else {
            None
        };
        crate::call::connect_required(id, server, nonce.as_deref().map(|nonce| (url, nonce)))
    }

    fn apps_read(&self) -> bool {
        self.apps.is_some() || self.stage == Stage::AppsDone
    }

    fn close_apps(&mut self) {
        self.ladder = None;
        self.template = None;
        self.link = None;
        self.stage = Stage::AppsDone;
        self.apps = None;
        self.raw = Vec::new();
        self.waiting = 0;
        self.clear_access_checks();
    }

    fn new(line: bool, principal: String) -> Self {
        Call {
            admin: None,
            apps: None,
            apps_session: None,
            probe: None,
            look: None,
            look_check: LOOK_CHECK_BASE,
            checked_digest: None,
            roots_epoch: RootsEpoch::Missing,
            project: false,
            output: false,
            output_answer: None,
            gated_stream: GatedStream::Reading,
            stage: Stage::Answered,
            line,
            principal,
            fields: Vec::new(),
            mirrored_at: 0,
            disposition: None,
            params: None,
            log_level: None,
            waiting: 0,
            grants: Vec::new(),
            entitled: std::sync::Arc::default(),
            trusts: Vec::new(),
            trusted: std::sync::Arc::default(),
            scratch: Vec::new(),
            progress: crate::call::ProgressRelay::default(),
            loaded: None,
            minted: Vec::new(),
            publication: None,
            redeemed: None,
            admission: None,
            dests: indexmap::IndexSet::new(),
            judged: BTreeMap::new(),
            admitted: None,
            round: 1,
            ask_rounds: 0,
            relayed_asks: Vec::new(),
            sse_ask_reply: None,
            sse_ask_buf: Vec::new(),
            sse_frame_buf: Vec::new(),
            status: 0,
            sse: false,
            raw: Vec::new(),
            failed: false,
            cut: false,
            responded: false,
            prompt_answers: None,
            defer_close: false,
            single_piece_body: false,
            channel: Channel::None,
            channel_revision: crate::ladder::ASKED,
            slot: 0,
            child_revision: None,
            child_capabilities: None,
            child_features: Default::default(),
            child_expected: None,
            child_ordinal: 0,
            child_finished: false,
            child_joining: false,
            runner_due: None,
            child_deadline: None,
            wall_ns: 0,
            callback_mono_ns: 0,
            ses: None,
            session_caps: None,
            template: None,
            http_ids: HttpOperationIds::default(),
            http_sent: None,
            http_target: None,
            http_session: None,
            answered_exchange: None,
            sse_resume: None,
            link_fallback_id: None,
            up_scope: None,
            ladder: None,
            idless_revision: None,
            kept: None,
            kept_logging: false,
            texts: crate::ladder::Texts::default(),
            kept_cache: None,
            kept_scope: None,
            link: None,
            held_link: false,
            rung_status: 0,
            rung_session: None,
            rung_sse: false,
            rung_backoff: None,
            operation_sent: false,
            task: None,
            carrier: 0,
            original: None,
            live_round: 0,
            revision: None,
            listen: None,
            hold: None,
            watch: None,
            ask_wait: None,
            pages: admin::Pages::default(),
            listing_url: String::new(),
            listing_scope: None,
            listing_sighting: None,
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.as_ref() == name)
            .map(|(_, v)| v.as_str())
    }

    fn upstream_session_id(&self) -> Option<&str> {
        self.ladder
            .as_ref()
            .and_then(crate::ladder::Ladder::session_id)
            .or_else(|| self.kept.map(|(_, id)| id))
            .map(|id| self.texts.get(id))
    }

    /// True when this call has emitted its complete, terminal client response and has no pending
    /// core intents, writes, detachments, channels, tasks, probes, or follow-up exchanges.
    pub(super) fn can_finish_closed(&self) -> bool {
        self.responded
            && !self.failed
            && !self.defer_close
            && self.stage == Stage::Answered
            && self.waiting == 0
            && self.probe.is_none()
            && self.admin.is_none()
            && self.apps.is_none()
            && self.task.is_none()
            && self.hold.is_none()
            && self.listen.is_none()
            && self.watch.is_none()
            && self.ask_wait.is_none()
            && self.publication.is_none()
            && self.channel == Channel::None
            && !self.held_link
            && self.link.is_none()
            && self.sse_resume.is_none()
            && !self
                .ses
                .as_ref()
                .is_some_and(|ses| ses.has_open_work() || ses.delivers_to_mailbox())
    }

    pub(crate) fn answer(
        &mut self,
        out: &mut impl Writer,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        self.answer_maybe_unchanged(out, status, body, None)
    }

    /// `body` as the one line this call's carrier reads, in the revision it negotiated.
    pub(crate) fn as_line<'b>(
        &self,
        body: &'b [u8],
        tool_call: bool,
    ) -> std::borrow::Cow<'b, [u8]> {
        use std::borrow::Cow;
        let body = crate::line_flow::one_line(body);
        let Some(revision) = self.revision.filter(|_| !body.is_empty()) else {
            return body;
        };
        let id = match &self.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => crate::codec::wire_json::at(&body, "/id")
                .and_then(|id| crate::codec::wire_json::raw_at(&body, id))
                .unwrap_or_else(Raw::null),
        };
        let changed = match crate::line_flow::lowered(&body, revision, &id, tool_call) {
            Cow::Owned(lowered) => Some(lowered),
            Cow::Borrowed(_) => None,
        };
        changed.map_or(body, Cow::Owned)
    }

    /// Answer the line with nothing yet: what the request comes to is written later, on the carrier.
    /// A held `2024-11-05` link is let go with the session, which has to outlive this answer.
    pub(crate) fn answer_later(&mut self, out: &mut impl Writer) -> Result<(), Fail> {
        self.held_link = false;
        self.answer(out, 200, &[])
    }

    pub(super) fn answer_maybe_unchanged(
        &mut self,
        out: &mut impl Writer,
        status: u32,
        body: &[u8],
        upstream_body: Option<&[u8]>,
    ) -> Result<(), Fail> {
        self.answer_unheld(out, status, body, upstream_body)?;
        // Release a held `2024-11-05` link channel once the call answers.
        if self.held_link && self.responded && self.task.is_none() {
            self.held_link = false;
            self.defer_close = true;
            wire::finish(out)?;
        }
        Ok(())
    }

    fn answer_unheld(
        &mut self,
        out: &mut impl Writer,
        status: u32,
        body: &[u8],
        upstream_body: Option<&[u8]>,
    ) -> Result<(), Fail> {
        if self.output
            && self
                .ses
                .as_ref()
                .is_some_and(flows::Ses::delivers_to_mailbox)
        {
            return refuse_unscreened(self, out);
        }
        if self.output {
            crate::output::state(self.output_answer.take().as_ref(), out)?;
        }
        if self.apps.is_some() {
            self.close_apps();
        } else {
            self.stage = Stage::Answered;
        }
        self.responded = true;
        let tool_call = matches!(&self.disposition, Some(Disposition::Request { row, .. }) if row.op == OP_TOOL_CALL);
        if self.line {
            wire::respond_line(out, &self.as_line(body, tool_call))
        } else if let Some(ses) = self.ses.as_mut().filter(|s| s.serving()) {
            let tool_revision = self.revision.filter(|_| tool_call);
            if self.progress.streaming() && !ses.delivers_to_mailbox() {
                let (_, lowered) = crate::sessions::lowered(status, body, tool_revision);
                let event = self.progress.last_event(&lowered);
                if !event.is_empty() {
                    wire::body(out, event)?;
                }
                out.put(tag::END, &[])?;
                return Ok(());
            }
            ses.deliver(
                out,
                &mut self.scratch,
                status,
                body,
                tool_revision,
                upstream_body,
            )
        } else if self.progress.streaming() {
            let event = self.progress.last_event(body);
            if !event.is_empty() {
                wire::body(out, event)?;
            }
            out.put(tag::END, &[])?;
            Ok(())
        } else if upstream_body.is_some_and(|up| !up.is_empty() && up == body) {
            wire::respond_unchanged(out, status, "application/json")
        } else {
            wire::respond(out, status, "application/json", body)
        }
    }

    fn answer_plain(&mut self, out: &mut Out<'_>, status: u32, text: &str) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        wire::respond(out, status, "text/plain", text.as_bytes())
    }

    /// The member this call's `2024-11-05` link is held with.
    fn link_member(&self) -> Option<&str> {
        self.listing_member()
            .or_else(|| Some(&*self.admitted.as_ref()?.entry.server))
    }

    fn listing_member(&self) -> Option<&str> {
        match (&self.admin, &self.probe) {
            (
                Some(AdminJob {
                    verb: Verb::Connect,
                    name,
                    ..
                }),
                _,
            ) => Some(name),
            (_, Some(probe)) => Some(&probe.name),
            _ => None,
        }
    }

    /// Move the epoch in the caller's scope so root answers sealed under the old epoch become stale.
    fn rotate_roots(&mut self, h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        self.defer_close = true;
        let epoch = crate::roots::moved(h.random::<8>().map_err(|_| Fail::unsupported())?);
        wire::store_caller(
            out,
            &mut self.scratch,
            crate::roots::KEY,
            &epoch,
            crate::roots::TTL_S,
        )
    }

    /// Spend the validated ask before using its answers for admission or rendering.
    fn redeem_ask(&mut self, out: &mut Out<'_>, id: &str, prompt: bool) -> Result<(), Fail> {
        let Some((_, Some(state))) = self
            .loaded
            .as_ref()
            .filter(|(loaded, _)| loaded.as_str() == id)
        else {
            let refusal = ask_refusal_for(self, Rejected::AlreadySpent);
            return self.refuse(out, &refusal);
        };
        let roots = match self.roots_epoch.predicate(state.roots_epoch) {
            Ok(roots) => roots,
            Err(why) => {
                let refusal = ask_refusal_for(self, why);
                return self.refuse(out, &refusal);
            }
        };
        crate::commit_writer::key_into(&mut self.scratch, format_args!("{}", AskKey(id)))?;
        let key = std::str::from_utf8(&self.scratch).map_err(|_| Fail::unsupported())?;
        wire::commit_redeem(out, COMMIT_CHECK, key, roots)?;
        self.waiting |= wait::COMMIT;
        self.stage = Stage::Redeeming {
            prompt,
            roots_bound: roots.is_some(),
        };
        Ok(())
    }

    /// Refuses the request, or settles a runner's task as `failed` instead of replying to the caller.
    pub(crate) fn refuse(&mut self, out: &mut impl Writer, refusal: &Refusal) -> Result<(), Fail> {
        if let Some(ses) = self.ses.as_mut() {
            ses.session_touch = None;
        }
        if self.task.as_ref().is_some_and(|t| t.runner) {
            let end = crate::tool_tasks::End::Failed(refusal.message.clone());
            return crate::task_flow::end_task(self, out, &end);
        }
        self.answer(out, refusal.status, &refusal.body())
    }

    pub(crate) fn reset_for_admission(&mut self) {
        self.waiting = 0;
        self.clear_access_checks();
        self.loaded = None;
        self.roots_epoch = RootsEpoch::Missing;
        self.minted.clear();
        self.publication = None;
        self.redeemed = None;
        self.admission = None;
        self.dests.clear();
        self.judged.clear();
        self.admitted = None;
        self.look = None;
        self.checked_digest = None;
        self.prompt_answers = None;
    }

    fn clear_access_checks(&mut self) {
        self.grants.clear();
        cleared(&mut self.entitled);
        self.trusts.clear();
        cleared(&mut self.trusted);
    }

    pub(crate) fn ask_grant(
        &mut self,
        out: &mut Out<'_>,
        kind: &'static str,
        name: &str,
    ) -> Result<(), Fail> {
        self.ask_grant_at(out, kind, name, 0)
    }

    fn ask_grant_at(
        &mut self,
        out: &mut impl Writer,
        kind: &'static str,
        name: &str,
        start: u32,
    ) -> Result<(), Fail> {
        if self
            .entitled
            .get(kind)
            .is_some_and(|names| names.contains_key(name))
        {
            return Ok(());
        }
        let grant = crate::cold::owned!("{kind}:{name}");
        let check = u32::try_from(self.grants.len())
            .ok()
            .and_then(|i| start.checked_add(i))
            .ok_or_else(Fail::unsupported)?;
        wire::entitle(out, check, &grant)?;
        // A pending grant is denied until its numbered answer explicitly allows it.
        std::sync::Arc::make_mut(&mut self.entitled)
            .entry(kind)
            .or_default()
            .insert(crate::cold::text(name), false);
        self.grants.push(grant);
        self.waiting |= wait::ENTITLE;
        Ok(())
    }
}

fn attach_channel(s: &mut Call, member: &str, out: &mut impl Writer) -> Result<(), Fail> {
    if s.child_finished {
        return Ok(());
    }
    if let Some(look) = s.look.as_mut().filter(|look| look.step != LookStep::Done) {
        look.step = LookStep::Due;
    }
    s.release_channel(Channel::Attaching);
    let mut tail = busbar_plugin_sdk::records::Reply::new();
    tail.put_text(generic::TEXT, member)?;
    out.put_pod_tail(
        tag::CHANNEL,
        &ChanRec {
            exchange: 1,
            carrier: plane::CARRIER_STDIO,
            flags: plane::CH_SERIAL,
            framing: plane::CH_FRAME_NDJSON,
        },
        tail.as_bytes(),
    )?;
    Ok(())
}

/// Protocol preparation only. Core retains the live admitted command definition and decides whether
/// this callback may run; neither the target name nor this record grants spawn authority.
fn selected_channel(
    section: &crate::tools_config::ToolsCfg,
    s: &mut Call,
    target: &Target<'_>,
    out: &mut impl Writer,
) -> Result<(), Fail> {
    let member = target.upstream.get();
    if s.channel_member() != Some(member)
        || !section
            .servers
            .get(member)
            .is_some_and(|def| def.transport == Some(ServerTransport::Stdio))
    {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "selected command does not match this MCP request",
        ));
    }
    s.failed = false;
    s.raw.clear();
    s.status = 0;
    s.rung_backoff = None;
    s.ladder = None;
    s.link = None;
    s.template = None;
    s.idless_revision = None;
    s.up_scope = None;
    attach_channel(s, member, out)
}

fn principal_of(identity: &[u8]) -> String {
    for rec in Records::new(identity).flatten() {
        if rec.tag == generic::ID_SUBJECT {
            if let Ok(subject) = rec.text() {
                if !subject.is_empty() {
                    return crate::cold::text(subject);
                }
            }
        }
    }
    crate::cold::text(crate::ask::UNGOVERNED)
}

#[derive(Debug)]
pub(crate) struct Minted {
    pub(crate) expires_at: u64,
    pub(crate) id: String,
    pub(crate) value: Vec<u8>,
    pub(crate) ttl: u64,
    pub(crate) roots: Option<crate::roots::Binding>,
}

/// Hook-screened local replies cannot block on a mutation at the pinned host, so roots-free
/// projected successors use STORE; roots-dependent transitions always require a COMMIT receipt.
fn needs_issuance_receipt(project: bool, predecessor: bool, roots_bound: bool) -> bool {
    roots_bound || (predecessor && !project)
}

impl Minted {
    fn transition(
        &self,
        w: &mut crate::commit_writer::CommitWriter<'_>,
        previous: Option<AskKey<'_>>,
        predicate: Option<crate::roots::Predicate>,
    ) -> Result<(), Fail> {
        use crate::tool_tasks::Ops as _;
        let key = AskKey(&self.id);
        if let Some(old) = previous {
            w.pred_present(format_args!("{old}"))?;
        }
        if let Some(binding) = self.roots {
            binding.check(w)?;
        } else if let Some(predicate) = predicate {
            match predicate {
                crate::roots::Predicate::Absent => {
                    w.pred_absent(format_args!("{}", crate::roots::KEY))?
                }
                crate::roots::Predicate::Equals(bytes) => {
                    w.pred_equals(format_args!("{}", crate::roots::KEY), &bytes)?
                }
            }
        }
        w.pred_absent(format_args!("{key}"))?;
        if let Some(old) = previous {
            w.del(format_args!("{old}"))?;
        }
        if let Some(binding) = self.roots {
            binding.renew(w)?;
        }
        w.put(format_args!("{key}"), &self.value, self.ttl)?;
        Ok(())
    }
}

#[derive(Debug)]
enum PublishAsk {
    Tool(Vec<u8>, CallLine),
    Prompt(Vec<u8>, String),
    Relay(Vec<u8>, CallLine),
}

#[derive(Debug)]
struct PendingAsk {
    expires_at: u64,
    action: PublishAsk,
    previous: bool,
    bound: bool,
}

struct RecordSeal<'a> {
    h: &'a Host,
    loaded: Option<&'a (String, Option<AskState>)>,
    original_params: Option<&'a Raw>,
    minted: Vec<Minted>,
    observation: RootsEpoch,
    redeemed: Option<String>,
}

impl Seal for RecordSeal<'_> {
    fn mint(&mut self, state: &AskStateRef<'_>) -> Option<String> {
        let mut state = *state;
        let roots = match state.roots_epoch {
            None => None,
            Some(epoch) => {
                let inherited = (epoch != 0).then_some(epoch);
                let binding = self
                    .observation
                    .bind(inherited, || self.h.random::<8>().ok())
                    .ok()?;
                state.roots_epoch = Some(binding.epoch);
                Some(binding)
            }
        };
        let random = URL_SAFE_NO_PAD.encode(self.h.random::<16>().ok()?);
        let id = crate::cold::owned!("v2.{random}");
        let value = json::to_vec(&state).ok()?;
        self.minted.push(Minted {
            expires_at: state.expires_at(),
            id: id.clone(),
            value,
            ttl: state.ttl_secs(),
            roots,
        });
        Some(id)
    }

    fn open(&mut self, blob: &str) -> Result<AskState, Rejected> {
        match self.loaded {
            Some((id, Some(state))) if id == blob => {
                let mut state = state.clone();
                // Legacy relay legs merged operator answers; exclude keys already in original inputs.
                if state.issued.is_none() {
                    if let (Some(leg), Some(params)) =
                        (state.upstream.as_mut(), self.original_params)
                    {
                        if let (Some(bag), Some(original)) =
                            (leg.answers.as_ref(), params.at("/arguments"))
                        {
                            let accepted = crate::ask::read::map_of(bag.as_bytes());
                            let unclaimed = Unclaimed {
                                accepted: &accepted,
                                original: original.as_bytes(),
                            };
                            leg.answers = unclaimed.any().then(|| Raw::of(&unclaimed));
                        }
                    }
                }
                Ok(state)
            }
            _ => Err(Rejected::AlreadySpent),
        }
    }

    fn nonce(&mut self) -> Option<String> {
        Some(URL_SAFE_NO_PAD.encode(self.h.random::<16>().ok()?))
    }

    fn redeem(&mut self, _nonce: &str, _expires_at: u64, _now: u64) -> bool {
        // Redeemed via COMMIT in the next step: APPLIED succeeds, CONFLICT means already spent.
        match self.loaded {
            Some((id, _)) => {
                self.redeemed = Some(id.clone());
                true
            }
            None => false,
        }
    }
}

/// Serializes operator answers whose keys are absent from `original`, without building a second map.
struct Unclaimed<'a> {
    accepted: &'a crate::ask::read::Members<'a>,
    original: &'a [u8],
}

impl Unclaimed<'_> {
    fn any(&self) -> bool {
        self.accepted
            .keys()
            .any(|key| !crate::ask::read::has_member(self.original, key))
    }
}

impl serde::Serialize for Unclaimed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            self.accepted
                .iter()
                .filter(|(key, _)| !crate::ask::read::has_member(self.original, key)),
        )
    }
}

/// Returns the member config and a synthetic URL carrying only `base_path` (core owns the real origin).
fn member_def<'a>(
    mcp: &'a Mcp,
    member: &str,
    base_path: &str,
) -> Option<(&'a McpServerDefCfg, String)> {
    let def = mcp.section.servers.get(member)?;
    let url = if def.transport == Some(ServerTransport::Stdio) {
        String::new()
    } else {
        let path = if base_path.is_empty() { "/" } else { base_path };
        crate::cold::owned!("https://upstream.invalid{path}")
    };
    Some((def, url))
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
        call.output = req.flags & plane::RQ_OUTPUT != 0;
        call.wall_ns = h.now_ns();
        match req.route {
            route::MCP | route::LINE => {
                crate::ledger::put(out, "per_request", 0)?;
            }
            route::ADMIN_CONNECT | route::ADMIN_CHANGES | route::ADMIN_HEALTH => {
                let call = self.admin_request(req, call, out)?;
                return Self::finish_request(call, out);
            }
            route::TASK_RUN => {
                // Task continuations run on the node that received `tasks/update`; this route is unserved.
                let call = self.unserved(
                    call,
                    out,
                    404,
                    "a task continues on the node that received its tasks/update; nothing is delivered here",
                )?;
                return Self::finish_request(call, out);
            }
            _ => {
                let call =
                    self.unserved(call, out, 501, "this route is not served by this build")?;
                return Self::finish_request(call, out);
            }
        }
        // Single-pass header ingestion: validate `Origin` (DNS-rebinding guard) and stably
        // partition `mcp-*` headers into the suffix starting at `mirrored_at` so session raising
        // can drop them by truncating at `mirrored_at`.
        if !ingest_headers(
            req.headers
                .get()
                .iter()
                .map(|pair| (pair.name.get(), pair.value.get())),
            &self.resource.allowed_origins,
            &mut call.fields,
            &mut call.mirrored_at,
        ) {
            call.stage = Stage::Answered;
            call.responded = true;
            wire::respond(
                out,
                crate::statement::STATUS_FORBIDDEN_ORIGIN,
                "application/json",
                crate::statement::forbidden_origin_body(),
            )?;
            return Self::finish_request(call, out);
        }
        let body = body.get();
        if body.len() > BODY_MAX {
            let refusal = Refusal {
                status: 413,
                id: None,
                code: crate::codec::CODE_INVALID_REQUEST,
                message: "the request body is larger than this deployment reads".into(),
                data: None,
            };
            call.refuse(out, &refusal)?;
            return Self::finish_request(call, out);
        }
        call.project = req.flags & plane::RQ_PROJECT != 0;
        if line {
            let mut value: Option<Raw> = if body.is_empty() {
                None
            } else {
                crate::codec::wire_json::raw_of(body)
            };
            call.carrier = req.carrier;
            if self.line_arrival(h, &mut call, &mut value, out)? {
                return Self::finish_request(call, out);
            }
            self.proceed(h, &mut call, value.as_ref(), out)?;
            return Self::finish_request(call, out);
        }
        let mut raw = None;
        if self.session_arrival(h, req, &mut call, body, &mut raw, out)? {
            return Self::finish_request(call, out);
        }
        self.proceed(h, &mut call, raw.as_ref(), out)?;
        Self::finish_request(call, out)
    }

    fn upstream(
        &self,
        h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.child_finished {
            return Ok(());
        }
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
        {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "task no longer owns the run",
            );
        }
        if s.apps_read() {
            return self.apps_upstream(s, target, out);
        }
        s.failed = false;
        s.cut = false;
        s.ask_rounds = 0;
        s.relayed_asks.clear();
        s.raw.clear();
        s.status = 0;
        s.rung_backoff = None;
        s.ladder = None;
        s.link = None;
        s.template = None;
        s.idless_revision = None;
        s.up_scope = None;
        s.http_sent = None;
        s.http_target = None;
        s.http_session = None;
        s.answered_exchange = None;
        s.sse_resume = None;
        s.link_fallback_id = None;
        if let Some(member) = s.listing_member().map(crate::cold::text) {
            return self.listing_upstream(s, &member, target, out);
        }
        if s.sse_ask_reply.is_some() {
            return self.sse_ask_reply_upstream(s, target, out);
        }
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
        if *admitted.entry.server != *member {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the member this call names",
            );
        }
        let Some((def, url)) = member_def(self, member, target.base_path.get()) else {
            return wire::attempt(out, plane::ATT_DECLINE, plane::FC_NONE, 0, "no such member");
        };
        if def.transport == Some(ServerTransport::Stdio) {
            return Err(Fail::unsupported());
        }
        // A retry or a delayed attempt may outlive the cached observation used at admission.
        if let Some(look) = s.look.as_mut().filter(|look| look.step == LookStep::Passed) {
            let now = h.now_ns();
            let current = self
                .freshness
                .get(member)
                .and_then(|fresh| fresh.digest(&look.tool, now));
            if current.is_none() || current != s.checked_digest {
                look.step = LookStep::Due;
                look.at = now;
            }
        }
        // Verify-on-call: list tools before sending the call; restarts on a fresh attempt.
        if let Some(look) = s.look.as_mut().filter(|look| {
            matches!(
                look.step,
                LookStep::Due | LookStep::Listing | LookStep::Judging
            )
        }) {
            look.step = LookStep::Listing;
            look.base = crate::cold::text(target.base_path.get());
            return self.look_upstream(h, s, &admitted, def, &url, out);
        }
        if s.look
            .as_ref()
            .is_some_and(|look| look.step == LookStep::Done)
        {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "the call was refused",
            );
        }
        let Some(template) = self.template(s, &admitted, member, def, &url) else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_CLIENT,
                0,
                "the request could not be built for this member",
            );
        };
        self.send_call(h, s, &admitted, def, template, out)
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
        s.defer_close = false;
        s.single_piece_body = false;
        s.wall_ns = h.now_ns();
        if s.task.is_some() {
            s.callback_mono_ns = h.mono_ns();
        }
        let bytes = bytes.get();
        if s.child_finished {
            return Ok(());
        }
        if from == plane::FROM_CORE
            && (flags & plane::P_CHANNEL != 0
                || s.channel.negotiating() && flags & plane::P_TIMER != 0)
            && s.task
                .as_ref()
                .is_some_and(|t| t.live && !t.may_send(s.callback_mono_ns))
        {
            return self.task_send_stopped(s, out);
        }
        let held = s.channel != Channel::None;
        match from {
            plane::FROM_UPSTREAM
                if s.task
                    .as_ref()
                    .is_some_and(|t| t.live && !t.may_send(s.callback_mono_ns)) =>
            {
                self.task_send_stopped(s, out)
            }
            plane::FROM_UPSTREAM => {
                if s.task.as_ref().is_some_and(|t| {
                    t.live && t.may_send(s.callback_mono_ns) && s.callback_mono_ns >= t.lease_due_ns
                }) {
                    self.task_tick(h, s, out)?;
                }
                self.piece_from_upstream(h, s, exchange, flags, bytes, out)
            }
            // The link's channel: attached, or failed or ended.
            plane::FROM_CORE if exchange == crate::link::LINK && s.held_link => {
                self.link_from_core(h, s, flags, out)
            }
            plane::FROM_CORE if flags & plane::P_CHANNEL != 0 && exchange != 1 => Ok(()),
            plane::FROM_CORE => {
                let responded = s.responded;
                match s.channel {
                    channel
                        if exchange == 1
                            && flags & plane::P_ERROR != 0
                            && channel != Channel::None =>
                    {
                        self.channel_error(h, s, out)?;
                    }
                    Channel::Greeting(_) if flags & plane::P_TIMER != 0 => {
                        let now = if s.task.is_some() {
                            s.callback_mono_ns
                        } else {
                            h.mono_ns()
                        };
                        if s.greeting_expired(now) {
                            self.channel_failed(
                                s,
                                out,
                                "the member did not complete MCP negotiation before its deadline",
                            )?;
                        } else if s.channel_runner_live()
                            && s.runner_due.is_some_and(|due| now >= due)
                        {
                            s.runner_due = None;
                            wire::wake_at(out, s.child_deadline.unwrap_or(now))?;
                            self.task_tick(h, s, out)?;
                        } else {
                            wire::wake_at(out, s.greeting_wake(now))?;
                        }
                    }
                    Channel::Publishing(revision) if flags & plane::P_TIMER != 0 => {
                        s.child_revision = Some(revision);
                        s.channel_revision = revision;
                        self.channel_negotiated(h, s, out)?;
                        if let Some(due) = s.runner_due.filter(|_| s.channel_runner_live()) {
                            wire::wake_at(out, due)?;
                        }
                    }
                    _ => self.piece_from_core(h, s, flags, bytes, out)?,
                }
                if !responded && s.responded && s.waiting == 0 {
                    s.touch_session(out);
                }
                Ok(())
            }
            _ => Ok(()),
        }?;
        if held
            && !s.child_finished
            && !s.task.as_ref().is_some_and(|t| t.runner)
            && (s
                .probe
                .as_ref()
                .is_some_and(|probe| probe.outcome.is_some())
                || s.responded && s.stage == Stage::Answered)
        {
            s.finish(out)?;
        }
        if from == plane::FROM_UPSTREAM
            && (s.can_finish_closed()
                || (s.cut
                    && s.responded
                    && s.waiting == 0
                    && (flags & plane::P_ERROR != 0 || s.failed)))
        {
            wire::finish_closed(out)?;
        }
        Ok(())
    }

    fn end(&self, _h: &Host, mut s: Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(probe) = s.probe else {
            return Ok(());
        };
        let outcome = probe.outcome.unwrap_or_default();
        match &outcome {
            Sighting::Failed(reason) => wire::store_shared_at(
                out,
                &mut s.scratch,
                format_args!("{}", admin::ContactKey(&probe.name)),
                admin::contact_value(reason),
                admin::CONTACT_TTL_S,
            )?,
            Sighting::Seen(_) => wire::delete_shared_at(
                out,
                &mut s.scratch,
                format_args!("{}", admin::ContactKey(&probe.name)),
            )?,
            Sighting::Never => {}
        }
        out.put_fact(plane::F_PROBE_OK, u64::from(outcome.seen().is_some()))?;
        if let (true, Some(observation)) = (probe.sight, outcome.seen()) {
            if let Some(catalogue) = admin::sight_catalogue(observation) {
                if let Some(fresh) = self.freshness.get(&probe.name) {
                    let _ = fresh.invalidate();
                }
                wire::sight(
                    out,
                    &probe.name,
                    &catalogue,
                    admin::sight_items(observation),
                )?;
            }
        }
        Ok(())
    }

    /// Applies a hook's rewrite: re-admits under the same grants/trust, forbids changing tools or
    /// introducing unjudged destinations, and rejects calls in ask exchanges (digest-bound).
    fn rewrite(
        &self,
        _h: &Host,
        s: &mut Call,
        conversation: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let refuse = |why: &'static str| Fail::refused_because(refused::R_INVALID, why);
        let (Some(admitted), Some(params)) = (s.admitted.clone(), &s.params) else {
            return Err(refuse("this request holds no call to rewrite"));
        };
        if admitted.relay.is_some()
            || !admitted.entry.ask_caller.is_empty()
            || admitted.operator_answers.is_some()
            || admitted.roots_epoch.is_some()
            || admitted.initial_input_responses.is_some()
        {
            return Err(refuse("a call in an ask exchange is not rewritten"));
        }
        let Some(rewritten) = crate::call::rewritten(params, conversation.get()) else {
            return Err(refuse("the rewrite does not fit a tool call"));
        };
        // The caller's headers mirror the arguments it sent; the hook's arguments have their own.
        self.mirror_params_of(s, Some(&rewritten));
        let Some(Disposition::Request { id, .. }) = &s.disposition else {
            return Err(refuse("this request holds no call to rewrite"));
        };
        let entitled = &s.entitled;
        let admit = |kind: &str, name: &str| granted(entitled, kind, name);
        let fields = &s.fields;
        let header = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n.as_ref() == name)
                .map(|(_, v)| v.clone())
        };
        let trusted = &s.trusted;
        // Re-admit calls on a pending look so the attempt still sights and verifies before dispatch.
        let look = s.look.as_ref().filter(|look| look.step == LookStep::Due);
        let mut trust = |entry: &ToolEntry| {
            let verdict = trusted
                .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                .copied()
                .unwrap_or_else(|| u64::from(plane::DISTRUST_UNKNOWN));
            let on_look =
                look.is_some_and(|look| *look.server == *entry.server && look.tool == entry.tool);
            if on_look
                && (verdict == u64::from(plane::DISTRUST_UNSIGHTED) || reverified_on_call(verdict))
            {
                return Trust::Verdict(u64::from(plane::DISTRUST_NONE));
            }
            Trust::Verdict(verdict)
        };
        let mut proceed = |_: &ToolEntry, _: &str| AskDecision::Proceed;
        let admission = admit_trusted(
            |name| self.projected_tool(s, name),
            id,
            Some(&rewritten),
            &header,
            &admit,
            &mut trust,
            &mut proceed,
        );
        let judged = &s.judged;
        let Admission::Go(go) =
            judge_arguments(admission, &mut |_, dest| judged.get(dest).copied())
        else {
            return Err(refuse("the rewritten call is not admitted"));
        };
        if go.entry.namespaced != admitted.entry.namespaced {
            return Err(refuse("a rewrite does not change the tool a call names"));
        }
        s.set_params(Some(rewritten));
        s.admitted = Some(std::sync::Arc::new(go));
        Ok(())
    }

    fn probe(&self, h: &Host, target: &Target<'_>, out: &mut Out<'_>) -> Result<Call, Fail> {
        let member = target.upstream.get();
        let mut call = Call::new(false, crate::cold::text(crate::ask::UNGOVERNED));
        call.wall_ns = h.now_ns();
        call.probe = Some(ProbeJob {
            name: crate::cold::text(member),
            sight: target.flags & plane::TGT_SIGHT != 0,
            outcome: None,
        });
        if self
            .section
            .servers
            .get(member)
            .is_some_and(|def| def.transport == Some(ServerTransport::Stdio))
        {
            // This opener has its own explicit probe admission in core.
            attach_channel(&mut call, member, out)?;
        } else {
            self.listing_upstream(&mut call, member, target, out)?;
        }
        Ok(call)
    }

    fn channel(
        &self,
        _h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // `channel` is a pure ABI entry (no host clock reads); check lease via the prior callback's clock.
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(s.callback_mono_ns))
        {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "task no longer owns the run",
            ));
        }
        selected_channel(&self.section, s, target, out)
    }

    fn render(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        what: u32,
        arg: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if what != plane::RENDER_REFUSAL {
            return Err(Fail::unsupported());
        }
        // A notification is never answered on the line, refused or not.
        if req.route == route::LINE && refuses_notification(arg.get()) {
            return wire::respond_line(out, &[]);
        }
        let (status, body) = core_refusal(arg.get());
        wire::respond(out, status, "application/json", &body)
    }

    async fn admin(
        &self,
        _h: &'static Host,
        op: u32,
        arg: busbar_plugin_sdk::need::ChainBytes,
    ) -> Result<busbar_plugin_sdk::records::Reply, Fail> {
        match op {
            // Core forwards no line a tick emits: each line session writes its own when it is due.
            plane::ADMIN_TICK => {}
            plane::ADMIN_CARRIER_END => {
                let carrier = arg.with(|bytes| {
                    bytes
                        .get(..8)
                        .and_then(|b| <[u8; 8]>::try_from(b).ok())
                        .map(u64::from_le_bytes)
                });
                if let Some(carrier) = carrier {
                    self.carriers.end(carrier);
                }
            }
            _ => return Err(Fail::unsupported()),
        }
        Ok(busbar_plugin_sdk::records::Reply::new())
    }

    fn demux(
        &self,
        _h: &Host,
        key: Str<'_>,
        message: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // `2024-11-05` link streams are per-call channels; route every event to `CHANNEL_SLOT`.
        if crate::link::is_channel_key(key.get()) {
            out.put_pod(
                tag::DEMUX,
                &DemuxRec {
                    slot: crate::link::CHANNEL_SLOT,
                    flags: 0,
                    _r: 0,
                },
            )?;
            return Ok(());
        }
        let Some(message) = crate::codec::wire_json::raw_of(message.get()) else {
            return Ok(());
        };
        let method = message.text_at("/method");
        let doc = message.as_bytes();
        let id = crate::codec::wire_json::at(doc, "/id")
            .filter(|id| !crate::codec::wire_json::is_null(doc, *id));
        match (method.as_deref(), id) {
            // Server-initiated request: route to the active call, or write the fallback refusal if idle.
            (Some(_), Some(_)) => {
                let fallback = unowned(&message, key.get(), self.section.servers.get(key.get()));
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
                if let Some(uri) = message.text_at("/params/uri") {
                    self.announced.updated(key.get(), &uri);
                }
                heard(0, out)?;
            }
            // Progress token `busbar-<slot>.<round>` targets the attachment without ending its ask.
            (Some("notifications/progress"), None) => {
                let token = message.text_at("/params/progressToken");
                if let Some(slot) = token.as_deref().and_then(crate::call::progress_slot) {
                    out.put_pod(
                        tag::DEMUX,
                        &DemuxRec {
                            slot,
                            flags: 0,
                            _r: 0,
                        },
                    )?;
                }
            }
            (
                Some(
                    method @ ("notifications/tools/list_changed"
                    | "notifications/prompts/list_changed"
                    | "notifications/resources/list_changed"),
                ),
                None,
            ) => {
                demux_list_changed(method, &self.announced, key.get(), out)?;
            }
            // Reply ID `<slot>.<n>` completes the attachment's ask.
            (None, Some(id)) => {
                if let Some(slot) = crate::codec::wire_json::text(doc, id)
                    .as_deref()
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

/// Record an upstream `*/list_changed` announcement for the streams that watch its server; a changed
/// tool list also has core look again (`DX_RESIGHT`).
fn demux_list_changed(
    method: &str,
    announced: &crate::held::Announced,
    server: &str,
    out: &mut impl Writer,
) -> Result<(), Fail> {
    let (slot, flags) = match method {
        "notifications/tools/list_changed" => (0, plane::DX_RESIGHT),
        "notifications/prompts/list_changed" => (1, 0),
        _ => (2, 0),
    };
    announced.list_changed(server, slot);
    heard(flags, out)
}

/// Tell core a message goes to no attachment: this instance has read all there is in it.
fn heard(flags: u32, out: &mut impl Writer) -> Result<(), Fail> {
    out.put_pod(
        tag::DEMUX,
        &DemuxRec {
            slot: 0,
            flags,
            _r: 0,
        },
    )?;
    Ok(())
}

fn is_notification(message: &Raw) -> bool {
    message.has("/method") && !message.has("/id")
}

fn progress_to(s: &Call) -> Option<crate::call::ProgressTo> {
    if s.responded || s.task.is_some() {
        return None;
    }
    if s.line {
        return (s.carrier != 0).then_some(crate::call::ProgressTo::Line(s.carrier));
    }
    if let Some(ses) = s.ses.as_ref() {
        // Under an output gate, suppress progress relay for session callers.
        if !ses.serving() || s.output {
            return None;
        }
        if ses.delivers_to_mailbox() {
            return Some(crate::call::ProgressTo::Mailbox);
        }
    }
    Some(crate::call::ProgressTo::Stream)
}

fn write_progress(
    out: &mut Out<'_>,
    to: crate::call::ProgressTo,
    begun: &mut bool,
    ses: Option<&mut flows::Ses>,
    buf: &mut Vec<u8>,
    frame: &[u8],
) -> Result<(), Fail> {
    match to {
        crate::call::ProgressTo::Line(carrier) => wire::emit(out, carrier, frame),
        crate::call::ProgressTo::Stream => {
            if !*begun {
                wire::respond_stream(out)?;
                *begun = true;
            }
            wire::body(out, frame)
        }
        crate::call::ProgressTo::Mailbox => match ses {
            Some(ses) => ses.post(out, buf, frame),
            None => Ok(()),
        },
    }
}

#[derive(Debug, PartialEq, Eq)]
enum GatedStream {
    Reading,
    /// A complete result arrived before EOF. Core may yet refuse its held window.
    Settled,
    /// An unsolicited server message was refused before delivery.
    Refused,
}

/// Server-initiated records cannot use the carrier's out-of-band EMIT path under a gate.
/// Refuse this call and cancel its upstream before any of those records can reach the caller.
pub(crate) fn refuse_unscreened(s: &mut Call, out: &mut impl Writer) -> Result<(), Fail> {
    s.failed = true;
    s.defer_close = true;
    s.gated_stream = GatedStream::Refused;
    s.output_answer = None;
    // A blocked upstream event stream still answers in the stream's dialect. Begin it only
    // when no session owns the response, before answer() writes the terminal error event.
    if s.sse && !s.line && s.ses.is_none() && !s.progress.streaming() {
        wire::respond_stream(out)?;
        s.progress.begin_stream();
    }
    // Refusals themselves must answer this request, never enter an unscreened mailbox.
    s.ses = None;
    let id = match &s.disposition {
        Some(Disposition::Request { id, .. }) => Some(id.clone()),
        _ => None,
    };
    let refusal = unscreened_refusal(id);
    s.refuse(out, &refusal)?;
    wire::up_cut(out)
}

fn unscreened_refusal(id: Option<Raw>) -> Refusal {
    Refusal {
        status: 403,
        id,
        code: crate::codec::CODE_REFUSED,
        message: "the output gate cannot screen this server-initiated message".into(),
        data: Some(Raw::from_written(br#"{"reason":"hook_rejected"}"#)),
    }
}

impl Mcp {
    /// Read every event the member's stream has completed, in order: relay its notifications and asks,
    /// and stop at the answer to the call. Returns whether the answer has arrived. Each event is read
    /// once, so a stream costs what it carries however it is cut into pieces.
    fn relay_stream(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<bool, Fail> {
        let to = progress_to(s);
        let caller = s
            .admitted
            .as_ref()
            .and_then(|a| a.progress_token.as_ref())
            .cloned();
        let log_level = s.log_level();
        s.progress.schema_revision = Some(s.member_revision().max(s.caller_revision()));
        let mut begun = s.progress.streaming();
        let mut answered = false;
        while let Some(block) = s.progress.next_event(&s.raw) {
            let Some(data) = crate::call::sse_data(block) else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let bytes = data.as_bytes();
            if crate::codec::wire_json::at(bytes, "/method").is_none() {
                answered = s
                    .http_sent
                    .as_ref()
                    .is_some_and(|sent| crate::call::answers(bytes, sent));
                if answered {
                    break;
                }
                continue;
            }
            let is_server_request =
                crate::codec::wire_json::at(bytes, "/id").is_some_and(|id| id.of(bytes) != b"null");
            if is_server_request {
                s.sse_ask_buf.clear();
                s.sse_ask_buf.extend_from_slice(bytes);
                let msg = std::mem::take(&mut s.sse_ask_buf);
                let res = self.relay_sse_ask(|| h.random::<16>().ok(), s, begun, &msg, out);
                s.sse_ask_buf = msg;
                if !res? {
                    return Ok(false);
                }
                continue;
            }
            if let Some(to) = to.filter(|_| caller.is_some() || log_level.is_some()) {
                if s.progress.relayed() < crate::call::PROGRESS_MAX {
                    if let Some(frame) =
                        s.progress
                            .stream_frame(bytes, caller.as_ref(), log_level, to)
                    {
                        write_progress(out, to, &mut begun, s.ses.as_mut(), &mut s.scratch, frame)?;
                    }
                }
            }
        }
        if begun {
            s.progress.begin_stream();
        }
        Ok(answered)
    }

    fn fail_sse_ask(
        &self,
        admitted: &AdmittedCall,
        s: &mut Call,
        begun: bool,
        refusal: &AskRefusal,
        out: &mut impl Writer,
    ) -> Result<bool, Fail> {
        let (refusal, line) = refusal.for_call(admitted);
        if begun {
            s.progress.begin_stream();
        }
        s.failed = true;
        s.cut = true;
        self.record_line(out, &mut s.scratch, &line)?;
        s.refuse(out, &refusal)?;
        wire::up_cut(out)?;
        Ok(false)
    }

    /// Judge one request the member put on the call's stream and store the ask, whose event is written
    /// once the store has answered ([`Mcp::sse_asks_stored`]). `Ok(false)`: the call was refused over
    /// it, because an ask nobody will answer leaves the member waiting until the call times out.
    /// `nonce` names the ask to the caller.
    fn relay_sse_ask(
        &self,
        nonce: impl FnOnce() -> Option<[u8; 16]>,
        s: &mut Call,
        begun: bool,
        message: &[u8],
        out: &mut impl Writer,
    ) -> Result<bool, Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(true);
        };
        let method = crate::checks::text_member(message, "method");
        if method.as_deref() == Some("ping") {
            // Core sends no exchange before the one it is reading has ended, so a pong could only leave
            // once the stream it answers for is gone. The tool goes on running.
            return Ok(true);
        }
        let Some(up_id) = crate::checks::member(message, "id").map(Raw::from_written) else {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed("SSE server request carries no id"),
                },
                out,
            );
        };
        if !matches!(
            method.as_deref(),
            Some(
                crate::tools_config::ASK_ELICITATION
                    | crate::tools_config::ASK_SAMPLING
                    | crate::tools_config::ASK_ROOTS
            )
        ) {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed(
                        "SSE server request names an unrecognized method",
                    ),
                },
                out,
            );
        }
        let ask = crate::client::jsonrpc::ServerAsk::of_method(method.as_deref());
        let def = self.section.servers.get(&*admitted.entry.server);
        let cap = def
            .and_then(|d| d.max_input_required_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_INPUT_REQUIRED_ROUNDS);
        if s.ask_rounds >= cap {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::RoundCapExceeded {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    cap,
                },
                out,
            );
        }
        s.ask_rounds += 1;
        if !def.is_some_and(|d| d.grants.allows(ask)) {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Ungranted {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    kind: crate::cold::owned!("{}", ask.key()),
                },
                out,
            );
        }
        // The reply to such an ask is a request of its own, which only a session's event stream has.
        let carried = !s.line
            && s.task.is_none()
            && s.ses
                .as_ref()
                .is_some_and(|ses| ses.serving() && !ses.delivers_to_mailbox());
        if !carried {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed(
                        "it asks during the call, and this caller's transport carries no such ask",
                    ),
                },
                out,
            );
        }
        let caller_declares =
            crate::call::session_declares_ask(&admitted, s.session_caps.as_ref(), message);
        if !caller_declares {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed(
                        "caller did not declare the required client capability",
                    ),
                },
                out,
            );
        }
        let bounds = def.map(|d| d.sampling_bounds).unwrap_or_default();
        if ask == crate::client::jsonrpc::ServerAsk::Sampling {
            if let Err(refusal) = judge_sampling_bounds(
                s.member_revision(),
                &admitted.entry.server,
                &bounds,
                std::iter::once(message),
            ) {
                return self.fail_sse_ask(&admitted, s, begun, &refusal, out);
            }
        }
        let req = match crate::registry::read_request(s.member_revision(), message) {
            Ok(req) => req,
            Err(err) => {
                return self.fail_sse_ask(
                    &admitted,
                    s,
                    begun,
                    &AskRefusal::Malformed {
                        server: crate::cold::owned!("{}", admitted.entry.server),
                        reason: std::borrow::Cow::Borrowed(err.0),
                    },
                    out,
                );
            }
        };
        if let Err(err) = crate::registry::check_operation(s.caller_revision(), &req.operation) {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed(err.0),
                },
                out,
            );
        }
        let raw_rand = nonce().ok_or_else(Fail::unsupported)?;
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut quoted = [0u8; 45];
        quoted[0] = b'"';
        quoted[1..12].copy_from_slice(crate::sessions::ASK_REPLY_PREFIX.as_bytes());
        for (i, byte) in raw_rand.iter().enumerate() {
            quoted[12 + i * 2] = DIGITS[usize::from(byte >> 4)];
            quoted[12 + i * 2 + 1] = DIGITS[usize::from(byte & 0x0f)];
        }
        quoted[44] = b'"';
        let suffix = std::str::from_utf8(&quoted[12..44]).map_err(|_| Fail::unsupported())?;
        let relay_id_json = crate::ir::Json::read(&quoted).map_err(|_| Fail::unsupported())?;
        s.scratch.clear();
        if crate::registry::write_request_id(
            s.caller_revision(),
            &req,
            relay_id_json,
            &mut s.scratch,
        )
        .is_err()
        {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed("cannot lower SSE server request"),
                },
                out,
            );
        }
        s.sse_frame_buf.clear();
        s.sse_frame_buf.extend_from_slice(b"event: message\ndata: ");
        if crate::codec::wire_json::canonical(&s.scratch, &mut s.sse_frame_buf).is_err() {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed("cannot canonicalize SSE server request"),
                },
                out,
            );
        }
        s.sse_frame_buf.extend_from_slice(b"\n\n");
        if s.sse_frame_buf.len() > crate::call::PROGRESS_FRAME_MAX {
            return self.fail_sse_ask(
                &admitted,
                s,
                begun,
                &AskRefusal::Malformed {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    reason: std::borrow::Cow::Borrowed("SSE server request exceeds frame limit"),
                },
                out,
            );
        }
        let ses_key = flows::ses_id(s);
        let member_rev = s.member_revision();
        let frame = std::mem::take(&mut s.sse_frame_buf);
        let mut encoded = std::mem::take(&mut s.sse_frame_buf);
        // The reply is a request of its own: it presents the token scope this call was sent with.
        let scope = s
            .up_scope
            .as_deref()
            .filter(|_| def.is_some_and(|d| d.exchanges_token));
        let ok = crate::sessions::PendingSseAsk::encode_borrowed_into(
            &admitted.entry.server,
            s.upstream_session_id(),
            member_rev,
            &up_id,
            scope,
            &mut encoded,
        );
        if !ok {
            s.sse_frame_buf = encoded;
            return Err(Fail::unsupported());
        }
        let check = sse_ask_check(s.ask_rounds);
        let stored = crate::commit_writer::with_writer(&mut s.scratch, |w| {
            use crate::tool_tasks::Ops as _;
            let key = crate::sessions::AskReplyKey(&ses_key, suffix);
            w.pred_absent(format_args!("{key}"))?;
            w.put(format_args!("{key}"), &encoded, 600)?;
            w.finish(out, check)
        });
        s.sse_frame_buf = encoded;
        stored?;
        s.relayed_asks.push(RelayedAsk { check, frame });
        s.defer_close = true;
        Ok(true)
    }

    /// The records of relayed asks were answered: write the asks that are stored to the caller, and
    /// refuse the call over one that is not, whose reply could never be matched.
    fn sse_asks_stored(
        &self,
        s: &mut Call,
        asks: &BTreeMap<u32, bool>,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        let mut asked = false;
        for (check, stored) in asks {
            let Some(at) = s.relayed_asks.iter().position(|ask| ask.check == *check) else {
                continue;
            };
            let ask = s.relayed_asks.swap_remove(at);
            // The call may have ended while the record was being written.
            if s.responded || s.failed {
                continue;
            }
            let Some(admitted) = s.admitted.clone() else {
                continue;
            };
            let begun = s.progress.streaming();
            if !stored {
                self.fail_sse_ask(
                    &admitted,
                    s,
                    begun,
                    &AskRefusal::Malformed {
                        server: crate::cold::owned!("{}", admitted.entry.server),
                        reason: std::borrow::Cow::Borrowed("the ask could not be stored"),
                    },
                    out,
                )?;
                return Ok(());
            }
            if !begun {
                wire::respond_stream(out)?;
                s.progress.begin_stream();
            }
            wire::body(out, &ask.frame)?;
            asked = true;
        }
        // Core takes this fact once per answer, however many asks the answer carries.
        if asked {
            out.put_fact(plane::F_ASK_PENDING, 1)?;
        }
        Ok(())
    }

    fn sse_ask_reply_loaded(&self, _h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(reply) = s.sse_ask_reply.as_ref() else {
            return Ok(());
        };
        let Some(pending) = reply.pending.as_ref() else {
            s.touch_session(out);
            return s.direct(out, STATUS_ACCEPTED, &[]);
        };
        let Some(def) = self.section.servers.get(&*pending.member) else {
            s.touch_session(out);
            return s.direct(out, STATUS_ACCEPTED, &[]);
        };
        if let Err(refusal) = judge_input_response(
            &pending.member,
            &def.sampling_bounds,
            reply.body.as_bytes().len(),
        ) {
            let reason = match refusal {
                AskRefusal::SamplingBound {
                    server,
                    key,
                    limit,
                    got,
                } => crate::cold::owned!(
                    "MCP server `{server}`: ask response {got} exceeds {key} ({limit})"
                ),
                _ => crate::cold::owned!("ask response exceeds configured bounds"),
            };
            let id = reply.body.at("/id");
            let refusal = Refusal {
                status: crate::sessions::STATUS_BAD_REQUEST,
                id,
                code: crate::codec::CODE_INVALID_PARAMS,
                message: std::borrow::Cow::Owned(reason),
                data: None,
            };
            return s.direct(out, refusal.status, &refusal.body());
        }
        if def.exchanges_token && pending.scope.is_none() {
            // The ask was stored before the member's token exchange was configured. Said here, while
            // the ask is unspent and the caller can still be told why.
            let refusal = Refusal {
                status: 409,
                id: reply.body.at("/id"),
                code: crate::codec::CODE_REFUSED,
                message: "the pending ask names no token scope for this member".into(),
                data: None,
            };
            return s.direct(out, refusal.status, &refusal.body());
        }
        // A reply carries caller content to the member as arguments do: its destinations are judged
        // by the same policy, before the ask is spent.
        let mut found = indexmap::IndexSet::new();
        let mut overflow = false;
        let _ = Self::guard_ask_reply(&reply.body, &mut |dest| {
            if !found.contains(dest) {
                if found.len() >= MAX_JUDGED_HOSTS {
                    overflow = true;
                } else {
                    found.insert(crate::cold::owned!("{dest}"));
                }
            }
            Some(u64::from(plane::DEST_ALLOWED))
        });
        if overflow {
            let refusal = Refusal {
                status: 403,
                id: reply.body.at("/id"),
                code: crate::codec::CODE_REFUSED,
                message: "the reply names more hosts than one call may have judged".into(),
                data: Some(Raw::from_written(br#"{"reason":"tool_argument_refused"}"#)),
            };
            return s.direct(out, refusal.status, &refusal.body());
        }
        if Self::judge_dests(s, found, Stage::AskReplyJudging, out)? {
            return Ok(());
        }
        Self::sse_ask_reply_judged(s, out)
    }

    /// The argument guard over what an SSE ask's reply carries to the member.
    fn guard_ask_reply(
        body: &Raw,
        judge: &mut dyn FnMut(&str) -> Option<u64>,
    ) -> Result<(), crate::argguard::ArgRefusal> {
        ["result", "error"]
            .into_iter()
            .filter_map(|name| crate::checks::member(body.as_bytes(), name))
            .try_for_each(|carried| {
                crate::argguard::guard_responses(carried, &mut *judge).map(|_| ())
            })
    }

    /// The destinations of an SSE ask's reply are judged: spend the ask, or refuse the reply and leave
    /// the ask for another.
    fn sse_ask_reply_judged(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(reply) = s.sse_ask_reply.as_ref() else {
            return Ok(());
        };
        let judged = &s.judged;
        if let Err(refused) =
            Self::guard_ask_reply(&reply.body, &mut |dest| judged.get(dest).copied())
        {
            let refusal = Refusal {
                status: 403,
                id: reply.body.at("/id"),
                code: crate::codec::CODE_REFUSED,
                message: crate::cold::owned!("{refused}").into(),
                data: Some(Raw::from_written(br#"{"reason":"tool_argument_refused"}"#)),
            };
            return s.direct(out, refusal.status, &refusal.body());
        }
        // Two replies can both read the pending ask. Only the one whose commit removes it forwards.
        let ses_key = flows::ses_id(s);
        crate::commit_writer::key_into(
            &mut s.scratch,
            format_args!("{}", crate::sessions::AskReplyKey(&ses_key, &reply.id)),
        )?;
        let key = std::str::from_utf8(&s.scratch).map_err(|_| Fail::unsupported())?;
        wire::commit_redeem(out, COMMIT_CHECK, key, None)?;
        s.waiting |= wait::COMMIT;
        s.stage = Stage::AskReplyRedeeming;
        Ok(())
    }

    /// The pending ask's redemption was answered: forward the reply that spent it, and accept one
    /// that found it spent as a reply to no pending ask is accepted.
    fn sse_ask_reply_redeemed(
        s: &mut Call,
        committed: Option<CommittedRec>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match ask_redeemed(committed, false) {
            Ok(()) => {
                let Some(pending) = s
                    .sse_ask_reply
                    .as_ref()
                    .and_then(|reply| reply.pending.as_ref())
                else {
                    return Err(Fail::unsupported());
                };
                wire::forward(out, &pending.member, false)?;
                s.stage = Stage::Forwarded;
                s.touch_session(out);
                Ok(())
            }
            Err(Rejected::AlreadySpent) => {
                s.touch_session(out);
                s.direct(out, STATUS_ACCEPTED, &[])
            }
            Err(why) => {
                let refusal = ask_refusal_for(s, why);
                s.direct(out, refusal.status, &refusal.body())
            }
        }
    }

    fn sse_ask_reply_upstream(
        &self,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        let Some(reply) = s.sse_ask_reply.as_ref() else {
            return Ok(());
        };
        let Some(pending) = reply.pending.as_ref() else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "this reply names no pending ask",
            );
        };
        let member = target.upstream.get();
        if *pending.member != *member {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the member this ask is for",
            );
        }
        let Some((def, url)) = member_def(self, member, target.base_path.get()) else {
            return wire::attempt(out, plane::ATT_DECLINE, plane::FC_NONE, 0, "no such member");
        };
        if def.transport == Some(ServerTransport::Stdio) {
            return Err(Fail::unsupported());
        }
        if def.exchanges_token && pending.scope.is_none() {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "the pending ask names no token scope for this member",
            );
        }
        let Some(rewritten) = busbar_plugin_sdk::spans::apply_top(
            reply.body.as_bytes(),
            &[busbar_plugin_sdk::spans::Edit::Set(
                "id",
                std::borrow::Cow::Borrowed(pending.up_id.as_bytes()),
            )],
        ) else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_PROTOCOL,
                0,
                "could not restore upstream JSON-RPC id on ask reply",
            );
        };
        write_sse_ask_reply_request(url, pending, &rewritten, out)
    }
}

fn write_sse_ask_reply_request(
    url: String,
    pending: &crate::sessions::PendingSseAsk,
    rewritten: &[u8],
    out: &mut impl Writer,
) -> Result<(), Fail> {
    let path = crate::call::into_path(url);
    out.put_text(generic::H_METHOD, "POST")?;
    out.put_text(generic::H_PATH, &path)?;
    if let Some(scope) = pending.scope.as_deref() {
        out.put_text(tag::UP_SCOPE, scope)?;
    }
    out.put_pair(generic::PAIR, "content-type", b"application/json")?;
    out.put_pair(
        generic::PAIR,
        "accept",
        b"application/json, text/event-stream",
    )?;
    out.put_pair(
        generic::PAIR,
        crate::codec::H_PROTOCOL_VERSION,
        pending.revision.wire().as_bytes(),
    )?;
    if let Some(up_ses) = pending.session.as_deref() {
        out.put_pair(
            generic::PAIR,
            crate::registry::H_SESSION_ID,
            up_ses.as_bytes(),
        )?;
    }
    out.put(tag::UP_BODY, rewritten)?;
    Ok(())
}

fn relay_message(s: &mut Call, message: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(to) = progress_to(s) else {
        return Ok(());
    };
    let log_level = s.log_level();
    let admitted = s.admitted.clone();
    let caller = admitted.as_ref().and_then(|a| a.progress_token.as_ref());
    if caller.is_none() && log_level.is_none() {
        return Ok(());
    }
    s.progress.schema_revision = Some(s.member_revision().max(s.caller_revision()));
    let mut begun = s.progress.streaming();
    if s.output {
        return refuse_unscreened(s, out);
    }
    if let Some(frame) = s.progress.stream_frame(message, caller, log_level, to) {
        write_progress(out, to, &mut begun, s.ses.as_mut(), &mut s.scratch, frame)?;
    }
    if begun {
        s.progress.begin_stream();
    }
    Ok(())
}

/// Renders a core refusal as a JSON-RPC error, echoing the request id from `BODY` if present (JSON-RPC 2.0 sec. 5).
fn core_refusal(arg: &[u8]) -> (u32, Vec<u8>) {
    let id = Records::new(arg)
        .flatten()
        .find(|rec| rec.tag == tag::BODY)
        .and_then(|rec| crate::tool_arrival::echoed_id(rec.body));
    let refusal = match refusal_record(arg) {
        Some((head, text)) => core_refusal_for(&head, text, id),
        None => Refusal {
            status: 503,
            id,
            code: crate::codec::CODE_REFUSED,
            message: "the request could not be served".into(),
            data: None,
        },
    };
    (refusal.status, refusal.body())
}

/// Whether the request a core refusal lends in `BODY` is a notification.
fn refuses_notification(arg: &[u8]) -> bool {
    Records::new(arg)
        .flatten()
        .find(|rec| rec.tag == tag::BODY)
        .and_then(|rec| crate::codec::wire_json::raw_of(rec.body))
        .is_some_and(|message| is_notification(&message))
}

fn refusal_record(bytes: &[u8]) -> Option<(RefusalRec, &[u8])> {
    Records::new(bytes).flatten().find_map(|record| {
        (record.tag == tag::REFUSAL)
            .then(|| record.pod_tail::<RefusalRec>().ok())
            .flatten()
    })
}

fn core_refusal_for(head: &RefusalRec, text: &[u8], id: Option<Raw>) -> Refusal {
    Refusal {
        status: head.status.clamp(400, 599),
        id,
        code: crate::codec::CODE_REFUSED,
        message: crate::cold::owned!("{}", String::from_utf8_lossy(text)).into(),
        data: (head.code == refused::R_POLICY)
            .then(|| Raw::from_written(br#"{"reason":"hook_rejected"}"#)),
    }
}

/// A refusal of a window after the response head went out. Even the terminal result
/// may still have been held: discard it and finish with one error on the caller's id.
fn end_blocked_stream(
    s: &mut Call,
    head: &RefusalRec,
    text: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    let id = s.admitted.as_ref().map(|call| call.id.clone());
    let refusal = if s.gated_stream == GatedStream::Refused && head.code == failed::F_UNAVAILABLE {
        unscreened_refusal(id)
    } else {
        core_refusal_for(head, text, id)
    };
    wire::body(out, s.progress.last_event(&refusal.body()))?;
    out.put(tag::END, &[])?;
    s.progress.end_stream();
    s.failed = true;
    s.responded = true;
    wire::up_cut(out)
}

impl Mcp {
    /// A tool call always waits on core's answers (its grants, trust and records) before it is sent, so
    /// no request states its upstream exchange here.
    fn finish_request(call: Call, out: &mut Out<'_>) -> Result<Call, Fail> {
        if call.can_finish_closed() {
            wire::finish_closed(out)?;
        }
        Ok(call)
    }

    fn proceed(
        &self,
        h: &Host,
        call: &mut Call,
        message: Option<&Raw>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let line = call.line;
        let mut mirrored = crate::client::jsonrpc::Headers::default();
        // The line has no headers and a session message had them dropped when it was raised. A stateless
        // HTTP request states its own: one it left out is missing, whatever its body says.
        if let Some(message) = message.filter(|_| line || call.ses.is_some()) {
            crate::codec::mirrored(message.as_bytes(), &mut mirrored);
        }
        let field = |name: &str| {
            call.field(name).or_else(|| {
                mirrored
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
            })
        };
        let disposition = decide(message, field);
        match &disposition {
            Disposition::Refused(refusal) => {
                // A notification is never answered on the line, refused or not.
                if line && message.is_some_and(is_notification) {
                    call.stage = Stage::Answered;
                    call.responded = true;
                    wire::respond_line(out, &[])?;
                } else {
                    let refusal = refusal.clone();
                    call.refuse(out, &refusal)?;
                }
                return Ok(());
            }
            Disposition::Notice { announces_roots } => {
                call.stage = Stage::Answered;
                call.responded = true;
                if *announces_roots {
                    call.rotate_roots(h, out)?;
                }
                if line {
                    wire::respond_line(out, &[])?;
                } else {
                    wire::respond(out, STATUS_ACCEPTED, "application/json", &[])?;
                }
                return Ok(());
            }
            Disposition::Request { .. } => {}
        }
        call.set_params(message.and_then(|m| m.at("/params")));
        call.disposition = Some(disposition);
        if line {
            self.mirror_params(call);
        }
        // HTTP session arrivals already supplied the projection during the request callback.
        if call.project
            && call.ses.is_none()
            && matches!(&call.disposition, Some(Disposition::Request { row, .. }) if row.op == OP_TOOL_CALL)
        {
            Self::project(call.params.as_ref(), out)?;
        }
        self.gather(h, call, out)?;
        Ok(())
    }

    /// Operator trust verbs: `connect` fetches live tools (refused for `passthrough` credentials),
    /// while `changes`/`health` read trust state without contacting the member.
    fn admin_request(
        &self,
        req: &PlaneReq<'_>,
        mut call: Call,
        out: &mut Out<'_>,
    ) -> Result<Call, Fail> {
        let found = admin::verb_of(req.route)
            .zip(admin::subject(req.path.get()))
            .and_then(|(verb, name)| {
                self.section
                    .servers
                    .contains_key(name)
                    .then(|| (verb, crate::cold::text(name)))
            });
        let Some((verb, name)) = found else {
            call.answer_plain(out, crate::tool_arrival::STATUS_NOT_FOUND, "")?;
            return Ok(call);
        };
        if verb == Verb::Connect
            && self.section.effective_upstream_credentials(&name)
                == Some(busbar_plugin_sdk::config::UpstreamCreds::Passthrough)
        {
            let text = crate::cold::owned!(
                "server `{name}` is configured `upstream_credentials: passthrough`, so its \
                 credential belongs to a caller; an operator-driven refresh has no caller and \
                 busbar will not substitute its own"
            );
            call.answer_plain(out, 400, &text)?;
            wire::audit(
                out,
                &mut call.scratch,
                plane::AUDIT_REJECTED,
                CONNECT_ACTION,
                &name,
            )?;
            return Ok(call);
        }
        if verb == Verb::Connect {
            // `W_SIGHT` routes as a sighting fetch (`TGT_SIGHT`) so unapproved servers can still be listed.
            wire::forward(out, &name, false)?;
            out.put_fact(plane::W_SIGHT, 1)?;
            call.stage = Stage::Forwarded;
        } else {
            wire::trust_state(out, 0, &name)?;
            // Trust book does not store failed contacts; read the plane's failure record alongside state.
            wire::lookup_shared_at(
                out,
                &mut call.scratch,
                format_args!("{}", admin::ContactKey(&name)),
            )?;
            call.waiting |= wait::TRUST | wait::LOOKUP;
            call.stage = Stage::Viewing;
        }
        call.admin = Some(AdminJob {
            verb,
            name,
            sighting: Sighting::Never,
            trust_verdict: None,
            trust_tail: Vec::new(),
            failure: String::new(),
        });
        Ok(call)
    }

    fn render_view(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(mut job) = s.admin.take() else {
            return Ok(());
        };
        let connect = job.verb == Verb::Connect;
        let audit = |out: &mut Out<'_>, buf: &mut Vec<u8>, verdict| {
            if connect {
                wire::audit(out, buf, verdict, CONNECT_ACTION, &job.name)
            } else {
                Ok(())
            }
        };
        let (Some(def), Some(verdict)) = (self.section.servers.get(&job.name), job.trust_verdict)
        else {
            let text = "the kernel could not read this server's trust state";
            s.answer_plain(out, 503, text)?;
            return audit(out, &mut s.scratch, plane::AUDIT_REJECTED);
        };
        let state = admin::StateRead::new(verdict, &job.trust_tail);
        let body = if connect {
            admin::view(job.verb, &job.name, def, &job.sighting, &state)
        } else {
            let failure = std::mem::take(&mut job.failure);
            let sighting = state.sighting_after((!failure.is_empty()).then_some(failure));
            admin::view(job.verb, &job.name, def, &sighting, &state)
        };
        s.answer(out, 200, &body)?;
        audit(out, &mut s.scratch, plane::AUDIT_APPLIED)
    }

    fn listing_upstream(
        &self,
        s: &mut Call,
        member: &str,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if target.upstream.get() != member {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the member this request names",
            );
        }
        let Some((def, url)) = member_def(self, member, target.base_path.get()) else {
            return wire::attempt(out, plane::ATT_DECLINE, plane::FC_NONE, 0, "no such member");
        };
        if def.transport == Some(ServerTransport::Stdio) {
            return Err(Fail::unsupported());
        }
        let mut list = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list(&mut list, &url, admin::LISTING_ID, None)
            .map_err(unrepresentable)?;
        out.put_text(generic::H_METHOD, "POST")?;
        let path = crate::call::into_path(list.url);
        out.put_text(generic::H_PATH, &path)?;
        s.pages = admin::Pages::default();
        s.listing_url = url;
        s.listing_scope = None;
        if def.exchanges_token {
            let mut scope = String::new();
            crate::tool_scope::registration_scope(member, def, &mut scope);
            out.put_text(tag::UP_SCOPE, &scope)?;
            s.listing_scope = Some(scope);
        }
        for (name, value) in &list.headers {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        s.http_sent = Some(emitted_id(&list.body)?);
        out.put(tag::UP_BODY, &list.body)?;
        s.template = Some(crate::call::OutboundCall {
            verb: "POST",
            target: path.into(),
            fields: list.headers.into_rows(),
            body: list.body,
        });
        Ok(())
    }

    fn listing_next(
        &self,
        h: &Host,
        s: &mut Call,
        cursor: &str,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.channel != Channel::None {
            let id = s.next_child_id()?;
            let mut page = crate::client::jsonrpc::OutboundRequest::default();
            crate::client::jsonrpc::tools_list_page(&mut page, "", &id, cursor)
                .map_err(unrepresentable)?;
            return self.channel_read_request(s, page.body, out);
        }
        Self::listing_http_page(s, cursor, || h.random::<16>().ok(), out)
    }

    fn listing_http_page(
        s: &mut Call,
        cursor: &str,
        random: impl FnOnce() -> Option<[u8; 16]>,
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        // A handshake the member refused left its ladder behind, and the first page came from the
        // stateless listing. The next page's answer is not for that ladder.
        if s.ladder
            .as_ref()
            .is_some_and(|climb| climb.rung() != crate::ladder::Rung::Calling)
        {
            s.ladder = None;
        }
        let negotiated = s.link.as_ref().is_some_and(crate::link::Link::held)
            || s.ladder
                .as_ref()
                .is_some_and(|climb| climb.rung() == crate::ladder::Rung::Calling)
            || (Self::looking(s) && s.kept.is_some());
        let id = if negotiated {
            s.http_ids.next("list", random)?
        } else {
            Raw::of(&s.pages.next_id())
        };
        let mut page = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list_page(&mut page, &s.listing_url, &id, cursor)
            .map_err(unrepresentable)?;
        // The negotiated dialect remains in force even if the member did not issue a session ID.
        let climb = s
            .ladder
            .as_ref()
            .filter(|climb| climb.rung() == crate::ladder::Rung::Calling);
        if let Some(climb) = climb {
            page = climb.lower(page, &s.texts).map_err(unrepresentable)?;
        }
        // Keep look page exchanges from `LOOK_PAGES` onward, clear of call/ladder exchange IDs.
        let first = LOOK_PAGES - 1;
        out.put_pod(
            tag::UP_NEW,
            &UpNew {
                exchange: first + s.pages.read(),
                carrier: plane::CARRIER_DEFAULT,
                outbound: plane::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )?;
        let page = crate::ladder::posted(page);
        let mut origin = false;
        let lowered = if let Some(link) = s.link.as_mut() {
            let carried = link
                .carry(&page, true, first + s.pages.read())
                .map_err(unrepresentable)?;
            origin = carried.is_some() && link.origin_relative();
            if carried.is_none() {
                s.link = None;
            }
            carried
        } else if climb.is_none() && Self::looking(s) {
            s.kept
                .as_ref()
                .map(|(revision, session)| {
                    crate::ladder::in_session(&page, *revision, s.texts.get(*session))
                })
                .transpose()
                .map_err(unrepresentable)?
        } else {
            None
        };
        let page = lowered.as_ref().unwrap_or(&page);
        out.put_text(generic::H_METHOD, page.verb)?;
        out.put_text(generic::H_PATH, &page.target)?;
        if origin {
            out.put(tag::UP_ORIGIN_PATH, &[])?;
        }
        if let Some(scope) = &s.listing_scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        for (name, value) in &page.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        s.http_sent = Some(emitted_id(&page.body)?);
        out.put(tag::UP_BODY, &page.body)?;
        s.raw.clear();
        s.failed = false;
        Ok(())
    }

    fn sent_operation_id(s: &Call) -> Result<&Raw, Fail> {
        if s.channel != Channel::None {
            s.child_expected.as_ref()
        } else {
            s.http_sent.as_ref()
        }
        .ok_or_else(Fail::unsupported)
    }

    fn listing_page(
        &self,
        h: &Host,
        s: &mut Call,
        status: u32,
        raw: &[u8],
        sse: bool,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let sent = Self::sent_operation_id(s)?.clone();
        match s.pages.take(status, raw, sse, &sent) {
            admin::Page::More => {
                let cursor = s.pages.take_cursor();
                let asked = self.listing_next(h, s, &cursor, out);
                s.pages.give_back_cursor(cursor);
                asked
            }
            admin::Page::Done(sighting) => self.listing_finish(h, s, sighting, out),
        }
    }

    /// Release the negotiated listing session before publishing its sighting, including a failed listing.
    fn listing_finish(
        &self,
        h: &Host,
        s: &mut Call,
        sighting: Sighting,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // Keep a look's session open for the subsequent call; release standalone listing sessions first.
        let looking = Self::looking(s);
        if !looking {
            if let Some(link) = s.link.as_mut().filter(|link| link.held()) {
                link.release();
                return self.listing_done(s, sighting, out);
            }
        }
        if let Some(climb) = s
            .ladder
            .as_mut()
            .filter(|c| !looking && c.rung() == crate::ladder::Rung::Calling)
        {
            s.listing_sighting = Some(sighting);
            let next = climb.called(
                crate::ladder::Answer {
                    status: s.status,
                    raw: Vec::new(),
                    sse: false,
                },
                &s.texts,
            );
            self.after(h, s, next, out)
        } else {
            self.listing_done(s, sighting, out)
        }
    }

    fn channel_listing(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut list = crate::client::jsonrpc::OutboundRequest::default();
        let id = s.next_child_id()?;
        crate::client::jsonrpc::tools_list_id(&mut list, "", &id, None).map_err(unrepresentable)?;
        s.channel = Channel::Listing;
        self.channel_read_request(s, list.body, out)
    }

    fn channel_read_request(
        &self,
        s: &mut Call,
        body: Vec<u8>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(body) = s.child_revision.and_then(|revision| {
            greeting::request_body(revision, body, s.child_capabilities.as_ref()?)
        }) else {
            return self.channel_failed(
                s,
                out,
                "the member's negotiated revision cannot carry this read",
            );
        };
        self.channel_write(out, &body, plane::MSG_TEXT | plane::MSG_ASK)
    }

    fn listing_piece(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // Verify-on-call listings fail the attempt on transport/auth/5xx errors so core's walk decides;
        // standalone operator/probe listings record failures as Sighting::Failed without ATTEMPT verdicts.
        let looking = Self::looking(s);
        let body_bytes = if flags & plane::P_HEAD != 0 {
            let (head_bytes, body_bytes) = wire::split_head_body(flags, bytes)?;
            let (status, sse, retry_after) = read_head(head_bytes, s.wall_ns);
            let Some(status) = status else {
                s.failed = true;
                if looking {
                    return wire::attempt(
                        out,
                        plane::ATT_RETRY,
                        plane::FC_PROTOCOL,
                        0,
                        "the upstream head carried no status",
                    );
                }
                return self.listing_finish(
                    h,
                    s,
                    Sighting::Failed(crate::cold::owned!("the upstream head carried no status")),
                    out,
                );
            };
            s.status = status;
            s.sse = sse;
            let (verdict, class) = head_verdict(status);
            if looking && verdict != plane::ATT_OK {
                s.failed = true;
                if class == plane::FC_AUTH {
                    wire::member_refusal(out, head_bytes)?;
                }
                return wire::attempt(
                    out,
                    verdict,
                    class,
                    retry_after,
                    &crate::cold::owned!("the member answered {status}"),
                );
            }
            if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
                return Ok(());
            }
            body_bytes
        } else {
            bytes
        };
        if s.failed {
            return Ok(());
        }
        if looking && flags & plane::P_ERROR != 0 {
            s.failed = true;
            return wire::attempt(
                out,
                plane::ATT_RETRY,
                plane::FC_SERVER,
                0,
                "the exchange with the member failed",
            );
        }
        if flags & plane::P_ERROR != 0 {
            s.failed = true;
            return self.listing_finish(
                h,
                s,
                Sighting::Failed(crate::cold::owned!("the exchange with the member failed")),
                out,
            );
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(body_bytes.len()) > ANSWER_MAX {
                s.failed = true;
                return self.listing_finish(
                    h,
                    s,
                    Sighting::Failed(crate::cold::owned!(
                        "the member's answer is larger than this deployment reads"
                    )),
                    out,
                );
            }
            s.raw.extend_from_slice(body_bytes);
        }
        if flags & plane::P_END != 0 {
            let raw = std::mem::take(&mut s.raw);
            if Self::looking(s) {
                return self.answered(h, s, exchange, raw, out);
            }
            let (status, sse) = (s.status, s.sse);
            // Operator `connect` probes session negotiation even if a permissive peer answers `tools/list` pre-init.
            let discover = s.ladder.is_none()
                && s.admin
                    .as_ref()
                    .is_some_and(|job| job.verb == Verb::Connect)
                && s.pages.read() == 0
                && crate::ladder::listed(status, &raw, sse);
            if s.ladder.is_none()
                && s.pages.read() == 0
                && (crate::ladder::begins_on(status, &raw, sse, Self::sent_operation_id(s)?)
                    || discover)
            {
                if let Some(mut template) = s.template.take() {
                    let id = s.http_ids.next("list", || h.random::<16>().ok())?;
                    template.bind_member_id(&id).ok_or_else(Fail::unsupported)?;
                    let asked = s
                        .listing_member()
                        .and_then(|member| self.section.servers.get(member))
                        .filter(|def| crate::tools_config::server_match_caller_session(def))
                        .and(s.revision)
                        .filter(|r| r.has_sessions())
                        .unwrap_or(crate::ladder::ASKED);
                    let (climb, initialize) = crate::ladder::Ladder::start_with_asked(
                        template,
                        crate::ladder::Answer { status, raw, sse },
                        asked,
                    )
                    .map_err(unrepresentable)?;
                    s.ladder = Some(climb);
                    return self.send_rung(h, s, &initialize, out);
                }
            }
            return self.listing_page(h, s, status, &raw, sse, out);
        }
        Ok(())
    }

    fn listing_done(
        &self,
        s: &mut Call,
        sighting: Sighting,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.channel == Channel::Listing {
            s.channel = Channel::Idle;
        }
        if Self::looking(s) {
            return self.look_listed(s, &sighting, out);
        }
        if let Some(probe) = s.probe.as_mut() {
            probe.outcome = Some(sighting);
            return Ok(());
        }
        let Some(job) = s.admin.as_mut() else {
            return Ok(());
        };
        let sighting = match sighting.seen().map(|o| (o, admin::sight_catalogue(o))) {
            Some((observation, Some(catalogue))) => {
                if let Some(fresh) = self.freshness.get(&job.name) {
                    let _ = fresh.invalidate();
                }
                wire::sight(out, &job.name, &catalogue, admin::sight_items(observation))?;
                sighting
            }
            Some((_, None)) => {
                Sighting::Failed(crate::cold::owned!("a tool digest is not a sha256 digest"))
            }
            None => sighting,
        };
        // Persist contact failures in shared state (cleared on success) for `changes`/`health` views.
        match &sighting {
            Sighting::Failed(reason) => wire::store_shared_at(
                out,
                &mut s.scratch,
                format_args!("{}", admin::ContactKey(&job.name)),
                admin::contact_value(reason),
                admin::CONTACT_TTL_S,
            )?,
            _ => wire::delete_shared_at(
                out,
                &mut s.scratch,
                format_args!("{}", admin::ContactKey(&job.name)),
            )?,
        }
        job.sighting = sighting;
        wire::trust_state(out, 0, &job.name)?;
        s.waiting |= wait::TRUST;
        s.stage = Stage::Viewing;
        Ok(())
    }

    fn template(
        &self,
        s: &mut Call,
        admitted: &AdmittedCall,
        member: &str,
        def: &McpServerDefCfg,
        url: &str,
    ) -> Option<crate::call::OutboundCall> {
        let continuation = admitted.relay.as_ref().map(|r| &r.continuation);
        let log_level = s.log_level();
        outbound_with_session(
            admitted,
            member,
            def,
            url,
            s.round,
            continuation,
            log_level,
            s.session_caps.as_ref(),
        )
    }

    fn send_call(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        def: &McpServerDefCfg,
        mut template: crate::call::OutboundCall,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let member = &*admitted.entry.server;
        let warm = s.kept.filter(|_| admitted.relay.is_none());
        let held = s.link.as_ref().is_some_and(crate::link::Link::held);
        let start_session = !held
            && warm.is_none()
            && crate::tools_config::server_match_caller_session(def)
            && s.revision
                .is_some_and(crate::revision::Revision::has_sessions);
        if held || warm.is_some() || s.idless_revision.is_some() || start_session {
            let id = s.http_ids.next("call", || h.random::<16>().ok())?;
            template.bind_member_id(&id).ok_or_else(Fail::unsupported)?;
        }
        let carried = s
            .link
            .as_mut()
            .map(|link| link.carry(&template, false, 0))
            .transpose()
            .map_err(unrepresentable)?
            .flatten();
        let origin = carried.is_some()
            && s.link
                .as_ref()
                .is_some_and(crate::link::Link::origin_relative);
        let lowered;
        let log_level = s.log_level();
        let call = if let Some(carried) = carried {
            lowered = carried;
            &lowered
        } else if let Some((revision, session)) = warm {
            let logging = match log_level.filter(|_| s.kept_logging) {
                Some(level) => Some((level, s.http_ids.next("log", || h.random::<16>().ok())?)),
                None => None,
            };
            let (climb, resumed) = crate::ladder::Ladder::resume_with_log(
                template, revision, session, &s.texts, logging,
            )
            .map_err(unrepresentable)?;
            // The caller's level stays with the climb: an expired session is negotiated afresh.
            s.ladder = Some(
                climb
                    .with_log_level(log_level)
                    .with_upstream_logging(s.kept_logging),
            );
            lowered = resumed;
            &lowered
        } else if start_session {
            let asked_rev = s.revision.ok_or_else(Fail::unsupported)?;
            let (climb, init) =
                crate::ladder::Ladder::start_asked(template, asked_rev).map_err(unrepresentable)?;
            s.ladder = Some(climb.with_log_level(log_level));
            lowered = init.call;
            &lowered
        } else {
            s.template.insert(template)
        };
        s.http_sent = Some(emitted_id(&call.body)?);
        s.http_target = Some(s.texts.hold(&call.target));
        s.http_session = None;
        out.put_text(generic::H_METHOD, call.verb)?;
        out.put_text(generic::H_PATH, &call.target)?;
        if origin {
            out.put(tag::UP_ORIGIN_PATH, &[])?;
        }
        // Token scope is derived from caller grants, never statically configured.
        if def.exchanges_token {
            let mut scope = s.up_scope.take().unwrap_or_default();
            crate::tool_scope::caller_downscope(
                &self.catalogue,
                member,
                &admitted.entry.namespaced,
                granted(&s.entitled, SCOPE_TOOL, crate::tool_scope::ALL_ITEMS),
                &|name| granted(&s.entitled, SCOPE_TOOL, name),
                &mut scope,
            );
            out.put_text(tag::UP_SCOPE, &scope)?;
            s.up_scope = Some(scope);
        }
        for (name, value) in &call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &call.body)?;
        // A session opened first is a handshake: the call itself goes out on a later rung, and until then
        // the member can refuse the attempt.
        s.operation_sent = !start_session;
        s.progress.sent_http(call, s.revision);
        Ok(())
    }

    fn looking(s: &Call) -> bool {
        s.look
            .as_ref()
            .is_some_and(|look| look.step == LookStep::Listing)
    }

    /// Starts verify-on-call `tools/list` on exchange 0 using the caller's downscoped token.
    fn look_upstream(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        def: &McpServerDefCfg,
        url: &str,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let member = &*admitted.entry.server;
        let id = if s.kept.is_some() {
            s.http_ids.next("list", || h.random::<16>().ok())?
        } else {
            Raw::of(&admin::LISTING_ID)
        };
        let mut list = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list_id(&mut list, url, &id, None)
            .map_err(unrepresentable)?;
        let template = crate::ladder::posted(list);
        s.ladder = None;
        s.link = None;
        let lowered;
        let list = match s.kept.as_ref() {
            Some((revision, session)) => {
                let (climb, resumed) =
                    crate::ladder::Ladder::resume(template, *revision, *session, &s.texts)
                        .map_err(unrepresentable)?;
                s.ladder = Some(climb.with_upstream_logging(s.kept_logging));
                lowered = resumed;
                &lowered
            }
            None => s.template.insert(template),
        };
        s.http_sent = Some(emitted_id(&list.body)?);
        out.put_text(generic::H_METHOD, list.verb)?;
        out.put_text(generic::H_PATH, &list.target)?;
        s.pages = admin::Pages::default();
        s.listing_url = crate::cold::text(url);
        s.listing_scope = None;
        if def.exchanges_token {
            let mut scope = String::new();
            crate::tool_scope::caller_downscope(
                &self.catalogue,
                member,
                &admitted.entry.namespaced,
                granted(&s.entitled, SCOPE_TOOL, crate::tool_scope::ALL_ITEMS),
                &|name| granted(&s.entitled, SCOPE_TOOL, name),
                &mut scope,
            );
            out.put_text(tag::UP_SCOPE, &scope)?;
            s.listing_scope = Some(scope);
        }
        for (name, value) in &list.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &list.body)?;
        Ok(())
    }

    /// Invalidates cached freshness on any look completion so subsequent calls re-verify unless this one passes.
    fn look_outcome(&self, s: &mut Call) {
        if let Some(look) = s.look.as_mut() {
            look.observation = self
                .freshness
                .get(&*look.server)
                .and_then(super::Freshness::invalidate);
        }
        s.checked_digest = None;
    }

    /// SIGHTs the completed look listing and queries trust for the called tool; fails closed on any error.
    fn look_listed(
        &self,
        s: &mut Call,
        sighting: &Sighting,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        self.look_outcome(s);
        let Some(look) = s.look.as_mut() else {
            return Ok(());
        };
        let why = match sighting.seen().map(|o| (o, admin::sight_catalogue(o))) {
            Some((observation, Some(catalogue))) => {
                wire::sight(
                    out,
                    &look.server,
                    &catalogue,
                    admin::sight_items(observation),
                )?;
                if let Some(digest) = observation
                    .capabilities
                    .get(&*look.tool)
                    .and_then(|text| admin::digest_bytes(text))
                {
                    s.look_check = s.look_check.checked_add(1).ok_or_else(Fail::unsupported)?;
                    s.checked_digest = Some(digest);
                    wire::trust_serves(out, s.look_check, &look.server, &look.tool, Some(&digest))?;
                    look.step = LookStep::Judging;
                    return Ok(());
                }
                crate::cold::owned!("the called tool was absent from the completed live listing")
            }
            Some((_, None)) => crate::cold::owned!("a tool digest is not a sha256 digest"),
            None => match sighting {
                Sighting::Failed(reason) => reason.clone(),
                _ => crate::cold::owned!("the server answered no tool list"),
            },
        };
        look.step = LookStep::Done;
        let (refusal, line) = crate::call::look_failed(&admitted, &why);
        self.refuse_before_dispatch(s, &refusal, line.as_ref(), out)
    }

    /// Handles the post-sighting trust verdict: dispatches on `LOOK_CALL` only on `DISTRUST_NONE`.
    fn look_judged(
        &self,
        h: &Host,
        s: &mut Call,
        verdict: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
        {
            return self.task_send_stopped(s, out);
        }

        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        if let Some((refusal, line)) = crate::call::look_refusal(&admitted, u64::from(verdict)) {
            if let Some(look) = s.look.as_mut() {
                look.step = LookStep::Done;
            }
            return self.refuse_before_dispatch(s, &refusal, line.as_ref(), out);
        }
        // A stdio member's look read its list on the call's own channel: the call follows on that channel.
        if s.channel != Channel::None {
            if let Some(look) = s.look.as_mut() {
                look.step = LookStep::Passed;
            }
            return self.channel_call(h, s, out);
        }
        let base = s
            .look
            .as_ref()
            .map(|look| look.base.clone())
            .unwrap_or_default();
        let member = &*admitted.entry.server;
        let built = member_def(self, member, &base)
            .and_then(|(def, url)| Some((def, self.template(s, &admitted, member, def, &url)?)));
        let Some((def, template)) = built else {
            if let Some(look) = s.look.as_mut() {
                look.step = LookStep::Done;
            }
            let (refusal, line) = crate::call::look_failed(
                &admitted,
                "the request could not be built for this member",
            );
            return self.refuse_before_dispatch(s, &refusal, line.as_ref(), out);
        };
        if let Some(look) = s.look.as_mut() {
            look.step = LookStep::Passed;
            // Only the latest completed observation may supply the approved digest to later calls.
            if let (Some(fresh), Some(observation), Some(digest)) = (
                self.freshness.get(&*look.server),
                look.observation,
                s.checked_digest,
            ) {
                fresh.passed(observation, &look.tool, digest, look.at);
            }
        }
        let idless = s
            .ladder
            .as_ref()
            .filter(|_| admitted.relay.is_none())
            .and_then(|climb| Some((climb.operation_revision()?, climb.lower_idless(&template)?)));
        s.idless_revision = idless.as_ref().map(|(revision, _)| *revision);
        let template = idless.map_or(template, |(_, call)| call);
        // Reset listing state before sending the call; preserve an active held `2024-11-05` stream.
        s.ladder = None;
        if !s.link.as_ref().is_some_and(crate::link::Link::held) {
            s.link = None;
        }
        s.raw.clear();
        s.status = 0;
        s.sse = false;
        s.failed = false;
        out.put_pod(
            tag::UP_NEW,
            &UpNew {
                exchange: LOOK_CALL,
                carrier: plane::CARRIER_DEFAULT,
                outbound: plane::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )?;
        self.send_call(h, s, &admitted, def, template, out)
    }

    fn refuse_before_dispatch(
        &self,
        s: &mut Call,
        refusal: &Refusal,
        line: Option<&CallLine>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.link = None;
        if let Some(line) = line {
            self.record_line(out, &mut s.scratch, line)?;
        }
        s.refuse(out, refusal)
    }

    fn unserved(
        &self,
        mut call: Call,
        out: &mut Out<'_>,
        status: u32,
        text: &str,
    ) -> Result<Call, Fail> {
        let body = crate::cold::unserved_body(status, text);
        call.answer(out, status, &body)?;
        Ok(call)
    }

    fn project(params: Option<&Raw>, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(params) = params else {
            return Ok(());
        };
        projection::project(params, |p, conversation| -> Result<(), Fail> {
            use std::io::Write as _;
            out.put_fact(fact::PJ_TOTAL_CHARS, p.total_chars)?;
            let mut digits = [0u8; 20];
            let mut cursor = &mut digits[..];
            write!(cursor, "{}", p.tools).map_err(|_| Fail::unsupported())?;
            let left = cursor.len();
            let written = digits.get(..digits.len() - left).unwrap_or_default();
            out.put_pair(tag::PROJECT_FIELD, crate::describe::TOOL_COUNT_KEY, written)?;
            out.put_fact(fact::PJ_STREAM, 0)?;
            // Lossless JSON text: `call::rewritten` parses it back verbatim.
            out.put_fact(fact::PJ_TEXT_COMPLETE, u64::from(p.complete))?;
            out.put(generic::CONVERSATION, conversation)?;
            Ok(())
        })
        .map(|_| ())
    }

    pub(crate) fn gather(&self, h: &Host, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        call.roots_epoch = RootsEpoch::Missing;
        let Some(Disposition::Request { row, id }) = call.disposition.clone() else {
            return Ok(());
        };
        if row.op == OP_TASK_GET || row.op == OP_TASK_UPDATE || row.op == OP_TASK_CANCEL {
            return self.task_gather(call, out, row.op, &id);
        }
        if row.op == OP_RESOURCE_READ && self.apps_on() {
            let uri = call
                .params
                .as_ref()
                .and_then(|p| p.text_at("/uri"))
                .map(|uri| crate::cold::text(&uri));
            if let Some((uri, key)) =
                uri.and_then(|u| crate::apps_flow::record_key(&u).map(|k| (u, k)))
            {
                if call.apps_session.is_none() {
                    return Self::apps_refused(call, out, "Unknown session UI resource.");
                }
                return self.apps_gather(call, out, key, uri);
            }
        }
        call.stage = Stage::Gathering;
        if row.op == OP_TOOL_CALL {
            let name = call.params.as_ref().and_then(|p| p.text_at("/name"));
            if let Some(entry) = name.and_then(|name| self.projected_tool(call, &name)) {
                call.ask_grant(out, SCOPE, &entry.server)?;
                call.ask_grant(out, SCOPE_TOOL, &entry.namespaced)?;
                // Token-exchanging members need grants for all member tools plus wildcard check to derive scope.
                let def = self.section.servers.get(&*entry.server);
                if def.is_some_and(|d| d.exchanges_token) {
                    for twin in self.catalogue.tools_of(&entry.server) {
                        call.ask_grant(out, SCOPE_TOOL, &twin.namespaced)?;
                    }
                    call.ask_grant(out, SCOPE_TOOL, crate::tool_scope::ALL_ITEMS)?;
                }
                let check = u32::try_from(call.trusts.len()).map_err(|_| Fail::unsupported())?;
                call.checked_digest = self
                    .freshness
                    .get(&*entry.server)
                    .and_then(|fresh| fresh.digest(&entry.tool, call.wall_ns));
                wire::trust_serves(
                    out,
                    check,
                    &entry.server,
                    &entry.tool,
                    call.checked_digest.as_ref(),
                )?;
                call.trusts.push(crate::catalogue::TrustKey::of(entry));
                call.waiting |= wait::TRUST;
                let member = std::sync::Arc::clone(&entry.server);
                let scope = match (
                    def.is_some_and(crate::tools_config::server_match_caller_session),
                    call.revision.filter(|r| r.has_sessions()),
                    call.ses.as_ref().map(flows::Ses::id_val),
                ) {
                    (true, Some(rev), Some(ses_id)) if !ses_id.is_empty() => Some((rev, ses_id)),
                    _ => None,
                };
                call.kept_scope = scope;
                wire::lookup_caller_at(
                    out,
                    &mut call.scratch,
                    format_args!("{}", crate::ladder::KeptScopedKey(&member, scope)),
                )?;
                call.kept_cache = Some(crate::ladder::KeptCache {
                    member,
                    previous: None,
                });
                call.kept = None;
                call.waiting |= wait::LOOKUP;
            }
            wire::lookup_caller(out, crate::roots::KEY)?;
            call.waiting |= wait::LOOKUP;
            if let Some(state) = call
                .params
                .as_ref()
                .and_then(|p| p.text_at("/requestState"))
            {
                wire::lookup_caller_at(out, &mut call.scratch, format_args!("{}", AskKey(&state)))?;
                call.loaded = Some(unopened(crate::cold::text(&state)));
                call.waiting |= wait::LOOKUP;
            }
        } else {
            for (kind, name) in self.catalogue.grant_names() {
                call.ask_grant(out, kind, name)?;
            }
            if row.op == OP_PROMPT_GET {
                wire::lookup_caller(out, crate::roots::KEY)?;
                call.waiting |= wait::LOOKUP;
                if let Some(state) = call
                    .params
                    .as_ref()
                    .and_then(|p| p.text_at("/requestState"))
                    .map(|state| crate::cold::text(&state))
                {
                    wire::lookup_caller_at(
                        out,
                        &mut call.scratch,
                        format_args!("{}", AskKey(&state)),
                    )?;
                    call.loaded = Some(unopened(state));
                }
            }
            if row.op == OP_TOOLS_LIST || row.op == OP_DISCOVER || row.op == OP_SUBSCRIPTIONS_LISTEN
            {
                self.ask_all_trust(call, out)?;
            }
        }
        if call.waiting == 0 {
            return self.evaluate(h, call, out);
        }
        Ok(())
    }

    fn piece_from_core(
        &self,
        h: &Host,
        s: &mut Call,
        mut flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // A held stream owns its retention receipt and any coalesced core answers.
        if s.hold.is_some() {
            return self.stream_piece(h, s, flags, bytes, out);
        }
        let mut committed = None;
        if flags & plane::P_COMMITTED != 0 {
            let batch = read_committed(bytes);
            committed = batch.awaited;
            if let Some(beat) = batch.heartbeat {
                self.task_heartbeat(h, s, out, beat)?;
            }
            if !batch.asks.is_empty() {
                self.sse_asks_stored(s, &batch.asks, out)?;
            }
            if batch.maintenance_only() {
                flags &= !plane::P_COMMITTED;
                if flags == 0 {
                    return Ok(());
                }
            }
        }
        if flags & plane::P_COMMITTED != 0 {
            if let Some(pending) = s.publication.take() {
                s.waiting &= !wait::COMMIT;
                let why = match committed.filter(|done| done.status == 0) {
                    Some(done) if done.outcome == commit::APPLIED => {
                        if pending.expires_at > s.wall_ns / 1_000_000_000 {
                            return self.published(h, s, out, pending.action);
                        }
                        Rejected::Expired
                    }
                    Some(done)
                        if done.outcome == commit::CONFLICT
                            && done.failed == 0
                            && pending.previous =>
                    {
                        Rejected::AlreadySpent
                    }
                    Some(done)
                        if done.outcome == commit::CONFLICT
                            && pending.bound
                            && done.failed == u32::from(pending.previous) =>
                    {
                        Rejected::StaleRoots
                    }
                    _ => Rejected::Unavailable,
                };
                // The refusal is a terminal of the call like any other.
                if let PublishAsk::Tool(_, line) | PublishAsk::Relay(_, line) = pending.action {
                    let reason = crate::ask::AskRefusal::StateRejected(why).audit_reason();
                    let line = line.ask_unpublished(reason);
                    self.record_line(out, &mut s.scratch, &line)?;
                }
                let refusal = ask_refusal_for(s, why);
                return s.refuse(out, &refusal);
            }
        }
        if s.stage == Stage::AppsDone {
            return Ok(());
        }
        if s.apps.is_some() && flags & plane::P_CLIENT_GONE != 0 {
            s.close_apps();
            return Ok(());
        }
        // HTTP and line subscriptions handle their own timer, announcements and re-asked grants.
        if s.ask_wait.is_some() {
            return self.ask_wait_piece(h, s, flags, out);
        }
        if s.listen.is_some() || s.watch.is_some() {
            streams::absorb(s, bytes);
            if flags & plane::P_ENTITLE != 0 {
                s.waiting &= !wait::ENTITLE;
            }
            if flags & plane::P_TRUST != 0 {
                s.waiting &= !wait::TRUST;
            }
            return if s.listen.is_some() {
                self.listen_piece(h, s, flags, out)
            } else {
                self.watch_piece(h, s, flags, out)
            };
        }
        if s.stage == Stage::Session {
            return self.session_core(h, s, flags, committed, bytes, out);
        }
        if flags & plane::P_EXHAUSTED != 0 {
            s.relayed_asks.clear();
            if s.admitted.is_some() || s.apps_read() {
                if let Some(refusal) = crate::connect::required(bytes) {
                    return self.connection_required(h, s, refusal.url, out);
                }
            }
            if let Some(look) = s.look.as_mut() {
                look.step = LookStep::Done;
            }
            let server = s
                .admitted
                .as_ref()
                .map(|a| std::sync::Arc::clone(&a.entry.server));
            let id = match &s.disposition {
                Some(Disposition::Request { id, .. }) => Some(id.clone()),
                _ => None,
            };
            let refusal = crate::call::exhausted(bytes, server.as_deref(), id);
            // A reply the member never got is not accepted: the caller is told so in HTTP's own terms.
            if s.sse_ask_reply.take().is_some() {
                return s.direct(out, refusal.status, &refusal.body());
            }
            // A listing that reached no member is a failed contact, which health and the changes view
            // report until one succeeds.
            if s.listing_member().is_some() && s.stage != Stage::Viewing {
                let why = crate::cold::owned!("{}", refusal.message);
                return self.listing_done(s, Sighting::Failed(why), out);
            }
            if let Some(admitted) = s
                .admitted
                .clone()
                .filter(|_| !s.responded && !s.task.as_ref().is_some_and(|t| t.runner))
            {
                let line = CallLine::unanswered(&admitted.entry, s.operation_sent);
                self.record_line(out, &mut s.scratch, &line)?;
            }
            return s.refuse(out, &refusal);
        }
        // A verification answer belongs to one session-wide check and one active look. Obsolete
        // answers must not complete the ordinary trust read of a subsequent task admission.
        if flags & plane::P_TRUST != 0 && s.look_check > LOOK_CHECK_BASE {
            if !s.failed
                && s.look
                    .as_ref()
                    .is_some_and(|look| look.step == LookStep::Judging)
            {
                if let Some((verdict, _)) = admin::read_state(bytes, s.look_check) {
                    return self.look_judged(h, s, verdict, out);
                }
            }
            // This session requests its called tool's ordinary admission at check zero.
            if admin::read_state(bytes, 0).is_none() {
                flags &= !plane::P_TRUST;
                if flags == 0 {
                    return Ok(());
                }
            }
        }
        if s.apps.is_some() {
            return self.apps_core(h, s, flags, bytes, out);
        }
        if flags & plane::P_CHANNEL != 0 {
            return self.channel_attached(h, s, bytes, out);
        }
        if flags & plane::P_CLIENT_GONE != 0 && s.task.as_ref().is_some_and(|t| t.runner && t.live)
        {
            return crate::task_flow::end_task(
                s,
                out,
                &crate::tool_tasks::End::Failed(
                    "the exchange with the server was cut when its caller left".into(),
                ),
            );
        }
        if flags & (plane::P_CLIENT_GONE | plane::P_SIGNAL) != 0 {
            return Ok(());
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
        streams::absorb(s, bytes);
        let mut miss_lookup = flags & plane::P_LOOKUP != 0;
        for item in Records::new(bytes) {
            let Ok(rec) = item else {
                crate::task_flow::malformed_read(s);
                continue;
            };
            match rec.tag {
                tag::LOOKUP_HIT => {
                    let Ok((head, tail)) = rec.pod_tail::<LookupHit>() else {
                        crate::task_flow::malformed_read(s);
                        continue;
                    };
                    if crate::task_flow::hit(s, &head, tail) {
                        continue;
                    }
                    let Some((key, value)) = usize::try_from(head.key_len)
                        .ok()
                        .and_then(|n| tail.split_at_checked(n))
                    else {
                        continue;
                    };
                    if key == crate::roots::KEY.as_bytes() {
                        s.roots_epoch = RootsEpoch::read(value);
                    } else if let Some(cache) = s.kept_cache.as_mut().filter(|cache| {
                        crate::ladder::KeptScopedKey(&cache.member, s.kept_scope).names(key)
                    }) {
                        let previous = cache.previous.get_or_insert_default();
                        previous.clear();
                        previous.extend_from_slice(value);
                        s.kept = crate::ladder::kept_of(value)
                            .map(|(revision, session)| (revision, s.texts.hold(session)));
                        s.kept_logging = crate::ladder::kept_logging(value);
                    } else if let Some(reply) = s.sse_ask_reply.as_mut().filter(|r| {
                        s.ses.as_ref().is_some_and(|ses| {
                            crate::sessions::AskReplyKey(&ses.id_val(), &r.id).names(key)
                        })
                    }) {
                        if let Some(pending) = crate::sessions::PendingSseAsk::decode(value) {
                            reply.pending = Some(pending);
                            miss_lookup = false;
                        }
                    } else if let Some((id, _)) =
                        s.loaded.as_ref().filter(|(id, _)| AskKey(id).names(key))
                    {
                        if let Ok(state) = json::parse::<AskState>(value) {
                            let id = id.clone();
                            s.loaded = Some((id, Some(state)));
                            miss_lookup = false;
                        }
                    }
                }
                tag::JUDGE_ANS => {
                    if let Ok(ans) = rec.pod::<JudgeAns>() {
                        if let Some(dest) = usize::try_from(ans.check)
                            .ok()
                            .and_then(|i| s.dests.get_index(i))
                        {
                            s.judged.insert(dest.clone(), u64::from(ans.verdict));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(job) = s.admin.as_mut() {
            if let Some((verdict, tail)) = admin::read_state(bytes, 0) {
                job.trust_verdict = Some(verdict);
                job.trust_tail.clear();
                job.trust_tail.extend_from_slice(tail);
            }
            if let Some(failure) = admin::read_contact(bytes, &job.name) {
                job.failure.clear();
                job.failure.push_str(failure);
            }
        }
        if miss_lookup {
            s.loaded = s.loaded.take().map(|(id, _)| unopened(id));
        }
        let publishing_park = s
            .task
            .as_ref()
            .is_some_and(crate::task_flow::TaskCall::publishing_park);
        let task_outcome = committed
            .filter(|done| {
                done.status == 0
                    && !(publishing_park && done.outcome == commit::CONFLICT && done.failed != 0)
            })
            .map(|done| done.outcome);
        if s.task.as_ref().is_some_and(|t| t.live) {
            if flags & plane::P_COMMITTED != 0 {
                return self.task_settled(s, out, task_outcome);
            }
            if flags & plane::P_TIMER != 0 {
                s.runner_due = None;
                let now = h.mono_ns();
                if s.channel_runner_live()
                    && s.sse_resume
                        .as_mut()
                        .is_some_and(|resume| resume.take_due(now))
                {
                    self.send_sse_resume(h, s, out)?;
                    if s.channel_runner_live() {
                        let next = now.saturating_add(crate::tool_tasks::RUNNER_TICK_NS);
                        s.arm_runner(out, next)?;
                    }
                    return Ok(());
                }
                return self.task_tick(h, s, out);
            }
            if flags & plane::P_LOOKUP != 0 {
                return self.task_tick_read(h, s, out);
            }
            return Ok(());
        }
        if flags & plane::P_TIMER != 0 {
            if let Some(resume) = s.sse_resume.as_mut().filter(|r| r.waiting_timer) {
                resume.waiting_timer = false;
                return self.send_sse_resume(h, s, out);
            }
        }
        if s.waiting != 0 {
            return Ok(());
        }
        match s.stage {
            Stage::TaskRead => self.task_read_done(s, out),
            Stage::TaskCommit => {
                self.task_committed(h, s, task_outcome, committed.map(|done| done.failed), out)
            }
            Stage::Gathering => self.evaluate(h, s, out),
            Stage::Redeeming {
                prompt,
                roots_bound,
            } => match ask_redeemed(committed, roots_bound) {
                Ok(()) if prompt => self.prompt_render(s, out),
                Ok(()) => self.judge_phase(h, s, out),
                Err(why) => {
                    if let Some(Admission::Go(admitted)) = &s.admission {
                        let refused = crate::ask::AskRefusal::StateRejected(why);
                        let line = CallLine::ask_rejected(&admitted.entry, &refused);
                        self.record_line(out, &mut s.scratch, &line)?;
                    }
                    let refusal = ask_refusal_for(s, why);
                    s.refuse(out, &refusal)
                }
            },
            Stage::Judging => self.after_judge(h, s, out),
            Stage::AskReply => self.sse_ask_reply_loaded(h, s, out),
            Stage::AskReplyJudging => Self::sse_ask_reply_judged(s, out),
            Stage::AskReplyRedeeming => Self::sse_ask_reply_redeemed(s, committed, out),
            Stage::Viewing => self.render_view(s, out),
            _ => Ok(()),
        }
    }

    fn apps_on(&self) -> bool {
        self.section.servers.values().any(|d| d.apps.enabled)
    }

    fn app_sees(&self, call: &Call, entry: &ToolEntry) -> bool {
        self.section.servers.get(&*entry.server).is_some_and(|def| {
            call.apps_scope(self.catalogue.generation())
                .effective(&def.apps)
                .enabled()
        })
    }

    pub(crate) fn projected_tool<'a>(
        &'a self,
        call: &Call,
        name: &str,
    ) -> Option<&'a std::sync::Arc<ToolEntry>> {
        self.catalogue
            .tool_seen(name, |entry| self.app_sees(call, entry))
    }

    fn apps_gather(
        &self,
        call: &mut Call,
        out: &mut Out<'_>,
        key: crate::apps_flow::RecordKey,
        published: String,
    ) -> Result<(), Fail> {
        call.stage = Stage::AppsMap;
        wire::lookup_caller_at(out, &mut call.scratch, format_args!("{key}"))?;
        call.waiting |= wait::LOOKUP;
        call.apps = Some(AppsJob {
            key,
            published,
            mapping: None,
            pending: None,
            sent: None,
            cache: None,
        });
        Ok(())
    }

    fn apps_refused(s: &mut Call, out: &mut Out<'_>, why: &str) -> Result<(), Fail> {
        Self::apps_error(s, out, 403, crate::codec::CODE_REFUSED, why)
    }

    fn apps_error(
        s: &mut Call,
        out: &mut Out<'_>,
        status: u32,
        code: i64,
        why: &str,
    ) -> Result<(), Fail> {
        let id = match &s.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => Raw::null(),
        };
        let refusal = crate::call::error(status, &id, code, crate::cold::owned!("{why}"), None);
        s.refuse(out, &refusal)
    }

    /// The mapped tool must still be visible in this session and match the published identity.
    fn apps_entry(&self, s: &Call) -> Option<&std::sync::Arc<ToolEntry>> {
        let job = s.apps.as_ref()?;
        let mapping = job.mapping.as_ref()?;
        let scope = s.apps_scope(self.catalogue.generation());
        let entry = self.catalogue.tool(&mapping.tool)?;
        let def = self.section.servers.get(&*entry.server)?;
        (entry.visible_to(|entry| self.app_sees(s, entry))
            && scope.matches(&job.published, mapping, entry, &def.apps))
        .then_some(entry)
    }

    /// Ask core about just the mapped server, public tool, and underlying tool's trust verdict.
    fn apps_check_access(&self, s: &mut Call, out: &mut Out<'_>, stage: Stage) -> Result<(), Fail> {
        if s.apps
            .as_ref()
            .and_then(|job| job.mapping.as_ref())
            .is_none()
        {
            return Self::apps_refused(s, out, "Unknown session UI resource.");
        }
        let Some(entry) = self.apps_entry(s) else {
            return Self::apps_refused(
                s,
                out,
                "UI resource is not currently authorized in this session.",
            );
        };
        s.clear_access_checks();
        let start = if stage == Stage::AppsRelease {
            APPS_RELEASE_CHECK_START
        } else {
            0
        };
        let requested = (|| {
            if stage == Stage::AppsGrant {
                if let Some(def) = self
                    .section
                    .servers
                    .get(&*entry.server)
                    .filter(|def| !def.transport.is_some_and(ServerTransport::spawns_child))
                {
                    let generation = self.catalogue.generation();
                    let effective = s.apps_scope(generation).effective(&def.apps);
                    let key = crate::apps_flow::session_cache_key(
                        generation,
                        &entry.server,
                        def.exchanges_token.then_some(entry.namespaced.as_ref()),
                        &effective,
                    );
                    wire::lookup_caller(out, &key)?;
                    if let Some(job) = s.apps.as_mut() {
                        job.cache = Some(AppsSessionCache {
                            key,
                            observed: None,
                        });
                    }
                    s.waiting |= wait::LOOKUP;
                }
            }
            s.ask_grant_at(out, SCOPE, &entry.server, start)?;
            s.ask_grant_at(out, SCOPE_TOOL, &entry.namespaced, start)?;
            wire::trust_serves(out, start, &entry.server, &entry.tool, None)
        })();
        if let Err(error) = requested {
            s.close_apps();
            return Err(error);
        }
        s.trusts.push(crate::catalogue::TrustKey::of(entry));
        s.waiting |= wait::TRUST;
        s.stage = stage;
        Ok(())
    }

    /// The Apps read only consumes callback classes owed in its current stage.
    fn apps_core(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.stage == Stage::AppsMap {
            if flags & plane::P_LOOKUP == 0 {
                return Ok(());
            }
            if let Some(job) = s.apps.as_mut() {
                job.mapping = wire::lookup_value_named(bytes, &|name| job.key.names(name))
                    .and_then(|value| json::parse(value).ok());
            }
            s.waiting &= !wait::LOOKUP;
            return self.apps_check_access(s, out, Stage::AppsGrant);
        }
        let start = match s.stage {
            Stage::AppsGrant => 0,
            Stage::AppsRelease => APPS_RELEASE_CHECK_START,
            _ => return Ok(()),
        };
        let mut completed = 0;
        if flags & plane::P_LOOKUP != 0 && s.waiting & wait::LOOKUP != 0 {
            if let Some(cache) = s.apps.as_mut().and_then(|job| job.cache.as_mut()) {
                if let Some(value) = wire::lookup_value(bytes, &cache.key) {
                    s.kept = crate::ladder::kept_of(value)
                        .map(|(revision, session)| (revision, s.texts.hold(session)));
                    s.kept_logging = crate::ladder::kept_logging(value);
                    if s.kept.is_some() {
                        cache.observed = Some(Vec::from(value));
                    }
                }
            }
            completed |= wait::LOOKUP;
        }
        if flags & plane::P_ENTITLE != 0 {
            completed |= wait::ENTITLE;
        }
        if flags & plane::P_TRUST != 0 {
            completed |= wait::TRUST;
        }
        completed &= s.waiting;
        if completed == 0 {
            return Ok(());
        }
        streams::absorb_access(s, bytes, start, completed);
        s.waiting &= !completed;
        if s.waiting == 0 {
            return self.apps_granted(h, s, out);
        }
        Ok(())
    }

    /// Forward once at admission, or release a validated body once both fresh verdict classes arrive.
    fn apps_granted(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let entry = self.apps_entry(s).filter(|entry| {
            granted(&s.entitled, SCOPE, &entry.server)
                && granted(&s.entitled, SCOPE_TOOL, &entry.namespaced)
                && s.trusted
                    .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                    == Some(&u64::from(plane::DISTRUST_NONE))
        });
        let Some(entry) = entry else {
            return Self::apps_refused(
                s,
                out,
                "UI resource is not currently authorized in this session.",
            );
        };
        if s.stage == Stage::AppsRelease {
            let Some((status, body)) = s.apps.as_mut().and_then(|job| job.pending.take()) else {
                return Self::apps_refused(s, out, "UI resource read failed.");
            };
            if let (Some(cache), Some((revision, session))) = (
                s.apps.as_mut().and_then(|job| job.cache.as_mut()),
                s.ladder.as_ref().and_then(crate::ladder::Ladder::kept),
            ) {
                // Authorization covers sanitized errors and connection requests too. Only the
                // locally validated resource result establishes this session as usable for reads.
                if status != 200 || crate::codec::wire_json::member(&body, 0, "result").is_none() {
                    if let Some(crate::ladder::Next::Send(close)) = s
                        .ladder
                        .as_mut()
                        .filter(|l| !l.resumed())
                        .map(|l| l.close(crate::ladder::Answer::failure(status), &s.texts))
                    {
                        let _ = self.send_rung(h, s, &close, out);
                        s.defer_close = true;
                    }
                    return s.answer(out, status, &body);
                }
                let logging = s
                    .ladder
                    .as_ref()
                    .is_some_and(crate::ladder::Ladder::upstream_logging);
                let value = crate::ladder::kept_record(revision, s.texts.get(session), logging);
                if crate::ladder::kept_of(&value).is_some() {
                    cache.update(&mut s.scratch, out, Some(&value))?;
                }
            }
            return s.answer(out, status, &body);
        }
        if let Some(job) = s.apps.as_mut().filter(|job| job.cache.is_some()) {
            let nonce = h.random::<16>().map_err(|_| Fail::unsupported())?;
            job.sent = Some(Raw::of(&URL_SAFE_NO_PAD.encode(nonce)));
        }
        if let Err(error) = wire::forward(out, &entry.server, false) {
            s.close_apps();
            return Err(error);
        }
        s.stage = Stage::AppsForwarded;
        s.touch_session(out);
        Ok(())
    }

    fn apps_upstream(
        &self,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(mapping) = s
            .apps
            .as_ref()
            .and_then(|a| a.mapping.as_ref())
            .filter(|_| s.stage == Stage::AppsForwarded)
        else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "this UI resource read is not awaiting an exchange",
            );
        };
        let member = target.upstream.get();
        let def = member_def(self, member, target.base_path.get());
        let Some((def, url)) = def.filter(|_| mapping.server == member) else {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the member this UI resource is published for",
            );
        };
        if def.transport == Some(ServerTransport::Stdio) {
            return Err(Fail::unsupported());
        }
        let Some(id) = s.apps.as_ref().and_then(|job| job.sent.as_ref()) else {
            return Err(Fail::unsupported());
        };
        let effective = s
            .apps_scope(self.catalogue.generation())
            .effective(&def.apps);
        let request = crate::apps_flow::read_request(&url, id, mapping, &effective);
        let template = crate::ladder::posted(request);
        let resumed;
        let call = if let Some((revision, session)) = s.kept.take() {
            let (ladder, call) =
                crate::ladder::Ladder::resume(template, revision, session, &s.texts)
                    .map_err(unrepresentable)?;
            s.ladder = Some(ladder.with_upstream_logging(s.kept_logging));
            resumed = call;
            &resumed
        } else {
            s.template.insert(template)
        };
        out.put_text(generic::H_METHOD, call.verb)?;
        out.put_text(generic::H_PATH, &call.target)?;
        if def.exchanges_token {
            out.put_text(tag::UP_SCOPE, &mapping.tool)?;
            s.up_scope = Some(mapping.tool.clone());
        }
        for (name, value) in &call.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &call.body)?;
        s.stage = Stage::Forwarded;
        Ok(())
    }

    fn apps_piece(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        const FAILED: &str = "UI resource read failed.";
        use crate::ladder::{exchange as rung, Rung};

        let expected = match s
            .ladder
            .as_ref()
            .map(|ladder| (ladder.rung(), ladder.resumed()))
        {
            None | Some((Rung::Calling | Rung::SettingLogLevel, true)) => 0,
            Some((Rung::Calling, false)) => rung::CALL,
            Some((Rung::SettingLogLevel, false)) => rung::LOG_LEVEL,
            Some((Rung::Initializing, _)) => rung::INITIALIZE,
            Some((Rung::Initialized, _)) => rung::INITIALIZED,
            Some((Rung::Closing, _)) => rung::CLOSE,
            Some((Rung::Failed, _)) => return Ok(()),
        };
        if exchange != expected {
            return Ok(());
        }
        if flags == plane::P_ERROR {
            if let Some(refusal) = crate::connect::required(bytes) {
                return self.connection_required(h, s, refusal.url, out);
            }
        }
        if matches!(
            exchange,
            rung::INITIALIZE | rung::INITIALIZED | rung::LOG_LEVEL | rung::CLOSE
        ) {
            return self.piece_from_rung(h, s, exchange, flags, bytes, out);
        }
        let body_bytes = if flags & plane::P_HEAD != 0 {
            let (head_bytes, body_bytes) = wire::split_head_body(flags, bytes)?;
            let (status, sse, retry_after) = read_head(head_bytes, s.wall_ns);
            s.status = status.unwrap_or(0);
            s.sse = sse;
            // Core renews the caller's connection, or asks for consent again, only when it is told the
            // member refused the credential.
            if head_verdict(s.status).1 == plane::FC_AUTH {
                s.failed = true;
                wire::member_refusal(out, head_bytes)?;
                return wire::attempt(
                    out,
                    plane::ATT_HARD,
                    plane::FC_AUTH,
                    retry_after,
                    &crate::cold::owned!("the member answered {}", s.status),
                );
            }
            if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
                return Ok(());
            }
            body_bytes
        } else {
            bytes
        };
        if s.failed || s.responded {
            return Ok(());
        }
        if flags & plane::P_ERROR != 0 {
            s.failed = true;
            return Self::apps_error(s, out, 502, crate::codec::CODE_INTERNAL, FAILED);
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(body_bytes.len()) > ANSWER_MAX {
                s.failed = true;
                return Self::apps_refused(
                    s,
                    out,
                    "UI upstream response exceeds the wire byte bound.",
                );
            }
            s.raw.extend_from_slice(body_bytes);
        }
        if flags & plane::P_END == 0 {
            return Ok(());
        }
        let raw = std::mem::take(&mut s.raw);
        self.answered(h, s, exchange, raw, out)
    }

    fn apps_finish(
        &self,
        s: &mut Call,
        raw: &[u8],
        sent: &Raw,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        const FAILED: &str = "UI resource read failed.";
        let Some(job) = s.apps.as_ref() else {
            return Ok(());
        };
        let (Some(mapping), true) = (job.mapping.as_ref(), (200..300).contains(&s.status)) else {
            return Self::apps_refused(s, out, FAILED);
        };
        let id = match &s.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => Raw::null(),
        };
        let Some(cfg) = self.section.servers.get(&mapping.server).map(|d| &d.apps) else {
            return Self::apps_refused(s, out, FAILED);
        };
        let read =
            crate::apps_flow::finish_read_as(raw, s.sse, sent, &id, mapping, &job.published, cfg);
        use crate::apps_flow::ReadError;
        let why = match read {
            Ok(body) => {
                // A resource in use stays readable for as long as its session goes on using it.
                let renewed = crate::apps_flow::record_key(&job.published)
                    .map(|key| [(key, mapping.clone())]);
                if let Some(renewed) = renewed {
                    Self::apps_records(out, &mut s.scratch, &renewed)?;
                    s.defer_close = true;
                }
                return self.apps_release(s, out, 200, body);
            }
            Err(ReadError::Policy(why)) => return Self::apps_refused(s, out, &why),
            Err(ReadError::Upstream(code)) => {
                crate::cold::owned!("The UI resource server returned JSON-RPC error {code}.")
            }
            Err(ReadError::Invalid) => {
                crate::cold::text("The UI resource server returned an invalid response.")
            }
        };
        let refusal = crate::call::error(502, &id, crate::codec::CODE_INTERNAL, why, None);
        self.apps_release(s, out, refusal.status, refusal.body())
    }

    fn apps_release(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        status: u32,
        body: Vec<u8>,
    ) -> Result<(), Fail> {
        if let Some(job) = s.apps.as_mut() {
            job.pending = Some((status, body));
        }
        self.apps_check_access(s, out, Stage::AppsRelease)
    }

    fn apps_records(
        out: &mut Out<'_>,
        buf: &mut Vec<u8>,
        mappings: &[(crate::apps_flow::RecordKey, crate::apps_flow::Mapping)],
    ) -> Result<(), Fail> {
        for (key, mapping) in mappings {
            let value = json::to_vec(mapping).map_err(|_| Fail::unsupported())?;
            wire::store_caller_at(
                out,
                buf,
                format_args!("{key}"),
                &value,
                crate::apps_flow::RECORD_TTL_S,
            )?;
        }
        Ok(())
    }

    /// Project each visible tool while encoding the bounded response. A failed listing
    /// cannot publish mappings accumulated by earlier entries.
    fn apps_listing(&self, s: &mut Call, out: &mut Out<'_>, id: &Raw) -> Result<(), Fail> {
        use crate::catalogue::{ListKind, Projection};
        use std::cell::RefCell;

        let mappings = RefCell::new(Vec::new());
        let failure = RefCell::new(None);
        let body = {
            let scope = s.apps_scope(self.catalogue.generation());
            let project = |tool: &ToolEntry| {
                let Some(def) = self.section.servers.get(&*tool.server) else {
                    return Ok(Projection::Original);
                };
                crate::apps_flow::list_projection(
                    tool,
                    &def.apps,
                    scope,
                    &mut mappings.borrow_mut(),
                )
                .inspect_err(|why| *failure.borrow_mut() = Some(crate::cold::text(why)))
            };
            let hidden = |entry: &ToolEntry| {
                s.trusted
                    .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                    .is_some_and(|verdict| admin::hides(*verdict))
            };
            let app_sees = |entry: &ToolEntry| self.app_sees(s, entry);
            let revision = s.revision.unwrap_or(crate::revision::Revision::R2026_07_28);
            self.catalogue.list_reply(
                id,
                ListKind::Tools(revision, &hidden, &app_sees, &project),
                &|kind, name| granted(&s.entitled, kind, name),
            )
        };
        if let Some(why) = failure.into_inner() {
            return Self::apps_refused(s, out, &why);
        }
        match body {
            Ok(body) => {
                let mappings = mappings.into_inner();
                if !mappings.is_empty() {
                    s.defer_close = true;
                }
                Self::apps_records(out, &mut s.scratch, &mappings)?;
                s.answer(out, 200, &body)
            }
            Err(refusal) => s.answer(out, refusal.status, &refusal.body()),
        }
    }

    fn apps_reply(
        &self,
        s: &mut Call,
        admitted: &AdmittedCall,
        out: &mut Out<'_>,
        status: u32,
        body: Vec<u8>,
    ) -> Result<(u32, Vec<u8>), Fail> {
        let Some(cfg) = self
            .section
            .servers
            .get(&*admitted.entry.server)
            .map(|d| &d.apps)
            .filter(|a| a.enabled && status == 200)
        else {
            return Ok((status, body));
        };
        let scope = s.apps_scope(self.catalogue.generation());
        match crate::apps_flow::rewrite_reply(
            &body,
            &admitted.entry.server,
            &admitted.entry.namespaced,
            cfg,
            scope,
        ) {
            Ok(mut done) => {
                // The address `tools/list` gave for this tool's UI lives on with the tool's use: a
                // client that listed once reads it for as long as the session lasts.
                let _listed = crate::apps_flow::list_projection(
                    &admitted.entry,
                    cfg,
                    scope,
                    &mut done.mappings,
                );
                if !done.mappings.is_empty() {
                    s.defer_close = true;
                }
                Self::apps_records(out, &mut s.scratch, &done.mappings)?;
                Ok((200, done.body))
            }
            Err(why) => {
                let refusal =
                    crate::call::error(403, &admitted.id, crate::codec::CODE_REFUSED, why, None);
                Ok((refusal.status, refusal.body()))
            }
        }
    }

    fn evaluate(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.ses.as_ref().is_some_and(flows::Ses::opening) {
            return self.finish_open(h, s, out);
        }
        let Some(disposition) = s.disposition.clone() else {
            return Ok(());
        };
        let Disposition::Request { row, id } = &disposition else {
            return Ok(());
        };
        if row.op == OP_SUBSCRIPTIONS_LISTEN {
            return self.listen_open(h, s, out);
        }
        if row.op == OP_TOOLS_LIST && self.apps_on() {
            return self.apps_listing(s, out, id);
        }
        if row.op != OP_TOOL_CALL {
            let hidden = |entry: &ToolEntry| {
                s.trusted
                    .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                    .is_some_and(|verdict| admin::hides(*verdict))
            };
            let answered = answer(
                &disposition,
                s.revision.unwrap_or(crate::revision::Revision::R2026_07_28),
                s.params.as_ref(),
                &self.catalogue,
                &|kind, name| granted(&s.entitled, kind, name),
                hidden,
                |entry| self.app_sees(s, entry),
            );
            return match answered {
                Answer::Here { status, body } => s.answer(out, status, &body),
                Answer::Far if row.op == OP_PROMPT_GET => self.prompt_ask(h, s, out),
                Answer::Far => {
                    let refusal = Refusal {
                        status: 501,
                        id: Some(crate::raw::Raw::of(&id)),
                        code: crate::codec::CODE_METHOD_NOT_FOUND,
                        message: crate::cold::owned!(
                            "Method `{}` is not served by this build of the MCP plane.",
                            row.method
                        )
                        .into(),
                        data: None,
                    };
                    s.refuse(out, &refusal)
                }
            };
        }
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| granted(&entitled, kind, name);
        if let Some(t) = s.task.as_ref().filter(|t| t.resume.is_some()) {
            if let Some(epoch) = t.inputs.as_ref().and_then(|inputs| inputs.roots_epoch) {
                if s.roots_epoch.predicate(Some(epoch)).is_err() {
                    return crate::task_flow::reject_changed_operator_task(s, out);
                }
            }
            if matches!(t.resume, Some(crate::task_flow::Resume::Relay(_))) {
                if let Some((_, state)) = &s.loaded {
                    let leg_answers = state
                        .as_ref()
                        .and_then(|seal| seal.upstream.as_ref())
                        .and_then(|leg| leg.answers.as_ref());
                    let valid = match (state, &t.inputs) {
                        // A state its LOOKUP missed carries no inputs: the seal refuses it below.
                        (None, inputs) => inputs.is_none(),
                        (Some(seal), Some(inputs)) => {
                            seal.issued.is_some()
                                && inputs.answers.as_ref() == leg_answers
                                && inputs.roots_epoch == seal.roots_epoch
                        }
                        (Some(seal), None) => {
                            seal.roots_epoch.is_none()
                                && !leg_answers.is_some_and(|answers| {
                                    self.projected_tool(s, &seal.capability)
                                        .is_none_or(|entry| {
                                            crate::task_flow::operator_roots_present(
                                                entry, answers, None,
                                            )
                                        })
                                })
                        }
                    };
                    if !valid {
                        return crate::task_flow::reject_changed_operator_task(s, out);
                    }
                }
            }
        }
        let fields = &s.fields;
        let header = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n.as_ref() == name)
                .map(|(_, v)| v.clone())
        };
        let trusted = &s.trusted;
        let looked_at = s.wall_ns;
        // Verify-on-call: unsighted or stale/drifted tools are provisionally admitted here so the
        // attempt fetches a live `tools/list`, SIGHTs it, and checks trust before dispatching.
        let mut looked: Option<Look> = None;
        let mut trust = |entry: &ToolEntry| {
            let verdict = trusted
                .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                .copied()
                .unwrap_or_else(|| u64::from(plane::DISTRUST_UNKNOWN));
            let served = verdict == u64::from(plane::DISTRUST_NONE);
            if (reverified_on_call(verdict) || verdict == u64::from(plane::DISTRUST_UNSIGHTED))
                && looks_before_call(self, &entry.server)
            {
                // Dispatch rechecks freshness after this cached digest's serving answer.
                let cached = served && s.checked_digest.is_some();
                looked = Some(Look {
                    server: std::sync::Arc::clone(&entry.server),
                    tool: std::sync::Arc::clone(&entry.tool),
                    observation: None,
                    step: if cached {
                        LookStep::Passed
                    } else {
                        LookStep::Due
                    },
                    base: String::new(),
                    at: looked_at,
                });
                return Trust::Verdict(u64::from(plane::DISTRUST_NONE));
            }
            Trust::Verdict(verdict)
        };
        let params = s.params.as_ref();
        let loaded = s.loaded.as_ref();
        let principal = s.principal.as_str();
        let now = s.wall_ns / 1_000_000_000;
        let resume = s.task.as_ref().and_then(|t| t.resume.as_ref());
        let task_mode = s.task.is_some();
        let roots_epoch = s.roots_epoch;
        let mut seal_state = (Vec::new(), None);
        let admission = {
            let mut ask = |entry: &ToolEntry, digest: &str| {
                // A task continued after its own rounds were answered asks nothing of its caller again; one
                // continued after its upstream's ask presents the state bound to the call as first sent.
                let digest = match resume {
                    Some(crate::task_flow::Resume::Own) => return AskDecision::Proceed,
                    Some(crate::task_flow::Resume::Relay(sent)) => sent.as_str(),
                    None => digest,
                };
                let mut seal = RecordSeal {
                    h,
                    loaded,
                    original_params: if task_mode { None } else { params },
                    observation: roots_epoch,
                    minted: Vec::new(),
                    redeemed: None,
                };
                let standing = Standing {
                    principal,
                    now,
                    task_mode,
                    roots_epoch,
                };
                let decision = self.decide_ask(entry, params, digest, &standing, &mut seal);
                seal_state = (seal.minted, seal.redeemed);
                decision
            };
            admit_trusted(
                |name| self.projected_tool(s, name),
                id,
                params,
                &header,
                &admit,
                &mut trust,
                &mut ask,
            )
        };
        s.minted = seal_state.0;
        s.redeemed = seal_state.1;
        s.look = looked;
        match admission {
            Admission::Refused(refusal, line) => {
                if let Some(line) = line {
                    self.record_line(out, &mut s.scratch, &line)?;
                }
                s.refuse(out, &refusal)
            }
            Admission::Asked(body, line) => {
                self.publish_ask(h, s, out, PublishAsk::Tool(body, line))
            }
            Admission::Go(mut go) => {
                if let Some(t) = s.task.as_ref().filter(|t| t.resume.is_some()) {
                    if let Some(inputs) = &t.inputs {
                        go.operator_answers.clone_from(&inputs.answers);
                        go.roots_epoch = inputs.roots_epoch;
                    } else if matches!(t.resume, Some(crate::task_flow::Resume::Relay(_))) {
                        // Legacy relay params already carry their original merged arguments.
                        // An old extracted map cannot attest which values were operator answers.
                        go.operator_answers = None;
                    }
                }
                s.admission = Some(Admission::Go(go));
                if let Some(state) = s.redeemed.clone() {
                    return s.redeem_ask(out, &state, false);
                }
                self.judge_phase(h, s, out)
            }
        }
    }

    pub(crate) fn write_minted(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for mint in std::mem::take(&mut s.minted) {
            // Bound asks require a checked mint; task transactions may also consume them directly.
            if mint.roots.is_some() {
                return Err(Fail::unsupported());
            }
            wire::store_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", AskKey(&mint.id)),
                &mint.value,
                mint.ttl,
            )?;
        }
        Ok(())
    }

    fn publish_ask(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        action: PublishAsk,
    ) -> Result<(), Fail> {
        let [mint]: [Minted; 1] = std::mem::take(&mut s.minted)
            .try_into()
            .map_err(|_: Vec<Minted>| Fail::unsupported())?;
        let previous = match &action {
            PublishAsk::Tool(..) | PublishAsk::Prompt(..) => s.redeemed.as_deref(),
            _ => None,
        };
        let old_epoch = match previous {
            Some(id) => {
                let Some((_, Some(old))) = s.loaded.as_ref().filter(|(loaded, _)| loaded == id)
                else {
                    return s.refuse(out, &ask_refusal_for(s, Rejected::AlreadySpent));
                };
                old.roots_epoch
            }
            None => None,
        };
        let predicate = match s.roots_epoch.predicate(old_epoch) {
            Ok(predicate) => predicate,
            Err(why) => return s.refuse(out, &ask_refusal_for(s, why)),
        };
        let bound = predicate.is_some() || mint.roots.is_some();
        if !needs_issuance_receipt(s.project, previous.is_some(), bound) {
            s.defer_close = true;
            wire::store_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", AskKey(&mint.id)),
                &mint.value,
                mint.ttl,
            )?;
            if let Some(id) = previous {
                wire::delete_caller_at(out, &mut s.scratch, format_args!("{}", AskKey(id)))?;
            }
            return self.published(h, s, out, action);
        }
        let previous = previous.map(AskKey);
        crate::commit_writer::with_writer(&mut s.scratch, |w| {
            mint.transition(w, previous, predicate)?;
            w.finish(out, COMMIT_CHECK)
        })?;
        s.publication = Some(PendingAsk {
            expires_at: mint.expires_at,
            action,
            previous: previous.is_some(),
            bound,
        });
        s.waiting |= wait::COMMIT;
        Ok(())
    }

    fn published(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        action: PublishAsk,
    ) -> Result<(), Fail> {
        match action {
            PublishAsk::Tool(body, line) => {
                self.record_line(out, &mut s.scratch, &line)?;
                self.answer_input_required(h, s, out, &body)
            }
            PublishAsk::Prompt(body, resource) => {
                wire::audit(
                    out,
                    &mut s.scratch,
                    plane::AUDIT_APPLIED,
                    crate::call::ACTION_CALLER_ASK,
                    &resource,
                )?;
                self.answer_input_required(h, s, out, &body)
            }
            PublishAsk::Relay(body, line) => {
                self.record_line(out, &mut s.scratch, &line)?;
                self.answer_input_required(h, s, out, &body)
            }
        }
    }

    fn decide_ask(
        &self,
        entry: &ToolEntry,
        params: Option<&Raw>,
        args_digest: &str,
        standing: &Standing<'_>,
        seal: &mut RecordSeal<'_>,
    ) -> AskDecision {
        let asked = Asked {
            server: &entry.server,
            capability: &entry.namespaced,
            rounds: &entry.ask_caller,
            method: crate::codec::METHOD_TOOLS_CALL,
        };
        self.decide_ask_for(&asked, params, args_digest, standing, seal)
    }

    pub(crate) fn caller_ask_cap(&self, server: &str) -> u32 {
        self.section
            .servers
            .get(server)
            .and_then(|d| d.max_caller_ask_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_CALLER_ASK_ROUNDS)
    }

    fn decide_ask_for(
        &self,
        asked: &Asked<'_>,
        params: Option<&Raw>,
        args_digest: &str,
        standing: &Standing<'_>,
        seal: &mut RecordSeal<'_>,
    ) -> AskDecision {
        let Standing {
            principal,
            now,
            task_mode,
            roots_epoch,
        } = *standing;
        let cap = self.caller_ask_cap(asked.server);
        let capabilities = params
            .and_then(|p| p.at(CLIENT_CAPABILITIES_POINTER))
            .unwrap_or_else(Raw::null);
        // With no local ask and no presented state, inputResponses is ordinary upstream data.
        let initial_upstream =
            asked.rounds.is_empty() && !params.is_some_and(|p| p.has("/requestState"));
        let responses = if initial_upstream {
            None
        } else {
            params.and_then(|p| p.at("/inputResponses"))
        };
        let state = params.and_then(|p| p.text_at("/requestState"));
        let retry = Retry {
            responses: responses.as_ref(),
            state: state.as_deref(),
        };
        let roots_unavailable =
            || AskDecision::Refuse(crate::ask::AskRefusal::StateRejected(Rejected::Unavailable));
        if roots_epoch == RootsEpoch::Malformed
            && seal.loaded.is_some_and(|(id, state)| {
                retry.state == Some(id.as_str())
                    && state
                        .as_ref()
                        .is_some_and(|opened| opened.roots_epoch.is_some())
            })
        {
            return roots_unavailable();
        }
        let bind = Bind {
            principal,
            method: asked.method,
            capability: asked.capability,
            // A task parked on a human outlives a configuration move: its state is not bound to the generation.
            generation: if task_mode {
                0
            } else {
                self.catalogue.generation()
            },
            now,
            roots_epoch: roots_epoch.epoch().unwrap_or(0),
        };
        let decision = crate::ask::decide_digesting(
            asked.rounds,
            cap,
            &capabilities,
            retry,
            bind,
            &|| std::borrow::Cow::Borrowed(args_digest),
            Some(seal as &mut dyn Seal),
        );
        if roots_epoch == RootsEpoch::Malformed
            && matches!(
                decision,
                AskDecision::Refuse(crate::ask::AskRefusal::NoSealer)
            )
        {
            return roots_unavailable();
        }
        decision
    }

    fn prompt_ask(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(Disposition::Request { id, .. }) = s.disposition.clone() else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| granted(&entitled, kind, name);
        let prompt =
            match crate::reads::prompt_named(&self.catalogue, &id, s.params.as_ref(), &admit) {
                Ok(prompt) => prompt,
                Err(refusal) => return s.refuse(out, &refusal),
            };
        let arguments = s
            .params
            .as_ref()
            .and_then(|p| p.at("/arguments"))
            .unwrap_or_else(Raw::empty_object);
        let digest = crate::ask::digest_arguments(&arguments);
        let asked = Asked {
            server: &prompt.server,
            capability: &prompt.namespaced,
            rounds: &prompt.ask_caller,
            method: METHOD_PROMPTS_GET,
        };
        let mut seal = RecordSeal {
            h,
            loaded: s.loaded.as_ref(),
            original_params: None,
            observation: s.roots_epoch,
            minted: Vec::new(),
            redeemed: None,
        };
        let standing = Standing {
            principal: &s.principal,
            now: s.wall_ns / 1_000_000_000,
            task_mode: false,
            roots_epoch: s.roots_epoch,
        };
        let decision =
            self.decide_ask_for(&asked, s.params.as_ref(), &digest, &standing, &mut seal);
        let (minted, redeemed) = (seal.minted, seal.redeemed);
        let resource = crate::cold::owned!("mcp_prompt:{}", prompt.namespaced);
        match decision {
            AskDecision::Proceed => {
                s.prompt_answers = None;
                if let Some(state) = redeemed {
                    return s.redeem_ask(out, &state, true);
                }
                self.prompt_render(s, out)
            }
            AskDecision::Answered(answers, _) => {
                s.prompt_answers = Some(answers);
                if let Some(state) = redeemed {
                    return s.redeem_ask(out, &state, true);
                }
                self.prompt_render(s, out)
            }
            AskDecision::Refuse(refusal) => {
                wire::audit(
                    out,
                    &mut s.scratch,
                    plane::AUDIT_REJECTED,
                    crate::call::ACTION_CALLER_ASK,
                    &resource,
                )?;
                s.refuse(out, &refusal.refusal(&prompt.namespaced, &id))
            }
            AskDecision::Relayed(..) => {
                wire::audit(
                    out,
                    &mut s.scratch,
                    plane::AUDIT_REJECTED,
                    crate::call::ACTION_CALLER_ASK,
                    &resource,
                )?;
                let refusal = crate::ask::AskRefusal::StateRejected(Rejected::WrongRequest);
                s.refuse(out, &refusal.refusal(&prompt.namespaced, &id))
            }
            AskDecision::Ask {
                round,
                request_state,
            } => {
                s.minted = minted;
                s.redeemed = redeemed;
                let capabilities = s
                    .params
                    .as_ref()
                    .and_then(|p| p.at(CLIENT_CAPABILITIES_POINTER))
                    .unwrap_or_else(Raw::null);
                let body = prompt
                    .ask_caller
                    .get(round as usize)
                    .map_or_else(Vec::new, |cfg| {
                        crate::ask::input_required_result(&id, cfg, &capabilities, &request_state)
                    });
                self.publish_ask(h, s, out, PublishAsk::Prompt(body, resource))
            }
        }
    }

    fn prompt_render(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(Disposition::Request { id, .. }) = s.disposition.clone() else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| granted(&entitled, kind, name);
        let written = s.params.as_ref();
        let revision = s.revision.unwrap_or(crate::revision::Revision::R2026_07_28);
        let rendered =
            crate::reads::prompt_named(&self.catalogue, &id, written, &admit).and_then(|prompt| {
                crate::reads::prompts_get_with_answers(
                    prompt,
                    &id,
                    written,
                    s.prompt_answers.as_ref(),
                    revision,
                )
            });
        match rendered {
            Ok(body) => s.answer(out, 200, &body),
            Err(refusal) => s.refuse(out, &refusal),
        }
    }

    /// Argument guard pass 1: collect destinations from arguments and submit them to core's JUDGE.
    fn judge_phase(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.clone() else {
            return Ok(());
        };
        let mut found = indexmap::IndexSet::new();
        let mut overflow = false;
        let _ = judge_arguments(admission, &mut |_, dest| {
            if !found.contains(dest) {
                if found.len() >= MAX_JUDGED_HOSTS {
                    overflow = true;
                } else {
                    found.insert(crate::cold::text(dest));
                }
            }
            Some(u64::from(plane::DEST_ALLOWED))
        });
        if overflow {
            let id = match &s.disposition {
                Some(Disposition::Request { id, .. }) => Some(id.clone()),
                _ => None,
            };
            let refusal = Refusal {
                status: 403,
                id,
                code: crate::codec::CODE_REFUSED,
                message: "the arguments name more hosts than one call may have judged".into(),
                data: Some(Raw::from_written(br#"{"reason":"tool_argument_refused"}"#)),
            };
            return s.refuse(out, &refusal);
        }
        if Self::judge_dests(s, found, Stage::Judging, out)? {
            return Ok(());
        }
        self.after_judge(h, s, out)
    }

    /// Submit `dests` to core's JUDGE and wait in `stage` for the verdicts. Returns whether there is
    /// anything to wait for.
    ///
    /// These are destinations of untrusted caller content: a private address is refused whether it is
    /// written as one or a name resolves to it, and a name that does not resolve is refused too.
    fn judge_dests(
        s: &mut Call,
        dests: indexmap::IndexSet<String>,
        stage: Stage,
        out: &mut Out<'_>,
    ) -> Result<bool, Fail> {
        let mut asked = false;
        for (i, dest) in dests.iter().enumerate() {
            let check = u32::try_from(i).map_err(|_| Fail::unsupported())?;
            if dest.len() > DEST_MAX {
                s.judged
                    .insert(dest.clone(), u64::from(plane::DEST_NO_HOST));
                continue;
            }
            wire::judge(
                out,
                check,
                0,
                plane::JUDGE_REFUSE_PRIVATE | plane::JUDGE_RESOLVE,
                dest,
            )?;
            asked = true;
        }
        s.dests = dests;
        if asked {
            s.waiting |= wait::JUDGE;
            s.stage = stage;
        }
        Ok(asked)
    }

    /// Argument guard pass 2: apply verdicts fail-closed (missing verdict refuses).
    fn after_judge(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.take() else {
            return Ok(());
        };
        let judged = s.judged.clone();
        let verdict = judge_arguments(admission, &mut |_, dest| judged.get(dest).copied());
        match judge_continuation(verdict, &self.section) {
            Admission::Refused(refusal, line) => {
                if let Some(line) = line {
                    self.record_line(out, &mut s.scratch, &line)?;
                }
                s.refuse(out, &refusal)
            }
            Admission::Go(admitted) => {
                let creates = s.task.is_none()
                    && admitted
                        .entry
                        .task_support
                        .creates_task(crate::call::client_declares_tasks(&admitted.capabilities));
                if creates {
                    return self.task_create(h, s, admitted, out);
                }
                if s.task.as_ref().is_some_and(|t| t.runner) {
                    return self.task_gate(h, s, admitted, out);
                }
                self.write_minted(s, out)?;
                wire::forward(out, &admitted.entry.server, false)?;
                // A retry of a relayed ask is the next round of its exchange.
                if let Some(relay) = &admitted.relay {
                    s.round = relay.round;
                }
                s.admitted = Some(std::sync::Arc::new(admitted));
                s.stage = Stage::Forwarded;
                s.touch_session(out);
                Ok(())
            }
            other => {
                // Asked never reaches here: the first pass answered them.
                let _ = other;
                Ok(())
            }
        }
    }

    /// Emits the call's audit row (no `LK_CHAIN` STORE: core rejects instance-wide writes on data units).
    pub(crate) fn record_line(
        &self,
        out: &mut impl Writer,
        buf: &mut Vec<u8>,
        line: &CallLine,
    ) -> Result<(), Fail> {
        if let Some(row) = &line.audit {
            wire::audit(
                out,
                buf,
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

    fn child_declaration(&self, s: &Call, revision: crate::revision::Revision) -> Option<Raw> {
        let def = self.section.servers.get(s.channel_member()?)?;
        let grants = s
            .admitted
            .as_ref()
            .map(|a| crate::call::advertised(a, def))
            .unwrap_or_default();
        let empty = Raw::empty_object();
        let source = s.admitted.as_ref().map_or(&empty, |a| &a.capabilities);
        Some(greeting::capabilities(source, grants, revision))
    }

    fn child_discover(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let revision = crate::revision::Revision::R2026_07_28;
        let caps = self
            .child_declaration(s, revision)
            .ok_or_else(Fail::unsupported)?;
        let id = Raw::of(&Greeting::Discover.id(s.slot));
        let message = greeting::declare(crate::client::jsonrpc::channel_discover(&id), &caps)
            .ok_or_else(Fail::unsupported)?;
        s.child_capabilities = Some(caps);
        s.channel = Channel::Greeting(Greeting::Discover);
        self.channel_write(out, &message, plane::MSG_TEXT | plane::MSG_ASK)
    }

    fn channel_attached(
        &self,
        h: &Host,
        s: &mut Call,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.child_finished
            || s.task.as_ref().is_some_and(|t| t.runner && t.settling)
            || s.channel != Channel::Attaching
        {
            return Ok(());
        }
        let Some(def) = s
            .channel_member()
            .and_then(|member| self.section.servers.get(member))
        else {
            return self.channel_failed(s, out, "the channel's member registration is unavailable");
        };
        let offer = self
            .child_declaration(s, crate::ladder::ASKED)
            .ok_or_else(Fail::unsupported)?;
        let Some((attach, negotiated)) = greeting::attachment(bytes, |revision| {
            Raw::of(&(&offer, self.child_declaration(s, revision)))
        }) else {
            return self.channel_failed(
                s,
                out,
                "the member's channel lacks confirmed negotiation for this caller's capabilities",
            );
        };
        s.slot = attach.slot;
        s.child_joining = negotiated.is_some();
        if let Some((revision, features)) = negotiated {
            s.child_features = features;
            s.child_revision = Some(revision);
            s.channel_revision = revision;
            s.child_capabilities = self.child_declaration(s, revision);
            if revision.has_sessions() {
                return self.channel_negotiated(h, s, out);
            }
        }
        let now = h.mono_ns();
        let budget_ms = def
            .timeout_ms()
            .min(crate::tools_config::DEFAULT_UPSTREAM_TIMEOUT_MS);
        s.child_deadline = Some(now.saturating_add(budget_ms.saturating_mul(1_000_000)));
        wire::wake_at(out, s.greeting_wake(now))?;
        if s.child_joining {
            return self.child_discover(s, out);
        }
        let init = crate::cold::channel_initialize(
            Greeting::Initialize.id(attach.slot),
            crate::ladder::ASKED.wire(),
            env!("CARGO_PKG_VERSION"),
            &offer,
        );
        s.channel = Channel::Greeting(Greeting::Initialize);
        self.channel_send(out, &init, plane::MSG_TEXT | plane::MSG_ASK)
    }

    fn channel_negotiated(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.child_finished || s.task.as_ref().is_some_and(|t| t.runner && t.settling) {
            return Ok(());
        }
        s.channel = Channel::Calling;
        if !s.child_features.tools {
            return self.channel_failed(
                s,
                out,
                "the member did not advertise the capability required for this operation",
            );
        }
        self.channel_call(h, s, out)
    }

    fn channel_failed(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        why: &'static str,
    ) -> Result<(), Fail> {
        s.release_channel(Channel::Failed);
        s.failed = true;
        if s.listing_member().is_some() || Self::looking(s) {
            self.listing_done(s, Sighting::Failed(crate::cold::text(why)), out)?;
        } else if let Some(admitted) = s.admitted.clone() {
            if let Some(look) = s.look.as_mut() {
                look.step = LookStep::Done;
            }
            let (refusal, line) =
                crate::call::refused_before_dispatch(&admitted, crate::cold::text(why));
            self.refuse_before_dispatch(s, &refusal, line.as_ref(), out)?;
        }
        // The carrier pump releases the held greeter on FINISH. Task runners emit their own
        // FINISH when the terminal task record has committed.
        if s.task.as_ref().is_some_and(|t| t.runner) || s.stage == Stage::Viewing {
            return Ok(());
        }
        s.finish(out)
    }

    pub(crate) fn channel_send(
        &self,
        out: &mut impl Writer,
        message: &impl serde::Serialize,
        flags: u32,
    ) -> Result<(), Fail> {
        self.channel_write(out, &crate::codec::json(message), flags)
    }

    /// Writes a message to the child; without `MSG_ASK`, it is sent immediately without queuing.
    fn channel_write(&self, out: &mut impl Writer, message: &[u8], flags: u32) -> Result<(), Fail> {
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

    fn channel_call(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.child_finished || s.channel == Channel::Failed {
            return Ok(());
        }
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
        {
            return self.task_send_stopped(s, out);
        }

        if s.listing_member().is_some() {
            return self.channel_listing(s, out);
        }
        // Verify-on-call: list tools from the child before sending the call.
        if let Some(look) = s.look.as_mut().filter(|look| {
            matches!(
                look.step,
                LookStep::Due | LookStep::Listing | LookStep::Judging
            )
        }) {
            look.step = LookStep::Listing;
            s.pages = admin::Pages::default();
            return self.channel_listing(s, out);
        }
        if s.look
            .as_ref()
            .is_some_and(|look| look.step == LookStep::Done)
        {
            return wire::attempt(
                out,
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "the call was refused",
            );
        }
        let Some(admitted) = s.admitted.clone() else {
            return self.channel_failed(s, out, "the channel has no admitted tool call");
        };
        let member = &*admitted.entry.server;
        let Some(def) = self.section.servers.get(member) else {
            return self.channel_failed(s, out, "the channel member registration is unavailable");
        };
        let id = s.next_child_id()?;
        let continuation = admitted.relay.as_ref().map(|r| &r.continuation);
        let Some(call) = outbound_program(&admitted, member, def, continuation, &id) else {
            return self.channel_failed(s, out, "the request could not be built for this member");
        };
        let Some(body) = s.child_revision.and_then(|revision| {
            greeting::request_body(revision, call.body, s.child_capabilities.as_ref()?)
        }) else {
            return self.channel_failed(
                s,
                out,
                "the member's negotiated revision cannot carry this tool request",
            );
        };
        // Stdio keeps the original request bytes when the negotiated codec can carry them.
        crate::registry::read_request(s.channel_revision, &body).map_err(unrepresentable)?;
        s.channel = Channel::Calling;
        self.channel_write(out, &body, plane::MSG_TEXT | plane::MSG_ASK)?;
        s.operation_sent = true;
        s.progress.sent(&body, s.channel_revision, s.revision);
        // Stopgap until core honours DETACH emitted from walk pieces: acknowledging here would
        // end the attempt and kill the stdio child before its answer arrives. `end_task` emits
        // the acknowledgement once the child answers.
        Ok(())
    }

    /// Core can state R_CONNECT_REQUIRED on exchange zero, or when the entire walk is exhausted.
    fn connection_required(
        &self,
        h: &Host,
        s: &mut Call,
        url: Option<&str>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.apps_read() {
            if !matches!(s.stage, Stage::AppsForwarded | Stage::Forwarded) {
                return Ok(());
            }
            let Some(entry) = self.apps_entry(s) else {
                return Self::apps_refused(
                    s,
                    out,
                    "UI resource is not currently authorized in this session.",
                );
            };
            let Some(Disposition::Request { id, .. }) = &s.disposition else {
                return Self::apps_refused(s, out, "UI resource read failed.");
            };
            let refusal = s.connection_refusal(h, id, &entry.server, url);
            return self.apps_release(s, out, refusal.status, refusal.body());
        }
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let runner = s.task.as_ref().is_some_and(|t| t.runner);
        if s.task.as_ref().is_some_and(|t| t.settling) || (s.responded && !runner) {
            return Ok(());
        }
        s.failed = true;
        if let Some(look) = s.look.as_mut() {
            look.step = LookStep::Done;
        }
        let refusal = (!s.responded)
            .then(|| s.connection_refusal(h, &admitted.id, &admitted.entry.server, url));
        if runner {
            if !s.responded {
                self.record_line(
                    out,
                    &mut s.scratch,
                    &CallLine::connect_required(&admitted.entry),
                )?;
            }
            let end = crate::tool_tasks::End::Failed(
                "This task requires an upstream connection. Connect and start a new tool call."
                    .into(),
            );
            return crate::task_flow::end_task_with_reply(s, out, &end, refusal);
        }
        if let Some(refusal) = refusal {
            let settled = Settled::Answer {
                status: refusal.status,
                body: refusal.body(),
                line: CallLine::connect_required(&admitted.entry),
            };
            return self.conclude(h, s, &admitted, settled, (None, None), out);
        }
        Ok(())
    }

    fn piece_from_upstream(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.task.as_ref().is_some_and(|t| t.settling) {
            return Ok(());
        }
        if s.output && s.progress.streaming() && flags & plane::P_ERROR != 0 {
            if let Some((head, text)) = refusal_record(bytes).filter(|(head, _)| {
                head.code == refused::R_POLICY
                    || (head.code == failed::F_UNAVAILABLE && head.status == 503)
            }) {
                return end_blocked_stream(s, &head, text, out);
            }
        }
        // UP_CUT cannot recall pieces already queued by the transport. A gated refusal is
        // terminal on both HTTP exchanges and shared channels, including their late heads.
        if s.output && ((s.failed && s.responded) || s.gated_stream == GatedStream::Settled) {
            return Ok(());
        }
        if s.apps_read() {
            return match (s.stage, exchange) {
                // A refused initial open can arrive before core asks the plane to encode exchange zero.
                (Stage::AppsForwarded, 0) if flags == plane::P_ERROR => {
                    match crate::connect::required(bytes) {
                        Some(refusal) => self.connection_required(h, s, refusal.url, out),
                        None => Ok(()),
                    }
                }
                (Stage::Forwarded, _) => self.apps_piece(h, s, exchange, flags, bytes, out),
                _ => Ok(()),
            };
        }
        // An admitted tool call can receive a structured refusal on a verification or negotiation leg.
        if flags == plane::P_ERROR && s.channel == Channel::None && s.admitted.is_some() {
            if let Some(refusal) = crate::connect::required(bytes) {
                return self.connection_required(h, s, refusal.url, out);
            }
        }
        if s.channel != Channel::None {
            if exchange != 1 {
                return Ok(());
            }
            return self.piece_from_channel(h, s, flags, bytes, out);
        }
        // Route look/member listings through their ladder or `2024-11-05` link before handling calls.
        if Self::looking(s) || s.listing_member().is_some() {
            if s.link.is_some() {
                return self.piece_from_link(h, s, exchange, flags, bytes, out);
            }
            if matches!(
                exchange,
                crate::ladder::exchange::INITIALIZE
                    | crate::ladder::exchange::INITIALIZED
                    | crate::ladder::exchange::CLOSE
            ) || s
                .ladder
                .as_ref()
                .is_some_and(|climb| climb.rung() != crate::ladder::Rung::Calling)
            {
                return self.piece_from_rung(h, s, exchange, flags, bytes, out);
            }
            return self.listing_piece(h, s, exchange, flags, bytes, out);
        }
        if s.look
            .as_ref()
            .is_some_and(|look| matches!(look.step, LookStep::Judging | LookStep::Done))
        {
            if exchange == crate::link::LINK && s.link.is_some() {
                return self.piece_from_link(h, s, exchange, flags, bytes, out);
            }
            return Ok(());
        }
        // After a look the call went out on LOOK_CALL: that is the attempt's call exchange.
        let exchange = if exchange == LOOK_CALL
            && s.look
                .as_ref()
                .is_some_and(|look| look.step == LookStep::Passed)
        {
            0
        } else {
            exchange
        };
        // UP_CUT cannot recall pieces already queued: what follows the answer on the stream it came by is
        // not a second one, while the session's own rungs may still be under way.
        if s.answered_exchange == Some(exchange) {
            return Ok(());
        }
        if s.link.is_some() {
            return self.piece_from_link(h, s, exchange, flags, bytes, out);
        }
        let is_sse_resume = s
            .sse_resume
            .as_ref()
            .is_some_and(|r| r.exchange == exchange);
        if s.ladder.is_some()
            && exchange != 0
            && exchange != crate::ladder::exchange::CALL
            && !is_sse_resume
        {
            return self.piece_from_rung(h, s, exchange, flags, bytes, out);
        }
        if exchange == 0
            && s.ladder.as_ref().is_some_and(|climb| {
                (climb.zero_init() && climb.rung() == crate::ladder::Rung::Initializing)
                    || (climb.resumed() && climb.rung() == crate::ladder::Rung::SettingLogLevel)
            })
        {
            return self.piece_from_rung(h, s, exchange, flags, bytes, out);
        }
        let body_bytes = if flags & plane::P_HEAD != 0 {
            let (head_bytes, body_bytes) = wire::split_head_body(flags, bytes)?;
            let (status, sse, retry_after) = read_head(head_bytes, s.wall_ns);
            // An acknowledged runner has no attempt left to report: a failed reconnect ends its task.
            let ends_task =
                is_sse_resume && s.responded && s.task.as_ref().is_some_and(|t| t.runner);
            let Some(status) = status else {
                s.sse_resume = None;
                s.failed = true;
                if ends_task {
                    let end = crate::tool_tasks::End::Failed(std::borrow::Cow::Borrowed(
                        "the upstream head carried no status",
                    ));
                    return crate::task_flow::end_task(s, out, &end);
                }
                if s.progress.streaming() && !s.responded {
                    return self.fail_streaming(h, s, "the upstream head carried no status", out);
                }
                return wire::attempt(
                    out,
                    sse_resume_attempt_verdict(is_sse_resume, plane::ATT_RETRY),
                    plane::FC_PROTOCOL,
                    0,
                    "the upstream head carried no status",
                );
            };
            for rec in Records::new(head_bytes).flatten() {
                if rec.tag == generic::PAIR {
                    if let Ok((name, value)) = rec.pair() {
                        if name.eq_ignore_ascii_case(crate::registry::H_SESSION_ID) {
                            if let Ok(text) = std::str::from_utf8(value) {
                                if !text.is_empty() {
                                    s.http_session = Some(s.texts.hold(text));
                                }
                            }
                        }
                    }
                }
            }
            s.status = status;
            s.sse = sse;
            let (verdict, class) = head_verdict(status);
            if verdict != plane::ATT_OK {
                s.sse_resume = None;
                s.failed = true;
                if ends_task {
                    let end = crate::tool_tasks::End::Failed(
                        crate::cold::owned!("the member answered {status}").into(),
                    );
                    return crate::task_flow::end_task(s, out, &end);
                }
                if class == plane::FC_AUTH {
                    wire::member_refusal(out, head_bytes)?;
                }
                // The caller already has a response head, so core tries nobody else and the caller's
                // stream has to end with an answer.
                if s.progress.streaming() && !s.responded {
                    let why = crate::cold::owned!("the member answered {status}");
                    return self.fail_streaming(h, s, &why, out);
                }
                return wire::attempt(
                    out,
                    sse_resume_attempt_verdict(is_sse_resume, verdict),
                    class,
                    retry_after,
                    &crate::cold::owned!("the member answered {status}"),
                );
            }
            // Open the negotiated SSE response while the member is live. The first window
            // contains only our own keepalive; no bytes from the member are copied into it.
            if s.output
                && s.sse
                && status == 200
                && matches!(progress_to(s), Some(crate::call::ProgressTo::Stream))
                && s.field("accept").is_some_and(|accept| {
                    accept
                        .split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("text/event-stream"))
                })
                && !s.progress.streaming()
            {
                wire::respond_stream(out)?;
                wire::body(out, b": keepalive\n\n")?;
                out.put(tag::OUTPUT, b"\x1e{\"event\":\"keepalive\"}\n")?;
                s.progress.begin_stream();
            }
            // A task's caller has its answer once the member has taken the call.
            self.task_respond(h, s, out)?;
            if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
                return Ok(());
            }
            body_bytes
        } else {
            bytes
        };
        if flags & plane::P_ERROR != 0 && s.task.as_ref().is_some_and(|t| t.runner) && s.responded {
            let end = crate::tool_tasks::End::Failed(std::borrow::Cow::Borrowed(
                "the exchange with the member failed",
            ));
            return crate::task_flow::end_task(s, out, &end);
        }
        if flags & plane::P_ERROR != 0 && s.progress.streaming() && !s.responded {
            return self.fail_streaming(h, s, "the exchange with the member failed", out);
        }
        if flags & plane::P_ERROR != 0 && !s.responded {
            let resume_error = s.sse_resume.take().is_some();
            s.failed = true;
            return wire::attempt(
                out,
                sse_resume_attempt_verdict(resume_error, plane::ATT_RETRY),
                plane::FC_SERVER,
                0,
                "the exchange with the member failed",
            );
        }
        if s.failed {
            return Ok(());
        }
        let task_awaiting_end = s
            .task
            .as_ref()
            .is_some_and(|t| t.runner && t.live && !t.settling);
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(body_bytes.len()) > ANSWER_MAX {
                if s.progress.streaming() {
                    s.defer_close = true;
                    s.cut = true;
                    wire::up_cut(out)?;
                    return self.fail_streaming(
                        h,
                        s,
                        "the member's answer is larger than this deployment reads",
                        out,
                    );
                }
                if s.responded && s.task.as_ref().is_some_and(|t| t.runner) {
                    s.failed = true;
                    s.cut = true;
                    wire::up_cut(out)?;
                    return crate::task_flow::end_task(
                        s,
                        out,
                        &crate::tool_tasks::End::Failed(
                            "the member's answer is larger than this deployment reads".into(),
                        ),
                    );
                }
                s.failed = true;
                return wire::attempt(
                    out,
                    plane::ATT_HARD,
                    plane::FC_PROTOCOL,
                    0,
                    "the member's answer is larger than this deployment reads",
                );
            }
            if flags & plane::P_END != 0 && s.raw.is_empty() && !body_bytes.is_empty() && !s.sse {
                s.single_piece_body = true;
            }
            s.raw.extend_from_slice(body_bytes);
            if s.sse && s.status == 200 {
                if s.output {
                    use crate::call::GatedEvents;
                    let fallback_id;
                    let sent_id = match s.http_sent.as_ref() {
                        Some(id) => id,
                        None => {
                            fallback_id =
                                Raw::of(&crate::client::jsonrpc::dispatch_request_id(s.round));
                            &fallback_id
                        }
                    };
                    match s.progress.gated_events(&s.raw, sent_id) {
                        GatedEvents::Refuse => return refuse_unscreened(s, out),
                        GatedEvents::Answered if s.ladder.is_none() && s.task.is_none() => {
                            let raw = std::mem::take(&mut s.raw);
                            if flags & plane::P_END == 0 {
                                s.answered_exchange = Some(exchange);
                                s.defer_close = true;
                                s.cut = true;
                                wire::up_cut(out)?;
                            }
                            self.answered(h, s, exchange, raw, out)?;
                            if s.responded {
                                s.gated_stream = GatedStream::Settled;
                            }
                            return Ok(());
                        }
                        _ => {}
                    }
                } else if self.relay_stream(h, s, out)?
                    && !s.failed
                    && (!s.responded || task_awaiting_end)
                {
                    // A member may hold its stream open after the answer: the answer ends the call.
                    let origin = s.sse_resume.take().map_or(exchange, |r| r.origin_exchange);
                    let raw = std::mem::take(&mut s.raw);
                    s.relayed_asks.clear();
                    if flags & plane::P_END == 0 {
                        s.answered_exchange = Some(exchange);
                        s.defer_close = true;
                        s.cut = true;
                        wire::up_cut(out)?;
                    }
                    return self.answered(h, s, origin, raw, out);
                }
            }
        }
        if flags & plane::P_END != 0 && !s.failed && (!s.responded || task_awaiting_end) {
            let raw = std::mem::take(&mut s.raw);
            let limit_ms = s
                .admitted
                .as_ref()
                .and_then(|a| self.section.servers.get(&*a.entry.server))
                .map_or(
                    crate::tools_config::DEFAULT_UPSTREAM_TIMEOUT_MS,
                    McpServerDefCfg::timeout_ms,
                );
            if Self::maybe_resume_sse(h, s, (exchange, limit_ms), &raw, out)? {
                return Ok(());
            }
            let origin = s.sse_resume.take().map_or(exchange, |r| r.origin_exchange);
            s.relayed_asks.clear();
            return self.answered(h, s, origin, raw, out);
        }
        Ok(())
    }

    /// Schedule a reconnect to a stream that ended before it carried the answer. `limit_ms` is the call's
    /// timeout: a member that wants to be left alone for longer cannot answer this call.
    fn maybe_resume_sse(
        h: &Host,
        s: &mut Call,
        (exchange, limit_ms): (u32, u64),
        raw: &[u8],
        out: &mut impl Writer,
    ) -> Result<bool, Fail> {
        if s.status != 200
            || !s.sse
            || s.output
            || s.admitted.is_none()
            || s.sse_ask_reply.is_some()
            || s.apps.is_some()
            || s.link.is_some()
        {
            return Ok(false);
        }
        let Some(target) = s.http_target else {
            return Ok(false);
        };
        let Some(sent) = s.http_sent.as_ref() else {
            return Ok(false);
        };
        let body = crate::call::answer_body(raw, true, sent);
        if crate::client::jsonrpc::read_answer(&body, sent).is_ok() {
            return Ok(false);
        }
        let meta = crate::call::sse_resume_meta(raw);
        let prev_attempts = s.sse_resume.map_or(0, |r| r.attempts);
        if prev_attempts >= 3 {
            return Ok(false);
        }
        // The client must wait as long as it is told to, so a longer delay is not shortened to fit.
        let delay_ms = meta
            .retry_ms
            .unwrap_or_else(|| s.sse_resume.map_or(0, |r| r.retry_ms));
        if delay_ms > limit_ms {
            return Ok(false);
        }
        let last_event_id = match meta.last_event_id {
            Some(id) => s.texts.hold(id),
            None if meta.cleared_id => return Ok(false),
            None => match s.sse_resume {
                Some(prev) => prev.last_event_id,
                None => return Ok(false),
            },
        };
        let origin_exchange = s.sse_resume.map_or(exchange, |r| r.origin_exchange);
        let next_exchange = crate::ladder::exchange::SSE_RESUME_BASE + u32::from(prev_attempts);
        let revision = s.member_revision();
        let session = s
            .ladder
            .as_ref()
            .and_then(crate::ladder::Ladder::session_id)
            .or_else(|| s.kept.map(|(_, id)| id))
            .or(s.http_session);
        // The original business POST already returned 200 and opened an SSE stream; a later
        // reconnect failure must never re-initialize or replay the original POST.
        if let Some(climb) = s.ladder.as_mut() {
            climb.accept_resumed();
        }
        s.template = None;
        let due_ns = h
            .mono_ns()
            .saturating_add(delay_ms.saturating_mul(1_000_000));
        s.sse_resume = Some(SseResume {
            last_event_id,
            target,
            revision,
            session,
            origin_exchange,
            exchange: next_exchange,
            attempts: prev_attempts + 1,
            retry_ms: delay_ms,
            waiting_timer: true,
            due_ns,
        });
        if s.channel_runner_live() {
            // The session has one timer: the runner's tick and lease share it with the reconnect.
            s.arm_runner(out, s.runner_due.unwrap_or(due_ns))?;
        } else {
            wire::wake_at(out, due_ns)?;
        }
        Ok(true)
    }

    fn send_sse_resume(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let scope = match s.send_gate(h.mono_ns()) {
            SendGate::Stopped => {
                s.sse_resume = None;
                return self.task_send_stopped(s, out);
            }
            SendGate::Open(scope) => scope,
        };
        let Some(resume) = s.sse_resume else {
            return Ok(());
        };
        out.put_pod(
            tag::UP_NEW,
            &UpNew {
                exchange: resume.exchange,
                carrier: plane::CARRIER_DEFAULT,
                outbound: plane::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )?;
        out.put_text(generic::H_METHOD, "GET")?;
        out.put_text(generic::H_PATH, s.texts.get(resume.target))?;
        if let Some(scope) = scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        out.put_pair(generic::PAIR, "accept", b"text/event-stream")?;
        out.put_pair(
            generic::PAIR,
            crate::codec::H_PROTOCOL_VERSION,
            resume.revision.wire().as_bytes(),
        )?;
        out.put_pair(
            generic::PAIR,
            "last-event-id",
            s.texts.get(resume.last_event_id).as_bytes(),
        )?;
        if let Some(session) = resume.session {
            out.put_pair(
                generic::PAIR,
                crate::registry::H_SESSION_ID,
                s.texts.get(session).as_bytes(),
            )?;
        }
        s.raw.clear();
        s.status = 0;
        s.sse = false;
        s.progress.reset_sse_cursor(resume.revision, s.revision);
        Ok(())
    }

    /// Failed channel writes and EOF have the same native error. Once a call or continuation
    /// was submitted, its completion is uncertain and the exchange must terminate without replay.
    fn channel_error(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        match s.channel {
            Channel::None | Channel::Failed => return Ok(()),
            Channel::Attaching | Channel::Greeting(_) | Channel::Publishing(_) => {
                return self.channel_failed(
                    s,
                    out,
                    "the member's channel failed during negotiation",
                );
            }
            Channel::Listing => {
                return self.channel_failed(s, out, "the member's channel failed during the read");
            }
            Channel::Idle => {
                if s.look
                    .as_ref()
                    .is_some_and(|look| look.step == LookStep::Judging)
                {
                    return self.channel_failed(
                        s,
                        out,
                        "the member's channel closed before tool dispatch",
                    );
                }
                return Ok(());
            }
            Channel::Calling => {}
        }
        s.release_channel(Channel::Failed);
        s.failed = true;
        const WHY: &str = "the member's channel failed after submission; completion is unknown";
        if s.task.as_ref().is_some_and(|t| t.runner) {
            return crate::task_flow::end_task(s, out, &crate::tool_tasks::End::Failed(WHY.into()));
        }
        if !s.responded {
            if let Some(admitted) = s.admitted.clone() {
                let settled = crate::call::upstream_failed(&admitted, WHY);
                self.conclude(h, s, &admitted, settled, (None, None), out)?;
            }
        }
        s.finish(out)
    }

    fn piece_from_channel(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_ERROR != 0 {
            return self.channel_error(h, s, out);
        }
        if matches!(s.channel, Channel::Greeting(_)) && s.greeting_expired(h.mono_ns()) {
            return self.channel_failed(
                s,
                out,
                "the member did not complete MCP negotiation before its deadline",
            );
        }
        if flags & plane::P_TEXT == 0 {
            return Ok(());
        }
        if s.child_finished || s.channel == Channel::Failed {
            return Ok(());
        }
        let greeting = s.channel.negotiating();
        let no_tool_caller = greeting
            || s.listing_member().is_some()
            || s.look.as_ref().is_some_and(|look| {
                matches!(
                    look.step,
                    LookStep::Listing | LookStep::Judging | LookStep::Done
                )
            });
        if no_tool_caller {
            if let Some(message) = crate::client::peer::classify(bytes) {
                let member = s.channel_member();
                if let Some(member) = member {
                    if let Some(reply) = crate::child::unattributed(
                        Some(message),
                        member,
                        self.section.servers.get(member),
                    ) {
                        self.channel_write(out, &reply, plane::MSG_TEXT)?;
                    }
                }
                return Ok(());
            }
        }
        if s.channel == Channel::Listing
            && !s
                .child_expected
                .as_ref()
                .is_some_and(|id| greeting::strict_answer(bytes, id).is_some())
        {
            return Ok(());
        }
        match s.channel {
            Channel::Greeting(phase) => self.channel_greeting(h, s, phase, bytes, out),
            Channel::Listing => self.listing_page(h, s, 200, bytes, false, out),
            // Ignore child frames while awaiting a look verdict or after the look refused the call.
            Channel::Calling
                if s.look.as_ref().is_some_and(|look| {
                    matches!(look.step, LookStep::Judging | LookStep::Done)
                }) =>
            {
                Ok(())
            }
            Channel::Calling => self.channel_message(h, s, bytes, out),
            _ => Ok(()),
        }
    }

    fn channel_greeting(
        &self,
        h: &Host,
        s: &mut Call,
        phase: Greeting,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.task.as_ref().is_some_and(|t| t.runner && t.settling) {
            return Ok(());
        }
        let id = Raw::of(&phase.id(s.slot));
        match phase.answer(bytes, &id) {
            Some(greeting::Next::Discover) => self.child_discover(s, out),
            Some(greeting::Next::Ready(revision, features)) if revision.has_sessions() => {
                s.child_features = features;
                s.child_capabilities = self.child_declaration(s, revision);
                let Ok(nonce) = h.random::<16>() else {
                    return self.channel_failed(
                        s,
                        out,
                        "the host could not create the greeting confirmation challenge",
                    );
                };
                // Both frames enter the same native FIFO. A correlated fresh challenge response
                // can arrive only after the peer has read the earlier acknowledgement on this slot.
                let phase = Greeting::Confirm(revision, nonce);
                let id = Raw::of(&phase.id(s.slot));
                let ping = busbar_plugin_sdk::jsonrpc::request_bytes(id.as_bytes(), "ping", None);
                let initialized =
                    crate::cold::channel_initialized(crate::adapt::METHOD_INITIALIZED);
                self.channel_send(out, &initialized, plane::MSG_TEXT)?;
                s.channel = Channel::Greeting(phase);
                self.channel_write(out, &ping, plane::MSG_TEXT | plane::MSG_ASK)
            }
            Some(greeting::Next::Ready(revision, features)) => {
                // Discovery is scoped to this admission. Retain only the dialect across attachments.
                s.child_features = features;
                if s.child_joining {
                    s.child_deadline = None;
                    return self.channel_negotiated(h, s, out);
                }
                self.channel_publish(h, s, revision, out)
            }
            Some(greeting::Next::Confirmed(revision)) => self.channel_publish(h, s, revision, out),
            None => self.channel_failed(
                s,
                out,
                "the member did not return a valid correlated negotiation response",
            ),
        }
    }

    fn channel_publish(
        &self,
        h: &Host,
        s: &mut Call,
        revision: crate::revision::Revision,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(capabilities) = s.child_capabilities.as_ref() else {
            return self.channel_failed(
                s,
                out,
                "the channel's capability declaration is unavailable",
            );
        };
        let mut handed = busbar_plugin_sdk::records::Reply::new();
        let offer = self
            .child_declaration(s, crate::ladder::ASKED)
            .ok_or_else(Fail::unsupported)?;
        let profile = Raw::of(&(&offer, capabilities));
        handed.put_text(
            generic::TEXT,
            &greeting::receipt(revision, &profile, s.child_features),
        )?;
        out.put_pod_tail(
            tag::CH_READY,
            &U32Rec { value: 1, _r: 0 },
            handed.as_bytes(),
        )?;
        // Core reports refusal while resolving this callback. Start work only after resolution.
        s.channel = Channel::Publishing(revision);
        s.child_deadline = None;
        wire::wake_at(out, h.mono_ns())
    }

    fn channel_message(
        &self,
        h: &Host,
        s: &mut Call,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let class = crate::client::peer::classify(bytes);
        let gated = s.output && class.is_some();
        if matches!(
            &class,
            Some(crate::client::peer::ServerMessage::Notification(n))
                if n.effect() == crate::client::peer::NotificationEffect::RelayProgress
        ) {
            if gated {
                return refuse_unscreened(s, out);
            }
            return relay_message(s, bytes, out);
        }
        let Some(message) = class else {
            if !s
                .child_expected
                .as_ref()
                .is_some_and(|id| greeting::strict_answer(bytes, id).is_some())
            {
                return Ok(());
            }
            return self.settle(h, s, 200, bytes, false, out);
        };
        let Some(admitted) = s.admitted.as_ref() else {
            return Ok(());
        };
        let member = &*admitted.entry.server;
        match react(
            message,
            bytes,
            member,
            self.section.servers.get(member),
            s.channel_revision,
        ) {
            // A reply that goes to the child alone carries nothing to the caller, so there is nothing
            // for the gate to screen. Anything else the child says would reach the caller.
            Reaction::Reply(reply) => self.channel_write(out, &reply, plane::MSG_TEXT),
            _ if gated => refuse_unscreened(s, out),
            Reaction::Pass => Ok(()),
            Reaction::NeedsOwner(id) => {
                let reply = crate::client::peer::refused(
                    &id,
                    crate::child::NO_OWNER,
                    crate::child::NO_OWNER_MESSAGE,
                );
                self.channel_write(out, &reply, plane::MSG_TEXT)?;
                if s.task.as_ref().is_some_and(|t| t.runner) {
                    return crate::task_flow::end_task(
                        s,
                        out,
                        &crate::tool_tasks::End::Failed(crate::child::NO_OWNER_MESSAGE.into()),
                    );
                }
                Ok(())
            }
        }
    }

    fn settle(
        &self,
        h: &Host,
        s: &mut Call,
        status: u32,
        raw: &[u8],
        sse: bool,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.sse_ask_reply.take().is_some() {
            // Busbar is the server on this leg: an accepted reply is 202 with no body, whatever 2xx the
            // member answered.
            let out_status = if (200..300).contains(&status) {
                STATUS_ACCEPTED
            } else {
                502
            };
            return s.direct(out, out_status, &[]);
        }
        let revision = s.member_revision();
        self.settle_member(
            h,
            s,
            MemberReply {
                revision,
                status,
                raw,
                sse,
            },
            out,
        )
    }

    fn settle_member(
        &self,
        h: &Host,
        s: &mut Call,
        reply: MemberReply<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let MemberReply {
            raw, status, sse, ..
        } = reply;
        if let Some(job) = s.apps.as_ref() {
            let Some(sent) = job.sent.clone() else {
                return Self::apps_refused(s, out, "UI resource read failed.");
            };
            s.status = status;
            s.sse = sse;
            return self.apps_finish(s, raw, &sent, out);
        }
        if let Some(sighting) = s.listing_sighting.take() {
            s.ladder = None;
            return self.listing_done(s, sighting, out);
        }
        if Self::looking(s) || s.listing_member().is_some() {
            return self.listing_page(h, s, status, raw, sse, out);
        }
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let def = self.section.servers.get(&*admitted.entry.server);
        let sent_id = Self::sent_operation_id(s)?.clone();
        let task_leg = s
            .task
            .as_ref()
            .is_some_and(|t| t.runner)
            .then(|| sent_id.clone());
        if s.output {
            let body = crate::call::answer_body(raw, sse, &sent_id);
            s.output_answer = crate::output::raise(&body);
        }
        let caller = s.caller_revision();
        let settled = settle_call_as(&admitted, def, reply, caller, s.round, &sent_id);
        let settled = match (&s.child_capabilities, &settled) {
            (Some(caps), Settled::Relay { result, .. })
                if !greeting::allows_result(caps, result) =>
            {
                crate::call::ask_refused(
                    &admitted,
                    &crate::call::AskRefusal::Malformed {
                        server: crate::cold::text(&admitted.entry.server),
                        reason: std::borrow::Cow::Borrowed(
                            "the caller did not offer the requested input capability",
                        ),
                    },
                )
            }
            (None, Settled::Relay { result, .. })
                if !s
                    .session_caps
                    .as_ref()
                    .is_some_and(|c| greeting::allows_result(c, result))
                    && !greeting::allows_result(&admitted.capabilities, result) =>
            {
                crate::call::ask_refused(
                    &admitted,
                    &crate::call::AskRefusal::Malformed {
                        server: crate::cold::owned!("{}", admitted.entry.server),
                        reason: std::borrow::Cow::Borrowed(
                            "the caller did not offer the requested input capability",
                        ),
                    },
                )
            }
            _ => settled,
        };
        let answered = crate::client::jsonrpc::read_answer(
            &crate::call::answer_body(raw, sse, &sent_id),
            &sent_id,
        )
        .is_ok();
        let bytes_in = answered.then_some(raw.len() as u64);
        if let Some(sent_id) = task_leg {
            let leg = crate::call::leg_of(&settled, raw, sse, &sent_id);
            return self.task_settle(h, s, &admitted, (settled, leg), bytes_in, out);
        }
        let upstream_body = s.single_piece_body.then_some(raw);
        self.conclude(h, s, &admitted, settled, (bytes_in, upstream_body), out)
    }

    fn fail_streaming(
        &self,
        h: &Host,
        s: &mut Call,
        reason: &str,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.failed = true;
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let settled = crate::call::upstream_failed(&admitted, reason);
        self.conclude(h, s, &admitted, settled, (None, None), out)
    }

    fn conclude(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        settled: Settled,
        (bytes_in, upstream_body): (Option<u64>, Option<&[u8]>),
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match settled {
            Settled::Answer { status, body, line } => {
                self.record_line(out, &mut s.scratch, &line)?;
                if s.output && (status != 200 || self.apps_on()) {
                    s.output_answer = None;
                }
                let (status, body) = self.apps_reply(s, admitted, out, status, body)?;
                s.answer_maybe_unchanged(out, status, &body, upstream_body)?;
                if let Some(bytes_in) = bytes_in {
                    self.usage(out, bytes_in)?;
                }
                Ok(())
            }
            Settled::Relay { result, round } => {
                match self.relay_state(h, s, admitted, &result, round) {
                    Ok(state) => {
                        // The member was called and answered; the caller's retry is another call.
                        if let Some(bytes_in) = bytes_in {
                            self.usage(out, bytes_in)?;
                        }
                        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
                        let line = CallLine::relayed_ask(&admitted.entry);
                        self.publish_ask(h, s, out, PublishAsk::Relay(body, line))
                    }
                    Err(refusal) => {
                        let refused = crate::call::ask_refused(admitted, &refusal);
                        self.conclude(h, s, admitted, refused, (bytes_in, None), out)
                    }
                }
            }
        }
    }

    pub(crate) fn relay_state(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        result: &Raw,
        round: u32,
    ) -> Result<String, crate::call::AskRefusal> {
        let task_mode = s.task.is_some();
        if admitted.roots_epoch == Some(0) {
            return Err(crate::call::AskRefusal::Malformed {
                server: crate::cold::text(&admitted.entry.server),
                reason: "the earlier roots answer requires a fresh exchange".into(),
            });
        }
        let ttl = if task_mode {
            crate::tool_tasks::TASK_RELAY_TTL_SECS
        } else {
            ASK_TTL_S
        };
        let leg = crate::ask::UpstreamLeg {
            member: std::sync::Arc::clone(&admitted.entry.server),
            state: result.at("/requestState"),
            round: round.saturating_add(1),
            child: None,
            answers: crate::call::own_answers(admitted),
        };
        let mut seal = RecordSeal {
            h,
            loaded: None,
            original_params: None,
            observation: admitted
                .roots_epoch
                .map_or(s.roots_epoch, |e| RootsEpoch::Present(e.to_le_bytes())),
            minted: Vec::new(),
            redeemed: None,
        };
        let bind = Bind {
            principal: &s.principal,
            method: crate::codec::METHOD_TOOLS_CALL,
            capability: &admitted.entry.namespaced,
            // A task parked on a human outlives a configuration move.
            generation: if task_mode {
                0
            } else {
                self.catalogue.generation()
            },
            now: s.wall_ns / 1_000_000_000,
            roots_epoch: s.roots_epoch.epoch().unwrap_or(0),
        };
        let state = crate::ask::relay_state_for(
            bind,
            &admitted.sent_digest,
            &leg,
            admitted.roots_epoch,
            ttl,
            &mut seal,
        );
        s.minted.extend(seal.minted);
        state.ok_or_else(|| crate::call::AskRefusal::Malformed {
            server: crate::cold::owned!("{}", admitted.entry.server),
            reason: "the ask state could not be minted".into(),
        })
    }

    pub(crate) fn usage(&self, out: &mut Out<'_>, bytes: u64) -> Result<(), Fail> {
        wire::call_ledger(out, bytes)
    }
}

fn unopened(id: String) -> (String, Option<AskState>) {
    (id, None)
}

fn ask_refusal_for(s: &Call, why: Rejected) -> Refusal {
    let id = match &s.disposition {
        Some(Disposition::Request { id, .. }) => id.clone(),
        _ => Raw::null(),
    };
    crate::ask::AskRefusal::StateRejected(why).refusal("", &id)
}

#[cfg(test)]
mod ask_redemption_tests {
    use super::*;
    use busbar_plugin_sdk::records::Reply;

    #[test]
    fn duplicate_awaited_commit_records_cannot_authorize_a_transition() {
        let mut reply = Reply::new();
        for outcome in [commit::CONFLICT, commit::APPLIED] {
            reply
                .put_pod(
                    tag::COMMITTED,
                    &CommittedRec {
                        check: COMMIT_CHECK,
                        outcome,
                        failed: 0,
                        status: 0,
                    },
                )
                .unwrap();
        }
        let batch = read_committed(reply.as_bytes());
        assert!(batch.invalid_awaited);
        assert!(batch.awaited.is_none());
    }

    #[test]
    fn projected_successors_keep_the_roots_free_publication_path() {
        for project in [false, true] {
            for predecessor in [false, true] {
                assert!(needs_issuance_receipt(project, predecessor, true));
            }
            assert!(!needs_issuance_receipt(project, false, false));
        }
        assert!(needs_issuance_receipt(false, true, false));
        assert!(!needs_issuance_receipt(true, true, false));
    }

    #[test]
    fn a_state_its_lookup_missed_is_refused_as_not_held_not_as_expired() {
        static HOST: Host = Host::new(
            0,
            busbar_plugin_sdk::host::HostFns {
                now: None,
                mono: None,
                random: None,
                crypto: None,
                log: None,
                log_level: None,
                grow: None,
                deployment: None,
                service: None,
            },
        );
        let missed = unopened(String::from("v2.missed"));
        let mut seal = RecordSeal {
            h: &HOST,
            loaded: Some(&missed),
            original_params: None,
            minted: Vec::new(),
            observation: RootsEpoch::Missing,
            redeemed: None,
        };
        assert_eq!(seal.open("v2.missed").err(), Some(Rejected::AlreadySpent));
        assert_eq!(seal.open("v2.other").err(), Some(Rejected::AlreadySpent));
    }

    #[test]
    fn intermediate_transition_commits_the_spend_anchor_and_successor_together() {
        use busbar_plugin_sdk::records::{RecDelRec, RecPredRec, RecPutRec};
        let binding = RootsEpoch::Missing.bind(None, || Some([3; 8])).unwrap();
        let mint = Minted {
            expires_at: ASK_TTL_S,
            id: "v2.next".into(),
            value: b"state".to_vec(),
            ttl: ASK_TTL_S,
            roots: Some(binding),
        };
        let mut scratch = Vec::new();
        crate::commit_writer::with_writer(&mut scratch, |w| {
            mint.transition(w, Some(AskKey("v2.old")), None).unwrap();
            let mut ops = Records::new(w.tail());
            for (flags, key) in [
                (commit::PRED_PRESENT, "ask2/v2.old"),
                (commit::PRED_ABSENT, crate::roots::KEY),
                (commit::PRED_ABSENT, "ask2/v2.next"),
            ] {
                let record = ops.next().unwrap().unwrap();
                assert_eq!(record.tag, generic::REC_PRED);
                let (head, body) = record.pod_tail::<RecPredRec>().unwrap();
                assert_eq!(head.flags, flags | commit::REC_CALLER);
                assert_eq!(body, key.as_bytes());
            }
            let record = ops.next().unwrap().unwrap();
            assert_eq!(record.tag, generic::REC_DEL);
            let (del, key) = record.pod_tail::<RecDelRec>().unwrap();
            assert_eq!(del.flags, commit::REC_CALLER);
            assert_eq!(key, b"ask2/v2.old");
            let epoch = binding.epoch.to_le_bytes();
            for (key, value, ttl) in [
                (crate::roots::KEY, epoch.as_slice(), crate::roots::TTL_S),
                ("ask2/v2.next", b"state".as_slice(), ASK_TTL_S),
            ] {
                let record = ops.next().unwrap().unwrap();
                assert_eq!(record.tag, generic::REC_PUT);
                let (head, body) = record.pod_tail::<RecPutRec>().unwrap();
                assert_eq!((head.flags, head.ttl_s), (commit::REC_CALLER, ttl));
                assert_eq!(
                    body.split_at(head.key_len as usize),
                    (key.as_bytes(), value)
                );
            }
            assert!(ops.next().is_none());
        });
    }

    #[test]
    fn versioned_handles_use_an_independent_physical_key() {
        assert_eq!(AskKey("older").to_string(), "ask/older");
        assert_eq!(AskKey("v2.new").to_string(), "ask2/v2.new");
        assert!(AskKey("v2.new").names(b"ask2/v2.new") && !AskKey("v2.new").names(b"ask/v2.new"));
    }

    #[test]
    fn only_the_awaited_commit_reports_the_redemption_result() {
        let mut reply = Reply::new();
        reply
            .put_pod(
                tag::COMMITTED,
                &CommittedRec {
                    check: flows::SESSION_TOUCH_CHECK,
                    outcome: commit::APPLIED,
                    failed: 0,
                    status: 0,
                },
            )
            .unwrap();
        let batch = read_committed(reply.as_bytes());
        assert!(batch.maintenance_only());
        assert!(batch.awaited.is_none());
        assert_eq!(
            ask_redeemed(
                Some(CommittedRec {
                    check: flows::SESSION_TOUCH_CHECK,
                    outcome: commit::APPLIED,
                    failed: 0,
                    status: 0,
                }),
                true,
            ),
            Err(Rejected::Unavailable)
        );

        reply
            .put_pod(
                tag::COMMITTED,
                &CommittedRec {
                    check: COMMIT_CHECK,
                    outcome: commit::CONFLICT,
                    failed: 1,
                    status: 0,
                },
            )
            .unwrap();
        let batch = read_committed(reply.as_bytes());
        let done = batch.awaited;
        let touched = batch.touched;
        assert!(touched);
        assert_eq!(ask_redeemed(done, true), Err(Rejected::StaleRoots));
        reply
            .put_pod(
                tag::COMMITTED,
                &CommittedRec {
                    check: COMMIT_CHECK,
                    outcome: commit::APPLIED,
                    failed: 0,
                    status: 0,
                },
            )
            .unwrap();
        let batch = read_committed(reply.as_bytes());
        assert!(batch.invalid_awaited && batch.touched && batch.awaited.is_none());
        assert!(!batch.maintenance_only());
    }

    #[test]
    fn redemption_requires_applied_and_checks_conflict_indices() {
        for (outcome, failed, status, roots_bound, expected) in [
            (commit::APPLIED, 0, 0, true, Ok(())),
            (commit::APPLIED, 0, 0, false, Ok(())),
            (commit::CONFLICT, 0, 0, true, Err(Rejected::AlreadySpent)),
            (commit::CONFLICT, 1, 0, true, Err(Rejected::StaleRoots)),
            (commit::CONFLICT, 1, 0, false, Err(Rejected::Unavailable)),
            (commit::CONFLICT, 2, 0, true, Err(Rejected::Unavailable)),
            (commit::APPLIED, 0, 1, true, Err(Rejected::Unavailable)),
            (commit::CONFLICT, 0, 1, true, Err(Rejected::Unavailable)),
            (0, 0, 1, false, Err(Rejected::Unavailable)),
        ] {
            let done = CommittedRec {
                check: COMMIT_CHECK,
                outcome,
                failed,
                status,
            };
            assert_eq!(ask_redeemed(Some(done), roots_bound), expected);
        }
        assert_eq!(ask_redeemed(None, false), Err(Rejected::Unavailable));
    }
}

#[cfg(test)]
mod channel_record_tests {
    use super::*;
    use busbar_plugin_sdk::records::Reply;

    #[test]
    fn ordinary_http_and_line_calls_have_the_model_projection() {
        let config = crate::apps::AppsCfg {
            enabled: true,
            ..crate::apps::AppsCfg::default()
        };
        for line in [false, true] {
            let call = Call::new(line, "caller".into());
            assert!(!call.apps_scope(1).effective(&config).enabled());
        }
    }

    #[test]
    fn selected_callback_matches_the_retained_request_before_emitting() {
        let mut section = crate::tools_config::ToolsCfg::default();
        let def: McpServerDefCfg = json::parse_str(
            r#"{
            "transport":"stdio", "command":"/opt/mcp/server",
            "pin":{"mechanism":"local_program","key":"/opt/mcp/server"}
        }"#,
        )
        .unwrap();
        section.servers.insert("selected".into(), def.clone());
        section.servers.insert("other".into(), def);
        let mut call = Call::new(false, String::new());
        call.probe = Some(ProbeJob {
            name: "selected".into(),
            sight: true,
            outcome: None,
        });
        let mut target = Target {
            attempt: 0,
            flags: 0,
            protocol: Str::EMPTY,
            member: Str::EMPTY,
            base_path: Str::EMPTY,
            upstream: Str::new("other"),
            provider: Str::EMPTY,
            params: busbar_plugin_sdk::types::Slice::EMPTY,
            admission: Bytes::EMPTY,
        };
        let mut answer = Reply::new();
        assert!(selected_channel(&section, &mut call, &target, &mut answer).is_err());
        assert!(answer.as_bytes().is_empty());
        assert!(matches!(call.channel, Channel::None));
        target.upstream = Str::new("selected");
        selected_channel(&section, &mut call, &target, &mut answer).unwrap();
        assert_eq!(Records::new(answer.as_bytes()).count(), 1);
        assert_eq!(
            Records::new(answer.as_bytes()).next().unwrap().unwrap().tag,
            tag::CHANNEL
        );
        section.servers.get_mut("selected").unwrap().transport = None;
        let mut refused = Reply::new();
        assert!(selected_channel(&section, &mut call, &target, &mut refused).is_err());
        assert!(refused.as_bytes().is_empty());
    }

    #[test]
    fn new_attachments_require_new_tool_verification() {
        for prior in [LookStep::Passed, LookStep::Judging, LookStep::Done] {
            let mut call = Call::new(false, String::new());
            call.look = Some(Look {
                server: "kid".into(),
                tool: "work".into(),
                step: prior,
                observation: None,
                base: String::new(),
                at: 0,
            });
            attach_channel(&mut call, "kid", &mut Reply::new()).unwrap();
            let step = call.look.as_ref().unwrap().step;
            assert_eq!(
                step,
                if prior == LookStep::Done {
                    LookStep::Done
                } else {
                    LookStep::Due
                }
            );
        }
    }

    #[test]
    fn attach_encodes_the_native_nested_channel_key() {
        let mut call = Call::new(false, String::new());
        let mut answer = Reply::new();
        attach_channel(&mut call, "stdio-member", &mut answer).unwrap();
        assert!(matches!(call.channel, Channel::Attaching));
        let mut records = Records::new(answer.as_bytes());
        let record = records.next().unwrap().unwrap();
        assert_eq!(record.tag, tag::CHANNEL);
        let (channel, tail) = record.pod_tail::<ChanRec>().unwrap();
        assert_eq!(channel.exchange, 1);
        assert_eq!(channel.carrier, plane::CARRIER_STDIO);
        assert_eq!(channel.flags, plane::CH_SERIAL);
        assert_eq!(channel.framing, plane::CH_FRAME_NDJSON);
        let mut nested = Records::new(tail);
        let key = nested
            .next()
            .unwrap()
            .expect("native CHANNEL tail is nested records");
        assert_eq!(key.tag, generic::TEXT);
        assert_eq!(key.text().unwrap(), "stdio-member");
        assert!(nested.next().is_none());
        assert!(records.next().is_none());
    }
}

#[cfg(test)]
mod progress_to_tests {
    use super::*;
    use crate::call::ProgressTo;

    #[test]
    fn a_stateless_http_caller_is_written_progress_as_its_response_stream() {
        assert_eq!(
            progress_to(&Call::new(false, String::new())),
            Some(ProgressTo::Stream)
        );
    }

    #[test]
    fn a_line_caller_is_written_progress_on_its_carrier_and_only_with_one() {
        let mut call = Call::new(true, String::new());
        call.carrier = 7;
        assert_eq!(progress_to(&call), Some(ProgressTo::Line(7)));
        call.carrier = 0;
        assert_eq!(progress_to(&call), None);
    }

    #[test]
    fn a_session_caller_is_written_progress_as_its_response_stream() {
        let mut call = Call::new(false, String::new());
        call.ses = Some(flows::Ses::in_session());
        assert_eq!(progress_to(&call), Some(ProgressTo::Stream));
    }

    #[test]
    fn a_legacy_session_caller_is_written_progress_in_its_streams_mailbox() {
        let mut call = Call::new(false, String::new());
        call.ses = Some(flows::Ses::in_legacy_session());
        assert_eq!(progress_to(&call), Some(ProgressTo::Mailbox));
    }

    #[test]
    fn a_gated_session_caller_is_written_no_progress() {
        let mut call = Call::new(false, String::new());
        call.ses = Some(flows::Ses::in_session());
        call.output = true;
        assert_eq!(progress_to(&call), None);
    }

    #[test]
    fn a_caller_that_has_its_answer_is_written_no_progress() {
        let mut call = Call::new(false, String::new());
        call.responded = true;
        assert_eq!(progress_to(&call), None);
    }
}

#[cfg(test)]
mod sse_resume_runner_tests {
    use super::*;
    use busbar_plugin_sdk::records::Reply;

    fn running(due_ns: u64) -> Call {
        let mut call = Call::new(false, String::new());
        call.task = Some(crate::task_flow::TaskCall::live_for_test(0));
        let target = call.texts.hold("/fs");
        call.sse_resume = Some(SseResume {
            last_event_id: call.texts.hold("evt-1"),
            target,
            revision: crate::revision::Revision::R2025_06_18,
            session: None,
            origin_exchange: 0,
            exchange: crate::ladder::exchange::SSE_RESUME_BASE,
            attempts: 1,
            retry_ms: 0,
            waiting_timer: true,
            due_ns,
        });
        call
    }

    #[test]
    fn a_runner_wakes_for_the_earlier_of_its_tick_and_a_waiting_reconnect() {
        for (due_ns, tick_ns, wake_ns) in [(50, 100, 50), (100, 50, 50)] {
            let mut call = running(due_ns);
            call.arm_runner(&mut Reply::new(), tick_ns).unwrap();
            assert_eq!(call.runner_due, Some(wake_ns));
        }
        let mut sent = running(50);
        assert!(sent.sse_resume.as_mut().unwrap().take_due(50));
        sent.arm_runner(&mut Reply::new(), 100).unwrap();
        assert_eq!(sent.runner_due, Some(100), "a sent reconnect arms nothing");
    }

    #[test]
    fn a_reconnect_is_claimed_once_and_only_when_it_is_due() {
        let mut call = running(50);
        let resume = call.sse_resume.as_mut().unwrap();
        assert!(!resume.take_due(49));
        assert!(resume.waiting_timer, "an earlier tick leaves it waiting");
        assert!(resume.take_due(50));
        assert!(!resume.take_due(51));
    }
}

#[cfg(test)]
#[path = "tests/stdio_greeting_tests.rs"]
mod stdio_greeting_tests;

#[cfg(test)]
#[path = "tests/core_refusal_tests.rs"]
mod core_refusal_tests;

#[cfg(test)]
#[path = "tests/session_flow_tests.rs"]
pub(crate) mod session_flow_tests;

#[cfg(test)]
mod listing_page_transport_tests {
    use super::*;
    use crate::ladder::{Answer, Ladder};
    use busbar_plugin_sdk::records::Reply;

    #[test]
    fn rebinding_a_session_tool_call_updates_only_its_id_and_existing_progress_token() {
        let id = Raw::of(&"next.operation");
        for body in [
            br#"{"id":1,"method":"tools/call","params":{"_meta":{"progressToken":"busbar-1"},"arguments":{"id":1.00}}}"#.as_slice(),
            br#"{"params":{"arguments":{"id":1.00},"_meta":{"progressToken":1}},"method":"tools/call","id":1}"#,
        ] {
            let mut call = crate::ladder::posted(crate::client::jsonrpc::OutboundRequest {
                body: Vec::from(body), ..Default::default()
            });
            call.bind_member_id(&id).unwrap();
            assert_eq!(emitted_id(&call.body).unwrap(), id);
            let params = crate::checks::member(&call.body, "params").unwrap();
            let meta = crate::checks::member(params, "_meta").unwrap();
            assert_eq!(crate::checks::member(meta, "progressToken"), Some(br#""busbar-next.operation""#.as_slice()));
            assert_eq!(crate::checks::member(params, "arguments"), Some(br#"{"id":1.00}"#.as_slice()));
        }
    }

    #[test]
    fn session_ids_require_entropy_and_do_not_wrap() {
        let mut ids = HttpOperationIds::default();
        assert!(ids.next("call", || None).is_err());
        let first = ids.next("call", || Some([1; 16])).unwrap();
        let second = ids
            .next("call", || panic!("the admission already has its nonce"))
            .unwrap();
        assert_ne!(first, second);
        ids.sequence = u64::MAX;
        assert!(ids.next("call", || None).is_err());
    }

    fn listing() -> Call {
        let mut s = Call::new(false, String::new());
        s.listing_url = "/mcp".to_string();
        let mut req = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list(&mut req, "/mcp", admin::LISTING_ID, None)
            .expect("listing");
        let (ladder, _) = Ladder::start(
            crate::ladder::posted(req),
            Answer {
                status: 405,
                raw: Vec::new(),
                sse: false,
            },
        )
        .expect("ladder");
        s.ladder = Some(ladder);
        s
    }

    fn receive_first_page(s: &mut Call) {
        let page = json::json!({"jsonrpc":"2.0","id":admin::LISTING_ID,"result":{"tools":[],"nextCursor":"second"}});
        assert!(
            matches!(
                s.pages.take(
                    200,
                    &json::to_vec(&page).unwrap(),
                    false,
                    &Raw::of(&admin::LISTING_ID)
                ),
                admin::Page::More
            ) && s.pages.cursor() == "second"
        );
    }

    #[test]
    fn operator_pages_use_the_named_legacy_post_address_until_the_last_sighting() {
        let mut s = listing();
        s.probe = Some(ProbeJob {
            name: "member".into(),
            sight: true,
            outcome: None,
        });
        Mcp::open_legacy_link(&mut s);
        let link = s.link.as_mut().unwrap();
        link.message(b"event: endpoint\ndata: /messages?session=one");
        let offered = json::json!({"jsonrpc":"2.0","id":crate::client::compat::INITIALIZE_ID,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"member","version":"1"}}});
        link.message(offered.to_string().as_bytes());
        link.posted(crate::ladder::exchange::INITIALIZED, 202);
        let page = json::json!({"jsonrpc":"2.0","id":admin::LISTING_ID,"result":{"tools":[],"nextCursor":"second"}});
        assert!(matches!(
            link.message(page.to_string().as_bytes()),
            crate::link::LinkStep::Answered(_)
        ));
        assert!(link.held());
        receive_first_page(&mut s);
        let mut out = Reply::new();
        Mcp::listing_http_page(&mut s, "second", || Some([9; 16]), &mut out).unwrap();
        let path = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == generic::H_PATH)
            .unwrap();
        assert_eq!(path.text().unwrap(), "/messages?session=one");
        let id = Mcp::sent_operation_id(&s).unwrap().clone();
        // The id as the JSON value it is (a `Raw` in `json!` would be sonic's raw-value token map).
        let sent = crate::codec::wire_json::parse(id.as_bytes()).unwrap();
        let final_page = json::json!({"jsonrpc":"2.0","id":sent,"result":{"tools":[]}});
        let link = s.link.as_mut().unwrap();
        let final_page = final_page.to_string();
        let crate::link::LinkStep::Answered(raw) = link.message(final_page.as_bytes()) else {
            panic!("second page")
        };
        assert!(matches!(
            s.pages.take(200, raw, false, &Raw::of(&id)),
            admin::Page::Done(Sighting::Seen(_))
        ));
        link.release();
        assert!(matches!(
            link.posted(LOOK_PAGES, 202),
            crate::link::LinkStep::Wait
        ));
        assert!(link.over());
    }

    #[test]
    fn verification_pages_keep_the_offered_revision_without_a_session_id() {
        let mut s = listing();
        s.look = Some(Look {
            server: "member".into(),
            tool: "read".into(),
            observation: None,
            step: LookStep::Listing,
            base: String::new(),
            at: 0,
        });
        let climb = s.ladder.as_mut().unwrap();
        let offer = json::json!({"jsonrpc":"2.0","id":crate::client::compat::INITIALIZE_ID,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"member","version":"1"}}});
        let answer = Answer {
            status: 200,
            raw: json::to_vec(&offer).unwrap(),
            sse: false,
        };
        climb.initialized(&answer, None, &s.texts);
        assert!(climb.notified(202, &[], &s.texts).is_some());
        receive_first_page(&mut s);
        let mut out = Reply::new();
        Mcp::listing_http_page(&mut s, "second", || Some([9; 16]), &mut out).unwrap();
        let fields: Vec<_> = Records::new(out.as_bytes())
            .flatten()
            .filter(|r| r.tag == generic::PAIR)
            .map(|r| r.pair().unwrap())
            .collect();
        assert!(fields.iter().any(|(name, value)| name
            .eq_ignore_ascii_case("mcp-protocol-version")
            && *value == b"2025-11-25"));
        assert!(!fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("mcp-session-id")));
    }
}

#[cfg(test)]
mod attempt_head_tests {
    use super::*;
    use busbar_plugin_sdk::records::Reply;

    #[test]
    fn retry_after_accepts_a_delay_or_a_member_date() {
        let now = 784111770 * 1_000_000_000_u64;
        for (field, clock, seconds) in [
            ("Sun, 06 Nov 1994 08:49:37 GMT", now, 7),
            ("Sun, 06 Nov 1994 08:49:37 GMT", now + 10_000_000_000, 0),
            ("Sun, 06 Nov 1994 08:49:37 GMT", 0, 0),
            (" 120 ", 0, 120),
            ("invalid", now, 0),
        ] {
            let mut records = Reply::new();
            records
                .put_pair(generic::PAIR, "Retry-After", field.as_bytes())
                .unwrap();
            assert_eq!(read_head(records.as_bytes(), clock).2, seconds);
        }
    }

    #[test]
    fn read_head_detects_event_stream_and_ignores_unrelated_non_utf8_headers() {
        let mut records = Reply::new();
        records
            .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        records
            .put_pair(generic::PAIR, "X-Binary", &[0xff, 0xfe, 0x00])
            .unwrap();
        records
            .put_pair(
                generic::PAIR,
                "Content-Type",
                b"TEXT/Event-Stream; charset=utf-8",
            )
            .unwrap();
        assert_eq!(read_head(records.as_bytes(), 0), (Some(200), true, 0));

        // Last content-type header wins, matching previous semantics.
        records
            .put_pair(generic::PAIR, "content-type", b"application/json")
            .unwrap();
        assert_eq!(read_head(records.as_bytes(), 0), (Some(200), false, 0));

        // Invalid UTF-8 after the ASCII prefix still matches, while invalid prefix does not.
        let mut tail_bad = Reply::new();
        tail_bad
            .put_pair(generic::PAIR, "content-type", b"text/event-stream;\xff")
            .unwrap();
        assert!(read_head(tail_bad.as_bytes(), 0).1);

        let mut head_bad = Reply::new();
        head_bad
            .put_pair(generic::PAIR, "content-type", b"\xfftext/event-stream")
            .unwrap();
        assert!(!read_head(head_bad.as_bytes(), 0).1);

        // Invalid UTF-8 in Retry-After resets delay to 0.
        let mut bad_retry = Reply::new();
        bad_retry
            .put_pair(generic::PAIR, "Retry-After", b"120")
            .unwrap();
        bad_retry
            .put_pair(generic::PAIR, "Retry-After", b"\xff120")
            .unwrap();
        assert_eq!(read_head(bad_retry.as_bytes(), 0).2, 0);
    }

    #[test]
    fn single_pass_header_ingestion_preserves_stable_mcp_suffix_and_origin_guard() {
        let allowed = vec![String::from("https://app.example")];
        let mut fields = Vec::new();
        let mut mirrored_at = 0;
        let ok = ingest_headers(
            [
                ("Mcp-Param-A", &b"first"[..]),
                ("Accept", &b"application/json"[..]),
                ("Mcp-Session-Id", &b"ses-1"[..]),
                ("Origin", &b"https://app.example"[..]),
                ("Mcp-Param-B", &b"second"[..]),
                ("Content-Type", &b"application/json"[..]),
            ]
            .into_iter(),
            &allowed,
            &mut fields,
            &mut mirrored_at,
        );
        assert!(ok);
        assert_eq!(mirrored_at, 3);
        let pairs: Vec<(&str, &str)> = fields
            .iter()
            .map(|(k, v)| (k.as_ref(), v.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("accept", "application/json"),
                ("origin", "https://app.example"),
                ("content-type", "application/json"),
                ("mcp-param-a", "first"),
                ("mcp-session-id", "ses-1"),
                ("mcp-param-b", "second"),
            ]
        );
        // Known headers borrow static names without allocating.
        assert!(matches!(fields[0].0, std::borrow::Cow::Borrowed("accept")));
        assert!(matches!(fields[1].0, std::borrow::Cow::Borrowed("origin")));
        assert!(matches!(
            fields[2].0,
            std::borrow::Cow::Borrowed("content-type")
        ));
        assert!(matches!(
            fields[4].0,
            std::borrow::Cow::Borrowed("mcp-session-id")
        ));

        // Truncating at `mirrored_at` drops every `mcp-*` header and keeps non-`mcp-*` headers intact.
        fields.truncate(mirrored_at);
        let kept: Vec<&str> = fields.iter().map(|(k, _)| k.as_ref()).collect();
        assert_eq!(kept, vec!["accept", "origin", "content-type"]);

        // Duplicate Origin is rejected even when allowed.
        let mut dup_fields = Vec::new();
        let mut dup_at = 0;
        assert!(!ingest_headers(
            [
                ("Origin", &b"https://app.example"[..]),
                ("ORIGIN", &b"https://app.example"[..]),
            ]
            .into_iter(),
            &allowed,
            &mut dup_fields,
            &mut dup_at,
        ));

        // Disallowed Origin is rejected.
        let mut bad_fields = Vec::new();
        let mut bad_at = 0;
        assert!(!ingest_headers(
            [("Origin", &b"https://evil.example"[..])].into_iter(),
            &allowed,
            &mut bad_fields,
            &mut bad_at,
        ));
    }

    #[test]
    fn sse_ask_reply_request_uses_member_path_not_full_url() {
        let pending = crate::sessions::PendingSseAsk {
            member: String::from("test"),
            session: Some(String::from("up-ses-1")),
            revision: crate::revision::Revision::R2025_06_18,
            up_id: Raw::of(&busbar_plugin_sdk::json::json!(7)),
            scope: None,
        };
        let mut out = Reply::new();
        write_sse_ask_reply_request(
            String::from("https://upstream.invalid/mcp"),
            &pending,
            br#"{"id":7,"jsonrpc":"2.0","result":{}}"#,
            &mut out,
        )
        .unwrap();
        let path = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == generic::H_PATH)
            .expect("H_PATH");
        assert_eq!(path.text().unwrap(), "/mcp");
    }

    #[test]
    fn sse_ask_reply_request_carries_the_scope_its_ask_was_stored_with() {
        let pending = crate::sessions::PendingSseAsk::decode(
            br#"{"member":"test","session":null,"revision":"2025-06-18","up_id":7,"scope":"fs_read_file"}"#,
        )
        .expect("a stored ask");
        let mut out = Reply::new();
        write_sse_ask_reply_request(
            String::from("https://upstream.invalid/mcp"),
            &pending,
            br#"{"id":7,"jsonrpc":"2.0","result":{}}"#,
            &mut out,
        )
        .unwrap();
        let scope = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::UP_SCOPE)
            .expect("UP_SCOPE");
        assert_eq!(scope.text().unwrap(), "fs_read_file");
    }

    #[test]
    fn a_list_change_is_recorded_for_its_server_and_only_tools_look_again() {
        let section = crate::statement::test_support::read_tools_section(
            br#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"}}}"#,
        )
        .expect("section");
        let announced = crate::held::Announced::of(
            section.servers.keys(),
            &crate::catalogue::Catalogue::build(1, &section),
        );
        for (slot, (method, flags)) in [
            ("notifications/tools/list_changed", plane::DX_RESIGHT),
            ("notifications/prompts/list_changed", 0),
            ("notifications/resources/list_changed", 0),
        ]
        .into_iter()
        .enumerate()
        {
            let before = announced.last();
            let mut out = Reply::new();
            demux_list_changed(method, &announced, "fs", &mut out).unwrap();
            let mut recs = Records::new(out.as_bytes()).flatten();
            let rec = recs.next().expect("DEMUX");
            assert_eq!(rec.tag, tag::DEMUX);
            let (dx, tail) = rec.pod_tail::<DemuxRec>().unwrap();
            assert_eq!((dx.slot, dx.flags), (0, flags), "{method}");
            assert!(tail.is_empty() && recs.next().is_none());
            let mut heard = [false; 3];
            heard[slot] = true;
            assert_eq!(announced.lists_since(before, |_| true), heard, "{method}");
        }
    }

    #[test]
    fn watch_listen_emits_valid_ch_watch_sse_hold_channel() {
        use busbar_plugin_sdk::records::FactTextRec;

        let mut out = Reply::new();
        wire::watch_listen(&mut out, 1, "test").unwrap();
        let mut recs = Records::new(out.as_bytes()).flatten();
        let rec = recs.next().expect("CHANNEL");
        assert_eq!(rec.tag, tag::CHANNEL);
        let (head, tail) = rec.pod_tail::<ChanRec>().unwrap();
        assert_eq!(head.exchange, 1);
        assert_eq!(head.carrier, plane::CARRIER_DEFAULT);
        assert_eq!(head.flags, plane::CH_WATCH);
        assert_eq!(head.framing, plane::CH_FRAME_SSE);
        let mut nested = Records::new(tail).flatten();
        let key = nested.next().expect("key");
        assert_eq!(key.tag, generic::TEXT);
        assert_eq!(key.text().unwrap(), "test");
        let up = nested.next().expect("W_UPSTREAM");
        assert_eq!(up.tag, generic::FACT_TEXT);
        let (fact, name) = up.pod_tail::<FactTextRec>().unwrap();
        assert_eq!(fact.key, plane::W_UPSTREAM);
        assert_eq!(name, b"test");
        let method = nested.next().expect("H_METHOD");
        assert_eq!(method.tag, generic::H_METHOD);
        assert_eq!(method.text().unwrap(), "POST");
        let path = nested.next().expect("H_PATH");
        assert_eq!(path.tag, generic::H_PATH);
        assert_eq!(path.text().unwrap(), "/");
        let body = nested.find(|r| r.tag == tag::UP_BODY).expect("UP_BODY");
        let body_text = std::str::from_utf8(body.body).unwrap();
        assert!(body_text.contains("subscriptions/listen"));
    }

    #[test]
    fn member_refusal_joins_www_authenticate_and_skips_oversized() {
        use busbar_plugin_sdk::records::FactTextRec;

        let mut head = Reply::new();
        head.put_pair(generic::PAIR, "content-type", b"application/json")
            .unwrap();
        head.put_pair(
            generic::PAIR,
            "WWW-Authenticate",
            br#"Bearer resource_metadata="http://localhost:9/.well-known/prm/mcp""#,
        )
        .unwrap();
        head.put_pair(
            generic::PAIR,
            "www-authenticate",
            br#"Bearer scope="mcp:write""#,
        )
        .unwrap();
        let mut out = Reply::new();
        wire::member_refusal(&mut out, head.as_bytes()).unwrap();
        let mut recs = Records::new(out.as_bytes()).flatten();
        let rec = recs.next().expect("F_MEMBER_REFUSAL");
        assert_eq!(rec.tag, generic::FACT_TEXT);
        let (fact, text) = rec.pod_tail::<FactTextRec>().unwrap();
        assert_eq!(fact.key, plane::F_MEMBER_REFUSAL);
        assert_eq!(
            text,
            br#"Bearer resource_metadata="http://localhost:9/.well-known/prm/mcp", Bearer scope="mcp:write""#
        );
        assert!(recs.next().is_none());

        let mut oversized = Reply::new();
        let big = vec![b'a'; plane::MEMBER_REFUSAL_MAX + 1];
        oversized
            .put_pair(generic::PAIR, "www-authenticate", &big)
            .unwrap();
        let mut empty = Reply::new();
        wire::member_refusal(&mut empty, oversized.as_bytes()).unwrap();
        assert!(empty.as_bytes().is_empty());
    }

    #[test]
    fn a_coalesced_head_and_body_are_split() {
        let mut head = Reply::new();
        head.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        head.put_pair(generic::PAIR, "content-type", b"application/json")
            .unwrap();
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;
        let mut framed = Vec::new();
        framed.extend_from_slice(&u32::try_from(head.as_bytes().len()).unwrap().to_le_bytes());
        framed.extend_from_slice(head.as_bytes());
        framed.extend_from_slice(body);

        let (split_head, split_body) =
            wire::split_head_body(plane::P_HEAD | plane::P_BODY | plane::P_END, &framed).unwrap();
        assert_eq!(split_head, head.as_bytes());
        assert_eq!(split_body, body);

        let (empty_head, empty_body) =
            wire::split_head_body(plane::P_HEAD | plane::P_END, head.as_bytes()).unwrap();
        assert_eq!(empty_head, head.as_bytes());
        assert!(empty_body.is_empty());

        assert!(wire::split_head_body(plane::P_HEAD | plane::P_BODY, &[1, 2]).is_err());
    }

    #[test]
    fn an_unchanged_body_is_marked_and_open_work_keeps_the_call_open() {
        let mut cl = Reply::new();
        wire::body_unchanged(&mut cl).unwrap();
        let cl_rec = Records::new(cl.as_bytes()).next().unwrap().unwrap();
        assert_eq!(cl_rec.tag, tag::CL_BODY_UNCHANGED);
        assert!(cl_rec.body.is_empty());

        let mut call = Call::new(false, String::new());
        call.stage = Stage::Answered;
        call.responded = true;
        assert!(call.can_finish_closed());

        call.defer_close = true;
        assert!(!call.can_finish_closed());
        call.defer_close = false;

        call.channel = Channel::Calling;
        assert!(!call.can_finish_closed());
        call.channel = Channel::None;

        call.held_link = true;
        assert!(!call.can_finish_closed());
        call.held_link = false;

        call.ses = Some(flows::Ses::in_legacy_session());
        assert!(!call.can_finish_closed());
        call.ses = Some(flows::Ses::in_session());
        assert!(call.can_finish_closed());
    }

    #[test]
    fn principal_of_reads_subject_and_falls_back_to_ungoverned() {
        let mut with_subject = Reply::new();
        with_subject
            .put_text(generic::ID_SUBJECT, "alice@example.com")
            .unwrap();
        assert_eq!(principal_of(with_subject.as_bytes()), "alice@example.com");

        let mut empty_subject = Reply::new();
        empty_subject.put_text(generic::ID_SUBJECT, "").unwrap();
        assert_eq!(
            principal_of(empty_subject.as_bytes()),
            crate::ask::UNGOVERNED
        );
        assert_eq!(principal_of(&[]), crate::ask::UNGOVERNED);
    }

    #[test]
    fn caller_scoped_lookups_set_lk_caller_flag() {
        use busbar_plugin_sdk::plane::LookupRec;

        let mut out = Reply::new();
        let mut buf = Vec::new();
        wire::lookup_caller_at(&mut out, &mut buf, format_args!("ses/abc")).unwrap();
        wire::lookup_prefix_caller_at(&mut out, &mut buf, format_args!("task/"), 8).unwrap();
        let mut recs = Records::new(out.as_bytes()).flatten();

        let single = recs.next().expect("single lookup");
        assert_eq!(single.tag, tag::LOOKUP);
        let (head, key) = single.pod_tail::<LookupRec>().unwrap();
        assert_eq!(head.flags, plane::LK_CALLER);
        assert_eq!(key, b"ses/abc");

        let prefix = recs.next().expect("prefix lookup");
        assert_eq!(prefix.tag, tag::LOOKUP);
        let (head, key) = prefix.pod_tail::<LookupRec>().unwrap();
        assert_eq!(head.flags, plane::LK_CALLER | plane::LK_PREFIX);
        assert_eq!(head.limit, 8);
        assert_eq!(key, b"task/");
    }

    #[test]
    fn watch_listen_resources_forwards_resource_subscriptions() {
        let mut out = Reply::new();
        let mut scratch = Vec::new();
        wire::watch_listen_resources(
            &mut out,
            1,
            "docs",
            ["file:///a.md", "file:///b.md"].into_iter(),
            &mut scratch,
        )
        .unwrap();
        let rec = Records::new(out.as_bytes()).flatten().next().unwrap();
        let (_, tail) = rec.pod_tail::<ChanRec>().unwrap();
        let body = Records::new(tail)
            .flatten()
            .find(|r| r.tag == tag::UP_BODY)
            .expect("UP_BODY");
        let text = std::str::from_utf8(body.body).unwrap();
        assert!(text.contains(r#""resourceSubscriptions":["file:///a.md","file:///b.md"]"#));
    }

    #[test]
    fn trust_serves_emits_live_digest_when_supplied() {
        use busbar_plugin_sdk::plane::TrustRec;

        let digest = [0x42u8; 32];
        let mut out = Reply::new();
        wire::trust_serves(&mut out, 7, "fs", "read", Some(&digest)).unwrap();
        let rec = Records::new(out.as_bytes()).flatten().next().unwrap();
        assert_eq!(rec.tag, tag::TRUST);
        let (head, tail) = rec.pod_tail::<TrustRec>().unwrap();
        assert_eq!(head.check, 7);
        assert_eq!(head.op, plane::TRUST_SERVES);
        let mut nested = Records::new(tail).flatten();
        let party = nested.next().expect("TR_PARTY");
        assert_eq!(party.text().unwrap(), "fs");
        let item = nested.next().expect("TR_ITEM");
        let (name, hash) = item.pair().unwrap();
        assert_eq!(name, "read");
        assert_eq!(hash, &digest);
    }
}
