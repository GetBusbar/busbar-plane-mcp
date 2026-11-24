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
use busbar_contract::json::{self, JsonValueTrait as _, Value};
use busbar_plugin_abi::fail::{fact, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, ChanRec, CommittedRec, DemuxRec, ExMsg, JudgeAns, LookupHit, PlaneReq, RefusalRec,
    Target, UpNew, UsageRec,
};
use busbar_plugin_abi::records::{commit, tag as generic, Out, Records, U32Rec, Writer};
use busbar_plugin_abi::types::{Bytes, Str};
use busbar_plugin_abi::Plane;

use crate::admin::{self, Verb};
use crate::answer::{answer, Answer, STATUS_ACCEPTED};
use crate::ask::{AskDecision, AskState, AskStateRef, Bind, Rejected, Retry, Seal};
use crate::call::{
    admit_trusted, judge_arguments, judge_http_continuation, outbound, outbound_program,
    settle_call_as, Admission, AdmittedCall, CallLine, Settled, Trust,
};
use crate::catalogue::ToolEntry;
use crate::child::{
    child_replies, judge_replies, out_key, out_pack, out_unpack, react, relayed_asks, unowned,
    waiter_key, ChildAsk, Reaction,
};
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
mod greeting;
use greeting::Greeting;
mod rungs;
mod streams;

/// How long busbar's own ask state lives (`ask/<id>`).
const ASK_TTL_S: u64 = crate::ask::DEFAULT_TTL_SECS;
/// The most of a member's answer the plane holds.
pub(crate) const ANSWER_MAX: usize = 16 * 1024 * 1024;
/// The most a client message may be.
const BODY_MAX: usize = 4 * 1024 * 1024;
/// A destination longer than this is refused unjudged (core's JUDGE bound is 2,048 bytes).
const DEST_MAX: usize = 2_048;
/// The word an operator `connect` is audited under: it reaches the estate and can quarantine a server (the
/// two reads are not audited).
const CONNECT_ACTION: &str = "connect";

/// A member's HTTP head: its status, its content type (lower-case) and its `Retry-After` seconds.
fn read_head(bytes: &[u8], wall_ns: u64) -> (Option<u32>, String, u64) {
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
                        content_type = crate::cold::lower(&value);
                    } else if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = retry_delay(value.trim(), wall_ns);
                    }
                }
            }
            _ => {}
        }
    }
    (status, content_type, retry_after)
}

/// Compute a member's requested delay against this callback's host wall clock.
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

/// The method a prompt's ask is bound to.
const METHOD_PROMPTS_GET: &str = "prompts/get";

/// What busbar's own ask stands before: a tool's call or a prompt's rendering, of `server`, granted as
/// `capability`, asking `rounds`, bound to `method`.
struct Asked<'a> {
    server: &'a str,
    capability: &'a str,
    rounds: &'a [crate::tools_config::AskRoundCfg],
    method: &'a str,
}

/// Who asks, and when: what an ask decision binds its state to besides the request itself.
#[derive(Clone, Copy)]
struct Standing<'a> {
    principal: &'a str,
    now: u64,
    /// A task's continuation: its state is not bound to the configuration generation.
    task_mode: bool,
    roots_epoch: RootsEpoch,
}

/// Where a request's `params` carry the client's declared capabilities (RFC 6901: the key's `/` is `~1`).
const CLIENT_CAPABILITIES_POINTER: &str = "/_meta/io.modelcontextprotocol~1clientCapabilities";

/// The grant answers of a call: scope kind (`mcp_server`, `mcp_tool`) -> name -> granted. Keyed by its two parts so a
/// lookup borrows them and builds no key.
pub(crate) type Grants = BTreeMap<&'static str, BTreeMap<String, bool>>;

/// Whether `grants` holds `kind:name` granted.
pub(crate) fn granted(grants: &Grants, kind: &str, name: &str) -> bool {
    grants
        .get(kind)
        .and_then(|names| names.get(name))
        .copied()
        .unwrap_or(false)
}

/// Whether `grants` holds any grant at all.
pub(crate) fn any_granted(grants: &Grants) -> bool {
    grants
        .values()
        .any(|names| names.values().any(|granted| *granted))
}

/// Empty `map` for the next round: in place when this call holds the only reference, else a new empty map (a reader
/// still holds the old one).
pub(crate) fn cleared<K: Ord, V>(map: &mut std::sync::Arc<BTreeMap<K, V>>) {
    match std::sync::Arc::get_mut(map) {
        Some(map) => map.clear(),
        None => *map = std::sync::Arc::default(),
    }
}

/// The record key of one ask state.
pub(crate) fn ask_key(id: &str) -> String {
    if id.starts_with("v2.") {
        crate::cold::owned!("ask2/{id}")
    } else {
        crate::cold::owned!("ask/{id}")
    }
}

/// The awaited commit's check. Optional session maintenance uses a separate check.
const COMMIT_CHECK: u32 = 1;

#[derive(Default)]
struct CommitBatch {
    awaited: Option<CommittedRec>,
    invalid_awaited: bool,
    touched: bool,
    heartbeat: Option<bool>,
}

impl CommitBatch {
    fn maintenance_only(&self) -> bool {
        !self.invalid_awaited
            && self.awaited.is_none()
            && (self.touched || self.heartbeat.is_some())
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
                batch.heartbeat = Some(
                    batch.heartbeat.is_none()
                        && done.status == 0
                        && done.outcome == commit::APPLIED,
                );
            }
            flows::LEGACY_TOUCH_CHECK => batch.touched = true,
            _ => {}
        }
    }
    if batch.invalid_awaited {
        batch.awaited = None;
        if batch.heartbeat.is_some() {
            batch.heartbeat = Some(false);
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

/// What a call is waiting on, one bit per kind of core answer.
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
    /// The client has its answer.
    Answered,
    /// Waiting on the first round of core answers (grants, trust, a presented state).
    Gathering,
    /// Waiting on the redeeming COMMIT of a completed tool or prompt ask.
    Redeeming { prompt: bool, roots_bound: bool },
    /// Waiting on the destination verdicts.
    Judging,
    /// A published `ui://` read waits on its mapping record.
    AppsMap,
    /// A published `ui://` read waits on the grants and the trust verdict of its tool.
    AppsGrant,
    /// Apps admission issued FORWARD and core has yet to open its exchange.
    AppsForwarded,
    /// An approved Apps response is held until the release grants and trust verdict arrive.
    AppsRelease,
    /// The Apps read has answered or its caller has departed.
    AppsDone,
    /// An admin verb waits on the trust book's state, to render its view.
    Viewing,
    /// FORWARD answered; core drives upstream attempts.
    Forwarded,
    /// Waiting on a session record lookup or commit.
    Session,
    /// A task verb waits on its read of the task.
    TaskRead,
    /// A task start, verb or settle waits on its commit.
    TaskCommit,
}

/// Where an exchange with a stdio member's channel stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    None,
    Attaching,
    Greeting(Greeting),
    Listing,
    ReadingApp,
    Idle,
    /// The host is applying CH_READY before it schedules the next carrier turn.
    Publishing(crate::revision::Revision),
    Failed,
    Calling,
    /// The call that continues a relayed exchange: its answers are written to the child, and it waits for what
    /// the call that asked settles.
    Replying,
}

impl Channel {
    fn negotiating(self) -> bool {
        matches!(self, Self::Greeting(_) | Self::Publishing(_))
    }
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

/// An operator trust verb in flight: which, for whom, and the contact `connect` made.
#[derive(Debug)]
struct AdminJob {
    verb: Verb,
    name: String,
    sighting: Sighting,
    /// The trust book's answer, once core gave it: its verdict, and (in `trust_tail`, the call's own buffer)
    /// its item records, kept from the answer to the render and released with the job.
    trust_verdict: Option<u32>,
    trust_tail: Vec<u8>,
    /// The failed contact the plane recorded for the server (empty: it recorded none), in the call's own
    /// buffer: made when the record is read, moved into the sighting at the render.
    failure: String,
}

/// A relayed `ui://` read in flight: the published URI asked for, its record key and what the record held.
#[derive(Debug)]
struct AppsJob {
    key: String,
    published: String,
    mapping: Option<crate::apps_flow::Mapping>,
    pending: Option<Vec<u8>>,
}

/// Separate the release grant and trust check numbers from the initial checks.
const APPS_RELEASE_CHECK_START: u32 = 2;

/// A health probe in flight: the member it asks and what its listing answered.
#[derive(Debug)]
struct ProbeJob {
    name: String,
    /// Core asked for a sighting (`TGT_SIGHT`): `end` tells the trust book what the listing offered.
    sight: bool,
    outcome: Option<Sighting>,
}

/// VERIFY-ON-CALL's exchanges (docs/mcp.md "The trust lifecycle"): a look lists the server's tools on the
/// attempt's exchange 0 and its further pages from [`LOOK_PAGES`] on; the call follows on [`LOOK_CALL`]. No
/// rung of the session ladder and no exchange of the `2024-11-05` link is numbered this high.
const LOOK_CALL: u32 = 0x100;
const LOOK_PAGES: u32 = 0x101;
/// Check numbers for freshly observed tool digests start above ordinary admission checks.
const LOOK_CHECK_BASE: u32 = 0x8000_0000;

/// Where a look at a call's server stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookStep {
    /// The call is admitted on the look: its first attempt lists the server's tools before anything is sent.
    Due,
    /// The server's tool list is being read, page by page.
    Listing,
    /// The listing is sighted and TRUST(TRUST_SERVES) is stated: the trust book's word is owed.
    Judging,
    /// The trust book served the observed tool. An HTTP attempt may reuse its current verified digest.
    Passed,
    /// The look ended without the call: the caller was answered.
    Done,
}

/// A look at a call's server before the call goes out (docs/mcp.md, verify-on-call): taken when the trust book
/// answers that the tool is approved but its server was never sighted (`DISTRUST_UNSIGHTED`), and when it serves
/// the tool but this instance's last verification of the server is `verify_ttl` old or older (or there was
/// none). The call is admitted on everything else first (grants, arguments, asks), then its attempt fetches the
/// server's live tool list, the plane SIGHTs what it read, and only the book's `DISTRUST_NONE` on the tool just
/// sighted sends the call. A listing that fails, or any other verdict, refuses the call with nothing of it sent.
#[derive(Debug)]
struct Look {
    server: String,
    tool: String,
    /// The complete HTTP observation this look may mark verified.
    observation: Option<u64>,
    step: LookStep,
    /// The member's base path core's target named, kept for the call the look sends.
    base: String,
    /// The wall reading the look was decided on: what a look the trust book serves records as the server's
    /// last verification.
    at: u64,
}

/// Whether a call to `server` may be admitted on a look: a registration of this plane. An HTTP server's list
/// is fetched over its own exchange, a `transport: stdio` server's from its own child on the channel the call
/// attaches (docs/mcp.md, verify-on-call).
fn looks_before_call(mcp: &Mcp, server: &str) -> bool {
    mcp.section.servers.contains_key(server)
}

/// One MCP request in flight (the session type of IF 6.5).
#[derive(Debug)]
pub struct Call {
    pub(crate) stage: Stage,
    /// A hook screens this request on its projection (`RQ_PROJECT`).
    project: bool,
    pub(crate) line: bool,
    pub(crate) principal: String,
    admin: Option<AdminJob>,
    probe: Option<ProbeJob>,
    /// The look at the called server this call's attempt takes before the call goes out.
    look: Option<Look>,
    /// Check numbers stay unique across attempts and re-admissions of this same session.
    look_check: u32,
    /// The digest this call asked core to judge, from a recent or freshly fetched listing.
    checked_digest: Option<[u8; 32]>,
    /// The `ui://` read in flight.
    apps: Option<AppsJob>,
    /// Apps eligibility established by initialization of the admitted HTTP session.
    apps_session: Option<crate::apps_flow::Session>,
    /// The caller's roots row, read with the first round of answers.
    pub(crate) roots_epoch: RootsEpoch,
    /// Head fields, lower-case names: every `mcp-` field after the others, from [`Self::mirrored_at`] on.
    pub(crate) fields: Vec<(String, String)>,
    /// Where the `mcp-` head fields (the stateless revision's mirrors) start in [`Self::fields`].
    pub(crate) mirrored_at: usize,
    pub(crate) disposition: Option<Disposition>,
    /// The request's `params`, as written.
    pub(crate) params: Option<Raw>,
    pub(crate) waiting: u8,
    /// Grant text in check-number order within the current round.
    pub(crate) grants: Vec<String>,
    /// The grant answers, shared (a copy handed to a reader is a reference count, not the map).
    pub(crate) entitled: std::sync::Arc<Grants>,
    /// (Server, tool) in trust check-number order within the current round.
    pub(crate) trusts: Vec<(String, String)>,
    /// (server, tool) -> the trust book's verdict, shared as `entitled` is.
    pub(crate) trusted: std::sync::Arc<BTreeMap<(String, String), u64>>,
    /// One buffer the call's record writers reuse (a record's key and value joined for the host, a COMMIT's
    /// tail): made with the call, cleared by each writer, kept across its pieces, released with it.
    pub(crate) scratch: Vec<u8>,
    /// The progress this call relays to its caller (live, when the caller asked): its own state and buffer.
    pub(crate) progress: crate::call::ProgressRelay,
    /// The ask state a presented `requestState` names, once looked up.
    pub(crate) loaded: Option<(String, AskState)>,
    /// What the seal minted or redeemed deciding this call.
    pub(crate) minted: Vec<Minted>,
    publication: Option<PendingAsk>,
    pub(crate) redeemed: Option<String>,
    /// The admission that waits on the redeem or the verdicts.
    pub(crate) admission: Option<Admission>,
    pub(crate) dests: Vec<String>,
    pub(crate) judged: BTreeMap<String, u64>,
    /// The admitted call, shared: a step that needs it beside the call's own state takes a reference
    /// count, never a copy of its arguments.
    pub(crate) admitted: Option<std::sync::Arc<AdmittedCall>>,
    pub(crate) round: u32,
    // The upstream answer.
    /// The session this request is in, or opens.
    ses: Option<flows::Ses>,
    /// The request sent to the member, as built for the stateless revision.
    template: Option<crate::call::OutboundCall>,
    /// The scope the member's token is asked for (every exchange of the call carries it).
    up_scope: Option<String>,
    /// The climb to a member that needs a session.
    ladder: Option<crate::ladder::Ladder>,
    /// The session the caller's last call to this member opened and kept, read back with the first answers.
    kept: Option<(crate::revision::Revision, String)>,
    /// The member's `2024-11-05` event stream, once its `initialize` was refused as one that may speak it.
    link: Option<crate::link::Link>,
    /// What the ladder's current exchange answered in its head.
    rung_status: u32,
    rung_session: Option<String>,
    rung_sse: bool,
    pub(crate) status: u32,
    pub(crate) sse: bool,
    pub(crate) raw: Vec<u8>,
    pub(crate) failed: bool,
    pub(crate) responded: bool,
    pub(crate) channel: Channel,
    pub(crate) slot: u64,
    pub(crate) sent_bytes: u64,
    /// The host's wall clock (Unix ns), read once at the entry of the op in progress (request, probe,
    /// piece; the ops that read the wall clock): every later reading in the op is this value.
    pub(crate) wall_ns: u64,
    pub(crate) callback_mono_ns: u64,
    /// What the task this session is, or acts on, keeps.
    pub(crate) task: Option<crate::task_flow::TaskCall>,
    /// The line carrier this request is a line of (0 = not a line).
    pub(crate) carrier: u64,
    /// The request as the line carried it (after being raised), as written: what a livened ask retries.
    pub(crate) original: Option<crate::raw::Raw>,
    /// The live ask round this request is the retry of.
    pub(crate) live_round: u32,
    /// The negotiated downstream revision for line and HTTP session requests.
    pub(crate) revision: Option<crate::revision::Revision>,
    /// The subscription this session is, on HTTP.
    pub(crate) listen: Option<crate::listen_flow::ListenCall>,
    /// The held session stream this session is (a `GET` of a session, or the `2024-11-05` event stream).
    hold: Option<streams::HeldCall>,
    /// The carrier subscription this line's session watches.
    pub(crate) watch: Option<crate::listen_flow::LineWatch>,
    /// A listing (an operator `connect`, a probe) read page by page.
    pages: admin::Pages,
    /// Where the listing's member is asked, and the scope its token is asked for, for the pages after the first.
    listing_url: String,
    listing_scope: Option<String>,
    /// The complete sighting held until the listing's upstream session has been released.
    listing_sighting: Option<Sighting>,
    /// The upstream child revision established for this attachment.
    child_revision: Option<crate::revision::Revision>,
    child_capabilities: Option<Raw>,
    child_features: greeting::Features,
    pub(crate) child_expected: Option<Raw>,
    child_ordinal: u64,
    child_finished: bool,
    child_joining: bool,
    pub(crate) runner_due: Option<u64>,
    child_deadline: Option<u64>,
    /// Conservative end of a native owner's detached lifetime. Core starts the detach clock
    /// when its pump begins, after this request entered the plane.
    owner_deadline_ns: u64,
    /// The child generation this call's attachment is on.
    generation: u64,
    /// Set once this call relayed its stdio child's ask and answered its client.
    parked: Option<Parked>,
    /// Set once this call continues a relayed exchange.
    awaiting: Option<Awaiting>,
}

impl Call {
    /// Native hook screening requests a projection. Journaling can set this flag as well.
    pub(crate) fn may_screen_task_writes(&self) -> bool {
        self.project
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
        self.generation = 0;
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

    pub(crate) fn finish(&mut self, out: &mut Out<'_>) -> Result<(), Fail> {
        if self.child_finished {
            return Ok(());
        }
        self.child_finished = true;
        self.release_channel(Channel::Failed);
        self.parked = None;
        self.awaiting = None;
        self.runner_due = None;
        wire::finish(out)
    }

    pub(crate) fn arm_runner(&mut self, out: &mut Out<'_>, at: u64) -> Result<(), Fail> {
        let at = self
            .task
            .as_ref()
            .filter(|t| t.live)
            .map_or(at, |t| t.limit_wake(at));
        self.runner_due = Some(at);
        wire::wake_at(out, self.runner_wake(at))
    }

    fn greeting_expired(&self, now: u64) -> bool {
        self.child_deadline.is_none_or(|deadline| now >= deadline)
    }

    fn channel_member(&self) -> Option<&str> {
        self.listing_member()
            .or_else(|| {
                self.apps
                    .as_ref()?
                    .mapping
                    .as_ref()
                    .map(|m| m.server.as_str())
            })
            .or_else(|| self.admitted.as_ref().map(|a| a.entry.server.as_ref()))
    }

    fn owner_ttl(&self, now_ns: u64) -> u64 {
        self.owner_deadline_ns.saturating_sub(now_ns) / 1_000_000_000
    }

    fn used_relay_rounds(&self) -> u32 {
        self.round
            .saturating_add(self.parked.as_ref().map_or(0, |p| p.rounds))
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

    fn apps_read(&self) -> bool {
        self.apps.is_some() || self.stage == Stage::AppsDone
    }

    fn close_apps(&mut self) {
        self.stage = Stage::AppsDone;
        self.apps = None;
        self.raw = Vec::new();
        self.release_channel(Channel::None);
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
            stage: Stage::Answered,
            line,
            principal,
            fields: Vec::new(),
            mirrored_at: 0,
            disposition: None,
            params: None,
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
            child_revision: None,
            child_capabilities: None,
            child_features: Default::default(),
            child_expected: None,
            child_ordinal: 0,
            child_finished: false,
            child_joining: false,
            runner_due: None,
            child_deadline: None,
            owner_deadline_ns: 0,
            generation: 0,
            parked: None,
            awaiting: None,
            sent_bytes: 0,
            wall_ns: 0,
            callback_mono_ns: 0,
            ses: None,
            template: None,
            up_scope: None,
            ladder: None,
            kept: None,
            link: None,
            rung_status: 0,
            rung_session: None,
            rung_sse: false,
            task: None,
            carrier: 0,
            original: None,
            live_round: 0,
            revision: None,
            listen: None,
            hold: None,
            watch: None,
            pages: admin::Pages::default(),
            listing_url: String::new(),
            listing_scope: None,
            listing_sighting: None,
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Write `body` to the client as this request's one answer.
    pub(crate) fn answer(
        &mut self,
        out: &mut Out<'_>,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        if self.apps.is_some() {
            self.close_apps();
        } else {
            self.stage = Stage::Answered;
        }
        self.responded = true;
        if self.line {
            let body = crate::line_flow::one_line(body);
            match self.revision {
                Some(revision) if !body.is_empty() => {
                    let id = match &self.disposition {
                        Some(Disposition::Request { id, .. }) => id.clone(),
                        _ => Raw::null(),
                    };
                    let lowered = crate::line_flow::lowered(&body, revision, &id);
                    wire::respond_line(out, &lowered)
                }
                _ => wire::respond_line(out, &body),
            }
        } else if let Some(ses) = self.ses.as_mut().filter(|s| s.serving()) {
            ses.deliver(out, &mut self.scratch, status, body)
        } else if self.progress.streaming() {
            // The response began as an event stream with the first relayed progress message: the
            // answer is its last event.
            let event = self.progress.last_event(body);
            if !event.is_empty() {
                wire::body(out, event)?;
            }
            out.put(tag::END, &[])?;
            Ok(())
        } else {
            wire::respond(out, status, "application/json", body)
        }
    }

    /// Write `text` as this admin request's one answer, in the admin taxonomy's plain words.
    fn answer_plain(&mut self, out: &mut Out<'_>, status: u32, text: &str) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        wire::respond(out, status, "text/plain", text.as_bytes())
    }

    /// The member whose `tools/list` this session fetches: an operator `connect`, or a probe.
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
        let Some((_, state)) = self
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
        wire::commit_redeem(out, COMMIT_CHECK, &ask_key(id), roots)?;
        self.waiting |= wait::COMMIT;
        self.stage = Stage::Redeeming {
            prompt,
            roots_bound: roots.is_some(),
        };
        Ok(())
    }

    /// Refuse the request. A task this session runs is not refused to its caller, who has its answer already
    /// or is owed the task: it ends `failed`, in the refusal's words.
    pub(crate) fn refuse(&mut self, out: &mut Out<'_>, refusal: &Refusal) -> Result<(), Fail> {
        if let Some(ses) = self.ses.as_mut() {
            ses.legacy_touch = None;
        }
        if self.task.as_ref().is_some_and(|t| t.runner) {
            let end = crate::tool_tasks::End::Failed(refusal.message.clone());
            return crate::task_flow::end_task(self, out, end);
        }
        self.answer(out, refusal.status, &refusal.body())
    }

    /// Forget what the admission of one call gathered, so a continued call is admitted afresh.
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
    }

    fn clear_access_checks(&mut self) {
        self.grants.clear();
        cleared(&mut self.entitled);
        self.trusts.clear();
        cleared(&mut self.trusted);
    }

    /// Ask core about grant `kind:name`, once a call: not when it is answered already or still asked.
    pub(crate) fn ask_grant(
        &mut self,
        out: &mut Out<'_>,
        kind: &str,
        name: &str,
    ) -> Result<(), Fail> {
        self.ask_grant_at(out, kind, name, 0)
    }

    fn ask_grant_at(
        &mut self,
        out: &mut Out<'_>,
        kind: &str,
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
        if self.grants.contains(&grant) {
            return Ok(());
        }
        let check = u32::try_from(self.grants.len())
            .ok()
            .and_then(|i| start.checked_add(i))
            .ok_or_else(Fail::unsupported)?;
        wire::entitle(out, check, &grant)?;
        self.grants.push(grant);
        self.waiting |= wait::ENTITLE;
        Ok(())
    }
}

/// Attach the session's exchange 1 to `member`'s stdio channel (one child per member).
fn attach_channel(s: &mut Call, member: &str, out: &mut impl Writer) -> Result<(), Fail> {
    if s.child_finished {
        return Ok(());
    }
    if let Some(look) = s.look.as_mut().filter(|look| look.step != LookStep::Done) {
        look.step = LookStep::Due;
    }
    s.release_channel(Channel::Attaching);
    let mut tail = busbar_plugin_abi::records::Reply::new();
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
    if s.parked.is_some() || s.awaiting.is_some() {
        return Err(Fail::refused_because(
            refused::R_INVALID,
            "an outstanding child exchange already owns this attachment",
        ));
    }
    let member = target.upstream.get();
    let expected = s.listing_member().or_else(|| {
        if s.stage != Stage::AppsForwarded {
            return None;
        }
        s.apps
            .as_ref()
            .and_then(|a| a.mapping.as_ref())
            .map(|mapping| mapping.server.as_str())
    });
    // The admitted call's member is compared in place: the last of the three it may be.
    let selected = match expected {
        Some(expected) => expected == member,
        None => s
            .admitted
            .as_ref()
            .is_some_and(|admitted| *admitted.entry.server == *member),
    };
    if !selected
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
    s.ladder = None;
    s.link = None;
    s.template = None;
    s.up_scope = None;
    attach_channel(s, member, out)?;
    if s.stage == Stage::AppsForwarded {
        s.stage = Stage::Forwarded;
    }
    Ok(())
}

/// The principal a request is for: the auth answer's subject, or the ungoverned chain's.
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

/// A hook-screened local reply cannot wait on a mutation at the pinned host. For a
/// roots-free projected successor preserve the existing STORE alongside its reply and
/// let the predecessor expire. A roots-dependent transition always needs its receipt.
fn needs_issuance_receipt(project: bool, predecessor: bool, roots_bound: bool) -> bool {
    roots_bound || (predecessor && !project)
}

impl Minted {
    fn transition(
        &self,
        w: &mut crate::commit_writer::CommitWriter<'_>,
        previous: Option<&str>,
        predicate: Option<crate::roots::Predicate>,
    ) -> Result<(), Fail> {
        use crate::tool_tasks::Ops as _;
        let key = ask_key(&self.id);
        if let Some(old) = previous {
            w.pred_present(old)?;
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
    Relay(Vec<u8>),
    Child {
        body: Vec<u8>,
        state: String,
        exchange: String,
    },
}

#[derive(Debug)]
struct PendingAsk {
    expires_at: u64,
    action: PublishAsk,
    previous: bool,
    bound: bool,
}

/// busbar's own ask state, as records: every operation is recorded here and written by the call.
struct RecordSeal<'a> {
    h: &'a Host,
    loaded: Option<&'a (String, AskState)>,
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
            Some((id, state)) if id == blob => {
                let mut state = state.clone();
                // Old ordinary relay legs selected values by configured name from merged
                // arguments. The bound request digest identifies the original inputs. An
                // accepted operator answer could never overwrite one of those inputs.
                if state.issued.is_none() {
                    if let (Some(leg), Some(params)) =
                        (state.upstream.as_mut(), self.original_params)
                    {
                        if let (Some(bag), Some(original)) =
                            (leg.answers.as_ref(), params.at("/arguments"))
                        {
                            let mut accepted = crate::ask::read::map_of(bag.as_bytes());
                            accepted.retain(|key, _| {
                                !crate::ask::read::has_member(original.as_bytes(), key)
                            });
                            leg.answers = (!accepted.is_empty()).then(|| Raw::of(&accepted));
                        }
                    }
                }
                Ok(state)
            }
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

/// The registration `member` and the synthetic address its path rides on (none for a stdio member): the url
/// is core's, so the plane states only the path core joins onto it (`Target.base_path`).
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
        call.wall_ns = h.now_ns();
        call.owner_deadline_ns = h.mono_ns().saturating_add(ASK_TTL_S * 1_000_000_000);
        match req.route {
            route::MCP | route::LINE => {}
            route::ADMIN_CONNECT | route::ADMIN_CHANGES | route::ADMIN_HEALTH => {
                return self.admin_request(req, call, out);
            }
            route::TASK_RUN => {
                // A task's continuation runs in the session of the `tasks/update` that resumed it, on the node
                // that received it (IF 8.6): nothing is delivered to this route.
                return self.unserved(
                    call,
                    out,
                    404,
                    "a task continues on the node that received its tasks/update; nothing is delivered here",
                );
            }
            _ => {
                return self.unserved(call, out, 501, "this route is not served by this build");
            }
        }
        // The `mcp-` fields last, so a message raised in a session drops them by truncation (flows).
        let mirrored = |name: &str| {
            name.get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mcp-"))
        };
        for mirrors in [false, true] {
            if mirrors {
                call.mirrored_at = call.fields.len();
            }
            for pair in req.headers.get() {
                if mirrored(pair.name.get()) != mirrors {
                    continue;
                }
                call.fields.push((
                    crate::cold::lower(pair.name.get()),
                    crate::cold::text(&String::from_utf8_lossy(pair.value.get())),
                ));
            }
        }
        // The origin first: a browser origin not on the operator's list (loopback included) is refused (the
        // DNS-rebinding defence). A request with no `Origin` is not a browser's.
        let mut origins = call.fields.iter().filter(|(n, _)| n == "origin");
        let origin = origins.next().map(|(_, v)| v.as_str());
        let repeated = origins.next().is_some();
        if repeated
            || origin.is_some_and(|o| {
                !busbar_contract::jsonrpc::origin_admitted(o, &self.resource.allowed_origins)
            })
        {
            call.stage = Stage::Answered;
            call.responded = true;
            wire::respond(
                out,
                crate::statement::STATUS_FORBIDDEN_ORIGIN,
                "application/json",
                crate::statement::forbidden_origin_body(),
            )?;
            return Ok(call);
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
            return Ok(call);
        }
        let mut value: Option<Value> = if body.is_empty() {
            None
        } else {
            crate::codec::wire_json::parse(body).ok()
        };
        call.project = req.flags & plane::RQ_PROJECT != 0;
        if line {
            call.carrier = req.carrier;
            if self.line_arrival(h, &mut call, &mut value, out)? {
                return Ok(call);
            }
        // The endpoint's session revisions: `initialize`, a request in a session, DELETE, the legacy stream.
        } else if self.session_arrival(h, req, &mut call, &value, out)? {
            return Ok(call);
        }
        self.proceed(h, &mut call, value.as_ref().map(Raw::of).as_ref(), out)?;
        Ok(call)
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
        s.raw.clear();
        s.status = 0;
        s.ladder = None;
        s.link = None;
        s.template = None;
        s.up_scope = None;
        if let Some(member) = s.listing_member().map(crate::cold::text) {
            return self.listing_upstream(s, &member, target, out);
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
            // Not the member this call names: core's walk moves on without dialling.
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
        // VERIFY-ON-CALL: a call admitted on a look lists its server's tools before anything of it is sent (an
        // attempt that starts again mid-look starts the look again).
        if let Some(look) = s.look.as_mut().filter(|look| {
            matches!(
                look.step,
                LookStep::Due | LookStep::Listing | LookStep::Judging
            )
        }) {
            look.step = LookStep::Listing;
            look.base = crate::cold::text(target.base_path.get());
            return self.look_upstream(s, &admitted, member, def, &url, out);
        }
        if s.look
            .as_ref()
            .is_some_and(|look| look.step == LookStep::Done)
        {
            // The look ended the call: nothing of it is sent.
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
        self.send_call(s, &admitted, member, def, template, out)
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
            plane::FROM_UPSTREAM => self.piece_from_upstream(h, s, exchange, flags, bytes, out),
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
                        let now = h.mono_ns();
                        if s.greeting_expired(now) {
                            self.channel_failed(
                                s,
                                out,
                                "the member did not complete MCP negotiation before its deadline",
                            )?;
                        } else {
                            if s.channel_runner_live() && s.runner_due.is_some_and(|due| now >= due)
                            {
                                s.runner_due = None;
                                wire::wake_at(out, s.child_deadline.unwrap_or(now))?;
                                self.task_tick(h, s, out)?;
                            } else {
                                wire::wake_at(out, s.greeting_wake(now))?;
                            }
                        }
                    }
                    Channel::Publishing(revision) if flags & plane::P_TIMER != 0 => {
                        s.child_revision = Some(revision);
                        self.channel_negotiated(h, s, out)?;
                        if let Some(due) = s.runner_due.filter(|_| s.channel_runner_live()) {
                            wire::wake_at(out, due)?;
                        }
                    }
                    _ => self.piece_from_core(h, s, flags, bytes, out)?,
                }
                if !responded && s.responded && s.waiting == 0 {
                    s.touch_legacy(out);
                }
                Ok(())
            }
            _ => Ok(()),
        }?;
        if held
            && !s.child_finished
            && s.parked.is_none()
            && s.awaiting.is_none()
            && !s.task.as_ref().is_some_and(|t| t.runner)
            && (s
                .probe
                .as_ref()
                .is_some_and(|probe| probe.outcome.is_some())
                || s.stage == Stage::AppsDone
                || s.responded && s.stage == Stage::Answered)
        {
            s.finish(out)?;
        }
        Ok(())
    }

    fn end(&self, _h: &Host, mut s: Call, out: &mut Out<'_>) -> Result<(), Fail> {
        // The call log, the audit row and the usage were written as the call settled. A probe's answer is
        // its listing: it served when the listing is a tool list, and a sighting tells the trust book.
        let Some(probe) = s.probe else {
            return Ok(());
        };
        let outcome = probe.outcome.unwrap_or_default();
        match &outcome {
            Sighting::Failed(reason) => wire::store_shared(
                out,
                &mut s.scratch,
                &admin::contact_key(&probe.name),
                admin::contact_value(reason),
                admin::CONTACT_TTL_S,
            )?,
            Sighting::Seen(_) => wire::delete_shared(out, &admin::contact_key(&probe.name))?,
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

    /// A hook's rewrite of the projected conversation, read back as the call's arguments. The call was
    /// admitted and its destinations judged before core ran the hooks, so the rewrite is admitted afresh
    /// under the same grants and trust, and every destination it names must be one already judged: a hook
    /// narrows or edits a call, it does not widen what the guard let through. A call in an ask exchange is
    /// bound to its arguments' digest and is not rewritten.
    fn rewrite(
        &self,
        _h: &Host,
        s: &mut Call,
        conversation: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let refuse = |why: &'static str| Fail::refused_because(refused::R_INVALID, why);
        let (Some(admitted), Some(params), Some(Disposition::Request { id, .. })) =
            (&s.admitted, &s.params, &s.disposition)
        else {
            return Err(refuse("this request holds no call to rewrite"));
        };
        if admitted.relay.is_some()
            || !admitted.entry.ask_caller.is_empty()
            || admitted.operator_answers.is_some()
            || admitted.roots_epoch.is_some()
        {
            return Err(refuse("a call in an ask exchange is not rewritten"));
        }
        let Some(rewritten) = crate::call::rewritten(params, conversation.get()) else {
            return Err(refuse("the rewrite does not fit a tool call"));
        };
        let entitled = &s.entitled;
        let admit = |kind: &str, name: &str| granted(entitled, kind, name);
        let fields = &s.fields;
        let header = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let trusted = &s.trusted;
        // A call admitted on a look is re-admitted on the same look: its attempt still sights the server and
        // asks the trust book before anything is sent (the rewrite cannot change the tool, checked below).
        let look = s.look.as_ref().filter(|look| look.step == LookStep::Due);
        let mut trust = |entry: &ToolEntry| {
            let verdict = trusted
                .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                .copied()
                .unwrap_or_else(|| u64::from(plane::DISTRUST_UNKNOWN));
            let on_look =
                look.is_some_and(|look| *look.server == *entry.server && look.tool == entry.tool);
            if on_look && verdict == u64::from(plane::DISTRUST_UNSIGHTED) {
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
        s.params = Some(rewritten);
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
        h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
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
        _req: &PlaneReq<'_>,
        what: u32,
        arg: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if what != plane::RENDER_REFUSAL {
            return Err(Fail::unsupported());
        }
        let (status, body) = core_refusal(arg.get());
        wire::respond(out, status, "application/json", &body)
    }

    /// The cold calls: the tick that steps what the line carriers hold, and the end of a carrier.
    async fn admin(
        &self,
        h: &'static Host,
        op: u32,
        arg: busbar_plugin_abi::need::ChainBytes,
    ) -> Result<busbar_plugin_abi::records::Reply, Fail> {
        let mut answer = busbar_plugin_abi::records::Reply::new();
        match op {
            plane::ADMIN_TICK => self.emit_owed(h, &mut answer)?,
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
        Ok(answer)
    }

    fn demux(
        &self,
        _h: &Host,
        key: Str<'_>,
        message: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // The message as the facade writes it (what a reply to it echoes), read in place.
        let Some(message) = crate::codec::wire_json::raw_of(message.get()) else {
            return Ok(());
        };
        let method = message.text_at("/method");
        let doc = message.as_bytes();
        let id = crate::codec::wire_json::at(doc, "/id")
            .filter(|id| !crate::codec::wire_json::is_null(doc, *id));
        match (method.as_deref(), id) {
            // A server's request (sampling, elicitation, roots): its id is the server's, so it carries no
            // slot. It belongs to the call now asking; the fallback is the protocol's own refusal.
            (Some(_), Some(_)) => {
                // With no call outstanding core writes this to the child: the refusal the call would have
                // written, or none (core drops it and counts) when it is too large to be one.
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
            // A resource of a member changed: every subscription watching that uri of that member (each is
            // registered under its `<server>\n<uri>`) hears it.
            (Some("notifications/resources/updated"), None) => {
                let uri = message.text_at("/params/uri");
                let key = uri.map(|uri| crate::held::signal_key(key.get(), &uri));
                if let Some(key) = key.filter(|k| (1..=128).contains(&k.len())) {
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
            // A member's progress on a call carries busbar's own token, `busbar-<slot>.<round>`: it goes
            // to the attachment holding that slot and does not complete its ask (no DX_FINAL).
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

fn is_notification(message: &Raw) -> bool {
    message.has("/method") && !message.has("/id")
}

/// Where this call's progress goes, or `None` when it has nowhere to go: the caller has its answer,
/// the call is a task's, or the request is in a session.
fn progress_to(s: &Call) -> Option<crate::call::ProgressTo> {
    if s.responded || s.task.is_some() {
        return None;
    }
    if s.line {
        return (s.carrier != 0).then_some(crate::call::ProgressTo::Line(s.carrier));
    }
    if s.ses.is_some() {
        return None;
    }
    Some(crate::call::ProgressTo::Stream)
}

/// One relayed message, written: a line on the caller's carrier, or one event of its response,
/// which the first one begins.
fn write_progress(
    out: &mut Out<'_>,
    to: crate::call::ProgressTo,
    begun: &mut bool,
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
    }
}

/// The progress messages the member's event-stream answer has completed so far, relayed in order.
fn relay_stream(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(to) = progress_to(s) else {
        return Ok(());
    };
    let Some(caller) = s.admitted.as_ref().and_then(|a| a.progress_token.as_ref()) else {
        return Ok(());
    };
    let mut begun = s.progress.streaming();
    crate::call::progress_frames_bounded(&s.raw, &mut s.progress, caller, to, &mut |frame| {
        write_progress(out, to, &mut begun, frame)
    })?;
    if begun {
        s.progress.begin_stream();
    }
    Ok(())
}

/// One message of a stdio member that is a progress notification, relayed when it is this call's.
fn relay_message(s: &mut Call, message: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(to) = progress_to(s) else {
        return Ok(());
    };
    let Some(caller) = s.admitted.as_ref().and_then(|a| a.progress_token.as_ref()) else {
        return Ok(());
    };
    let mut begun = s.progress.streaming();
    if let Some(frame) = s.progress.frame(message, caller, to) {
        write_progress(out, to, &mut begun, frame)?;
    }
    if begun {
        s.progress.begin_stream();
    }
    Ok(())
}

/// `render(RENDER_REFUSAL)`: core's decision as a JSON-RPC error, its status and body. When core
/// lends the refused request's body (a BODY record after the REFUSAL) the error answers that
/// request by its id, JSON-RPC 2.0 section 5; else, and for a body whose id cannot be read, the id
/// is null.
fn core_refusal(arg: &[u8]) -> (u32, Vec<u8>) {
    let (status, text) = refusal_of(arg);
    let id = Records::new(arg)
        .flatten()
        .find(|rec| rec.tag == tag::BODY)
        .and_then(|rec| crate::tool_arrival::echoed_id(rec.body));
    let refusal = Refusal {
        status,
        id,
        code: crate::codec::CODE_REFUSED,
        message: text.into(),
        data: None,
    };
    (status, refusal.body())
}

/// A REFUSAL record's status and text (a core decision, IF 8.6); 503 when the bytes are not one.
fn refusal_of(bytes: &[u8]) -> (u32, String) {
    for rec in Records::new(bytes).flatten() {
        if rec.tag == tag::REFUSAL {
            if let Ok((head, text)) = rec.pod_tail::<RefusalRec>() {
                return (
                    head.status.clamp(400, 599),
                    crate::cold::owned!("{}", String::from_utf8_lossy(text)),
                );
            }
        }
    }
    (503, crate::cold::owned!("the request could not be served"))
}

impl Mcp {
    /// One message decided as the stateless dispatch decides it (a session's raised message too).
    fn proceed(
        &self,
        h: &Host,
        call: &mut Call,
        message: Option<&Raw>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let line = call.line;
        // The headers a message's own fields imply are decided under, ahead of the caller's.
        let mut mirrored = crate::client::jsonrpc::Headers::default();
        if let Some(message) = message {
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
        call.params = message.and_then(|m| m.at("/params"));
        call.disposition = Some(disposition);
        if call.project
            && matches!(&call.disposition, Some(Disposition::Request { row, .. }) if row.op == OP_TOOL_CALL)
        {
            Self::project(call.params.as_ref(), out)?;
        }
        self.gather(h, call, out)?;
        Ok(())
    }

    /// An operator trust verb. An unregistered name is `404` before anything else; a `passthrough`
    /// registration refuses `connect` with `400` before any contact (its credential belongs to a caller and an
    /// operator's refresh has none); `connect` forwards to the member to fetch its live list, `changes` and
    /// `health` read the trust book's state and contact nothing.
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
                == Some(busbar_contract::config::UpstreamCreds::Passthrough)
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
            // The operator's sighting fetch of the server's live list (W_SIGHT): core walks it as a
            // sighting (TGT_SIGHT), so a server the trust book holds unapproved is reached for its
            // `tools/list`; without it core verifies the FORWARD as any call and refuses it.
            wire::forward(out, &name, false)?;
            out.put_fact(plane::W_SIGHT, 1)?;
            call.stage = Stage::Forwarded;
        } else {
            wire::trust_state(out, 0, &name)?;
            // The trust book keeps no failed contact: the plane's own record of it is read beside the state.
            wire::lookup_shared(out, &admin::contact_key(&name))?;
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

    /// The trust book's state arrived: render the verb's view (a `connect` renders the contact it just made).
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

    /// Exchange 0 of a `tools/list` fetch (an operator `connect`, or a probe) for `member`: the member's
    /// listing over HTTP, or its stdio channel attached first.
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
        crate::client::jsonrpc::tools_list(&mut list, &url, admin::LISTING_ID, None);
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
        out.put(tag::UP_BODY, &list.body)?;
        s.template = Some(crate::call::OutboundCall {
            verb: "POST",
            target: path.into(),
            fields: list.headers.into_rows(),
            body: list.body,
        });
        Ok(())
    }

    /// A listing's member named a next page: ask for it on the next exchange (HTTP, `UP_NEW`), or as the next
    /// message on its channel (stdio, whose ID carries the slot and operation ordinal).
    fn listing_next(&self, s: &mut Call, cursor: &str, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.channel != Channel::None {
            let id = s.next_child_id()?;
            let mut page = crate::client::jsonrpc::OutboundRequest::default();
            crate::client::jsonrpc::tools_list_page(&mut page, "", &id, cursor);
            return self.channel_read_request(s, page.body, out);
        }
        Self::listing_http_page(s, cursor, out)
    }

    fn listing_http_page(s: &mut Call, cursor: &str, out: &mut impl Writer) -> Result<(), Fail> {
        let id = s.pages.next_id();
        let mut page = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list_page(&mut page, &s.listing_url, &id, cursor);
        // The negotiated dialect remains in force even if the member did not issue a session ID.
        let climb = s
            .ladder
            .as_ref()
            .filter(|climb| climb.rung() == crate::ladder::Rung::Calling);
        if let Some(climb) = climb {
            page = climb.lower(page);
        }
        // A look's pages are numbered from LOOK_PAGES on, clear of every exchange the call itself may use.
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
        // A look's page goes where its first page came to: on the `2024-11-05` stream the look holds, or in the
        // member session it opened (or rode); otherwise stateless, as it was asked.
        // A stream that ended while held carries nothing more: the page goes stateless, read as the first was.
        let lowered = if let Some(link) = s.link.as_mut() {
            let carried = link.carry(&page, true);
            if carried.is_none() {
                s.link = None;
            }
            carried
        } else if climb.is_none() && Self::looking(s) {
            s.kept
                .as_ref()
                .map(|(revision, session)| crate::ladder::in_session(&page, *revision, session))
        } else {
            None
        };
        let page = lowered.as_ref().unwrap_or(&page);
        out.put_text(generic::H_METHOD, page.verb)?;
        out.put_text(generic::H_PATH, &page.target)?;
        if let Some(scope) = &s.listing_scope {
            out.put_text(tag::UP_SCOPE, scope)?;
        }
        for (name, value) in &page.fields {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &page.body)?;
        s.raw.clear();
        s.failed = false;
        Ok(())
    }

    /// The exact emitted child ID, or the page number over HTTP.
    fn listing_sent_id(s: &Call) -> Raw {
        let page = s.pages.next_id();
        if s.channel != Channel::None {
            s.child_expected.clone().unwrap_or_else(Raw::null)
        } else {
            Raw::of(&page)
        }
    }

    /// One page of a listing answered: the next asked for, or the listing's outcome.
    fn listing_page(
        &self,
        h: &Host,
        s: &mut Call,
        status: u32,
        raw: &[u8],
        sse: bool,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let sent = Self::listing_sent_id(s);
        match s.pages.take(status, raw, sse, &sent) {
            admin::Page::More(cursor) => self.listing_next(s, &cursor, out),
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
        // A look's session stays with the call it serves (the call follows in it); a member listing's is
        // released before its sighting is published.
        let looking = Self::looking(s);
        if !looking {
            if let Some(link) = s.link.as_mut().filter(|link| link.held()) {
                wire::up_cut(out)?;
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
            let next = climb.called(crate::ladder::Answer {
                status: s.status,
                raw: Vec::new(),
                sse: false,
            });
            self.after(h, s, next, out)
        } else {
            self.listing_done(s, sighting, out)
        }
    }

    /// The member's channel is attached: send the listing, its next attachment-local ID.
    fn channel_listing(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let mut list = crate::client::jsonrpc::OutboundRequest::default();
        let id = s.next_child_id()?;
        crate::client::jsonrpc::tools_list_id(&mut list, "", &id, None);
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

    /// The member's HTTP answer to the listing, piece by piece: no attempt verdict is given (a failed contact is
    /// the view's `error`, never a retry or a refusal), the fetch ends with its body. A look's whole answer is
    /// read as the call's conversation reads one (`answered`): a member that refuses the stateless revision is
    /// climbed to, and the answer the climb comes to is the page.
    fn listing_piece(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_HEAD != 0 {
            let (status, content_type, _) = read_head(bytes, s.wall_ns);
            let Some(status) = status else {
                s.failed = true;
                return self.listing_finish(
                    h,
                    s,
                    Sighting::Failed(crate::cold::owned!("the upstream head carried no status")),
                    out,
                );
            };
            s.status = status;
            s.sse = content_type.starts_with("text/event-stream");
            return Ok(());
        }
        if s.failed {
            return Ok(());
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
            if s.raw.len().saturating_add(bytes.len()) > ANSWER_MAX {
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
            s.raw.extend_from_slice(bytes);
        }
        if flags & plane::P_END != 0 {
            let raw = std::mem::take(&mut s.raw);
            if Self::looking(s) {
                return self.answered(h, s, exchange, raw, out);
            }
            let (status, sse) = (s.status, s.sse);
            // Connect is the operator's lifecycle discovery, not merely a catalogue read.
            // A permissive session peer can return a valid list before initialize. Discover
            // its handshake here even then; ordinary probes and verify-on-call keep their
            // stateless fast path, and an HTTP/application refusal is never retried for this.
            let discover = s.ladder.is_none()
                && s.admin
                    .as_ref()
                    .is_some_and(|job| job.verb == Verb::Connect)
                && s.pages.read() == 0
                && crate::ladder::listed(status, &raw, sse);
            if s.ladder.is_none() && (crate::ladder::begins(status, &raw) || discover) {
                if let Some(template) = s.template.take() {
                    let (climb, initialize) = crate::ladder::Ladder::start(
                        template,
                        crate::ladder::Answer { status, raw, sse },
                    );
                    s.ladder = Some(climb);
                    return self.send_rung(h, s, &initialize, out);
                }
            }
            return self.listing_page(h, s, status, &raw, sse, out);
        }
        Ok(())
    }

    /// A listing has its outcome. A probe keeps it for `end`. A `connect` tells the trust book what the member
    /// offered, then asks the trust book's state to render the view over it.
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
        // The trust book keeps a sighting, not a failure: the failed contact is the plane's own record, which
        // `changes` and `health` read, and a contact that succeeded deletes.
        match &sighting {
            Sighting::Failed(reason) => wire::store_shared(
                out,
                &mut s.scratch,
                &admin::contact_key(&job.name),
                admin::contact_value(reason),
                admin::CONTACT_TTL_S,
            )?,
            _ => wire::delete_shared(out, &admin::contact_key(&job.name))?,
        }
        job.sighting = sighting;
        wire::trust_state(out, 0, &job.name)?;
        s.waiting |= wait::TRUST;
        s.stage = Stage::Viewing;
        Ok(())
    }

    /// The call bound for `member` at `url`, as the client dialect builds it; `None` when it cannot be.
    fn template(
        &self,
        s: &Call,
        admitted: &AdmittedCall,
        member: &str,
        def: &McpServerDefCfg,
        url: &str,
    ) -> Option<crate::call::OutboundCall> {
        let continuation = admitted.relay.as_ref().map(|r| &r.continuation);
        outbound(admitted, member, def, url, s.round, continuation)
    }

    /// The call itself, built (`template`): on the attempt's exchange 0, or (after a look) on [`LOOK_CALL`],
    /// whose `UP_NEW` the caller stated first.
    fn send_call(
        &self,
        s: &mut Call,
        admitted: &AdmittedCall,
        member: &str,
        def: &McpServerDefCfg,
        template: crate::call::OutboundCall,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let continuation = admitted.relay.as_ref().map(|r| &r.continuation);
        // A look that held the member's `2024-11-05` stream: the call rides it, its answer read from the stream.
        // A session this caller's last call to the member (or the look) opened and kept: the call goes out in
        // it at once. Otherwise the template itself is what is sent: it is read here, not copied.
        let carried = s
            .link
            .as_mut()
            .and_then(|link| link.carry(&template, false));
        let lowered;
        let call = if let Some(carried) = carried {
            lowered = carried;
            &lowered
        } else if let Some((revision, session)) = s.kept.clone().filter(|_| continuation.is_none())
        {
            let (climb, resumed) =
                crate::ladder::Ladder::resume(template.clone(), revision, session);
            s.ladder = Some(climb);
            lowered = resumed;
            &lowered
        } else {
            &template
        };
        out.put_text(generic::H_METHOD, call.verb)?;
        out.put_text(generic::H_PATH, &call.target)?;
        // The scope this call asks the member's token for (round 22): derived, never configured.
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
        s.progress.sent(&call.body);
        s.sent_bytes = s.sent_bytes.saturating_add(call.body.len() as u64);
        // A member that refuses the stateless revision is climbed to with this request as the template.
        s.template = Some(template);
        Ok(())
    }

    /// A look at the call's server is reading its tool list.
    fn looking(s: &Call) -> bool {
        s.look
            .as_ref()
            .is_some_and(|look| look.step == LookStep::Listing)
    }

    /// Exchange 0 of a look: the server's `tools/list` (its further pages follow from [`LOOK_PAGES`] on), asked
    /// under the scope the call itself asks the member's token for: the caller's own reach, never the
    /// registration's.
    fn look_upstream(
        &self,
        s: &mut Call,
        admitted: &AdmittedCall,
        member: &str,
        def: &McpServerDefCfg,
        url: &str,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut list = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list(&mut list, url, admin::LISTING_ID, None);
        let template = crate::ladder::posted(list);
        // The listing rides the member's session as the call would: in the session this caller's last call
        // kept, or stateless first, climbing the ladder (or opening the `2024-11-05` link) when the member
        // refuses it. The call itself follows in whatever session the look comes to.
        s.ladder = None;
        s.link = None;
        let lowered;
        let list = match s.kept.as_ref() {
            Some((revision, session)) => {
                let (climb, resumed) =
                    crate::ladder::Ladder::resume(template.clone(), *revision, session.clone());
                s.ladder = Some(climb);
                lowered = resumed;
                &lowered
            }
            None => &template,
        };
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
        // A member that refuses the stateless listing is climbed to with the listing as the template.
        s.template = Some(template);
        Ok(())
    }

    /// A look's listing has its outcome. A whole tool list is SIGHTed (each tool hashed from the definition the
    /// server sent) and the trust book is asked about the called tool at that sighting; a listing that failed,
    /// or one busbar cannot sight, refuses the call with nothing of it sent.
    fn look_listed(
        &self,
        s: &mut Call,
        sighting: &Sighting,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let Some(look) = s.look.as_mut() else {
            return Ok(());
        };
        look.observation = self
            .freshness
            .get(&look.server)
            .and_then(super::Freshness::invalidate);
        s.checked_digest = None;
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
                    .get(&look.tool)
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

    /// The trust book's word on the tool a look just sighted: only `DISTRUST_NONE` sends the call, on
    /// [`LOOK_CALL`]; any other verdict refuses it in the admission's own words, with nothing of it sent.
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
        let built = member_def(self, &member, &base)
            .and_then(|(def, url)| Some((def, self.template(s, &admitted, &member, def, &url)?)));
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
                self.freshness.get(&look.server),
                look.observation,
                s.checked_digest,
            ) {
                fresh.passed(observation, &look.tool, digest, look.at);
            }
        }
        let template = if admitted.relay.is_none() {
            s.ladder
                .as_ref()
                .and_then(|climb| climb.lower_idless(&template))
                .unwrap_or(template)
        } else {
            template
        };
        // The listing's exchanges are over: the call's own answer is read afresh. The look's ladder has done
        // its work (the session it came to is `kept`); only a `2024-11-05` stream it still holds goes on, for
        // the call to ride.
        s.ladder = None;
        if !s.link.as_ref().is_some_and(crate::link::Link::held) {
            s.link = None;
        }
        s.raw.clear();
        s.status = 0;
        s.sse = false;
        s.failed = false;
        if s.task
            .as_ref()
            .is_some_and(|t| t.live && !t.may_send(h.mono_ns()))
        {
            return self.task_send_stopped(s, out);
        }
        out.put_pod(
            tag::UP_NEW,
            &UpNew {
                exchange: LOOK_CALL,
                carrier: plane::CARRIER_DEFAULT,
                outbound: plane::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )?;
        self.send_call(s, &admitted, &member, def, template, out)
    }

    /// Record a refusal before tool dispatch. A runner settles the task as failed.
    fn refuse_before_dispatch(
        &self,
        s: &mut Call,
        refusal: &Refusal,
        line: Option<&CallLine>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // A `2024-11-05` stream the look held for the call is let go: nothing of the call is sent.
        if s.link.take().is_some_and(|link| link.held()) {
            wire::up_cut(out)?;
        }
        if let Some(line) = line {
            self.record_line(out, &mut s.scratch, line)?;
        }
        s.refuse(out, refusal)
    }

    /// An admin or continuation route this build does not serve: a JSON answer in its own words.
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

    /// The projection a hook screens a `tools/call` on: size facts and the conversation (`RQ_PROJECT`).
    fn project(params: Option<&Raw>, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(params) = params else {
            return Ok(());
        };
        projection::project(params, |p, conversation| -> Result<(), Fail> {
            out.put_fact(fact::PJ_TOTAL_CHARS, p.total_chars)?;
            out.put_fact(fact::PJ_MESSAGE_COUNT, p.messages)?;
            out.put_fact(fact::PJ_TOOL_COUNT, p.tools)?;
            out.put_fact(fact::PJ_SYSTEM_CHARS, p.system_chars)?;
            out.put_fact(fact::PJ_STREAM, 0)?;
            // The arguments as JSON text read back whole by `call::rewritten`: the conversation is lossless.
            out.put_fact(fact::PJ_TEXT_COMPLETE, 1)?;
            out.put(generic::CONVERSATION, conversation)?;
            Ok(())
        })
        .unwrap_or(Ok(()))
    }

    /// State what core must answer before the request can be: grants, trust, a presented ask state.
    pub(crate) fn gather(&self, h: &Host, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        call.roots_epoch = RootsEpoch::Missing;
        let Some(Disposition::Request { row, id }) = call.disposition.clone() else {
            return Ok(());
        };
        if row.op == OP_TASK_GET || row.op == OP_TASK_UPDATE || row.op == OP_TASK_CANCEL {
            return self.task_gather(h, call, out, row.op, &id);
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
                // A member bound to the token exchange states the scope its caller may reach: every tool
                // of the member the caller is granted.
                let def = self.section.servers.get(&*entry.server);
                if def.is_some_and(|d| d.exchanges_token) {
                    for twin in self.catalogue.tools_of(&entry.server) {
                        call.ask_grant(out, SCOPE_TOOL, &twin.namespaced)?;
                    }
                    // Whether that grant is the wildcard: then the scope is the one tool called, never all.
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
                call.trusts
                    .push((entry.server.to_string(), entry.tool.clone()));
                call.waiting |= wait::TRUST;
                // The session this caller's last call to the member opened and kept, if it kept one.
                wire::lookup_caller(out, &crate::ladder::kept_key(&entry.server))?;
                call.waiting |= wait::LOOKUP;
            }
            // The epoch an ask state is sealed under, and a presented one is judged against.
            wire::lookup_caller(out, crate::roots::KEY)?;
            call.waiting |= wait::LOOKUP;
            if let Some(state) = call
                .params
                .as_ref()
                .and_then(|p| p.text_at("/requestState"))
            {
                wire::lookup_caller(out, &ask_key(&state))?;
                call.loaded = Some((crate::cold::text(&state), placeholder_state()));
                call.waiting |= wait::LOOKUP;
            }
        } else {
            for (kind, name) in self.catalogue.grants() {
                call.ask_grant(out, kind, name)?;
            }
            // A prompt may ask its caller first, as a tool may: the roots epoch its ask is sealed under, and the
            // state a retry presents.
            if row.op == OP_PROMPT_GET {
                wire::lookup_caller(out, crate::roots::KEY)?;
                call.waiting |= wait::LOOKUP;
                if let Some(state) = call
                    .params
                    .as_ref()
                    .and_then(|p| p.text_at("/requestState"))
                    .map(|state| crate::cold::text(&state))
                {
                    wire::lookup_caller(out, &ask_key(&state))?;
                    call.loaded = Some((state, placeholder_state()));
                }
            }
            // A listing hides the tools the trust book holds quarantined or changed: ask it about each.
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

    /// Core's answers: lookup hits, entitlement answers, trust verdicts, the redeeming commit, destination verdicts.
    fn piece_from_core(
        &self,
        h: &Host,
        s: &mut Call,
        mut flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut committed = None;
        if flags & plane::P_COMMITTED != 0 {
            let batch = read_committed(bytes);
            committed = batch.awaited;
            if let Some(applied) = batch.heartbeat {
                self.task_heartbeat(h, s, out, applied)?;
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
                        if pending.expires_at > s.wall_ns / 1_000_000_000
                            && (!matches!(&pending.action, PublishAsk::Child { .. })
                                || s.owner_ttl(h.mono_ns()) > 0)
                        {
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
                let refusal = ask_refusal_for(s, why);
                if s.parked.is_some() {
                    self.hand_over(s, out, refusal.status, &refusal.body())?;
                    return s.finish(out);
                }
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
        // A held stream, an HTTP subscription or a line subscription's watcher: its own timer, announcements
        // and re-asked grants.
        if s.hold.is_some() || s.listen.is_some() || s.watch.is_some() {
            streams::absorb(s, bytes);
            if flags & plane::P_ENTITLE != 0 {
                s.waiting &= !wait::ENTITLE;
            }
            if flags & plane::P_TRUST != 0 {
                s.waiting &= !wait::TRUST;
            }
            return if s.listen.is_some() {
                self.listen_piece(h, s, flags, bytes, out)
            } else if s.watch.is_some() {
                self.watch_piece(h, s, flags, out)
            } else {
                self.stream_piece(h, s, flags, bytes, out)
            };
        }
        if s.stage == Stage::Session {
            return self.session_core(h, s, flags, committed.map(|done| done.outcome), bytes, out);
        }
        if flags & plane::P_EXHAUSTED != 0 {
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
        if s.apps.is_some() && s.stage != Stage::AppsMap {
            return self.apps_core(h, s, flags, bytes, out);
        }
        if flags & plane::P_CHANNEL != 0 {
            return self.channel_attached(h, s, bytes, out);
        }
        if flags & plane::P_CLIENT_GONE != 0 {
            // The caller that continues a relayed exchange went away: nobody is left to answer.
            return if s.awaiting.is_some() {
                s.awaiting = None;
                s.finish(out)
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
                    } else if key.starts_with(b"ups/") {
                        s.kept = crate::ladder::kept_of(value);
                    } else if let Some(job) = s.apps.as_mut().filter(|j| key == j.key.as_bytes()) {
                        job.mapping = json::parse(value).ok();
                    } else if let Some((id, _)) = s
                        .loaded
                        .as_ref()
                        .filter(|(id, _)| key == ask_key(id).as_bytes())
                    {
                        if let Ok(state) = json::parse::<AskState>(value) {
                            let id = id.clone();
                            s.loaded = Some((id, state));
                            miss_lookup = false;
                        }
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
        if let Some(job) = s.admin.as_mut() {
            if let Some((verdict, tail)) = admin::read_state(bytes, 0) {
                job.trust_verdict = Some(verdict);
                job.trust_tail.clear();
                job.trust_tail.extend_from_slice(tail);
            }
            if let Some(failure) = admin::read_contact(bytes, &admin::contact_key(&job.name)) {
                job.failure.clear();
                job.failure.push_str(failure);
            }
        }
        if miss_lookup {
            // The state is unknown, spent or expired: no hit leaves the placeholder, which opens to nothing.
            s.loaded = s.loaded.take().map(|(id, _)| (id, placeholder_state()));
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
        // A task this session runs, its call out: the runner's clock, its read of the task, its settle.
        if s.task.as_ref().is_some_and(|t| t.live) {
            if flags & plane::P_COMMITTED != 0 {
                return self.task_settled(s, out, task_outcome);
            }
            if flags & plane::P_TIMER != 0 {
                s.runner_due = None;
                return self.task_tick(h, s, out);
            }
            if flags & plane::P_LOOKUP != 0 {
                return self.task_tick_read(h, s, out);
            }
            return Ok(());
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
                    let refusal = ask_refusal_for(s, why);
                    s.refuse(out, &refusal)
                }
            },
            Stage::Judging => self.after_judge(h, s, out),
            Stage::Viewing => self.render_view(s, out),
            Stage::AppsMap => self.apps_check_access(s, out, Stage::AppsGrant),
            _ => Ok(()),
        }
    }

    /// Whether any member has the Apps gateway enabled (it is off unless an operator turns it on).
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

    /// A `resources/read` of a published `ui://` URI: its mapping record is read back first.
    fn apps_gather(
        &self,
        call: &mut Call,
        out: &mut Out<'_>,
        key: String,
        published: String,
    ) -> Result<(), Fail> {
        call.stage = Stage::AppsMap;
        wire::lookup_caller(out, &key)?;
        call.waiting |= wait::LOOKUP;
        call.apps = Some(AppsJob {
            key,
            published,
            mapping: None,
            pending: None,
        });
        Ok(())
    }

    /// The `ui://` read refused (`403`).
    fn apps_refused(s: &mut Call, out: &mut Out<'_>, why: &str) -> Result<(), Fail> {
        let id = match &s.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => Raw::null(),
        };
        let refusal = crate::call::error(
            403,
            &id,
            crate::codec::CODE_REFUSED,
            crate::cold::owned!("{why}"),
            None,
        );
        s.refuse(out, &refusal)
    }

    /// The mapped tool must still be visible in this session and match the published identity.
    fn apps_entry(&self, s: &Call) -> Option<&ToolEntry> {
        let job = s.apps.as_ref()?;
        let mapping = job.mapping.as_ref()?;
        let scope = s.apps_scope(self.catalogue.generation());
        let entry = self.catalogue.tool(&mapping.tool)?;
        let def = self.section.servers.get(&*entry.server)?;
        (entry.visible_to(|entry| self.app_sees(s, entry))
            && scope.matches(&job.published, mapping, entry, &def.apps))
        .then_some(entry.as_ref())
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
            s.ask_grant_at(out, SCOPE, &entry.server, start)?;
            s.ask_grant_at(out, SCOPE_TOOL, &entry.namespaced, start)?;
            wire::trust_serves(out, start, &entry.server, &entry.tool, None)
        })();
        if let Err(error) = requested {
            s.close_apps();
            return Err(error);
        }
        s.trusts
            .push((entry.server.to_string(), entry.tool.clone()));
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
        if s.stage == Stage::Forwarded && s.channel == Channel::Attaching {
            if flags & plane::P_ERROR != 0 {
                return Self::apps_refused(s, out, "UI resource read failed.");
            }
            if flags & plane::P_CHANNEL != 0 {
                return self.channel_attached(h, s, bytes, out);
            }
        }
        let start = match s.stage {
            Stage::AppsGrant => 0,
            Stage::AppsRelease => APPS_RELEASE_CHECK_START,
            _ => return Ok(()),
        };
        let mut completed = 0;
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
            return self.apps_granted(s, out);
        }
        Ok(())
    }

    /// Forward once at admission, or release a validated body once both fresh verdict classes arrive.
    fn apps_granted(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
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
            let Some(body) = s.apps.as_mut().and_then(|job| job.pending.take()) else {
                return Self::apps_refused(s, out, "UI resource read failed.");
            };
            return s.answer(out, 200, &body);
        }
        if let Err(error) = wire::forward(out, &entry.server, false) {
            s.close_apps();
            return Err(error);
        }
        s.stage = Stage::AppsForwarded;
        s.touch_legacy(out);
        Ok(())
    }

    /// Exchange 0 of the relayed read: the member's `resources/read` of its own URI.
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
        // A stdio member's UI resource is read on its channel, once attached (`channel_apps_read`).
        if def.transport == Some(ServerTransport::Stdio) {
            return Err(Fail::unsupported());
        }
        let id = match &s.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => Raw::null(),
        };
        let effective = s
            .apps_scope(self.catalogue.generation())
            .effective(&def.apps);
        let request = crate::apps_flow::read_request(&url, &id, mapping, &effective);
        out.put_text(generic::H_METHOD, "POST")?;
        out.put_text(generic::H_PATH, &crate::call::into_path(request.url))?;
        for (name, value) in &request.headers {
            out.put_pair(generic::PAIR, name, value.as_bytes())?;
        }
        out.put(tag::UP_BODY, &request.body)?;
        s.stage = Stage::Forwarded;
        Ok(())
    }

    /// The member's HTTP answer to the relayed read, piece by piece; its end validates it for release.
    fn apps_piece(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        const FAILED: &str = "UI resource read failed.";
        if flags & plane::P_HEAD != 0 {
            let (status, content_type, _) = read_head(bytes, s.wall_ns);
            s.status = status.unwrap_or(0);
            s.sse = content_type.starts_with("text/event-stream");
            return Ok(());
        }
        if s.failed || s.responded {
            return Ok(());
        }
        if flags & plane::P_ERROR != 0 {
            s.failed = true;
            return Self::apps_refused(s, out, FAILED);
        }
        if flags & plane::P_BODY != 0 {
            if s.raw.len().saturating_add(bytes.len()) > ANSWER_MAX {
                s.failed = true;
                return Self::apps_refused(
                    s,
                    out,
                    "UI upstream response exceeds the wire byte bound.",
                );
            }
            s.raw.extend_from_slice(bytes);
        }
        if flags & plane::P_END == 0 {
            return Ok(());
        }
        let raw = std::mem::take(&mut s.raw);
        let sent = match &s.disposition {
            Some(Disposition::Request { id, .. }) => id.clone(),
            _ => Raw::null(),
        };
        self.apps_finish(s, &raw, &sent, out)
    }

    /// The member's channel is attached: the read of the UI resource, under its next attachment-local ID.
    fn channel_apps_read(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(mapping) = s.apps.as_ref().and_then(|a| a.mapping.clone()) else {
            return Ok(());
        };
        let Some(cfg) = self.section.servers.get(&mapping.server).map(|d| &d.apps) else {
            return Self::apps_refused(s, out, "UI resource read failed.");
        };
        let id = s.next_child_id()?;
        let effective = s.apps_scope(self.catalogue.generation()).effective(cfg);
        let request = crate::apps_flow::read_request("", &id, &mapping, &effective);
        s.channel = Channel::ReadingApp;
        self.channel_read_request(s, request.body, out)
    }

    /// The member's whole answer to the relayed read (`sent` = the id it was asked under): judged against the
    /// approved policy and held under the published URI for the final access decision, or refused.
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
        match read {
            Ok(body) => {
                self.apps_check_access(s, out, Stage::AppsRelease)?;
                if let Some(job) = s.apps.as_mut() {
                    job.pending = Some(body);
                }
                Ok(())
            }
            Err(why) => Self::apps_refused(s, out, &why),
        }
    }

    /// Write the mapping records a rewritten document needs, in the caller's scope.
    fn apps_records(
        out: &mut Out<'_>,
        buf: &mut Vec<u8>,
        mappings: &[(String, crate::apps_flow::Mapping)],
    ) -> Result<(), Fail> {
        for (key, mapping) in mappings {
            let value = json::to_vec(mapping).map_err(|_| Fail::unsupported())?;
            wire::store_caller(out, buf, key, &value, crate::apps_flow::RECORD_TTL_S)?;
        }
        Ok(())
    }

    /// A `tools/list` answer, with each Apps tool's metadata stated for this caller.
    fn apps_listing(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        status: u32,
        body: &[u8],
    ) -> Result<(), Fail> {
        if status != 200 || !self.apps_on() {
            return s.answer(out, status, body);
        }
        let projected = crate::apps_flow::project_list(
            body,
            s.apps_scope(self.catalogue.generation()),
            |name| {
                let entry = self.catalogue.tool(name)?;
                let def = self.section.servers.get(&*entry.server)?;
                Some(crate::apps_flow::Listed {
                    server: &entry.server,
                    apps: &def.apps,
                    meta: entry.meta.as_ref(),
                })
            },
        );
        match projected {
            Ok(done) => {
                Self::apps_records(out, &mut s.scratch, &done.mappings)?;
                s.answer(out, 200, &done.body)
            }
            Err(why) => Self::apps_refused(s, out, &why),
        }
    }

    /// A `tools/call` answer of an Apps member: its UI references published for this caller, or the call refused.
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
        match crate::apps_flow::rewrite_reply(
            &body,
            &admitted.entry.server,
            &admitted.entry.namespaced,
            cfg,
            s.apps_scope(self.catalogue.generation()),
        ) {
            Ok(done) => {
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

    /// Everything core had to say first has been said: decide the request.
    fn evaluate(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.ses.as_ref().is_some_and(flows::Ses::opening) {
            return self.finish_open(h, s, out);
        }
        let Some(disposition) = s.disposition.clone() else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| granted(&entitled, kind, name);
        let Disposition::Request { row, id } = &disposition else {
            return Ok(());
        };
        if row.op == OP_SUBSCRIPTIONS_LISTEN {
            return self.listen_open(h, s, out);
        }
        if row.op != OP_TOOL_CALL {
            // A tool the trust book holds quarantined, or offered at another digest than approved, is not listed.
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
                &admit,
                hidden,
                |entry| self.app_sees(s, entry),
            );
            return match answered {
                Answer::Here { status, body } => {
                    if row.op == OP_TOOLS_LIST {
                        self.apps_listing(s, out, status, &body)
                    } else {
                        s.answer(out, status, &body)
                    }
                }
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
        if let Some(t) = s.task.as_ref().filter(|t| t.resume.is_some()) {
            if let Some(epoch) = t.inputs.as_ref().and_then(|inputs| inputs.roots_epoch) {
                if s.roots_epoch.predicate(Some(epoch)).is_err() {
                    return crate::task_flow::reject_changed_operator_task(s, out);
                }
            }
            if matches!(t.resume, Some(crate::task_flow::Resume::Relay(_))) {
                if let Some((_, seal)) = &s.loaded {
                    let leg_answers = seal.upstream.as_ref().and_then(|leg| leg.answers.as_ref());
                    let valid = match &t.inputs {
                        Some(inputs) => {
                            seal.issued.is_some()
                                && inputs.answers.as_ref() == leg_answers
                                && inputs.roots_epoch == seal.roots_epoch
                        }
                        None => {
                            seal.roots_epoch.is_none()
                                && !leg_answers.is_some_and(|answers| {
                                    t.unbound_relay()
                                        || self.projected_tool(s, &seal.capability).is_none_or(
                                            |entry| {
                                                crate::task_flow::operator_roots_present(
                                                    entry, answers, None,
                                                )
                                            },
                                        )
                                })
                        }
                    };
                    if !valid {
                        return crate::task_flow::reject_changed_operator_task(s, out);
                    }
                }
            }
        }
        // The admission reads the call's own head fields, params, presented state and principal where they
        // are: nothing of the call is copied to decide it.
        let fields = &s.fields;
        let header = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let trusted = &s.trusted;
        // The call's one wall reading decides whether its server is due a look, and is what a served look records.
        let looked_at = s.wall_ns;
        // VERIFY-ON-CALL: a tool the trust book approved but whose server it never sighted, or whose server this
        // instance last verified `verify_ttl` ago or longer (or never), is admitted on a look, and only on it: the
        // call's attempt sights the server's live tool list and asks the book again before anything of the call
        // is sent (`look_judged`). Every other verdict decides here, as it is.
        let mut looked: Option<Look> = None;
        let mut trust = |entry: &ToolEntry| {
            let verdict = trusted
                .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                .copied()
                .unwrap_or_else(|| u64::from(plane::DISTRUST_UNKNOWN));
            let served = verdict == u64::from(plane::DISTRUST_NONE);
            if (served || verdict == u64::from(plane::DISTRUST_UNSIGHTED))
                && looks_before_call(self, &entry.server)
            {
                // Dispatch rechecks freshness after this cached digest's serving answer.
                let cached = served && s.checked_digest.is_some();
                looked = Some(Look {
                    server: entry.server.to_string(),
                    tool: entry.tool.clone(),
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
                        go.operator_answers = inputs.answers.clone();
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

    /// STORE the ask states the seal minted, in the asking caller's scope.
    pub(crate) fn write_minted(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for mint in std::mem::take(&mut s.minted) {
            // Bound asks require a checked mint; task transactions may also consume them directly.
            if mint.roots.is_some() {
                return Err(Fail::unsupported());
            }
            wire::store_caller(
                out,
                &mut s.scratch,
                &ask_key(&mint.id),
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
                let Some((_, old)) = s.loaded.as_ref().filter(|(loaded, _)| loaded == id) else {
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
            wire::store_caller(
                out,
                &mut s.scratch,
                &ask_key(&mint.id),
                &mint.value,
                mint.ttl,
            )?;
            return self.published(h, s, out, action);
        }
        let previous = previous.map(ask_key);
        crate::commit_writer::with_writer(&mut s.scratch, |w| {
            mint.transition(w, previous.as_deref(), predicate)?;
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
            PublishAsk::Relay(body) => {
                if s.parked.is_some() {
                    // The final child response ended this native request. A retry of the newly
                    // sealed in-band leg is an independent tools/call.
                    self.hand_over(s, out, 200, &body)?;
                    s.finish(out)
                } else {
                    self.answer_input_required(h, s, out, &body)
                }
            }
            PublishAsk::Child {
                body,
                state,
                exchange,
            } => {
                if s.parked.is_some() {
                    self.hand_over(s, out, 200, &body)?;
                    if let Some(parked) = s.parked.as_mut() {
                        parked.state = state;
                        parked.rounds = parked.rounds.saturating_add(1);
                    }
                } else {
                    s.answer(out, 200, &body)?;
                    wire::detach(out, ASK_TTL_S, &exchange)?;
                    s.parked = Some(Parked {
                        exchange,
                        state,
                        waiter: false,
                        pending: Vec::new(),
                        rounds: 1,
                    });
                }
                Ok(())
            }
        }
    }

    /// busbar's own ask for one call: the pure decision, over records.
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

    /// The server's effective limit for ordinary caller asks.
    pub(crate) fn caller_ask_cap(&self, server: &str) -> u32 {
        self.section
            .servers
            .get(server)
            .and_then(|d| d.max_caller_ask_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_CALLER_ASK_ROUNDS)
    }

    /// busbar's own ask before `asked` (a tool's call, or a prompt's rendering): the pure decision, over records.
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
                retry.state == Some(id.as_str()) && state.roots_epoch.is_some()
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

    /// `prompts/get` of a prompt whose operator asks its caller first (or a retry presenting the state of that
    /// ask): the same exchange a tool's call runs, its state a record redeemed once, then the prompt renders.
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
            AskDecision::Proceed | AskDecision::Answered(..) => {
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

    /// The prompt renders: the caller's ask, if it had one, is answered and redeemed.
    fn prompt_render(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(Disposition::Request { id, .. }) = s.disposition.clone() else {
            return Ok(());
        };
        let entitled = s.entitled.clone();
        let admit = move |kind: &str, name: &str| granted(&entitled, kind, name);
        let written = s.params.as_ref();
        let rendered = crate::reads::prompt_named(&self.catalogue, &id, written, &admit)
            .and_then(|prompt| crate::reads::prompts_get(prompt, &id, written));
        match rendered {
            Ok(body) => s.answer(out, 200, &body),
            Err(refusal) => s.refuse(out, &refusal),
        }
    }

    /// The argument guard, first pass: collect every destination the arguments name.
    fn judge_phase(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.clone() else {
            return Ok(());
        };
        let mut found: Vec<String> = Vec::new();
        let _ = judge_arguments(admission, &mut |_, dest| {
            if !found.iter().any(|d| d == dest) {
                found.push(crate::cold::text(dest));
            }
            Some(u64::from(plane::DEST_ALLOWED))
        });
        if found.is_empty() {
            return self.after_judge(h, s, out);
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
            return self.after_judge(h, s, out);
        }
        Ok(())
    }

    /// The argument guard, second pass: the verdicts decide. A destination with no verdict is refused.
    fn after_judge(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(admission) = s.admission.take() else {
            return Ok(());
        };
        let judged = s.judged.clone();
        let verdict = judge_arguments(admission, &mut |_, dest| judged.get(dest).copied());
        match judge_http_continuation(verdict, &self.section) {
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
                wire::audit(
                    out,
                    &mut s.scratch,
                    plane::AUDIT_APPLIED,
                    "mcp_tool.call",
                    format_args!("mcp_tool:{}", admitted.entry.namespaced),
                )?;
                // A retry of a relayed ask is the next round of its exchange.
                if let Some(relay) = &admitted.relay {
                    s.round = relay.round;
                }
                s.admitted = Some(std::sync::Arc::new(admitted));
                s.stage = Stage::Forwarded;
                s.touch_legacy(out);
                Ok(())
            }
            other => {
                // Asked never reaches here: the first pass answered them.
                let _ = other;
                Ok(())
            }
        }
    }

    /// One call-log line: its audit row, written on core's own audit chain under the principal core
    /// verified. No host-chain STORE: core refuses an instance-wide (`LK_CHAIN`) write on a data unit,
    /// and the audit row already carries the call's outcome.
    pub(crate) fn record_line(
        &self,
        out: &mut Out<'_>,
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
        let apps = s
            .apps_scope(self.catalogue.generation())
            .effective(&def.apps);
        let grants = s
            .admitted
            .as_ref()
            .filter(|_| !s.line || !revision.has_sessions())
            .map(|a| crate::call::advertised(a, def))
            .unwrap_or_default();
        let empty = Raw::empty_object();
        let source = s.admitted.as_ref().map_or(&empty, |a| &a.capabilities);
        Some(greeting::capabilities(source, grants, &apps, revision))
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

    /// The channel attached (`P_CHANNEL`): greet it, or send the call.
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
        s.generation = attach.generation;
        s.child_joining = negotiated.is_some();
        if let Some((revision, features)) = negotiated {
            s.child_features = features;
            s.child_revision = Some(revision);
            s.child_capabilities = self.child_declaration(s, revision);
            if revision.has_sessions()
                || s.admitted
                    .as_ref()
                    .and_then(|a| a.relay.as_ref())
                    .is_some_and(|r| r.child.is_some())
            {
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
        let continuing = s
            .admitted
            .as_ref()
            .and_then(|a| a.relay.as_ref())
            .and_then(|r| r.child.clone());
        if let Some(child) = continuing {
            return self.channel_continue(h, s, &child, out);
        }
        let resources = s.apps.as_ref().is_some_and(|a| a.mapping.is_some());
        if resources && !s.child_features.resources || !resources && !s.child_features.tools {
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
        if s.apps_read() {
            Self::apps_refused(s, out, why)?;
        } else if s.listing_member().is_some() || Self::looking(s) {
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
        out: &mut Out<'_>,
        message: &impl serde::Serialize,
        flags: u32,
    ) -> Result<(), Fail> {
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
        if s.line {
            let settled = crate::call::upstream_failed(
                &admitted,
                "a reply on this line cannot resume the original child request",
            );
            return self.conclude(h, s, &admitted, settled, 0, out);
        }
        let member = &*admitted.entry.server;
        let def = self.section.servers.get(member);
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
            .and_then(|r| r.continuation.to_value().get("inputResponses").cloned());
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
            let id = &s.admitted.as_ref().ok_or_else(Fail::unsupported)?.id;
            let body = greeting::handoff_response(body, id).ok_or_else(Fail::unsupported)?;
            s.awaiting = None;
            wire::delete_caller(out, &key)?;
            s.answer(out, status, &body)?;
            return s.finish(out);
        }
        Ok(())
    }

    /// Send the admitted call on the attached channel, with the next attachment-local ID.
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
        if s.apps.as_ref().is_some_and(|a| a.mapping.is_some()) {
            return self.channel_apps_read(s, out);
        }
        // VERIFY-ON-CALL: a call admitted on a look lists its server's tools from the child before anything of
        // it is written (an attempt that attaches again mid-look starts the look again).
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
            // The look ended the call: nothing of it is written.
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
        s.channel = Channel::Calling;
        s.sent_bytes = s.sent_bytes.saturating_add(body.len() as u64);
        s.progress.sent(&body);
        self.channel_write(out, &body, plane::MSG_TEXT | plane::MSG_ASK)?;
        // A task's caller has its answer once the member has the call.
        self.task_respond(h, s, out)
    }

    /// The member's answer, piece by piece (IF 8.6 attempt rule).
    fn piece_from_upstream(
        &self,
        h: &Host,
        s: &mut Call,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.task.as_ref().is_some_and(|t| t.runner && t.settling) {
            return Ok(());
        }
        if s.apps_read() {
            return match (s.stage, s.channel, exchange) {
                (Stage::Forwarded, Channel::None, 0) => self.apps_piece(s, flags, bytes, out),
                (Stage::Forwarded, _, 1) if s.channel != Channel::None => {
                    self.piece_from_channel(h, s, flags, bytes, out)
                }
                _ => Ok(()),
            };
        }
        // Core's missing caller connection applies to every exchange of the admitted call,
        // including verification and session negotiation. Read it before those exchanges can
        // turn the refusal into a generic upstream failure. Consent grants no trust approval.
        if flags & plane::P_ERROR != 0 && !s.responded {
            if let Some(url) = crate::connect::required_url(bytes) {
                if let Some(admitted) = s.admitted.clone() {
                    s.failed = true;
                    if let Some(look) = s.look.as_mut() {
                        look.step = LookStep::Done;
                    }
                    let elicitation =
                        URL_SAFE_NO_PAD.encode(h.random::<16>().map_err(|_| Fail::unsupported())?);
                    let settled = crate::call::connect_required(&admitted, url, &elicitation);
                    return self.conclude(h, s, &admitted, settled, 0, out);
                }
            }
        }
        if s.channel != Channel::None {
            if exchange != 1 {
                return Ok(());
            }
            return self.piece_from_channel(h, s, flags, bytes, out);
        }
        // A look's listing, or a member listing, is read as a listing, on whichever exchange of the member's
        // session ladder or `2024-11-05` link it rides; while the trust book's word is owed, or once the look
        // refused the call, nothing the member sends is the call's (a held link's stream is still read, so it
        // keeps its place).
        if Self::looking(s) || s.listing_member().is_some() {
            if s.link.is_some() {
                return self.piece_from_link(h, s, exchange, flags, bytes, out);
            }
            let on_rung = if Self::looking(s) {
                s.ladder.is_some()
                    && matches!(
                        exchange,
                        crate::ladder::exchange::INITIALIZE
                            | crate::ladder::exchange::INITIALIZED
                            | crate::ladder::exchange::CLOSE
                    )
            } else {
                s.ladder
                    .as_ref()
                    .is_some_and(|c| c.rung() != crate::ladder::Rung::Calling)
            };
            if on_rung {
                return self.piece_from_rung(h, s, flags, bytes, out);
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
        if s.link.is_some() {
            return self.piece_from_link(h, s, exchange, flags, bytes, out);
        }
        if s.ladder.is_some() && exchange != 0 && exchange != crate::ladder::exchange::CALL {
            return self.piece_from_rung(h, s, flags, bytes, out);
        }
        if flags & plane::P_HEAD != 0 {
            let (status, content_type, retry_after) = read_head(bytes, s.wall_ns);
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
                    &crate::cold::owned!("the member answered {status}"),
                );
            }
            // A task's caller has its answer once the member has taken the call.
            return self.task_respond(h, s, out);
        }
        if flags & plane::P_ERROR != 0 && s.task.as_ref().is_some_and(|t| t.runner) && s.responded {
            let end = crate::tool_tasks::End::Failed(std::borrow::Cow::Borrowed(
                "the exchange with the member failed",
            ));
            return crate::task_flow::end_task(s, out, end);
        }
        if flags & plane::P_ERROR != 0 && s.progress.streaming() && !s.responded {
            return self.fail_streaming(h, s, "the exchange with the member failed", out);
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
                if s.progress.streaming() {
                    wire::up_cut(out)?;
                    return self.fail_streaming(
                        h,
                        s,
                        "the member's answer is larger than this deployment reads",
                        out,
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
            s.raw.extend_from_slice(bytes);
            if s.sse && s.status == 200 {
                relay_stream(s, out)?;
            }
        }
        if flags & plane::P_END != 0 {
            let raw = std::mem::take(&mut s.raw);
            return self.answered(h, s, exchange, raw, out);
        }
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
            Channel::Listing | Channel::ReadingApp => {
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
            Channel::Calling | Channel::Replying => {}
        }
        s.release_channel(Channel::Failed);
        s.failed = true;
        const WHY: &str = "the member's channel failed after submission; completion is unknown";
        if s.task.as_ref().is_some_and(|t| t.runner) {
            return crate::task_flow::end_task(s, out, crate::tool_tasks::End::Failed(WHY.into()));
        }
        let handoff = s.parked.is_some() || s.awaiting.is_some();
        if handoff || !s.responded {
            if let Some(admitted) = s.admitted.clone() {
                let settled = crate::call::upstream_failed(&admitted, WHY);
                self.conclude(h, s, &admitted, settled, 0, out)?;
                if handoff {
                    s.parked = None;
                    return Ok(());
                } // conclude finished the parked exchange.
            }
        }
        s.finish(out)
    }

    /// An answer message from a stdio member's channel.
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
            || s.apps_read()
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
        if matches!(s.channel, Channel::Listing | Channel::ReadingApp)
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
            // While the trust book's word on a look is owed, or once the look refused the call, nothing the
            // child sends is the call's.
            Channel::Calling
                if s.look.as_ref().is_some_and(|look| {
                    matches!(look.step, LookStep::Judging | LookStep::Done)
                }) =>
            {
                Ok(())
            }
            Channel::ReadingApp => {
                s.channel = Channel::Idle;
                s.status = 200;
                s.sse = false;
                let sent = s.child_expected.clone().ok_or_else(Fail::unsupported)?;
                self.apps_finish(s, bytes, &sent, out)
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
                // A June server interprets the presence of elicitation as support for form.
                let offered = self
                    .child_declaration(s, crate::ladder::ASKED)
                    .ok_or_else(Fail::unsupported)?;
                if revision == crate::revision::Revision::R2025_06_18
                    && offered.has("/elicitation")
                    && !s
                        .child_capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.has("/elicitation"))
                {
                    return self.channel_failed(
                        s,
                        out,
                        "the counteroffer interprets URL-only elicitation as form support",
                    );
                }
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
                let ping = busbar_contract::jsonrpc::request_bytes(id.as_bytes(), "ping", None);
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
        let mut handed = busbar_plugin_abi::records::Reply::new();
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

    /// One message from the member's child while this call's own is outstanding: its answer settles the call;
    /// a request of its own is answered here or relayed to the caller (`child.rs`).
    fn channel_message(
        &self,
        h: &Host,
        s: &mut Call,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // The message is classified once. The member's answer (the usual message) is settled from its bytes:
        // only a request or notice of the child's own is read as a tree.
        let class = crate::client::peer::classify(bytes);
        if matches!(
            &class,
            Some(crate::client::peer::ServerMessage::Notification(n))
                if n.effect() == crate::client::peer::NotificationEffect::RelayProgress
        ) {
            return relay_message(s, bytes, out);
        }
        if let Some(crate::client::peer::ServerMessage::Request { id, verb }) = &class {
            if let Some(ask) = verb.ask() {
                let declared = s
                    .child_capabilities
                    .as_ref()
                    .is_some_and(|caps| greeting::allows(caps, bytes));
                let granted = s
                    .channel_member()
                    .and_then(|member| self.section.servers.get(member))
                    .is_some_and(|def| def.grants.allows(ask));
                if granted && s.line {
                    // A reply line is admitted as another unit. It cannot acquire the original
                    // command authority needed to deliver a native reply to this child.
                    let reply = crate::client::peer::refused(
                        id,
                        "child_continuation_unavailable",
                        "a reply on this line cannot resume the original child request",
                    );
                    return self.channel_write(out, &reply, plane::MSG_TEXT);
                }
                if granted && !declared {
                    let reply = crate::client::peer::refused(
                        id,
                        "caller_capability_absent",
                        "the caller did not offer this capability for the current tool request",
                    );
                    return self.channel_write(out, &reply, plane::MSG_TEXT);
                }
            }
        }
        let message = match class {
            Some(_) => crate::codec::wire_json::parse(bytes).ok(),
            None => None,
        };
        let Some(message) = message else {
            if !s
                .child_expected
                .as_ref()
                .is_some_and(|id| greeting::strict_answer(bytes, id).is_some())
            {
                return Ok(());
            }
            return self.settle(h, s, 200, bytes, false, out);
        };
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        let member = &*admitted.entry.server;
        match react(&message, member, self.section.servers.get(member)) {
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
            .get(&*admitted.entry.server)
            .and_then(|d| d.max_input_required_rounds)
            .unwrap_or(crate::tools_config::DEFAULT_MAX_INPUT_REQUIRED_ROUNDS);
        // The rounds this exchange has used: the retries that led here, and the asks this call already relayed.
        let used = s.used_relay_rounds();
        let over_cap = used >= cap;
        let waiting = s.parked.as_ref().map(|p| p.pending.len());
        if over_cap || waiting.is_some_and(|n| n >= PENDING_ASKS_MAX) {
            // Refused on the child's input, which goes on to its answer: the ask has nowhere to go.
            let refusal = if over_cap {
                let why = crate::call::AskRefusal::RoundCapExceeded {
                    server: crate::cold::owned!("{}", admitted.entry.server),
                    cap,
                };
                crate::client::peer::refused(
                    &crate::raw::Raw::of(&ask.id),
                    why.audit_reason(),
                    &crate::cold::owned!("{}", why),
                )
            } else {
                crate::client::peer::refused(
                    &crate::raw::Raw::of(&ask.id),
                    crate::child::UNATTRIBUTED,
                    "the child has more asks waiting for its caller than are held",
                )
            };
            return self.channel_write(out, &refusal, plane::MSG_TEXT);
        }
        if s.task.as_ref().is_some_and(|t| t.runner) {
            // This child is held by this live session. Publishing an ordinary ask would
            // replace the task's acknowledgement and leave no independent continuation owner.
            return crate::task_flow::end_task(s,out,crate::tool_tasks::End::Failed(
                "This task cannot retain the live child's input request. Start a new tool call.".into()
            ));
        }
        if let Some(parked) = s.parked.as_mut() {
            parked.pending.push(ask);
            return if parked.waiter {
                self.relay_pending(h, s, out)
            } else {
                Ok(())
            };
        }
        self.relay_child(h, s, admitted, &[ask], out)
    }

    /// The asks that waited for the caller, relayed now that it is back.
    fn relay_pending(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let (Some(admitted), Some(parked)) = (s.admitted.clone(), s.parked.as_mut()) else {
            return Ok(());
        };
        let asks = std::mem::take(&mut parked.pending);
        parked.waiter = false;
        self.relay_child(h, s, &admitted, &asks, out)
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
        asks: &[ChildAsk],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let (result, keys) = relayed_asks(asks);
        let result = Raw::of(&result);
        let exchange = match s.parked.as_ref() {
            Some(parked) => parked.exchange.clone(),
            None => URL_SAFE_NO_PAD.encode(h.random::<16>().map_err(|_| Fail::unsupported())?),
        };
        let leg = crate::ask::ChildLeg {
            launch: None,
            generation: s.generation,
            wait: s.child_expected.clone().ok_or_else(Fail::unsupported)?,
            asks: keys,
            work: Some(exchange.clone()),
        };
        let round = s.used_relay_rounds();
        let state = match self.relay_state(h, s, admitted, &result, round, Some(leg)) {
            Ok(state) => state,
            Err(refusal) => {
                let settled = crate::call::ask_refused(admitted, &refusal);
                return self.conclude(h, s, admitted, settled, 0, out);
            }
        };
        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
        self.publish_ask(
            h,
            s,
            out,
            PublishAsk::Child {
                body,
                state,
                exchange,
            },
        )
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
        wire::store_caller(
            out,
            &mut s.scratch,
            &key,
            &out_pack(status, body),
            ASK_TTL_S,
        )?;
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
        let sent_id = if s.channel == Channel::None {
            Raw::of(&crate::client::jsonrpc::dispatch_request_id(s.round))
        } else {
            s.child_expected.clone().ok_or_else(Fail::unsupported)?
        };
        let task_leg = s
            .task
            .as_ref()
            .is_some_and(|t| t.runner)
            .then(|| sent_id.clone());
        let settled = settle_call_as(
            &admitted,
            def,
            status,
            raw,
            sse,
            s.used_relay_rounds(),
            &sent_id,
        );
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
            _ => settled,
        };
        let bytes_in = raw.len() as u64;
        if let Some(sent_id) = task_leg {
            let leg = crate::call::leg_of(&settled, raw, sse, &sent_id);
            return self.task_settle(h, s, &admitted, (settled, leg), bytes_in, out);
        }
        self.conclude(h, s, &admitted, settled, bytes_in, out)
    }

    /// What the call settled to, said to whoever holds its client: the client itself, or, for a call that
    /// already answered its client with a relayed child ask, the call that continues (`deliver`). A parked
    /// call is over once it has delivered a final answer.
    /// The member failed after this call's answer began as an event stream: the failure is the
    /// stream's last event, the call's own failure answer.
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
        self.conclude(h, s, &admitted, settled, 0, out)
    }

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
                self.record_line(out, &mut s.scratch, &line)?;
                let (status, body) = self.apps_reply(s, admitted, out, status, body)?;
                if s.awaiting.take().is_some() {
                    // The caller's retry could not be carried to the child: its answer is this refusal.
                    s.answer(out, status, &body)?;
                    return s.finish(out);
                }
                self.deliver(s, out, status, &body)?;
                self.usage(out, s.sent_bytes.saturating_add(bytes_in))?;
                if s.parked.is_some() {
                    return s.finish(out);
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
                        let body = crate::ask::relayed_result(&admitted.id, &result, &state);
                        self.publish_ask(h, s, out, PublishAsk::Relay(body))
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
    pub(crate) fn relay_state(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        result: &Raw,
        round: u32,
        child: Option<crate::ask::ChildLeg>,
    ) -> Result<String, crate::call::AskRefusal> {
        let task_mode = s.task.is_some();
        if admitted.roots_epoch == Some(0) {
            return Err(crate::call::AskRefusal::Malformed {
                server: crate::cold::text(&admitted.entry.server),
                reason: "the earlier roots answer requires a fresh exchange".into(),
            });
        }
        let ttl = if child.is_some() {
            let remaining = s.owner_ttl(h.mono_ns());
            if remaining == 0 {
                return Err(crate::call::AskRefusal::Malformed {
                    server: crate::cold::text(&admitted.entry.server),
                    reason: "the child owner has no remaining time to receive an answer".into(),
                });
            }
            remaining
        } else if task_mode {
            crate::tool_tasks::TASK_RELAY_TTL_SECS
        } else {
            ASK_TTL_S
        };
        let leg = crate::ask::UpstreamLeg {
            member: admitted.entry.server.to_string(),
            state: result.at("/requestState"),
            round: round.saturating_add(1),
            child,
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

    /// The call's billable facts: one call, its bytes and the per-request fee.
    pub(crate) fn usage(&self, out: &mut Out<'_>, bytes: u64) -> Result<(), Fail> {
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
        issued: None,
        retained_roots: false,
        upstream: None,
        answers: None,
    }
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
    use busbar_plugin_abi::records::Reply;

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
    fn intermediate_transition_commits_the_spend_anchor_and_successor_together() {
        use busbar_plugin_abi::records::{RecDelRec, RecPredRec, RecPutRec};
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
            mint.transition(w, Some("ask2/v2.old"), None).unwrap();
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
        assert_eq!(ask_key("older"), "ask/older");
        assert_eq!(ask_key("v2.new"), "ask2/v2.new");
    }

    #[test]
    fn only_the_awaited_commit_reports_the_redemption_result() {
        let mut reply = Reply::new();
        reply
            .put_pod(
                tag::COMMITTED,
                &CommittedRec {
                    check: flows::LEGACY_TOUCH_CHECK,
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
                    check: flows::LEGACY_TOUCH_CHECK,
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
    use busbar_plugin_abi::records::Reply;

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
            dialect: Str::EMPTY,
            model: Str::EMPTY,
            base_path: Str::EMPTY,
            upstream: Str::new("other"),
            provider: Str::EMPTY,
            params: busbar_plugin_abi::types::Slice::EMPTY,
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
    fn a_session_caller_is_written_no_progress() {
        let mut call = Call::new(false, String::new());
        call.ses = Some(flows::Ses::in_session());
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
#[path = "tests/stdio_greeting_tests.rs"]
mod stdio_greeting_tests;

#[cfg(test)]
#[path = "tests/core_refusal_tests.rs"]
mod core_refusal_tests;

#[cfg(test)]
mod listing_page_transport_tests {
    use super::*;
    use crate::ladder::{Answer, Ladder};
    use busbar_plugin_abi::records::Reply;

    fn listing() -> Call {
        let mut s = Call::new(false, String::new());
        s.listing_url = "/mcp".to_string();
        let mut req = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list(&mut req, "/mcp", admin::LISTING_ID, None);
        let (ladder, _) = Ladder::start(
            crate::ladder::posted(req),
            Answer {
                status: 405,
                raw: Vec::new(),
                sse: false,
            },
        );
        s.ladder = Some(ladder);
        s
    }

    fn receive_first_page(s: &mut Call) {
        let page = json::json!({"jsonrpc":"2.0","id":admin::LISTING_ID,"result":{"tools":[],"nextCursor":"second"}});
        assert!(
            matches!(s.pages.take(200,&json::to_vec(&page).unwrap(),false,&Raw::of(&admin::LISTING_ID)),admin::Page::More(cursor) if cursor == "second")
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
        link.opened(200, true);
        link.feed(b"event: endpoint\ndata: /messages?session=one\n\n");
        let offered = json::json!({"jsonrpc":"2.0","id":crate::client::compat::INITIALIZE_ID,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"member","version":"1"}}});
        link.feed(format!("data: {offered}\n\n").as_bytes());
        link.posted(crate::ladder::exchange::INITIALIZED, 202);
        let page = json::json!({"jsonrpc":"2.0","id":admin::LISTING_ID,"result":{"tools":[],"nextCursor":"second"}});
        assert!(matches!(
            link.feed(format!("data: {page}\n\n").as_bytes()),
            crate::link::LinkStep::Settle(_)
        ));
        assert!(link.held());
        receive_first_page(&mut s);
        let mut out = Reply::new();
        Mcp::listing_http_page(&mut s, "second", &mut out).unwrap();
        let path = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == generic::H_PATH)
            .unwrap();
        assert_eq!(path.text().unwrap(), "/messages?session=one");
        let id = s.pages.next_id();
        let final_page = json::json!({"jsonrpc":"2.0","id":id,"result":{"tools":[]}});
        let link = s.link.as_mut().unwrap();
        let crate::link::LinkStep::Settle(answer) =
            link.feed(format!("data: {final_page}\n\n").as_bytes())
        else {
            panic!("second page")
        };
        assert!(matches!(
            s.pages
                .take(answer.status, &answer.raw, answer.sse, &Raw::of(&id)),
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
        climb.initialized(&answer, None);
        assert!(climb.notified(202, &[]).is_some());
        receive_first_page(&mut s);
        let mut out = Reply::new();
        Mcp::listing_http_page(&mut s, "second", &mut out).unwrap();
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
    use busbar_plugin_abi::records::Reply;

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
}
