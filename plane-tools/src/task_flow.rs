// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TASKS EXTENSION ON THE PLANE: who creates a task, who runs it, and how the `tasks/*` verbs read and
//! move it, as IF 8.6's mapping row states it. The task itself (its records, shapes, transitions) is
//! [`crate::tool_tasks`]; this module is the half of the session that drives core with it.
//!
//! - **Create** (a `tools/call` that creates a task): COMMIT the task's records under `PRED_ABSENT`, then
//!   FORWARD; this session is the RUNNER. The caller's `CreateTaskResult` is written, and the session
//!   DETACHed, when the member has taken the call (its head is `ATT_OK`, or the call went out on its channel):
//!   nothing reaches the client before core has decided the attempt.
//! - **Runner**: WAKE_AT every second; each tick LOOKUPs `task/<id>` and a state other than its own means the
//!   task was cancelled from some replica: it stops spending (UP_CUT) and FINISHes. Every third of the lease
//!   it conditionally renews the lease. Its progress and result are COMMITs predicated on the state it wrote, so a
//!   cancel committed first always wins.
//! - **A park** (the task's own asks, or the upstream's relayed): COMMIT `input_required`, then the session
//!   ends: no session waits on a human.
//! - **`tasks/get`** reads the task's state and layout before fetching a terminal result. A `working` task
//!   whose lease is gone can be settled `failed` if the state is unchanged and the lease is still absent.
//! - **`tasks/cancel`** COMMITs `cancelled` under the state it read; a conflict re-reads once.
//! - **`tasks/update`** COMMITs the answers; once every ask is answered the same commit takes the next
//!   generation's run claim, and THIS session continues the task: the continued call is admitted again as a
//!   `tools/call` (its grant and trust are asked afresh, its destinations judged), FORWARDed, and the update's
//!   empty acknowledgement is the client's answer once the member has taken it.
//!
//! It drives the `session` module's [`Call`] and sits beside it, outside the request-path module tree.

mod active_read;
mod versioned;

use active_read::ActiveRead;
use versioned::DependencyRead;

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane::{self, LookupHit};
use busbar_plugin_sdk::records::{commit as outcome, Out, Writer};

use crate::call::{self, AdmittedCall};
use crate::raw::Raw;
use crate::session::{wait, Call, Channel, Heartbeat, Stage};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tool_ops::{method_row_for, OP_TASK_GET, OP_TASK_UPDATE};
use crate::tool_tasks::{
    self as tasks, End, Meta, Next, OperatorBinding, Park, Settle, State, Status, Task, TaskId,
    TerminalLayout, TerminalRecord, RUNNER_TICK_NS,
};
use crate::wire;
use crate::Mcp;

/// What a task verb is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Get,
    Cancel,
    Update,
}

/// What the client is owed once the task is under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ack {
    /// The `CreateTaskResult` of a `tools/call`.
    Created,
    /// The empty acknowledgement of a `tasks/update`.
    Updated,
}

/// How a continued call is admitted again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resume {
    /// The operator's asks were answered for the task's admitted binding.
    Own,
    /// The upstream's ask was answered: the retry presents busbar's state, bound to this digest.
    Relay(String),
}

/// What the verb does when its commit lands.
#[derive(Debug)]
enum Then {
    /// A start: `parked` = the task was created parked on its own first round.
    Start {
        parked: bool,
    },
    /// Return a recovered terminal task once its commit has landed.
    Recovered(Vec<u8>),
    /// A cancel: the empty acknowledgement and its audit row.
    Cancelled,
    Partial,
    /// An update: stay parked, or continue the task here.
    Update {
        next: Next,
        answers: Raw,
        relayed: Raw,
        local: Box<Task>,
    },
    /// Parked again before the call went out: acknowledge and end.
    Parked,
    DispatchRoots,
    /// A runner's terminal result is being committed.
    Settled {
        /// An unacknowledged call can receive its connection refusal after the terminal write lands.
        on_applied: Option<Refusal>,
    },
}

#[derive(Debug)]
enum TaskRead {
    /// Exact lookups of the task's state, metadata and terminal layout.
    Header,
    /// The re-read of the state and metadata that confirms a versioned read.
    Active(Box<ActiveRead>),
    /// The exact dependencies selected by the versioned active header.
    Versioned(DependencyRead),
    /// The selected terminal namespace and a confirmation of the state record.
    Terminal {
        task: Box<Task>,
        layout: TerminalLayout,
        chunks_left: u32,
        bytes_left: usize,
        state_confirmed: Option<bool>,
    },
}

/// What a landed `tasks/update` resumes: the park, the state its commit wrote, the task as it now stands, and
/// the answers to the task's own asks and to its upstream's.
struct Continue {
    park: Park,
    state: State,
    local: Task,
    answers: Raw,
    relayed: Raw,
}

/// What a session that is, or acts on, a task keeps.
#[derive(Debug)]
pub(crate) struct TaskCall {
    /// The `taskId`.
    pub id: TaskId,
    /// The verb, when this session started as one.
    pub verb: Option<Verb>,
    /// The JSON-RPC id of the request that began this session.
    pub rpc_id: Raw,
    /// The records of the read in flight, `(key, value)`.
    hits: Vec<(Vec<u8>, Vec<u8>)>,
    read: TaskRead,
    /// Shared across all dependency lookups and the one header restart.
    read_rounds_left: u8,
    read_bad: bool,
    retried: bool,
    update_park: Option<(Option<u128>, u64)>,
    initial_inputs: Option<Raw>,
    heartbeat_sent_ns: Option<u64>,
    lease_until_ns: u64,
    then: Option<Then>,
    /// The task as this session last wrote it.
    pub local: Option<Task>,
    /// The exact state bytes this runner last wrote.
    pub own: Vec<u8>,
    /// This session is the runner: its call is forwarded.
    pub runner: bool,
    /// How a continued call is admitted again.
    pub resume: Option<Resume>,
    /// The original operator binding, retained while the task runs and through any relay.
    operator: Option<Arc<OperatorBinding>>,
    pub(crate) inputs: Option<tasks::OperatorInputs>,
    /// The answers to the task's own asks, which a continued call's arguments carry.
    pub answers: Raw,
    /// What the client is owed.
    pub ack: Ack,
    /// The call went out: ticks and the settle go through the runner's paths.
    pub live: bool,
    /// The task has been settled or parked by this session: nothing more is written.
    pub settling: bool,
    /// When the lease is next renewed (the host's monotonic clock).
    pub(crate) lease_due_ns: u64,
}

impl TaskCall {
    fn new(id: TaskId, verb: Option<Verb>, rpc_id: Raw, ack: Ack) -> Self {
        TaskCall {
            id,
            verb,
            rpc_id,
            hits: Vec::new(),
            read: TaskRead::Header,
            read_rounds_left: 48,
            read_bad: false,
            retried: false,
            update_park: None,
            initial_inputs: None,
            heartbeat_sent_ns: None,
            lease_until_ns: 0,
            then: None,
            local: None,
            own: Vec::new(),
            runner: false,
            resume: None,
            operator: None,
            inputs: None,
            answers: Raw::from_written(b"{}"),
            ack,
            live: false,
            settling: false,
            lease_due_ns: 0,
        }
    }

    /// The native resolve stage permits 64 intent-bearing answers. Reserve 16 for entry,
    /// mutation and re-admission (grants, redemption, destination checks, and forwarding).
    /// Charge the completed lookup or proof before emitting any further intent.
    fn charge_read_round(&mut self) -> bool {
        if self.read_rounds_left == 0 {
            return false;
        }
        self.read_rounds_left -= 1;
        self.read_rounds_left > 0
    }

    fn lease_from(&mut self, sent_ns: u64) {
        let window = tasks::RUN_LEASE_MS * 1_000_000;
        self.lease_due_ns = sent_ns.saturating_add(window / 3);
        self.lease_until_ns = sent_ns.saturating_add(window);
    }

    pub(crate) fn limit_wake(&self, at: u64) -> u64 {
        at.min(self.lease_until_ns)
    }

    pub(crate) fn may_send(&self, now_ns: u64) -> bool {
        !self.settling && now_ns < self.lease_until_ns
    }

    /// A runner whose call went out at `sent_ns`, its lease taken then (the session gate's tests).
    #[cfg(test)]
    pub(crate) fn live_for_test(sent_ns: u64) -> Self {
        let mut t = TaskCall::new(
            TaskId::new("test").expect("well formed"),
            None,
            Raw::null(),
            Ack::Created,
        );
        t.lease_from(sent_ns);
        t.runner = true;
        t.live = true;
        t
    }

    pub(crate) fn publishing_park(&self) -> bool {
        matches!(self.then, Some(Then::Parked))
    }

    /// The body the client is owed.
    fn ack_body(&self) -> Vec<u8> {
        match (&self.ack, &self.local) {
            (Ack::Created, Some(task)) => tasks::task_result(&self.rpc_id, task.created()),
            _ => done(&self.rpc_id),
        }
    }
}

/// The `data` of a refusal for a task that could not be started.
#[derive(serde::Serialize)]
struct Unavailable {
    reason: &'static str,
}

const UNAVAILABLE: Unavailable = Unavailable {
    reason: "task_unavailable",
};

fn start_unavailable(id: Raw) -> Refusal {
    Refusal {
        status: 503,
        id: Some(id),
        code: crate::codec::CODE_REFUSED,
        message: "this task could not be started".into(),
        data: Some(Raw::of(&UNAVAILABLE)),
    }
}

/// The notification a stopped runner sends its member's channel.
const METHOD_CANCELLED: &str = "notifications/cancelled";

/// [`METHOD_CANCELLED`] for the call the runner sent. Members in byte order.
#[derive(serde::Serialize)]
struct Cancelled {
    jsonrpc: &'static str,
    method: &'static str,
    params: CancelledParams,
}

/// Its params. Members in byte order.
#[derive(serde::Serialize)]
struct CancelledParams {
    reason: &'static str,
    #[serde(rename = "requestId")]
    request_id: crate::raw::Raw,
}

/// The empty successful result, `{"resultType":"complete"}`.
#[derive(serde::Serialize)]
struct Done {
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// The answer to `id` that carries nothing but its `resultType`.
fn done(id: &impl serde::Serialize) -> Vec<u8> {
    crate::answer::complete_typed(
        id,
        &Done {
            result_type: crate::codec::RESULT_TYPE_COMPLETE,
        },
    )
}

/// Whether `id` is shaped like a task id this plane minted.
pub(crate) fn well_formed(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The host's wall clock in Unix milliseconds, read at the entry of the current callback.
fn wall_ms(s: &Call) -> u64 {
    s.wall_ns / 1_000_000
}

/// A `-32602` refusal.
fn invalid(id: &impl serde::Serialize, message: String) -> Refusal {
    Refusal {
        status: 400,
        id: Some(crate::raw::Raw::of(&id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: message.into(),
        data: None,
    }
}

/// The public JSON decoder retains the last occurrence of each decoded member name.
/// Use that single map for storage and continuation. Omission supplies no answers.
fn update_responses(id: &impl serde::Serialize, params: Option<&Raw>) -> Result<Raw, Refusal> {
    match params.and_then(|p| crate::checks::member(p.as_bytes(), "inputResponses")) {
        None => Ok(Raw::from_written(b"{}")),
        Some(responses) if responses.first() == Some(&b'{') => Ok(Raw::from_written(responses)),
        Some(_) => Err(invalid(
            id,
            "`params.inputResponses` must be an object.".into(),
        )),
    }
}

/// A bound producing contract can rule out roots dependence for unrelated answers.
pub(crate) fn operator_roots_present(
    entry: &crate::catalogue::ToolEntry,
    answers: &Raw,
    args: Option<&Raw>,
) -> bool {
    entry
        .ask_caller
        .iter()
        .chain(&entry.task_ask_caller)
        .flat_map(|r| r.iter())
        .any(|(key, ask)| {
            ask.method == crate::tools_config::ASK_ROOTS
                && (crate::checks::member(answers.as_bytes(), key).is_some()
                    || args.is_some_and(|a| crate::checks::member(a.as_bytes(), key).is_some()))
        })
}

/// The task could not be moved right now.
fn busy(id: &impl serde::Serialize) -> Refusal {
    Refusal {
        status: 503,
        id: Some(crate::raw::Raw::of(&id)),
        code: tasks::TASK_PROTOCOL_ERROR_CODE,
        message: "this task is being moved by another request; retry".into(),
        data: None,
    }
}

fn task_unavailable(id: &Raw, message: &'static str) -> Refusal {
    Refusal {
        status: 503,
        id: Some(id.clone()),
        code: tasks::TASK_PROTOCOL_ERROR_CODE,
        message: message.into(),
        data: Some(Raw::of(&UNAVAILABLE)),
    }
}

fn unreadable_task(id: &Raw) -> Refusal {
    task_unavailable(id, "this task's records are unavailable; retry")
}

fn unreadable_result(id: &Raw) -> Refusal {
    task_unavailable(id, "this task's retained result is unavailable")
}

fn answer_task(s: &mut Call, out: &mut Out<'_>, id: &Raw, task: &Task) -> Result<(), Fail> {
    let body = crate::answer::complete_typed(id, &task.detailed().complete());
    s.answer(out, 200, &body)
}

/// A COMMIT of the operations `ops` writes, in the call's reused buffer `buf`.
fn commit(
    out: &mut impl Writer,
    buf: &mut Vec<u8>,
    ops: impl FnOnce(&mut crate::commit_writer::CommitWriter<'_>) -> Result<(), Fail>,
) -> Result<(), Fail> {
    crate::commit_writer::with_writer(buf, |w| {
        ops(w)?;
        w.finish(out, 1)
    })
}

/// SETTLE the task this session runs. Acknowledge the already committed start or update while the
/// terminal commit is in flight.
pub(crate) fn end_task(s: &mut Call, out: &mut impl Writer, end: &End) -> Result<(), Fail> {
    end_task_with_reply(s, out, end, None)
}

/// A connection refusal can carry a one-use address. Keep its reply in this invocation alone.
pub(crate) fn end_task_with_reply(
    s: &mut Call,
    out: &mut impl Writer,
    end: &End,
    on_applied: Option<Refusal>,
) -> Result<(), Fail> {
    let at = wall_ms(s);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    if t.settling {
        return Ok(());
    }
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let terminal = TerminalRecord::new(local, at, end)?;
    commit(out, &mut s.scratch, |w| {
        tasks::terminal_ops(w, local, &t.own, &terminal, Settle::Runner)
    })?;
    t.settling = true;
    let ack = if on_applied.is_none() {
        respond_ack(s, out)
    } else {
        Ok(())
    };
    answered_by_stage(s, Then::Settled { on_applied });
    ack
}

pub(crate) fn reject_changed_operator_task(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    end_task(
        s,
        out,
        &End::Failed("This task can no longer continue. Start a new tool call.".into()),
    )
}

/// A park sends nothing, so the look a drifted tool was admitted on (VERIFY-ON-CALL) never runs: before a task
/// parks on its own operator round (a new task's first, a resumed task's next), the book's current verdict
/// decides. `Some` = the refusal to answer (its grant was already asked afresh by the admission).
fn drifted_park(s: &Call, admitted: &AdmittedCall) -> Option<call::Admission> {
    let verdict = s
        .trusted
        .get(&admitted.entry.key() as &dyn crate::catalogue::ToolPair)
        .copied()
        .unwrap_or_else(|| u64::from(plane::DISTRUST_UNKNOWN));
    call::drifted_refusal(&admitted.id, &admitted.entry, verdict)
}

/// Why a tool's own task rounds cannot be put to this caller: a round needs a capability the caller did
/// not declare. Each round is a gate the operator wrote, so none is left out for want of one.
fn undeclared_round(admitted: &AdmittedCall) -> Option<crate::ask::AskRefusal> {
    (0u32..)
        .zip(&admitted.entry.task_ask_caller)
        .find_map(|(round, asks)| {
            let required = crate::ask::undeclared_capabilities(asks, &admitted.capabilities);
            required
                .iter()
                .any(Option::is_some)
                .then_some(crate::ask::AskRefusal::NoDeclaredCapability { round, required })
        })
}

/// PARK the task this session runs: the document's chunks, then the commit to `input_required` predicated on
/// the state it last wrote. The session ends when the commit is answered.
pub(crate) fn park_task(
    s: &mut Call,
    out: &mut Out<'_>,
    park: &Park,
    roots: Option<crate::roots::Binding>,
) -> Result<(), Fail> {
    let at = wall_ms(s);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    if t.settling {
        return Ok(());
    }
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let mint = std::mem::take(&mut s.minted);
    let (mint, permit) = match (&park.relay, mint.as_slice()) {
        (None, []) => (None, None),
        (Some(relay), [value])
            if value.id == relay.state
                && value.ttl == tasks::TASK_RELAY_TTL_SECS
                && value.roots == roots =>
        {
            let Some(permit) = tasks::RelayPermit::from_ask(&value.value) else {
                return reject_changed_operator_task(s, out);
            };
            (Some(value), Some(permit))
        }
        _ => return reject_changed_operator_task(s, out),
    };
    let Some(bundle) = tasks::ParkBundle::encode(park, permit) else {
        if let Some(size) = tasks::ParkBundle::oversized(park) {
            return end_task(
                s,
                out,
                &End::Failed(tasks::not_kept("input request", size).into()),
            );
        }
        return reject_changed_operator_task(s, out);
    };
    let Some(next) = local.parked(at, park.clone(), bundle) else {
        return reject_changed_operator_task(s, out);
    };
    commit(out, &mut s.scratch, |w| {
        next.publish_park(w, &t.own, mint, roots)
    })?;
    t.settling = true;
    let ack = if roots.is_some() {
        Ok(())
    } else {
        respond_ack(s, out)
    };
    answered_by_stage(s, Then::Parked);
    ack
}

/// A settle or park commit is in flight: a session whose call has not gone out hears its answer through the
/// stage (the verb's), one that is running through the runner's own path ([`Mcp::task_settled`]).
fn answered_by_stage(s: &mut Call, then: Then) {
    s.waiting |= wait::COMMIT;
    if let Some(t) = s.task.as_mut() {
        t.then = Some(then);
        if !t.live {
            s.stage = Stage::TaskCommit;
        }
    }
}

/// The caller's answer, if it has not been answered: the task's creation result, or the update's
/// acknowledgement.
fn respond_ack(s: &mut Call, out: &mut impl Writer) -> Result<(), Fail> {
    if s.responded {
        return Ok(());
    }
    let Some(body) = s.task.as_ref().map(TaskCall::ack_body) else {
        return Ok(());
    };
    s.answer(out, 200, &body)
}

impl Mcp {
    /// A `tasks/get`, `tasks/update` or `tasks/cancel`: check the declaration and id before reading the task.
    pub(crate) fn task_gather(
        &self,
        call: &mut Call,
        out: &mut Out<'_>,
        op: crate::tool_ops::OpClassId,
        id: &Raw,
    ) -> Result<(), Fail> {
        if !call::client_declares_tasks(&call::client_capabilities(call.params.as_ref())) {
            return call.refuse(out, &call::missing_tasks_capability(id));
        }
        let task_id = call
            .params
            .as_ref()
            .and_then(|p| crate::checks::text_member(p.as_bytes(), "taskId"))
            .and_then(|t| TaskId::new(&t));
        let Some(task_id) = task_id else {
            return call.refuse(out, &call::task_verb(id, call.params.as_ref()));
        };
        let verb = if op == OP_TASK_GET {
            Verb::Get
        } else if op == OP_TASK_UPDATE {
            Verb::Update
        } else {
            Verb::Cancel
        };
        call.task = Some(TaskCall::new(task_id, Some(verb), id.clone(), Ack::Updated));
        self.task_read(call, out)
    }

    /// Look up the small records shared by active and terminal tasks.
    fn task_read(&self, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = call.task.as_mut() else {
            return Ok(());
        };
        t.hits.clear();
        t.read_bad = false;
        let buf = &mut call.scratch;
        wire::lookup_caller_at(out, buf, format_args!("task/{}", t.id))?;
        wire::lookup_caller_at(out, buf, format_args!("task/{}/meta", t.id))?;
        if t.verb == Some(Verb::Get) {
            wire::lookup_caller_at(out, buf, format_args!("task/{}/layout", t.id))?;
        }
        t.read = TaskRead::Header;
        call.stage = Stage::TaskRead;
        call.waiting |= wait::LOOKUP;
        Ok(())
    }

    /// The task is read: decide the verb.
    pub(crate) fn task_read_done(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        if !t.charge_read_round() {
            let refusal = task_unavailable(
                &t.rpc_id,
                "this task exceeds the available read budget; start a new tool call",
            );
            return s.refuse(out, &refusal);
        }
        let mut hits = std::mem::take(&mut t.hits);
        let bad = std::mem::take(&mut t.read_bad);
        let (id, rpc_id) = (t.id, t.rpc_id.clone());
        match std::mem::replace(&mut t.read, TaskRead::Header) {
            TaskRead::Versioned(_) if bad => s.refuse(out, &unreadable_task(&rpc_id)),
            TaskRead::Versioned(read) => self.versioned_read_done(s, out, read),
            TaskRead::Terminal {
                task,
                layout,
                state_confirmed,
                ..
            } => {
                if !bad && state_confirmed == Some(false) {
                    return self.task_read_retry(s, out);
                }
                if !bad && state_confirmed == Some(true) {
                    let records = hits.iter().map(|(k, v)| (k.as_slice(), v.as_slice()));
                    if let Some(document) = layout.document(&id, task.state, records) {
                        return answer_task(s, out, &rpc_id, &task.with_terminal(document));
                    }
                }
                s.refuse(out, &unreadable_result(&rpc_id))
            }
            TaskRead::Active(read) => self.active_read_done(s, out, *read, bad),
            TaskRead::Header => {
                let Some(index) = hits.iter().position(|(k, _)| tasks::is_prefix(k, &id)) else {
                    if bad || t.retried {
                        return s.refuse(out, &unreadable_task(&rpc_id));
                    }
                    let refusal = call::task_verb(&rpc_id, s.params.as_ref());
                    return s.refuse(out, &refusal);
                };
                let (_, state) = hits.swap_remove(index);
                let meta = hits
                    .iter()
                    .position(|(k, _)| k.ends_with(b"/meta"))
                    .map(|i| hits.swap_remove(i).1);
                let Some(task) = meta
                    .and_then(|m| Task::from_header(&id, state, m))
                    .filter(|_| !bad)
                else {
                    return s.refuse(out, &unreadable_task(&rpc_id));
                };
                self.task_header_ready(s, out, task, hits.first().map(|(_, v)| v.as_slice()))
            }
        }
    }

    fn task_read_retry(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        if std::mem::replace(&mut t.retried, true) {
            let refusal = unreadable_task(&t.rpc_id);
            return s.refuse(out, &refusal);
        }
        self.task_read(s, out)
    }

    fn task_header_ready(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
        marker: Option<&[u8]>,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let verb = t.verb;
        let id = &task.id;
        if verb == Some(Verb::Update) {
            // Capture the first observed park before reading any dependency. A new
            // incarnation must not reinterpret this request's answers.
            let identity = task.state.park_identity();
            if t.update_park.is_some_and(|original| {
                task.status() != Status::InputRequired || original != identity
            }) {
                let refusal = busy(&t.rpc_id);
                return s.refuse(out, &refusal);
            }
            if task.status() == Status::InputRequired {
                t.update_park = Some(identity);
            }
        }
        if verb == Some(Verb::Get) && matches!(task.status(), Status::Completed | Status::Failed) {
            let Some(layout) = TerminalLayout::from_records(&task.raw, marker) else {
                let refusal = unreadable_result(&t.rpc_id);
                return s.refuse(out, &refusal);
            };
            let Some(limit) = layout.limit(task.state) else {
                let refusal = unreadable_result(&t.rpc_id);
                return s.refuse(out, &refusal);
            };
            wire::lookup_prefix_caller_at(
                out,
                &mut s.scratch,
                format_args!("{}", layout.lookup_prefix(id)),
                limit,
            )?;
            wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, id))?;
            t.read = TaskRead::Terminal {
                task: Box::new(task),
                layout,
                chunks_left: limit,
                bytes_left: tasks::kept_bytes(),
                state_confirmed: None,
            };
            s.waiting |= wait::LOOKUP;
            return Ok(());
        }
        // `Task::from_header` reads active work only from a versioned header.
        match (verb, task.status()) {
            (Some(Verb::Get), Status::Working) => self.read_versioned_lease(s, out, task),
            (Some(Verb::Get | Verb::Update), Status::InputRequired) => {
                self.read_versioned_park(s, out, task)
            }
            _ => self.task_read_ready(s, out, task),
        }
    }

    fn task_read_ready(&self, s: &mut Call, out: &mut Out<'_>, task: Task) -> Result<(), Fail> {
        let now = wall_ms(s);
        let Some(t) = s.task.as_ref() else {
            return Ok(());
        };
        let (verb, rpc_id, retried) = (t.verb, t.rpc_id.clone(), t.retried);
        let id = task.id.as_str();
        match verb {
            Some(Verb::Get) => {
                if task.status() != Status::Working || task.leased() {
                    return answer_task(s, out, &rpc_id, &task);
                }
                if s.may_screen_task_writes() && !retried {
                    // A lease lookup can be refused, and hook screening can reject an awaited
                    // recovery before its predicates run. Re-select the task and lease once: a
                    // lease still missing on the second read is settled below.
                    return self.task_read_retry(s, out);
                }
                let end = End::Failed("the process running this task is gone".into());
                let terminal = TerminalRecord::new(&task, now, &end)?;
                commit(out, &mut s.scratch, |w| {
                    tasks::terminal_ops(w, &task, &task.raw, &terminal, Settle::MissingLease)
                })?;
                let after = task.moved(terminal.state, Some(terminal.document));
                let body = crate::answer::complete_typed(&rpc_id, &after.detailed().complete());
                self.task_commit(s, Then::Recovered(body), Some(task));
                Ok(())
            }
            Some(Verb::Cancel) => {
                if task.status().is_terminal() {
                    return self.task_ack(s, out, false);
                }
                commit(out, &mut s.scratch, |w| {
                    tasks::cancel_ops(w, id, &task, now)
                })?;
                self.task_commit(s, Then::Cancelled, Some(task));
                Ok(())
            }
            Some(Verb::Update) => {
                let responses = match update_responses(&rpc_id, s.params.as_ref()) {
                    Ok(responses) => responses,
                    Err(refusal) => return s.refuse(out, &refusal),
                };
                if task.status() != Status::InputRequired {
                    return self.task_ack(s, out, false);
                }
                self.versioned_update(s, out, task, &responses, now)
            }
            None => Ok(()),
        }
    }

    /// A commit is in flight: wait for its answer.
    fn task_commit(&self, s: &mut Call, then: Then, read: Option<Task>) {
        if let Some(t) = s.task.as_mut() {
            t.then = Some(then);
            t.local = read;
        }
        s.waiting |= wait::COMMIT;
        s.stage = Stage::TaskCommit;
    }

    /// The empty acknowledgement of a verb that changed nothing (or a cancel), with its audit row.
    fn task_ack(&self, s: &mut Call, out: &mut Out<'_>, cancelled: bool) -> Result<(), Fail> {
        let Some(t) = s.task.as_ref() else {
            return Ok(());
        };
        let (id, rpc_id) = (t.id, t.rpc_id.clone());
        if cancelled {
            let row = call::AuditRow::task_cancel(&id);
            wire::audit(
                out,
                &mut s.scratch,
                plane::AUDIT_APPLIED,
                row.action,
                &row.resource,
            )?;
        }
        s.answer(out, 200, &done(&rpc_id))
    }

    /// Core's outcome for the commit written by a verb or a task before forwarding.
    pub(crate) fn task_committed(
        &self,
        h: &Host,
        s: &mut Call,
        committed: Option<u32>,
        failed: Option<u32>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let Some(then) = t.then.take() else {
            return Ok(());
        };
        let rpc_id = t.rpc_id.clone();
        // In a versioned update the header predicate comes first, then a relay's exact
        // record when present, then the epoch. A moved anchor leaves the park unchanged.
        if committed == Some(outcome::CONFLICT)
            && matches!(then, Then::Partial | Then::Update { .. })
        {
            if let Some(park) = t.local.as_ref().and_then(|task| task.park.as_ref()) {
                if park
                    .inputs
                    .as_ref()
                    .and_then(tasks::OperatorInputs::epoch)
                    .is_some()
                    && failed == Some(1 + u32::from(park.relay.is_some()))
                {
                    return self.restart_task(s, out);
                }
            }
        }
        let retried = t.retried;
        if committed != Some(outcome::APPLIED) {
            return match then {
                // The id was taken or the store refused: nothing was started.
                Then::Start { .. } => {
                    s.task = None;
                    s.refuse(out, &start_unavailable(rpc_id))
                }
                Then::DispatchRoots => reject_changed_operator_task(s, out),
                Then::Parked => finish_park(s, out, committed),
                Then::Settled { on_applied } => finish_terminal(s, out, committed, on_applied),
                Then::Recovered(_) if committed == Some(outcome::CONFLICT) => {
                    self.task_read_retry(s, out)
                }
                Then::Recovered(_) => s.refuse(
                    out,
                    &task_unavailable(&rpc_id, "this task's final state could not be retained"),
                ),
                // The task moved under the state this verb read: read it once more.
                _ if !retried && committed == Some(outcome::CONFLICT) => {
                    self.task_read_retry(s, out)
                }
                _ if committed != Some(outcome::CONFLICT) => s.refuse(
                    out,
                    &task_unavailable(&rpc_id, "this task could not be updated; retry"),
                ),
                _ => s.refuse(out, &busy(&rpc_id)),
            };
        }
        match then {
            Then::Start { parked } => self.task_started(h, s, out, parked),
            Then::DispatchRoots => {
                let admitted = s.admitted.clone().ok_or_else(Fail::unsupported)?;
                self.task_forward(h, s, admitted, out)
            }
            Then::Recovered(body) => s.answer(out, 200, &body),
            Then::Cancelled => self.task_ack(s, out, true),
            Then::Partial => self.task_ack(s, out, false),
            Then::Parked => respond_and_finish(s, out),
            Then::Settled { on_applied } => finish_terminal(s, out, committed, on_applied),
            Then::Update {
                next,
                answers,
                relayed,
                local,
            } => match next {
                #[cfg(test)]
                Next::Parked => self.task_ack(s, out, false),
                Next::Continue {
                    gen: _,
                    park,
                    state,
                } => {
                    let parts = Continue {
                        park: *park,
                        state: *state,
                        local: *local,
                        answers,
                        relayed,
                    };
                    self.task_continue(h, s, out, parts)
                }
            },
        }
    }

    /// This node continues the task a `tasks/update` resumed: the call is admitted again as a `tools/call`.
    fn task_continue(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        parts: Continue,
    ) -> Result<(), Fail> {
        let Continue {
            park,
            state,
            local,
            answers,
            relayed,
        } = parts;
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let rpc_id = t.rpc_id.clone();
        t.runner = true;
        t.initial_inputs = park.params.at("/inputResponses");
        t.own = state.bytes();
        t.local = Some(local.moved(state, None));

        use busbar_plugin_sdk::spans::Edit;
        use std::borrow::Cow;
        let Some(inputs) = park.continued_inputs(&answers) else {
            return reject_changed_operator_task(s, out);
        };
        let proven = park.inputs.is_some();
        let params = &park.params;
        let operator = park.operator;
        let matches = match operator.as_deref() {
            Some(binding) => params
                .text_at("/name")
                .and_then(|name| self.projected_tool(s, &name))
                .is_some_and(|entry| {
                    let arguments = params.at("/arguments");
                    binding.matches(entry, self.caller_ask_cap(&entry.server))
                        && (proven || !operator_roots_present(entry, &answers, arguments.as_ref()))
                }),
            // Every park is written with its binding.
            None => false,
        };
        if !matches {
            return reject_changed_operator_task(s, out);
        }
        let (params, resume) = if let Some(relay) = &park.relay {
            let state = crate::codec::json(&relay.state);
            let retry = edited(
                params,
                &[
                    Edit::Set("inputResponses", Cow::Borrowed(relayed.as_bytes())),
                    Edit::Set("requestState", Cow::Owned(state)),
                ],
            );
            (retry, Resume::Relay(park.digest))
        } else {
            let held = crate::checks::member(params.as_bytes(), "arguments")
                .map_or_else(|| Raw::from_written(b"{}"), Raw::from_written);
            let merged = tasks::merge_answers(&held, &answers);
            // Retained inputResponses are the admitted initial upstream data. The operator
            // answers belong only in arguments.
            let retry = edited(
                params,
                &[
                    Edit::Remove("requestState"),
                    Edit::Set("arguments", Cow::Borrowed(merged.as_bytes())),
                ],
            );
            (retry, Resume::Own)
        };
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        t.resume = Some(resume);
        t.inputs = (proven || !matches!(t.resume, Some(Resume::Relay(_)))).then_some(inputs);
        t.operator = operator;
        t.answers = answers;
        let Some(row) = method_row_for(crate::codec::METHOD_TOOLS_CALL) else {
            return Ok(());
        };
        // The continued call goes through the whole admission again.
        s.set_params(Some(params));
        s.disposition = Some(Disposition::Request { row, id: rpc_id });
        s.reset_for_admission();
        // The headers at hand are the `tasks/update` request's: the continued call mirrors its own.
        self.mirror_params(s);
        self.gather(h, s, out)
    }

    /// The call a `tools/call` admitted creates a task: the records (under `PRED_ABSENT`), parked on the
    /// task's own first round of asks, or running.
    pub(crate) fn task_create(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: AdmittedCall,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Ok(random) = h.random::<16>() else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        // 16 random bytes are 22 url-safe base64 digits, encoded on the stack.
        let mut minted = [0u8; 22];
        let id = URL_SAFE_NO_PAD
            .encode_slice(random, &mut minted)
            .ok()
            .and_then(|n| minted.get(..n))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(TaskId::new);
        let Some(id) = id else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        let now = wall_ms(s);
        let run = run_params(&admitted, s.params.as_ref());
        if let Some(refusal) = undeclared_round(&admitted) {
            let (refusal, line) = call::own_ask_refused(&admitted, &refusal);
            self.record_line(out, &mut s.scratch, &line)?;
            return s.refuse(out, &refusal);
        }
        if !admitted.entry.task_ask_caller.is_empty() {
            if let Some(args) = busbar_plugin_sdk::spans::members(admitted.arguments.as_bytes(), 0)
            {
                if let Some(offending) = args.members.iter().find(|m| {
                    admitted
                        .entry
                        .task_ask_caller
                        .iter()
                        .any(|round| round.contains_key(m.key.as_str()))
                }) {
                    let offending = &offending.key;
                    let message: String = crate::cold::owned!(
                        "the argument named `{offending}` collides with a task confirmation key \
                         for `{}` and cannot be supplied by the caller.",
                        admitted.entry.namespaced
                    );
                    let line = call::CallLine::resolved(
                        &admitted.entry,
                        busbar_plugin_sdk::audit_vocab::OUTCOME_REFUSED,
                        call::REASON_ANSWER_UNDECLARED,
                    );
                    self.record_line(out, &mut s.scratch, &line)?;
                    return s.refuse(out, &invalid(&admitted.id, message));
                }
            }
        }
        let first = tasks::next_round(
            tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities),
            0,
            &Raw::from_written(b"{}"),
        );
        if let Some((round, _)) = &first {
            if self.refuse_past_ask_cap(s, &admitted, *round, out)? {
                return Ok(());
            }
        }
        let meta = Meta {
            created_ms: now,
            digest: tasks::run_digest(&run),
        };
        let parked = first.is_some();
        if parked {
            if let Some(call::Admission::Refused(refusal, line)) = drifted_park(s, &admitted) {
                if let Some(line) = line {
                    self.record_line(out, &mut s.scratch, &line)?;
                }
                return s.refuse(out, &refusal);
            }
        }
        let Ok(incarnation) = h.random::<16>() else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        let state = State::new_active(now, incarnation);
        let mut local = Task::new(id, state, meta);
        // A member can park even when this task starts without operator questions.
        let Some(binding) =
            OperatorBinding::capture(&admitted.entry, self.caller_ask_cap(&admitted.entry.server))
        else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        let operator = Some(Arc::new(binding));
        let roots;
        if let (Some((round, asks)), Some(binding)) = (first, operator.as_ref()) {
            let mut park = Park::asks(round, &asks, run, Arc::clone(binding));
            let Ok(bound) = park.bind_inputs(&admitted, s.roots_epoch, || h.random::<8>().ok())
            else {
                return s.refuse(out, &start_unavailable(admitted.id));
            };
            roots = bound;
            let Some(bundle) = tasks::ParkBundle::encode(&park, None) else {
                // Trying again cannot make the arguments fit, so this is no 503.
                if let Some(size) = tasks::ParkBundle::oversized(&park) {
                    let refusal = invalid(&admitted.id, tasks::not_kept("input request", size));
                    return s.refuse(out, &refusal);
                }
                return s.refuse(out, &start_unavailable(admitted.id));
            };
            let Some(next) = local.parked(now, park, bundle) else {
                return s.refuse(out, &start_unavailable(admitted.id));
            };
            local = next;
        } else {
            roots = match admitted.roots_epoch {
                None => None,
                Some(epoch) => match s.roots_epoch.bind(Some(epoch), || None) {
                    Ok(binding) => Some(binding),
                    Err(_) => return s.refuse(out, &start_unavailable(admitted.id)),
                },
            };
        }
        let sent_ns = h.mono_ns();
        commit(out, &mut s.scratch, |w| local.publish_start(w, roots))?;
        let mut t = TaskCall::new(id, None, admitted.id.clone(), Ack::Created);
        t.lease_from(sent_ns);
        t.runner = !parked;
        t.inputs = Some(tasks::OperatorInputs::admitted(&admitted));
        t.operator = operator;
        t.own.clone_from(&local.raw);
        t.initial_inputs
            .clone_from(&admitted.initial_input_responses);
        t.local = Some(local);
        t.then = Some(Then::Start { parked });
        s.task = Some(t);
        s.admitted = Some(std::sync::Arc::new(admitted));
        s.waiting |= wait::COMMIT;
        s.stage = Stage::TaskCommit;
        Ok(())
    }

    /// Refuse the call when `round` of a task's own asks is past `max_caller_ask_rounds`, which bounds what
    /// busbar asks its caller inside a task as it does outside one. Returns whether it refused.
    fn refuse_past_ask_cap(
        &self,
        s: &mut Call,
        admitted: &AdmittedCall,
        round: usize,
        out: &mut Out<'_>,
    ) -> Result<bool, Fail> {
        let cap = self.caller_ask_cap(&admitted.entry.server);
        if round < cap as usize {
            return Ok(false);
        }
        let refusal = crate::ask::AskRefusal::RoundCapExceeded { cap };
        let (refusal, line) = call::own_ask_refused(admitted, &refusal);
        self.record_line(out, &mut s.scratch, &line)?;
        s.refuse(out, &refusal)?;
        Ok(true)
    }

    /// The start landed: a parked task is answered and the session ends; a running task's call goes out.
    fn task_started(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        parked: bool,
    ) -> Result<(), Fail> {
        let Some(admitted) = s.admitted.clone() else {
            return Ok(());
        };
        self.record_line(
            out,
            &mut s.scratch,
            &call::task_line(
                &admitted.entry,
                busbar_plugin_sdk::audit_vocab::REASON_TASK_CREATED,
            ),
        )?;
        if parked {
            return respond_and_finish(s, out);
        }
        self.task_forward(h, s, admitted, out)
    }

    /// FORWARD the call of a task that runs here; the session keeps `admitted` (no copy of it is made).
    pub(crate) fn task_forward(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: std::sync::Arc<AdmittedCall>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // `channel` (pure: no host services) judges the lease by this reading, the last before the FORWARD.
        let now = h.mono_ns();
        s.callback_mono_ns = now;
        if s.task.as_ref().is_some_and(|t| now >= t.lease_until_ns) {
            return end_task(
                s,
                out,
                &End::Failed("This task's run lease expired before dispatch.".into()),
            );
        }
        if let Some(relay) = &admitted.relay {
            let matches = s
                .task
                .as_ref()
                .and_then(|t| t.operator.as_ref())
                .is_some_and(|binding| {
                    binding.matches_identity(&admitted.entry) && binding.server() == &*relay.member
                });
            if !matches {
                return reject_changed_operator_task(s, out);
            }
        }
        if let Some(relay) = &admitted.relay {
            s.round = relay.round;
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
        s.admitted = Some(admitted);
        s.stage = Stage::Forwarded;
        if let Some(t) = s.task.as_mut() {
            t.live = true;
            t.runner = true;
        }
        s.arm_runner(out, now.saturating_add(RUNNER_TICK_NS))?;
        s.touch_session(out);
        Ok(())
    }

    /// The member has taken the call: the client is answered (the creation result, or the update's
    /// acknowledgement), the session outlives that answer, and the runner's clock starts.
    pub(crate) fn task_respond(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.responded {
            return Ok(());
        }
        let timeout = s
            .admitted
            .as_ref()
            .and_then(|a| self.section.servers.get(&*a.entry.server))
            .map_or(0, crate::tools_config::McpServerDefCfg::timeout_ms);
        respond_ack(s, out)?;
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let ttl_s = timeout.saturating_add(tasks::RUN_LEASE_MS) / 1000;
        wire::detach(out, ttl_s, tasks::key_prefix(&mut s.scratch, &t.id))?;
        let now = h.mono_ns();
        let next = now.saturating_add(RUNNER_TICK_NS);
        s.arm_runner(out, s.runner_due.map_or(next, |due| due.min(next)))
    }

    /// The call of a continued task is admitted again: a round of the task's own asks still unanswered parks it
    /// once more, otherwise the call goes out.
    pub(crate) fn task_gate(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: AdmittedCall,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if let Some(TaskCall {
            resume: Some(Resume::Own),
            operator: Some(binding),
            answers,
            ..
        }) = s.task.as_ref()
        {
            let rounds =
                tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities);
            if let Some((round, asks)) = tasks::next_round(rounds, 0, answers) {
                let binding = Arc::clone(binding);
                if self.refuse_past_ask_cap(s, &admitted, round, out)? {
                    return Ok(());
                }
                if let Some(call::Admission::Refused(refusal, line)) = drifted_park(s, &admitted) {
                    if let Some(line) = line {
                        self.record_line(out, &mut s.scratch, &line)?;
                    }
                    return s.refuse(out, &refusal);
                }
                let mut park = Park::asks(
                    round,
                    &asks,
                    run_params(&admitted, s.params.as_ref()),
                    binding,
                );
                let Ok(roots) = park.bind_inputs(&admitted, s.roots_epoch, || h.random::<8>().ok())
                else {
                    return reject_changed_operator_task(s, out);
                };
                s.admitted = Some(std::sync::Arc::new(admitted));
                return park_task(s, out, &park, roots);
            }
        }
        if let Some(epoch) = admitted.roots_epoch {
            use tasks::Ops as _;
            let Ok(binding) = s.roots_epoch.bind(Some(epoch), || None) else {
                return reject_changed_operator_task(s, out);
            };
            let Some(t) = s.task.as_ref() else {
                return Err(Fail::unsupported());
            };
            let Some(local) = &t.local else {
                return Err(Fail::unsupported());
            };
            commit(out, &mut s.scratch, |w| {
                w.pred_equals(format_args!("task/{}", t.id), &t.own)?;
                w.pred_equals(format_args!("{}", local.state.lease_key(&t.id)), &t.own)?;
                binding.check(w)?;
                binding.renew(w)
            })?;
            s.admitted = Some(Arc::new(admitted));
            answered_by_stage(s, Then::DispatchRoots);
            return Ok(());
        }
        self.task_forward(h, s, std::sync::Arc::new(admitted), out)
    }

    /// The member answered the call a task runs: the tool's own result settles it `completed` (`isError` and all),
    /// an upstream failure `failed`, an ask the member put to its caller parks it on that ask.
    pub(crate) fn task_settle(
        &self,
        h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        (settled, leg): (call::Settled, call::Leg),
        bytes_in: Option<u64>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match settled {
            call::Settled::Answer { line, .. } => {
                self.record_line(out, &mut s.scratch, &line)?;
                if let Some(bytes_in) = bytes_in {
                    self.usage(out, bytes_in)?;
                }
                let end = match leg {
                    call::Leg::Done(result) => {
                        // Task retrieval is stateless. Apply the producing member's Apps policy while its
                        // admitted identity is available, before retaining the result for retrieval.
                        let result = if self
                            .section
                            .servers
                            .get(&*admitted.entry.server)
                            .is_some_and(|def| def.apps.enabled)
                        {
                            crate::apps_flow::project_model_result(result.as_bytes())
                                .unwrap_or(result)
                        } else {
                            result
                        };
                        End::Completed(result)
                    }
                    call::Leg::Failed(words) => End::Failed(words.into()),
                    call::Leg::Asked => {
                        End::Failed("the member asked for input this task cannot relay".into())
                    }
                };
                end_task(s, out, &end)
            }
            // State without a question asks for a retry, and a park has nothing to put to the caller.
            call::Settled::Relay { result, .. }
                if crate::checks::member(result.as_bytes(), "inputRequests")
                    .is_none_or(crate::ask::read::is_empty_object) =>
            {
                if let Some(bytes_in) = bytes_in {
                    self.usage(out, bytes_in)?;
                }
                let end = End::Failed(
                    "the member asked for a retry without asking for input, which a task cannot relay"
                        .into(),
                );
                end_task(s, out, &end)
            }
            call::Settled::Relay { result, round } => match self
                .relay_state(h, s, admitted, &result, round)
            {
                Ok(state) => {
                    if let Some(bytes_in) = bytes_in {
                        self.usage(out, bytes_in)?;
                    }
                    let operator = s.task.as_ref().and_then(|t| t.operator.clone());
                    let mut params = run_params(admitted, s.params.as_ref());
                    if let Some(initial) = s.task.as_ref().and_then(|t| t.initial_inputs.as_ref()) {
                        params = edited(
                            &params,
                            &[busbar_plugin_sdk::spans::Edit::Set(
                                "inputResponses",
                                std::borrow::Cow::Borrowed(initial.as_bytes()),
                            )],
                        );
                    }
                    let mut park = Park::relayed(
                        &result,
                        state,
                        params,
                        admitted.sent_digest.clone(),
                        operator,
                    );
                    park.inputs = Some(tasks::OperatorInputs::admitted(admitted));
                    let roots = s.minted.first().and_then(|m| m.roots);
                    park_task(s, out, &park, roots)
                }
                Err(refusal) => {
                    if let Some(bytes_in) = bytes_in {
                        self.usage(out, bytes_in)?;
                    }
                    end_task(
                        s,
                        out,
                        &End::Failed(crate::cold::owned!("{refusal}").into()),
                    )
                }
            },
        }
    }

    /// The runner's timer: read the task's state, and keep the lease.
    pub(crate) fn task_tick(&self, h: &Host, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        if t.settling {
            return Ok(());
        }
        let now = h.mono_ns();
        if now >= t.lease_until_ns {
            return self.stop_task_runner(s, out);
        }
        if t.heartbeat_sent_ns.is_some() {
            let deadline = t.lease_until_ns;
            return s.arm_runner(out, deadline);
        }
        if now >= t.lease_due_ns {
            let Some(local) = t.local.as_ref() else {
                return Ok(());
            };
            crate::commit_writer::with_writer(&mut s.scratch, |w| {
                local.renew_lease(w)?;
                w.finish(out, tasks::HEARTBEAT_CHECK)
            })?;
            t.heartbeat_sent_ns = Some(now);
            let deadline = t.lease_until_ns;
            return s.arm_runner(out, deadline);
        }
        t.hits.clear();
        let deadline = t.lease_until_ns;
        wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &t.id))?;
        s.arm_runner(out, deadline)
    }

    /// The renewal of the lease was answered. A conflict means the task was moved. A renewal the store
    /// refused says nothing about the task: the lease held stands, so it is renewed again on the next tick.
    pub(crate) fn task_heartbeat(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        beat: Heartbeat,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let Some(sent) = t.heartbeat_sent_ns.take() else {
            return Ok(());
        };
        if t.settling {
            return Ok(());
        }
        let now = h.mono_ns();
        if beat != Heartbeat::Moved && now < t.lease_until_ns {
            if beat == Heartbeat::Renewed {
                t.lease_from(sent);
            }
            return s.arm_runner(out, now.saturating_add(RUNNER_TICK_NS));
        }
        self.stop_task_runner(s, out)
    }

    /// The runner read its task: still its own state, or the task was moved (cancelled from some replica, or
    /// expired) and it stops spending.
    pub(crate) fn task_tick_read(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        if t.settling {
            return Ok(());
        }
        if t.read_bad {
            t.read_bad = false;
            let now = h.mono_ns();
            if now < t.lease_until_ns {
                return s.arm_runner(out, now.saturating_add(RUNNER_TICK_NS));
            }
            return self.stop_task_runner(s, out);
        }
        let held = t
            .hits
            .drain(..)
            .find(|(k, _)| tasks::is_prefix(k, &t.id))
            .map(|(_, v)| v);
        if held.as_deref() == Some(t.own.as_slice()) {
            return s.arm_runner(out, h.mono_ns().saturating_add(RUNNER_TICK_NS));
        }
        self.stop_task_runner(s, out)
    }

    pub(crate) fn task_send_stopped(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.task.as_ref().is_some_and(|t| t.settling) {
            return Ok(());
        }
        self.stop_task_runner(s, out)
    }

    pub(crate) fn stop_task_runner(&self, s: &mut Call, out: &mut impl Writer) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        t.settling = true;
        wire::up_cut(out)?;
        if let Some(id) = s
            .child_expected
            .as_ref()
            .filter(|_| s.channel == Channel::Calling)
        {
            let cancelled = Cancelled {
                jsonrpc: "2.0",
                method: METHOD_CANCELLED,
                params: CancelledParams {
                    reason: "the task was cancelled",
                    request_id: id.clone(),
                },
            };
            self.channel_send(out, &cancelled, plane::MSG_TEXT)?;
        }
        respond_ack(s, out)?;
        s.finish(out)?;
        s.stage = Stage::Answered;
        Ok(())
    }

    /// The runner's settle or park commit was answered.
    pub(crate) fn task_settled(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        committed: Option<u32>,
    ) -> Result<(), Fail> {
        match s.task.as_mut().and_then(|t| t.then.take()) {
            Some(Then::Settled { on_applied }) => finish_terminal(s, out, committed, on_applied),
            Some(Then::Parked) => finish_park(s, out, committed),
            _ => Ok(()),
        }
    }
}

fn finish_park(s: &mut Call, out: &mut Out<'_>, committed: Option<u32>) -> Result<(), Fail> {
    if matches!(committed, Some(outcome::APPLIED | outcome::CONFLICT)) {
        return respond_and_finish(s, out);
    }
    if let Some(t) = s.task.as_mut() {
        wire::audit(
            out,
            &mut s.scratch,
            plane::AUDIT_REJECTED,
            "mcp_task.park",
            format_args!("mcp_task:{}", t.id),
        )?;
        t.settling = false;
    }
    end_task(
        s,
        out,
        &End::Failed("This task's input request could not be retained.".into()),
    )
}

/// Report persistence failure separately from the acknowledgement of the caller's operation.
fn finish_terminal(
    s: &mut Call,
    out: &mut Out<'_>,
    committed: Option<u32>,
    on_applied: Option<Refusal>,
) -> Result<(), Fail> {
    // On conflict or storage failure, the caller still gets the already committed task ID or
    // update acknowledgement so it can retrieve the outcome (including missing-lease recovery).
    if committed == Some(outcome::APPLIED) && !s.responded {
        if let Some(refusal) = on_applied {
            s.answer(out, refusal.status, &refusal.body())?;
        }
    }
    if !matches!(committed, Some(outcome::APPLIED | outcome::CONFLICT)) {
        if let Some(t) = s.task.as_ref() {
            wire::audit(
                out,
                &mut s.scratch,
                plane::AUDIT_REJECTED,
                "mcp_task.settle",
                format_args!("mcp_task:{}", t.id),
            )?;
        }
    }
    respond_and_finish(s, out)
}

/// The caller is answered if it has not been, and the session ends.
fn respond_and_finish(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    respond_ack(s, out)?;
    s.finish(out)?;
    s.stage = Stage::Answered;
    Ok(())
}

/// A malformed core record invalidates the in-flight task read, including an apparent lookup miss.
pub(crate) fn malformed_read(s: &mut Call) {
    if s.stage == Stage::TaskRead {
        if let Some(t) = s.task.as_mut() {
            t.read_bad = true;
        }
    }
}

/// One record of a LOOKUP answer, kept for the read in flight; whether a task read was waiting for it.
pub(crate) fn hit(s: &mut Call, head: &LookupHit, tail: &[u8]) -> bool {
    // Only the task's own reads: an ask state's lookup, in a continued call's admission, is the ask's.
    let reading = s.stage == Stage::TaskRead;
    let Some(t) = s.task.as_mut().filter(|t| reading || t.live) else {
        return false;
    };
    let Some((key, value)) = usize::try_from(head.key_len)
        .ok()
        .and_then(|n| tail.split_at_checked(n))
    else {
        t.read_bad = true;
        return true;
    };
    if t.read_bad {
        return true;
    }
    if !reading {
        if head.lookup == 0 && tasks::is_prefix(key, &t.id) && t.hits.is_empty() {
            t.hits.push((Vec::from(key), Vec::from(value)));
        }
        return true;
    }
    let accepted = match &mut t.read {
        TaskRead::Header => {
            let expected = match head.lookup {
                0 => tasks::is_prefix(key, &t.id),
                1 => key
                    .strip_suffix(b"/meta")
                    .is_some_and(|k| tasks::is_prefix(k, &t.id)),
                2 if t.verb == Some(Verb::Get) => key
                    .strip_suffix(b"/layout")
                    .is_some_and(|k| tasks::is_prefix(k, &t.id)),
                _ => false,
            };
            if expected && value.len() <= 65_536 && !t.hits.iter().any(|(k, _)| k == key) {
                t.hits.push((Vec::from(key), Vec::from(value)));
                true
            } else {
                false
            }
        }
        TaskRead::Active(read) => read.hit(head.lookup, key, value),
        TaskRead::Versioned(read) => {
            read.hit(head, Some((key, value)));
            true
        }
        TaskRead::Terminal {
            task,
            layout,
            chunks_left,
            bytes_left,
            state_confirmed,
        } => match head.lookup {
            0 if *chunks_left > 0
                && value.len() <= layout.chunk_bytes()
                && value.len() <= *bytes_left
                && layout.lookup_prefix(&t.id).suffix_of(key).is_some() =>
            {
                *chunks_left -= 1;
                *bytes_left -= value.len();
                t.hits.push((Vec::from(key), Vec::from(value)));
                true
            }
            1 if tasks::is_prefix(key, &t.id) => state_confirmed
                .replace(value == task.raw.as_slice())
                .is_none(),
            _ => false,
        },
    };
    t.read_bad = !accepted;
    true
}

/// `params` (an object as written) with `edits` made, written once by the facade (an edit inserts at the
/// front, the facade puts every member in byte order); `params` as it is where nothing changes or it is not
/// an object.
fn edited(params: &Raw, edits: &[busbar_plugin_sdk::spans::Edit<'_>]) -> Raw {
    busbar_plugin_sdk::spans::apply_top(params.as_bytes(), edits)
        .and_then(|bytes| busbar_plugin_sdk::json::parse::<Raw>(&bytes).ok())
        .unwrap_or_else(|| params.clone())
}

/// The call a continuation runs. Members in byte order.
#[derive(serde::Serialize)]
struct RunParams<'a> {
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    meta: Option<Raw>,
    arguments: &'a Raw,
    #[serde(rename = "inputResponses", skip_serializing_if = "Option::is_none")]
    input_responses: Option<&'a Raw>,
    name: &'a str,
}

/// The call a continuation runs: the published name, the arguments as admitted (the answers to busbar's own
/// asks merged in), and the caller's `_meta` (its capabilities), its progress token cut (nobody is listening
/// for the continuation's progress).
pub(crate) fn run_params(admitted: &AdmittedCall, params: Option<&Raw>) -> Raw {
    let meta = params
        .and_then(|p| crate::checks::member(p.as_bytes(), "_meta"))
        .map(|meta| {
            let cut = [busbar_plugin_sdk::spans::Edit::Remove("progressToken")];
            busbar_plugin_sdk::spans::apply_top(meta, &cut).map_or_else(
                || Raw::from_written(meta),
                |edited| Raw::from_written(&edited),
            )
        });
    Raw::of(&RunParams {
        meta,
        arguments: &admitted.arguments,
        input_responses: admitted.initial_input_responses.as_ref(),
        name: &admitted.entry.namespaced,
    })
}

#[cfg(test)]
mod update_tests {
    use super::*;
    use busbar_plugin_sdk::json::json;

    #[test]
    fn only_the_confirmed_run_window_allows_member_sends() {
        let mut call = TaskCall::new(
            TaskId::new("test").expect("well formed"),
            Some(Verb::Update),
            Raw::null(),
            Ack::Updated,
        );
        assert!(!call.may_send(0));
        let sent = 900_000_000_000;
        call.lease_from(sent);
        assert!(call.may_send(sent + 1));
        assert!(!call.may_send(sent + tasks::RUN_LEASE_MS * 1_000_000));
        call.settling = true;
        assert!(!call.may_send(sent + 1));
    }

    #[test]
    fn an_update_accepts_an_omitted_or_object_response_map() {
        for (params, expected) in [
            (json!({"taskId": "task"}), json!({})),
            (json!({"inputResponses": {}}), json!({})),
            (
                json!({"inputResponses": {"answer": {"action": "accept"}}}),
                json!({"answer": {"action": "accept"}}),
            ),
        ] {
            assert_eq!(
                update_responses(&1, Some(&Raw::of(&params))).expect("valid responses"),
                Raw::of(&expected),
            );
        }
    }

    #[test]
    fn an_update_with_a_nonobject_response_map_is_refused() {
        for value in [
            json!(null),
            json!([]),
            json!("answer"),
            json!(1),
            json!(true),
        ] {
            let params = Raw::of(&json!({"inputResponses": value}));
            let refusal = update_responses(&1, Some(&params)).expect_err("invalid responses");
            assert_eq!(refusal.status, 400);
            assert_eq!(refusal.code, crate::codec::CODE_INVALID_PARAMS);
            assert_eq!(refusal.id, Some(Raw::of(&1)));
        }
    }
}

#[cfg(test)]
mod runner_clock_tests {
    use super::*;

    #[test]
    fn runner_settles_keep_callback_precision_and_the_held_timestamp_floor() {
        let created_ms = 1_250;
        let updated_at = |at_ms| {
            Task::new(
                TaskId::new("t").expect("well formed"),
                State::working(2, at_ms),
                Meta {
                    created_ms,
                    digest: tasks::RunDigest::default(),
                },
            )
        };
        for (end, status) in [
            (End::Completed(Raw::from_written(b"{}")), Status::Completed),
            (End::Failed("the member is gone".into()), Status::Failed),
        ] {
            for (updated_ms, callback_ms, dated_ms) in [
                (1_600, 2_345, 2_345),
                (1_600, 1_500, 1_600),
                (1_000, 1_100, created_ms),
            ] {
                let settled = TerminalRecord::new(&updated_at(updated_ms), callback_ms, &end)
                    .expect("a kept record");
                assert_eq!(settled.state.status, status);
                assert_eq!(settled.state.gen, 2);
                assert_eq!(settled.state.at_ms, dated_ms);
            }
        }
    }
}
