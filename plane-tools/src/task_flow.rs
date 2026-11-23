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

mod versioned;
use versioned::DependencyRead;

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{self, LookupHit};
use busbar_plugin_abi::records::{commit as outcome, Out};

use crate::call::{self, AdmittedCall};
use crate::raw::Raw;
use crate::session::{wait, Call, Channel, Stage};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tool_ops::{method_row_for, OP_TASK_GET, OP_TASK_UPDATE};
use crate::tool_tasks::{
    self as tasks, End, Meta, Next, OperatorBinding, Park, Rows, Settle, State, Status, Task,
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
    /// A runner's terminal result is being committed.
    Settled,
}

#[derive(Debug)]
enum TaskRead {
    /// Exact lookups of the task's state, metadata and terminal layout.
    Header,
    /// The active task's records, including its lease, park and answers.
    Active,
    Versioned(DependencyRead),
    /// The selected terminal namespace and a confirmation of the state record.
    Terminal {
        task: Box<Task>,
        layout: TerminalLayout,
        chunks_left: u32,
        bytes_left: usize,
        state_confirmed: bool,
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
    pub id: String,
    /// The verb, when this session started as one.
    pub verb: Option<Verb>,
    /// The JSON-RPC id of the request that began this session.
    pub rpc_id: Raw,
    /// The records of the read in flight, `(key, value)`.
    hits: Vec<(Vec<u8>, Vec<u8>)>,
    read: TaskRead,
    retried: bool,
    update_park: Option<(Option<u128>, u64)>,
    initial_inputs: Option<Raw>,
    heartbeat_sent_ns: Option<u64>,
    lease_until_ns: u64,
    migration_nonce: Option<[u8; 16]>,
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
    /// The answers to the task's own asks, which a continued call's arguments carry.
    pub answers: Raw,
    /// What the client is owed.
    pub ack: Ack,
    /// The call went out: ticks and the settle go through the runner's paths.
    pub live: bool,
    /// The task has been settled or parked by this session: nothing more is written.
    pub settling: bool,
    /// When the lease is next renewed (the host's monotonic clock).
    lease_due_ns: u64,
}

impl TaskCall {
    fn new(id: String, verb: Option<Verb>, rpc_id: Raw, ack: Ack) -> Self {
        TaskCall {
            id,
            verb,
            rpc_id,
            hits: Vec::new(),
            read: TaskRead::Header,
            retried: false,
            update_park: None,
            initial_inputs: None,
            heartbeat_sent_ns: None,
            lease_until_ns: 0,
            migration_nonce: None,
            then: None,
            local: None,
            own: Vec::new(),
            runner: false,
            resume: None,
            operator: None,
            answers: Raw::from_written(b"{}"),
            ack,
            live: false,
            settling: false,
            lease_due_ns: 0,
        }
    }

    fn lease_from(&mut self, sent_ns: u64) {
        let window = tasks::RUN_LEASE_MS * 1_000_000;
        self.lease_due_ns = sent_ns.saturating_add(window / 3);
        self.lease_until_ns = sent_ns.saturating_add(window);
    }

    pub(crate) fn may_send(&self, now_ns: u64) -> bool {
        !self.settling && now_ns < self.lease_until_ns
    }

    pub(crate) fn publishing_park(&self) -> bool {
        matches!(self.then, Some(Then::Parked))
    }

    /// An older relay without an operator binding can continue only if there is no evidence of
    /// earlier operator answers.
    pub(crate) fn unbound_relay(&self) -> bool {
        matches!(self.resume, Some(Resume::Relay(_))) && self.operator.is_none()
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

/// `notifications/cancelled` for the call the runner sent. Members in byte order.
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
    request_id: SlotRound,
}

/// The id a stdio call is sent under, `<slot>.<round>`, written as a string without building one.
struct SlotRound(u64, u32);

impl serde::Serialize for SlotRound {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("{}.{}", self.0, self.1))
    }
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
fn well_formed(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The host's wall clock in Unix milliseconds, read at the entry of the current callback.
fn wall_ms(s: &Call) -> u64 {
    s.wall_ns / 1_000_000
}

/// A runner transition cannot move the task's timestamp backwards, even if the host clock did.
#[cfg(test)]
fn runner_transition(local: &Task, status: Status, callback_ms: u64) -> State {
    let at = callback_ms
        .max(local.state.at_ms)
        .max(local.meta.created_ms);
    local.state.moved(status, at)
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

fn unreadable_result(id: &Raw) -> Refusal {
    task_unavailable(id, "this task's retained result is unavailable")
}

fn answer_task(s: &mut Call, out: &mut Out<'_>, id: &Raw, task: &Task) -> Result<(), Fail> {
    let body = crate::answer::complete_typed(id, &task.detailed().complete());
    s.answer(out, 200, &body)
}

/// A COMMIT of the operations `ops` writes, in the call's reused buffer `buf`.
fn commit(
    out: &mut Out<'_>,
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
pub(crate) fn end_task(s: &mut Call, out: &mut Out<'_>, end: End) -> Result<(), Fail> {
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
    let terminal = TerminalRecord::new(local, at, &end)?;
    commit(out, &mut s.scratch, |w| {
        tasks::terminal_ops(w, local, &t.own, &terminal, Settle::Runner)
    })?;
    t.settling = true;
    let ack = respond_ack(s, out);
    answered_by_stage(s, Then::Settled);
    ack
}

pub(crate) fn reject_changed_operator_task(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    end_task(
        s,
        out,
        End::Failed("This task can no longer continue. Start a new tool call.".into()),
    )
}

/// PARK the task this session runs: the document's chunks, then the commit to `input_required` predicated on
/// the state it last wrote. The session ends when the commit is answered.
pub(crate) fn park_task(s: &mut Call, out: &mut Out<'_>, park: &Park) -> Result<(), Fail> {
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
            if value.0 == relay.state && value.2 == tasks::TASK_RELAY_TTL_SECS =>
        {
            let Some(permit) = tasks::RelayPermit::from_ask(&value.1) else {
                return reject_changed_operator_task(s, out);
            };
            (Some(value), Some(permit))
        }
        _ => return reject_changed_operator_task(s, out),
    };
    let Some(bundle) = tasks::ParkBundle::encode(park, permit) else {
        return reject_changed_operator_task(s, out);
    };
    let Some(next) = local.parked(at, park.clone(), bundle) else {
        return reject_changed_operator_task(s, out);
    };
    commit(out, &mut s.scratch, |w| next.publish_park(w, &t.own, mint))?;
    t.settling = true;
    let ack = respond_ack(s, out);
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
fn respond_ack(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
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
        h: &Host,
        call: &mut Call,
        out: &mut Out<'_>,
        op: busbar_contract::ids::OpClassId,
        id: &Raw,
    ) -> Result<(), Fail> {
        if !call::client_declares_tasks(&call::client_capabilities(call.params.as_ref())) {
            return call.refuse(out, &call::missing_tasks_capability(id));
        }
        let task_id = call
            .params
            .as_ref()
            .and_then(|p| crate::checks::text_member(p.as_bytes(), "taskId"))
            .filter(|t| well_formed(t))
            .map(std::borrow::Cow::into_owned);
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
        let mut t = TaskCall::new(task_id, Some(verb), id.clone(), Ack::Updated);
        if verb == Verb::Update {
            t.migration_nonce = h.random::<16>().ok();
        }
        call.task = Some(t);
        self.task_read(call, out)
    }

    /// Look up the small records shared by active and terminal tasks.
    fn task_read(&self, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = call.task.as_mut() else {
            return Ok(());
        };
        t.hits.clear();
        let key = tasks::key_prefix(&mut call.scratch, &t.id);
        wire::lookup_caller(out, key)?;
        wire::lookup_caller(out, &format!("{key}/meta"))?;
        if t.verb == Some(Verb::Get) {
            wire::lookup_caller(out, &format!("{key}/layout"))?;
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
        let hits = std::mem::take(&mut t.hits);
        let (id, rpc_id, verb) = (t.id.clone(), t.rpc_id.clone(), t.verb);
        let records = || hits.iter().map(|(k, v)| (k.as_slice(), v.as_slice()));
        let read = match std::mem::replace(&mut t.read, TaskRead::Header) {
            TaskRead::Versioned(read) => return self.versioned_read_done(s, out, read),
            TaskRead::Terminal {
                task,
                layout,
                state_confirmed,
                ..
            } => {
                if state_confirmed {
                    if let Some(document) = layout.document(&id, task.state, records()) {
                        return answer_task(s, out, &rpc_id, &task.with_terminal(document));
                    }
                }
                return s.refuse(out, &unreadable_result(&rpc_id));
            }
            read => read,
        };
        let rows = Rows::read(&id, records());
        let found_state = rows.has_state();
        let Some(task) = rows.task(&id) else {
            let refusal = if found_state {
                task_unavailable(&rpc_id, "this task's records are unavailable; retry")
            } else {
                call::task_verb(&rpc_id, s.params.as_ref())
            };
            return s.refuse(out, &refusal);
        };
        if matches!(read, TaskRead::Header) && task.state.active.is_some() {
            match (task.status(), verb) {
                (Status::InputRequired, Some(Verb::Get | Verb::Update)) => {
                    return self.read_versioned_park(s, out, task)
                }
                (Status::Working, Some(Verb::Get)) => {
                    return self.read_versioned_lease(s, out, task)
                }
                _ => return self.task_read_ready(s, out, task),
            }
        }
        if matches!(read, TaskRead::Header) && !task.status().is_terminal() {
            wire::lookup_prefix_caller(
                out,
                tasks::key_prefix(&mut s.scratch, &id),
                tasks::READ_LIMIT,
            )?;
            t.read = TaskRead::Active;
            s.waiting |= wait::LOOKUP;
            return Ok(());
        }
        if matches!(read, TaskRead::Active) && task.state.active.is_some() {
            if std::mem::replace(&mut t.retried, true) {
                return s.refuse(out, &busy(&rpc_id));
            }
            return self.task_read(s, out);
        }
        if verb == Some(Verb::Get) && matches!(task.status(), Status::Completed | Status::Failed) {
            if matches!(read, TaskRead::Active) {
                // It finished after the header lookup. Read its terminal layout by exact key.
                return self.task_read(s, out);
            }
            let layout_key = format!("task/{id}/layout");
            let marker = records().find_map(|(k, v)| (k == layout_key.as_bytes()).then_some(v));
            let Some(layout) = TerminalLayout::from_records(&task.raw, marker) else {
                return s.refuse(out, &unreadable_result(&rpc_id));
            };
            let Some(limit) = layout.limit(task.state) else {
                return s.refuse(out, &unreadable_result(&rpc_id));
            };
            wire::lookup_prefix_caller(out, &layout.lookup_prefix(&id), limit)?;
            wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &id))?;
            t.read = TaskRead::Terminal {
                task: Box::new(task),
                layout,
                chunks_left: limit,
                bytes_left: tasks::kept_bytes(),
                state_confirmed: false,
            };
            s.waiting |= wait::LOOKUP;
            return Ok(());
        }
        self.task_read_ready(s, out, task)
    }

    fn task_read_ready(&self, s: &mut Call, out: &mut Out<'_>, task: Task) -> Result<(), Fail> {
        let now = wall_ms(s);
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let (id, rpc_id, verb) = (t.id.clone(), t.rpc_id.clone(), t.verb);
        if verb == Some(Verb::Update)
            && t.update_park.is_some_and(|identity| {
                task.status() != Status::InputRequired || identity != task.state.park_identity()
            })
        {
            return s.refuse(out, &busy(&rpc_id));
        }
        if verb == Some(Verb::Update) && task.status() == Status::InputRequired {
            let identity = task.state.park_identity();
            if t.update_park.get_or_insert(identity) != &identity {
                return s.refuse(out, &busy(&rpc_id));
            }
        }
        if matches!(verb, Some(Verb::Get | Verb::Update))
            && task.state.active.is_none()
            && task.status() == Status::InputRequired
            && task.legacy_relay_record.is_none()
            && task.park.as_ref().is_some_and(|p| p.relay.is_some())
            && !(verb == Some(Verb::Update) && task.capacity_exceeded())
        {
            return self.read_legacy_ask(s, out, task);
        }
        match verb {
            Some(Verb::Get) => {
                if task.status() != Status::Working || task.leased() {
                    return answer_task(s, out, &rpc_id, &task);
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
                    return self.task_ack(s, out, true);
                }
                commit(out, &mut s.scratch, |w| {
                    tasks::cancel_ops(w, &id, &task, now)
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
                if task.state.active.is_some() {
                    return self.versioned_update(s, out, task, &responses, now);
                }
                self.legacy_update(s, out, task, &responses, now)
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
        let (id, rpc_id) = (t.id.clone(), t.rpc_id.clone());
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
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let Some(then) = t.then.take() else {
            return Ok(());
        };
        let rpc_id = t.rpc_id.clone();
        let retried = std::mem::replace(&mut t.retried, true);
        if committed != Some(outcome::APPLIED) {
            return match then {
                // The id was taken or the store refused: nothing was started.
                Then::Start { .. } => {
                    s.task = None;
                    s.refuse(out, &start_unavailable(rpc_id))
                }
                Then::Parked => finish_park(s, out, committed),
                Then::Settled => finish_terminal(s, out, committed),
                Then::Recovered(_) if committed != Some(outcome::CONFLICT) => s.refuse(
                    out,
                    &task_unavailable(&rpc_id, "this task's final state could not be retained"),
                ),
                // The task moved under the state this verb read: read it once more.
                _ if !retried && committed == Some(outcome::CONFLICT) => self.task_read(s, out),
                _ if committed != Some(outcome::CONFLICT) => s.refuse(
                    out,
                    &task_unavailable(&rpc_id, "this task could not be updated; retry"),
                ),
                _ => s.refuse(out, &busy(&rpc_id)),
            };
        }
        match then {
            Then::Start { parked } => self.task_started(h, s, out, parked),
            Then::Recovered(body) => s.answer(out, 200, &body),
            Then::Cancelled => self.task_ack(s, out, true),
            Then::Partial => self.task_ack(s, out, false),
            Then::Parked => respond_and_finish(s, out),
            Then::Settled => finish_terminal(s, out, committed),
            Then::Update {
                next,
                answers,
                relayed,
                local,
            } => match next {
                Next::Parked => self.task_ack(s, out, false),
                Next::Continue {
                    gen: _,
                    park,
                    state,
                } => {
                    let parts = Continue {
                        park,
                        state,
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

        use busbar_contract::spans::Edit;
        use std::borrow::Cow;
        let params = &park.params;
        let operator = park.operator;
        let matches = match operator.as_deref() {
            Some(binding) => params
                .text_at("/name")
                .and_then(|name| self.projected_tool(s, &name))
                .is_some_and(|entry| {
                    let arguments = params.at("/arguments");
                    binding.matches(entry, self.caller_ask_cap(&entry.server))
                        && !operator_roots_present(entry, &answers, arguments.as_ref())
                }),
            // Old relay records can continue if nothing shows that the task already gathered
            // operator answers. The sealed leg is checked as soon as it is read.
            None => park.relay.is_some() && answers.as_bytes() == b"{}",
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
        t.operator = operator;
        t.answers = answers;
        let Some(row) = method_row_for(crate::codec::METHOD_TOOLS_CALL) else {
            return Ok(());
        };
        // The continued call goes through the whole admission again.
        s.params = Some(params);
        s.disposition = Some(Disposition::Request { row, id: rpc_id });
        s.reset_for_admission();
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
        let id = URL_SAFE_NO_PAD.encode(random);
        let now = wall_ms(s);
        let run = run_params(&admitted, s.params.as_ref());
        let first = tasks::next_round(
            tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities),
            0,
            &Raw::from_written(b"{}"),
        );
        let meta = Meta {
            created_ms: now,
            digest: tasks::run_digest(&run),
        };
        let parked = first.is_some();
        let Ok(incarnation) = h.random::<16>() else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        let state = State::new_active(now, incarnation);
        let mut local = Task::new(&id, state, meta);
        // A member can park even when this task starts without operator questions.
        let Some(binding) =
            OperatorBinding::capture(&admitted.entry, self.caller_ask_cap(&admitted.entry.server))
        else {
            return s.refuse(out, &start_unavailable(admitted.id));
        };
        let operator = Some(Arc::new(binding));
        if let (Some((round, asks)), Some(binding)) = (first, operator.as_ref()) {
            let park = Park::asks(round, asks, run, Arc::clone(binding));
            let Some(bundle) = tasks::ParkBundle::encode(&park, None) else {
                return s.refuse(out, &start_unavailable(admitted.id));
            };
            let Some(next) = local.parked(now, park, bundle) else {
                return s.refuse(out, &start_unavailable(admitted.id));
            };
            local = next;
        }
        let sent_ns = h.mono_ns();
        commit(out, &mut s.scratch, |w| local.publish_start(w))?;
        let mut t = TaskCall::new(id.clone(), None, admitted.id.clone(), Ack::Created);
        t.lease_from(sent_ns);
        t.runner = !parked;
        t.operator = operator;
        t.own = local.raw.clone();
        t.initial_inputs = admitted.initial_input_responses.clone();
        t.local = Some(local);
        t.then = Some(Then::Start { parked });
        s.task = Some(t);
        s.admitted = Some(std::sync::Arc::new(admitted));
        s.waiting |= wait::COMMIT;
        s.stage = Stage::TaskCommit;
        Ok(())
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
            &call::task_line(&admitted.entry, busbar_contract::vocab::REASON_TASK_CREATED),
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
        if s.task
            .as_ref()
            .is_some_and(|t| h.mono_ns() >= t.lease_until_ns)
        {
            return end_task(
                s,
                out,
                End::Failed("This task's run lease expired before dispatch.".into()),
            );
        }
        if let Some(relay) = &admitted.relay {
            let matches = s
                .task
                .as_ref()
                .and_then(|t| t.operator.as_ref())
                .is_some_and(|binding| {
                    binding.matches_identity(&admitted.entry) && binding.server() == relay.member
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
        wire::wake_at(out, h.mono_ns().saturating_add(RUNNER_TICK_NS))?;
        s.touch_legacy(out);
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
        wire::wake_at(out, now.saturating_add(RUNNER_TICK_NS))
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
                let park = Park::asks(
                    round,
                    asks,
                    run_params(&admitted, s.params.as_ref()),
                    Arc::clone(binding),
                );
                s.admitted = Some(std::sync::Arc::new(admitted));
                return park_task(s, out, &park);
            }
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
        bytes_in: u64,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match settled {
            call::Settled::Answer { line, .. } => {
                self.record_line(out, &mut s.scratch, &line)?;
                let end = match leg {
                    call::Leg::Done(result) => {
                        self.usage(out, s.sent_bytes.saturating_add(bytes_in))?;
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
                end_task(s, out, end)
            }
            call::Settled::Relay {
                result,
                round,
                child,
            } => match self.relay_state(h, s, admitted, &result, round, child) {
                Ok(state) => {
                    let operator = s.task.as_ref().and_then(|t| t.operator.clone());
                    let mut params = run_params(admitted, s.params.as_ref());
                    if let Some(initial) = s.task.as_ref().and_then(|t| t.initial_inputs.as_ref()) {
                        params = edited(
                            &params,
                            &[busbar_contract::spans::Edit::Set(
                                "inputResponses",
                                std::borrow::Cow::Borrowed(initial.as_bytes()),
                            )],
                        );
                    }
                    let park = Park::relayed(
                        &result,
                        state,
                        params,
                        admitted.sent_digest.clone(),
                        operator,
                    );
                    park_task(s, out, &park)
                }
                Err(refusal) => {
                    end_task(s, out, End::Failed(crate::cold::owned!("{refusal}").into()))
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
            return wire::wake_at(out, t.lease_until_ns);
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
            return wire::wake_at(out, t.lease_until_ns);
        }
        t.hits.clear();
        wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &t.id))
    }

    pub(crate) fn task_heartbeat(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        applied: bool,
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
        if applied && now < t.lease_until_ns {
            t.lease_from(sent);
            return wire::wake_at(out, now.saturating_add(RUNNER_TICK_NS));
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
        let held = t
            .hits
            .drain(..)
            .find(|(k, _)| tasks::is_prefix(k, &t.id))
            .map(|(_, v)| v);
        if held.as_deref() == Some(t.own.as_slice()) {
            return wire::wake_at(out, h.mono_ns().saturating_add(RUNNER_TICK_NS));
        }
        self.stop_task_runner(s, out)
    }

    pub(crate) fn task_send_stopped(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if s.task.as_ref().is_some_and(|t| t.settling) {
            return Ok(());
        }
        self.stop_task_runner(s, out)
    }

    fn stop_task_runner(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        t.settling = true;
        wire::up_cut(out)?;
        if s.channel == Channel::Calling {
            let cancelled = Cancelled {
                jsonrpc: "2.0",
                method: "notifications/cancelled",
                params: CancelledParams {
                    reason: "the task was cancelled",
                    request_id: SlotRound(s.slot, s.round),
                },
            };
            self.channel_send(out, &cancelled, plane::MSG_TEXT)?;
        }
        respond_ack(s, out)?;
        wire::finish(out)?;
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
            Some(Then::Settled) => finish_terminal(s, out, committed),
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
        End::Failed("This task's input request could not be retained.".into()),
    )
}

/// Report persistence failure separately from the acknowledgement of the caller's operation.
fn finish_terminal(s: &mut Call, out: &mut Out<'_>, committed: Option<u32>) -> Result<(), Fail> {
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
    wire::finish(out)?;
    s.stage = Stage::Answered;
    Ok(())
}

/// One record of a LOOKUP answer, kept for the read in flight; whether a task read was waiting for it.
pub(crate) fn hit(s: &mut Call, head: &LookupHit, tail: &[u8]) -> bool {
    // Only the task's own reads: an ask state's lookup, in a continued call's admission, is the ask's.
    let reading = s.stage == Stage::TaskRead;
    let Some(t) = s.task.as_mut().filter(|t| reading || t.live) else {
        return false;
    };
    let n = usize::try_from(head.key_len).unwrap_or(usize::MAX);
    if let TaskRead::Versioned(read) = &mut t.read {
        read.hit(head, tail.split_at_checked(n));
        return true;
    }
    if let Some((key, value)) = tail.split_at_checked(n) {
        if let TaskRead::Terminal {
            task,
            layout,
            chunks_left,
            bytes_left,
            state_confirmed,
        } = &mut t.read
        {
            match head.lookup {
                0 if *chunks_left > 0
                    && value.len() <= layout.chunk_bytes()
                    && value.len() <= *bytes_left =>
                {
                    *chunks_left -= 1;
                    *bytes_left -= value.len();
                }
                1 => {
                    *state_confirmed = tasks::is_prefix(key, &t.id) && value == task.raw.as_slice();
                    return true;
                }
                _ => return true,
            }
        }
        t.hits.push((key.to_vec(), value.to_vec()));
    }
    true
}

/// `params` (an object as written) with `edits` made, written once by the facade (an edit inserts at the
/// front, the facade puts every member in byte order); `params` as it is where nothing changes or it is not
/// an object.
fn edited(params: &Raw, edits: &[busbar_contract::spans::Edit<'_>]) -> Raw {
    busbar_contract::spans::apply_top(params.as_bytes(), edits)
        .and_then(|bytes| busbar_contract::json::parse::<Raw>(&bytes).ok())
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
            let cut = [busbar_contract::spans::Edit::Remove("progressToken")];
            busbar_contract::spans::apply_top(meta, &cut).map_or_else(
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
    use busbar_contract::json::json;

    #[test]
    fn only_the_confirmed_run_window_allows_member_sends() {
        let mut call = TaskCall::new(
            String::from("test"),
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
    fn runner_transitions_keep_callback_precision_and_the_held_timestamp_floor() {
        let created_ms = 1_250;
        let meta = Meta {
            created_ms,
            digest: String::new(),
        };
        let running = Task::new("t", State::working(2, 1_600), meta.clone());
        for status in [Status::InputRequired, Status::Completed, Status::Failed] {
            let moved = runner_transition(&running, status, 2_345);
            assert_eq!(moved.status, status);
            assert_eq!(moved.gen, 2);
            assert_eq!(moved.at_ms, 2_345);

            let clock_went_back = runner_transition(&running, status, 1_500);
            assert_eq!(clock_went_back.at_ms, 1_600);

            let older_state = Task::new("t", State::working(2, 1_000), meta.clone());
            let moved = runner_transition(&older_state, status, 1_100);
            assert_eq!(moved.at_ms, created_ms);
        }
    }
}
