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
//!   it re-STOREs the lease. Its progress and result are COMMITs predicated on the state it wrote, so a
//!   cancel committed first always wins.
//! - **A park** (the task's own asks, or the upstream's relayed): COMMIT `input_required`, then the session
//!   ends: no session waits on a human.
//! - **`tasks/get`** reads the task (a prefix LOOKUP); a `working` task whose lease is gone is one whose
//!   runner's process is gone, and the reader COMMITs `failed` under the state it read.
//! - **`tasks/cancel`** COMMITs `cancelled` under the state it read; a conflict re-reads once.
//! - **`tasks/update`** COMMITs the answers; once every ask is answered the same commit takes the next
//!   generation's run claim, and THIS session continues the task: the continued call is admitted again as a
//!   `tools/call` (its grant and trust are asked afresh, its destinations judged), FORWARDed, and the update's
//!   empty acknowledgement is the client's answer once the member has taken it.
//!
//! It drives the `session` module's [`Call`] and sits beside it, outside the request-path module tree.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{self, LookupHit};
use busbar_plugin_abi::records::Out;

use crate::call::{self, AdmittedCall};
use crate::raw::Raw;
use crate::session::{wait, Call, Channel, Stage};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tool_ops::{method_row_for, OP_TASK_GET, OP_TASK_UPDATE};
use crate::tool_tasks::{
    self as tasks, End, Meta, Next, Park, Rows, State, Status, Task, Update, RUNNER_TICK_NS,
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
    /// The task's own rounds were answered: busbar's own ask is not asked again.
    Own,
    /// The upstream's ask was answered: the retry presents busbar's state, bound to this digest.
    Relay { digest: String, deadline_ms: u64 },
}

/// What the verb does when its commit lands.
#[derive(Debug)]
enum Then {
    /// A start: `parked` = the task was created parked on its own first round.
    Start { parked: bool },
    /// Answer the client with this body.
    Answer(Vec<u8>),
    /// A cancel: the empty acknowledgement and its audit row.
    Cancelled,
    /// An update: stay parked, or continue the task here.
    Update {
        next: Next,
        answers: Raw,
        relayed: Raw,
        local: Box<Task>,
    },
    /// Parked again before the call went out: acknowledge and end.
    Parked,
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
    retried: bool,
    reads: std::collections::VecDeque<(String, bool)>,
    read_state: Option<Vec<u8>>,
    result_loaded: bool,
    read_verifying: bool,
    legacy_seal_requested: bool,
    then: Option<Then>,
    /// The task as this session last wrote it.
    pub local: Option<Task>,
    /// The exact state bytes this runner last wrote.
    pub own: Vec<u8>,
    /// This session is the runner: its call is forwarded.
    pub runner: bool,
    /// How a continued call is admitted again.
    pub resume: Option<Resume>,
    /// The answers to the task's own asks, which a continued call's arguments carry.
    pub answers: Raw,
    /// What the client is owed.
    pub ack: Ack,
    /// The call went out: ticks and the settle go through the runner's paths.
    pub live: bool,
    /// The task has been settled or parked by this session: nothing more is written.
    pub settling: bool,
    /// When the lease is next re-stored (the host's monotonic clock).
    lease_due_ns: u64,
}

impl TaskCall {
    fn new(id: String, verb: Option<Verb>, rpc_id: Raw, ack: Ack) -> Self {
        TaskCall {
            id,
            verb,
            rpc_id,
            hits: Vec::new(),
            retried: false,
            reads: std::collections::VecDeque::new(),
            read_state: None,
            result_loaded: false,
            read_verifying: false,
            legacy_seal_requested: false,
            then: None,
            local: None,
            own: Vec::new(),
            runner: false,
            resume: None,
            answers: Raw::from_written(b"{}"),
            ack,
            live: false,
            settling: false,
            lease_due_ns: 0,
        }
    }

    /// A child belongs to this runner's channel, which a continuation on another replica cannot
    /// recover. Settle through the task records instead of answering the creating RPC again.
    pub(crate) fn child_ask_end(&self) -> Option<End> {
        self.runner.then(|| {
            End::Failed("stdio child input cannot be continued across task replicas".into())
        })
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

/// The host's wall clock in Unix milliseconds, as this op read it at its entry.
fn wall_ms(s: &Call) -> u64 {
    s.wall_ns / 1_000_000
}

/// Use callback wall time with the persisted timestamp as a floor.
fn runner_transition(local: &Task, status: Status, callback_ms: u64) -> State {
    local.state.moved(
        status,
        callback_ms
            .max(local.state.at_ms)
            .max(local.meta.created_ms),
    )
}

/// Only get exposes the terminal document; other verbs need its state and metadata.
fn needs_result(verb: Option<Verb>, state: State) -> bool {
    verb == Some(Verb::Get) && state.status.is_terminal() && state.count > 0
}

/// Each bounded lookup covers only the records needed by this generation and verb.
fn task_read_keys(
    id: &str,
    state: State,
    verb: Option<Verb>,
) -> std::collections::VecDeque<(String, bool)> {
    let base = crate::cold::owned!("task/{id}");
    let mut keys = std::collections::VecDeque::from([
        (crate::cold::owned!("{base}/meta"), false),
        (crate::cold::owned!("{base}/lease"), false),
        (crate::cold::owned!("{base}/relay_version"), false),
        (crate::cold::owned!("{base}/a/"), true),
        (crate::cold::owned!("{base}/x/"), true),
        (
            crate::cold::owned!("{base}/xg/{}/", tasks::relay_generation(state)),
            true,
        ),
    ]);
    if state.status == Status::InputRequired {
        keys.push_back((crate::cold::owned!("{base}/q/{}/", state.gen), true));
    }
    if needs_result(verb, state) {
        keys.push_back((crate::cold::owned!("{base}/result"), false));
    }
    keys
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

/// SETTLE the task this session runs: the terminal value's chunks, then the commit predicated on the state it
/// last wrote. The caller is answered now if it has not been. The commit's answer ends the session
/// ([`Mcp::task_settled`]).
pub(crate) fn end_task(s: &mut Call, out: &mut Out<'_>, end: End) -> Result<(), Fail> {
    let at = wall_ms(s);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    if t.settling {
        return Ok(());
    }
    t.settling = true;
    let end = end.kept();
    let bytes = tasks::document(&end.terminal()).unwrap_or_default();
    let (chunks, reference) = tasks::store_result(out, &mut s.scratch, &t.id, &bytes)?;
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let next = State {
        count: chunks,
        ..runner_transition(local, end.status(), at)
    };
    commit(out, &mut s.scratch, |w| {
        tasks::terminal_ops(w, &t.id, &t.own, next, &local.meta, &reference)
    })?;
    t.local = Some(local.moved(next, Some(end.terminal())));
    answered_by_stage(s);
    respond_ack(s, out)
}

/// PARK the task this session runs: the document's chunks, then the commit to `input_required` predicated on
/// the state it last wrote. The session ends when the commit is answered.
pub(crate) fn park_task(s: &mut Call, out: &mut Out<'_>, park: &Park) -> Result<(), Fail> {
    let at = wall_ms(s);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let bytes = match park.kept() {
        Ok(bytes) => bytes,
        Err(bytes) => {
            let end = End::Failed(tasks::not_kept("ask", bytes).into());
            return end_task(s, out, end);
        }
    };
    t.settling = true;
    tasks::refresh_dependencies(local, |key, value, ttl| {
        crate::commit_writer::store_caller_key(out, &mut s.scratch, key, value, ttl)
    })?;
    tasks::store_park(out, &mut s.scratch, &t.id, local.state.gen, &bytes)?;
    let next = runner_transition(local, Status::InputRequired, at);
    commit(out, &mut s.scratch, |w| {
        tasks::transition_with_meta(w, &t.id, &t.own, next, &local.meta)
    })?;
    t.local = Some(local.moved(next, None));
    answered_by_stage(s);
    respond_ack(s, out)
}

/// A settle or park commit is in flight: a session whose call has not gone out hears its answer through the
/// stage (the verb's), one that is running through the runner's own path ([`Mcp::task_settled`]).
fn answered_by_stage(s: &mut Call) {
    s.waiting |= wait::COMMIT;
    if let Some(t) = s.task.as_mut() {
        if !t.live {
            t.then = Some(Then::Parked);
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
    /// A `tasks/get`, `tasks/update` or `tasks/cancel`: the extension must be declared and the id well formed;
    /// then the task is read, every record under its key at once.
    pub(crate) fn task_gather(
        &self,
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
        call.task = Some(TaskCall::new(task_id, Some(verb), id.clone(), Ack::Updated));
        self.task_read(call, out)
    }

    /// LOOKUP of everything the task keeps.
    fn task_read(&self, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = call.task.as_mut() else {
            return Ok(());
        };
        t.hits.clear();
        t.read_state = None;
        t.reads.clear();
        t.result_loaded = false;
        t.read_verifying = false;
        t.legacy_seal_requested = false;
        wire::lookup_caller(out, tasks::key_prefix(&mut call.scratch, &t.id))?;
        call.stage = Stage::TaskRead;
        call.waiting |= wait::LOOKUP;
        Ok(())
    }

    /// The task is read: decide the verb.
    pub(crate) fn task_read_done(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let now = wall_ms(s);
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        if t.read_state.is_none() {
            let Some(bytes) = t
                .hits
                .iter()
                .find(|(key, _)| tasks::is_prefix(key, &t.id))
                .map(|(_, value)| value.clone())
            else {
                let rpc_id = t.rpc_id.clone();
                return s.refuse(out, &call::task_verb(&rpc_id, s.params.as_ref()));
            };
            let Some(state) = State::read(&bytes) else {
                let rpc_id = t.rpc_id.clone();
                return s.refuse(out, &call::task_verb(&rpc_id, s.params.as_ref()));
            };
            t.reads = task_read_keys(&t.id, state, t.verb);
            t.read_state = Some(bytes);
        }
        if let Some((key, prefix)) = t.reads.pop_front() {
            if prefix {
                wire::lookup_prefix_caller(out, &key, tasks::READ_LIMIT)?;
            } else {
                wire::lookup_caller(out, &key)?;
            }
            s.waiting |= wait::LOOKUP;
            return Ok(());
        }
        if !t.result_loaded {
            t.result_loaded = true;
            let state = t.read_state.as_deref().and_then(State::read);
            if state.is_some_and(|state| needs_result(t.verb, state)) {
                let pointer_key = crate::cold::owned!("task/{}/result", t.id);
                let pointer = t
                    .hits
                    .iter()
                    .find(|(key, _)| key.as_slice() == pointer_key.as_bytes())
                    .and_then(|(_, value)| tasks::result_reference(value));
                let key = pointer.map_or_else(
                    || crate::cold::owned!("task/{}/r/", t.id),
                    |reference| crate::cold::owned!("task/{}/rg/{reference}/", t.id),
                );
                wire::lookup_prefix_caller(out, &key, tasks::READ_LIMIT)?;
                s.waiting |= wait::LOOKUP;
                return Ok(());
            }
        }
        if !t.read_verifying {
            t.read_verifying = true;
            t.hits.retain(|(key, _)| !tasks::is_prefix(key, &t.id));
            wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &t.id))?;
            s.waiting |= wait::LOOKUP;
            return Ok(());
        }
        let current = t
            .hits
            .iter()
            .find(|(key, _)| tasks::is_prefix(key, &t.id))
            .map(|(_, value)| value.as_slice());
        if current != t.read_state.as_deref() {
            let rpc_id = t.rpc_id.clone();
            if std::mem::replace(&mut t.retried, true) {
                return s.refuse(out, &busy(&rpc_id));
            }
            return self.task_read(s, out);
        }
        let rows = Rows::read(
            &t.id,
            t.hits.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        );
        let (id, rpc_id, verb) = (t.id.clone(), t.rpc_id.clone(), t.verb);
        let task = rows.task(&id);
        if !t.legacy_seal_requested {
            if let Some(relay) = task
                .as_ref()
                .and_then(|task| task.park.as_ref())
                .and_then(|park| park.relay.as_ref())
                .filter(|r| r.expires_ms.is_none())
            {
                t.legacy_seal_requested = true;
                t.read_verifying = false;
                wire::lookup_caller(out, &crate::session::ask_key(&relay.state))?;
                s.waiting |= wait::LOOKUP;
                return Ok(());
            }
        }
        t.hits.clear();
        let Some(task) = task.filter(|task| {
            task.relay_deadline_ms()
                .is_none_or(|deadline| now < deadline)
        }) else {
            return s.refuse(out, &call::task_verb(&rpc_id, s.params.as_ref()));
        };
        match verb {
            Some(Verb::Get) => {
                if task.status() != Status::Working || task.leased() {
                    let body = crate::answer::complete_typed(&rpc_id, &task.detailed().complete());
                    return s.answer(out, 200, &body);
                }
                // A working task whose lease is gone: its runner's process is gone.
                let end = End::Failed("the process running this task is gone".into()).kept();
                let bytes = tasks::document(&end.terminal()).unwrap_or_default();
                let (chunks, reference) = tasks::store_result(out, &mut s.scratch, &id, &bytes)?;
                let next = State {
                    count: chunks,
                    ..task
                        .state
                        .moved(Status::Failed, now.max(task.meta.created_ms))
                };
                let after = task.moved(next, Some(end.terminal()));
                let body = crate::answer::complete_typed(&rpc_id, &after.detailed().complete());
                commit(out, &mut s.scratch, |w| {
                    tasks::terminal_ops(w, &id, &task.raw, next, &task.meta, &reference)
                })?;
                self.task_commit(s, Then::Answer(body), Some(task));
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
                // `plan_update` (tool_tasks, lane C) takes the answers as a map.
                let responses = s
                    .params
                    .as_ref()
                    .and_then(|p| crate::checks::member(p.as_bytes(), "inputResponses"))
                    .filter(|r| r.first() == Some(&b'{'))
                    .map_or_else(|| Raw::from_written(b"{}"), Raw::from_written);
                let update = crate::commit_writer::with_writer(&mut s.scratch, |w| {
                    let update = tasks::plan_update(w, &task, &responses, now)?;
                    if matches!(update, Update::Commit { .. }) {
                        tasks::refresh_dependencies(&task, |key, value, ttl| {
                            w.store_dependency(out, key, value, ttl)
                        })?;
                        w.finish(out, 1)?;
                    }
                    Ok::<_, Fail>(update)
                })?;
                match update {
                    Update::Ack => self.task_ack(s, out, false),
                    Update::Refused(words) => s.refuse(out, &invalid(&rpc_id, words)),
                    Update::Commit { next } => {
                        let relay = task.park.as_ref().is_some_and(|p| p.relay.is_some());
                        let (answers, relayed) = if relay {
                            (task.answers(), task.answered(true, &responses))
                        } else {
                            (task.answered(false, &responses), task.relay_answers())
                        };
                        let state = match &next {
                            Next::Parked => task.state.partial(now.max(task.meta.created_ms)),
                            Next::Continue { state, .. } => *state,
                        };
                        let local = Box::new(task.moved(state, None));
                        let then = Then::Update {
                            next,
                            answers,
                            relayed,
                            local,
                        };
                        self.task_commit(s, then, Some(task));
                        Ok(())
                    }
                }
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

    /// The commit a verb or a start wrote was answered (`committed` = APPLIED).
    pub(crate) fn task_committed(
        &self,
        h: &Host,
        s: &mut Call,
        committed: Option<bool>,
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
        if committed != Some(true) {
            return match then {
                // The id was taken or the store refused: nothing was started.
                Then::Start { .. } => {
                    s.task = None;
                    s.refuse(
                        out,
                        &Refusal {
                            status: 503,
                            id: Some(rpc_id),
                            code: crate::codec::CODE_REFUSED,
                            message: "this task could not be started".into(),
                            data: Some(crate::raw::Raw::of(&UNAVAILABLE)),
                        },
                    )
                }
                Then::Parked => respond_and_finish(s, out),
                // The task moved under the state this verb read: read it once more.
                _ if !retried => self.task_read(s, out),
                _ => s.refuse(out, &busy(&rpc_id)),
            };
        }
        match then {
            Then::Start { parked } => self.task_started(h, s, out, parked),
            Then::Answer(body) => s.answer(out, 200, &body),
            Then::Cancelled => self.task_ack(s, out, true),
            Then::Parked => respond_and_finish(s, out),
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
        use busbar_contract::spans::Edit;
        use std::borrow::Cow;
        let params = &park.params;
        let params = if let Some(relay) = &park.relay {
            let state = crate::codec::json(&relay.state);
            edited(
                params,
                &[
                    Edit::Set("inputResponses", Cow::Borrowed(relayed.as_bytes())),
                    Edit::Set("requestState", Cow::Owned(state)),
                ],
            )
        } else {
            let held = crate::checks::member(params.as_bytes(), "arguments")
                .map_or_else(|| Raw::from_written(b"{}"), Raw::from_written);
            let merged = tasks::merge_answers(&held, &answers);
            edited(
                params,
                &[
                    Edit::Remove("inputResponses"),
                    Edit::Remove("requestState"),
                    Edit::Set("arguments", Cow::Borrowed(merged.as_bytes())),
                ],
            )
        };
        let resume = match &park.relay {
            Some(relay) => Resume::Relay {
                digest: park.digest.clone(),
                deadline_ms: relay.deadline_ms(),
            },
            None => Resume::Own,
        };
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let rpc_id = t.rpc_id.clone();
        t.runner = true;
        t.resume = Some(resume);
        t.answers = answers;
        t.own = state.bytes();
        t.local = Some(local);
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
            let refusal = Refusal {
                status: 503,
                id: Some(admitted.id),
                code: crate::codec::CODE_REFUSED,
                message: "this task could not be started".into(),
                data: Some(crate::raw::Raw::of(&UNAVAILABLE)),
            };
            return s.refuse(out, &refusal);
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
        let state = if parked {
            State::working(1, now).moved(Status::InputRequired, now)
        } else {
            State::working(1, now)
        };
        if let Some((round, asks)) = first {
            let park = Park::asks(round, asks, run);
            match park.kept() {
                Ok(bytes) => tasks::store_park(out, &mut s.scratch, &id, 1, &bytes)?,
                Err(bytes) => {
                    let refusal = Refusal {
                        status: 503,
                        id: Some(admitted.id),
                        code: crate::codec::CODE_REFUSED,
                        message: tasks::not_kept("ask", bytes).into(),
                        data: Some(crate::raw::Raw::of(&UNAVAILABLE)),
                    };
                    return s.refuse(out, &refusal);
                }
            }
        }
        commit(out, &mut s.scratch, |w| {
            tasks::start_ops(w, &id, &state, &meta, !parked)
        })?;
        let mut t = TaskCall::new(id.clone(), None, admitted.id.clone(), Ack::Created);
        t.runner = !parked;
        t.own = state.bytes();
        t.local = Some(Task::new(&id, state, meta));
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
        _h: &Host,
        s: &mut Call,
        admitted: std::sync::Arc<AdmittedCall>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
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
        t.lease_due_ns = now.saturating_add(tasks::RUN_LEASE_MS * 1_000_000 / 3);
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
        let own = s
            .task
            .as_ref()
            .is_some_and(|t| t.resume == Some(Resume::Own));
        if own {
            let answers = s
                .task
                .as_ref()
                .map(|t| t.answers.clone())
                .unwrap_or_else(|| Raw::from_written(b"{}"));
            let rounds =
                tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities);
            if let Some((round, asks)) = tasks::next_round(rounds, 0, &answers) {
                let park = Park::asks(round, asks, run_params(&admitted, s.params.as_ref()));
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
                    self.write_minted(s, out)?;
                    let park = Park::relayed(
                        &result,
                        state,
                        run_params(admitted, s.params.as_ref()),
                        admitted.sent_digest.clone(),
                        wall_ms(s),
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
        t.hits.clear();
        wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &t.id))?;
        let now = h.mono_ns();
        if now >= t.lease_due_ns {
            tasks::store_lease(out, &mut s.scratch, &t.id)?;
            t.lease_due_ns = now.saturating_add(tasks::RUN_LEASE_MS * 1_000_000 / 3);
        }
        Ok(())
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
        wire::finish(out)?;
        s.stage = Stage::Answered;
        Ok(())
    }

    /// The runner's settle (or park) commit was answered, landed or not (a cancel that won leaves the task as
    /// it moved it): the session is done.
    pub(crate) fn task_settled(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        respond_and_finish(s, out)
    }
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
    if let Some((key, value)) = tail.split_at_checked(n) {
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
mod child_ask_tests {
    use super::*;

    #[test]
    fn a_running_tasks_child_ask_is_a_protocol_failure() {
        let mut task = TaskCall::new("owned-task".into(), None, Raw::of(&41), Ack::Created);
        task.runner = true;
        task.live = true;
        let end = task
            .child_ask_end()
            .expect("a child ask must settle the task");
        assert_eq!(end.status(), Status::Failed);
        assert_eq!(end.terminal(), Raw::from_written(br#"{"error":{"code":-32603,"message":"stdio child input cannot be continued across task replicas"}}"#));
    }

    #[test]
    fn a_task_reader_does_not_own_a_child_exchange() {
        let task = TaskCall::new("owned-task".into(), None, Raw::of(&41), Ack::Created);
        assert!(task.child_ask_end().is_none());
    }
}

#[cfg(test)]
mod lifecycle_regressions {
    use super::*;

    #[test]
    fn callback_milliseconds_and_timestamp_floor_are_retained() {
        let task = Task::new(
            "clock",
            State::working(1, 1_700_000_000_100),
            Meta {
                created_ms: 1_700_000_000_000,
                digest: String::new(),
            },
        );
        for status in [Status::InputRequired, Status::Completed, Status::Failed] {
            assert_eq!(
                runner_transition(&task, status, 1_700_000_001_234).at_ms,
                1_700_000_001_234
            );
            assert_eq!(
                runner_transition(&task, status, 1_700_000_000_050).at_ms,
                task.state.at_ms
            );
        }
    }

    #[test]
    fn terminal_result_reads_are_reserved_for_get() {
        for status in [Status::Completed, Status::Failed, Status::Cancelled] {
            let state = State {
                count: 480,
                ..State::working(3, 1).moved(status, 2)
            };
            for verb in [Verb::Get, Verb::Cancel, Verb::Update] {
                let reads = task_read_keys("large", state, Some(verb));
                assert_eq!(
                    reads.iter().any(|(key, _)| key == "task/large/result"),
                    verb == Verb::Get
                );
                assert_eq!(needs_result(Some(verb), state), verb == Verb::Get);
            }
        }
    }

    #[test]
    fn third_large_park_reads_only_current_generation() {
        let state = State::working(3, 1).moved(Status::InputRequired, 2);
        let reads = task_read_keys("large", state, Some(Verb::Get));
        let current = "task/large/q/3/";
        let records: Vec<_> = (1..=3)
            .flat_map(|generation| {
                (0..tasks::MAX_RESULT_CHUNKS)
                    .map(move |chunk| format!("task/large/q/{generation}/{chunk:04}"))
            })
            .collect();
        let observed: Vec<_> = reads
            .iter()
            .flat_map(|(key, prefix)| {
                records
                    .iter()
                    .filter(move |record| {
                        if *prefix {
                            record.starts_with(key)
                        } else {
                            *record == key
                        }
                    })
                    .take(tasks::READ_LIMIT as usize)
            })
            .collect();
        assert_eq!(observed.len(), tasks::MAX_RESULT_CHUNKS);
        assert!(observed.iter().all(|key| key.starts_with(current)));
        assert!(reads.iter().any(|(key, prefix)| *prefix && key == current));
        for generation in [1, 2] {
            let stale = crate::cold::owned!("task/large/q/{generation}/0000");
            assert!(!reads.iter().any(|(key, prefix)| if *prefix {
                stale.starts_with(key)
            } else {
                stale == *key
            }));
        }
    }
}
