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
use busbar_contract::json::{
    json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{self, LookupHit};
use busbar_plugin_abi::records::Out;

use crate::call::{self, AdmittedCall};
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
    Relay(String),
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
        answers: Map,
        relayed: Map,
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
    answers: Map,
    relayed: Map,
}

/// What a session that is, or acts on, a task keeps.
#[derive(Debug)]
pub(crate) struct TaskCall {
    /// The `taskId`.
    pub id: String,
    /// The verb, when this session started as one.
    pub verb: Option<Verb>,
    /// The JSON-RPC id of the request that began this session.
    pub rpc_id: Value,
    /// The records of the read in flight, `(key, value)`.
    hits: Vec<(Vec<u8>, Vec<u8>)>,
    retried: bool,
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
    pub answers: Map,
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
    fn new(id: String, verb: Option<Verb>, rpc_id: Value, ack: Ack) -> Self {
        TaskCall {
            id,
            verb,
            rpc_id,
            hits: Vec::new(),
            retried: false,
            then: None,
            local: None,
            own: Vec::new(),
            runner: false,
            resume: None,
            answers: Map::new(),
            ack,
            live: false,
            settling: false,
            lease_due_ns: 0,
        }
    }

    /// The body the client is owed.
    fn ack_body(&self) -> Vec<u8> {
        match (&self.ack, &self.local) {
            (Ack::Created, Some(task)) => tasks::task_result(&self.rpc_id, task.created()),
            _ => crate::catalogue::complete(&self.rpc_id, json!({})),
        }
    }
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

/// A `-32602` refusal.
fn invalid(id: &Value, message: String) -> Refusal {
    Refusal {
        status: 400,
        id: Some(crate::raw::Raw::of(&id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: message.into(),
        data: None,
    }
}

/// The task could not be moved right now.
fn busy(id: &Value) -> Refusal {
    Refusal {
        status: 503,
        id: Some(crate::raw::Raw::of(&id)),
        code: tasks::TASK_PROTOCOL_ERROR_CODE,
        message: "this task is being moved by another request; retry".into(),
        data: None,
    }
}

/// STORE every chunk of a value, in the caller's scope.
fn store_chunks(out: &mut Out<'_>, records: &tasks::Records, ttl_s: u64) -> Result<(), Fail> {
    for (key, value) in records {
        wire::store_caller(out, key, value, ttl_s)?;
    }
    Ok(())
}

/// SETTLE the task this session runs: the terminal value's chunks, then the commit predicated on the state it
/// last wrote. The caller is answered now if it has not been. The commit's answer ends the session
/// ([`Mcp::task_settled`]).
pub(crate) fn end_task(s: &mut Call, out: &mut Out<'_>, end: End) -> Result<(), Fail> {
    let at = s.now.saturating_mul(1000);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    if t.settling {
        return Ok(());
    }
    t.settling = true;
    let end = end.kept(&t.id);
    let chunks = tasks::result_chunks(&t.id, &end.terminal()).unwrap_or_default();
    store_chunks(out, &chunks, tasks::TASK_TTL_MS / 1000)?;
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let next = State {
        chunks: u32::try_from(chunks.len()).unwrap_or(u32::MAX),
        ..local.state.moved(end.status(), at)
    };
    wire::commit_ops(out, 1, &tasks::transition_ops(&t.id, &t.own, next))?;
    t.local = Some(local.moved(next, Some(end.terminal())));
    answered_by_stage(s);
    respond_ack(s, out)
}

/// PARK the task this session runs: the document's chunks, then the commit to `input_required` predicated on
/// the state it last wrote. The session ends when the commit is answered.
pub(crate) fn park_task(s: &mut Call, out: &mut Out<'_>, park: &Park) -> Result<(), Fail> {
    let at = s.now.saturating_mul(1000);
    let Some(t) = s.task.as_mut() else {
        return Ok(());
    };
    let Some(local) = t.local.as_ref() else {
        return Ok(());
    };
    let records = match park.records(&t.id, local.state.gen) {
        Ok(records) => records,
        Err(bytes) => {
            let end = End::Failed(tasks::not_kept("ask", bytes));
            return end_task(s, out, end);
        }
    };
    t.settling = true;
    store_chunks(out, &records, tasks::ACTIVE_TASK_ABANDON_MS / 1000)?;
    let next = local.state.moved(Status::InputRequired, at);
    wire::commit_ops(out, 1, &tasks::transition_ops(&t.id, &t.own, next))?;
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
        id: &Value,
    ) -> Result<(), Fail> {
        // seam (lane C): the session holds params as written; lane C reads them without a tree.
        let params = call.params.as_ref().map(crate::raw::Raw::to_value);
        let written = params.as_ref().map(crate::raw::Raw::of);
        if !call::client_declares_tasks(&call::client_capabilities(written.as_ref())) {
            return call.refuse(out, &call::missing_tasks_capability(id));
        }
        let task_id = params
            .as_ref()
            .and_then(|p| p.get("taskId"))
            .and_then(Value::as_str)
            .filter(|t| well_formed(t));
        let Some(task_id) = task_id else {
            return call.refuse(out, &call::task_verb(id, written.as_ref()));
        };
        let verb = if op == OP_TASK_GET {
            Verb::Get
        } else if op == OP_TASK_UPDATE {
            Verb::Update
        } else {
            Verb::Cancel
        };
        call.task = Some(TaskCall::new(
            task_id.to_owned(),
            Some(verb),
            id.clone(),
            Ack::Updated,
        ));
        self.task_read(call, out)
    }

    /// LOOKUP of everything the task keeps.
    fn task_read(&self, call: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        let Some(t) = call.task.as_mut() else {
            return Ok(());
        };
        t.hits.clear();
        wire::lookup_prefix_caller(out, &tasks::prefix(&t.id), tasks::READ_LIMIT)?;
        call.stage = Stage::TaskRead;
        call.waiting |= wait::LOOKUP;
        Ok(())
    }

    /// The task is read: decide the verb.
    pub(crate) fn task_read_done(&self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        // seam (lane C): the session holds params as written; lane C reads them without a tree.
        let params = s.params.as_ref().map(crate::raw::Raw::to_value);
        let now = wall_ms(s);
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let hits = std::mem::take(&mut t.hits);
        let rows = Rows::read(
            &t.id,
            hits.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        );
        let (id, rpc_id, verb) = (t.id.clone(), t.rpc_id.clone(), t.verb);
        let Some(task) = rows.task(&id) else {
            return s.refuse(
                out,
                &call::task_verb(&rpc_id, params.as_ref().map(crate::raw::Raw::of).as_ref()),
            );
        };
        match verb {
            Some(Verb::Get) => {
                if task.status() != Status::Working || task.leased() {
                    let body = crate::catalogue::complete(&rpc_id, task.detailed());
                    return s.answer(out, 200, &body);
                }
                // A working task whose lease is gone: its runner's process is gone.
                let end = End::Failed("the process running this task is gone".to_owned()).kept(&id);
                let chunks = tasks::result_chunks(&id, &end.terminal()).unwrap_or_default();
                store_chunks(out, &chunks, tasks::TASK_TTL_MS / 1000)?;
                let next = State {
                    chunks: u32::try_from(chunks.len()).unwrap_or(u32::MAX),
                    ..task.state.moved(Status::Failed, now)
                };
                let after = task.moved(next, Some(end.terminal()));
                let body = crate::catalogue::complete(&rpc_id, after.detailed());
                wire::commit_ops(out, 1, &tasks::transition_ops(&id, &task.raw, next))?;
                self.task_commit(s, Then::Answer(body), Some(task));
                Ok(())
            }
            Some(Verb::Cancel) => {
                if task.status().is_terminal() {
                    return self.task_ack(s, out, true);
                }
                wire::commit_ops(out, 1, &tasks::cancel_ops(&id, &task, now))?;
                self.task_commit(s, Then::Cancelled, Some(task));
                Ok(())
            }
            Some(Verb::Update) => {
                let responses = params
                    .as_ref()
                    .and_then(|p| p.get("inputResponses"))
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                match tasks::plan_update(&task, &responses, now) {
                    Update::Ack => self.task_ack(s, out, false),
                    Update::Refused(words) => s.refuse(out, &invalid(&rpc_id, words)),
                    Update::Commit { ops, next } => {
                        wire::commit_ops(out, 1, &ops)?;
                        let remaining = task.remaining();
                        let mut answers = task.answers();
                        let mut relayed = task.relay_answers();
                        let relay = task.park.as_ref().is_some_and(|p| p.relay.is_some());
                        for (key, value) in &responses {
                            if remaining.iter().any(|(k, _)| k == key) {
                                let held = if relay { &mut relayed } else { &mut answers };
                                held.insert(key, value.clone());
                            }
                        }
                        let state = task.state.moved(Status::InputRequired, now);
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
            wire::audit(out, plane::AUDIT_APPLIED, row.action, &row.resource)?;
        }
        s.answer(out, 200, &crate::catalogue::complete(&rpc_id, json!({})))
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
                            id: Some(crate::raw::Raw::of(&rpc_id)),
                            code: crate::codec::CODE_REFUSED,
                            message: "this task could not be started".into(),
                            data: Some(crate::raw::Raw::of(
                                &json!({ "reason": "task_unavailable" }),
                            )),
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
        let mut params = park.params.clone();
        let resume = if let Some(relay) = &park.relay {
            if let Some(obj) = params.as_object_mut() {
                obj.insert("inputResponses", Value::from(relayed));
                obj.insert("requestState", relay.state.as_str());
            }
            Resume::Relay(park.digest.clone())
        } else {
            if let Some(obj) = params.as_object_mut() {
                obj.remove(&"inputResponses");
                obj.remove(&"requestState");
                let arguments = obj
                    .get(&"arguments")
                    .cloned()
                    .unwrap_or_else(Value::new_object);
                obj.insert("arguments", tasks::merge_answers(&arguments, &answers));
            }
            Resume::Own
        };
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let rpc_id = t.rpc_id.clone();
        let working = state.moved(Status::Working, state.at_ms);
        t.runner = true;
        t.resume = Some(resume);
        t.answers = answers;
        t.own = working.bytes();
        t.local = Some(local.moved(working, None));
        let Some(row) = method_row_for(crate::codec::METHOD_TOOLS_CALL) else {
            return Ok(());
        };
        // The continued call goes through the whole admission again.
        s.params = Some(crate::raw::Raw::of(&params));
        s.disposition = Some(Disposition::Request {
            row,
            id: crate::raw::Raw::of(&rpc_id),
        });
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
                id: Some(admitted.id.clone()),
                code: crate::codec::CODE_REFUSED,
                message: "this task could not be started".into(),
                data: Some(crate::raw::Raw::of(
                    &json!({ "reason": "task_unavailable" }),
                )),
            };
            return s.refuse(out, &refusal);
        };
        let id = URL_SAFE_NO_PAD.encode(random);
        let now = wall_ms(s);
        let run = run_params(&admitted, s.params.as_ref());
        let rounds =
            tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities);
        let first = tasks::next_round(&rounds, 0, &Map::new());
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
            match park.records(&id, 1) {
                Ok(records) => store_chunks(out, &records, tasks::ACTIVE_TASK_ABANDON_MS / 1000)?,
                Err(bytes) => {
                    let refusal = Refusal {
                        status: 503,
                        id: Some(admitted.id.clone()),
                        code: crate::codec::CODE_REFUSED,
                        message: tasks::not_kept("ask", bytes).into(),
                        data: Some(crate::raw::Raw::of(
                            &json!({ "reason": "task_unavailable" }),
                        )),
                    };
                    return s.refuse(out, &refusal);
                }
            }
        }
        wire::commit_ops(out, 1, &tasks::start_ops(&id, &state, &meta, !parked))?;
        let mut t = TaskCall::new(id.clone(), None, admitted.id.to_value(), Ack::Created);
        t.runner = !parked;
        t.own = state.bytes();
        t.local = Some(Task::new(&id, state, meta));
        t.then = Some(Then::Start { parked });
        s.task = Some(t);
        s.admitted = Some(admitted);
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
            &call::task_line(&admitted.entry, busbar_contract::vocab::REASON_TASK_CREATED),
        )?;
        if parked {
            return respond_and_finish(s, out);
        }
        self.task_forward(h, s, &admitted, out)
    }

    /// FORWARD the call of a task that runs here.
    pub(crate) fn task_forward(
        &self,
        _h: &Host,
        s: &mut Call,
        admitted: &AdmittedCall,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        self.write_minted(s, out)?;
        wire::forward(out, &admitted.entry.server, false)?;
        wire::audit(
            out,
            plane::AUDIT_APPLIED,
            "mcp_tool.call",
            &format!("mcp_tool:{}", admitted.entry.namespaced),
        )?;
        s.admitted = Some(admitted.clone());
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
            .and_then(|a| self.section.servers.get(&a.entry.server))
            .map_or(0, crate::tools_config::McpServerDefCfg::timeout_ms);
        respond_ack(s, out)?;
        let Some(t) = s.task.as_mut() else {
            return Ok(());
        };
        let ttl_s = timeout.saturating_add(tasks::RUN_LEASE_MS) / 1000;
        wire::detach(out, ttl_s, &tasks::prefix(&t.id))?;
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
                .unwrap_or_default();
            let rounds =
                tasks::task_ask_rounds(&admitted.entry.task_ask_caller, &admitted.capabilities);
            if let Some((round, asks)) = tasks::next_round(&rounds, 0, &answers) {
                let park = Park::asks(round, asks, run_params(&admitted, s.params.as_ref()));
                s.admitted = Some(admitted);
                return park_task(s, out, &park);
            }
        }
        self.task_forward(h, s, &admitted, out)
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
                self.record_line(out, &line)?;
                let end = match leg {
                    call::Leg::Done(result) => {
                        self.usage(out, s.sent_bytes.saturating_add(bytes_in))?;
                        End::Completed(result.to_value())
                    }
                    call::Leg::Failed(words) => End::Failed(words),
                    call::Leg::Asked => {
                        End::Failed("the member asked for input this task cannot relay".to_owned())
                    }
                };
                end_task(s, out, end)
            }
            call::Settled::Relay {
                result,
                round,
                child,
            } => {
                match self.relay_state(h, s, admitted, &result, round, child) {
                    Ok(state) => {
                        self.write_minted(s, out)?;
                        // seam (lane C): the relayed result is written bytes; lane C reads its requests in place.
                        let requests = result
                            .to_value()
                            .get("inputRequests")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                        let park = Park::relayed(
                            &requests,
                            state,
                            run_params(admitted, s.params.as_ref()),
                            admitted.sent_digest.clone(),
                        );
                        park_task(s, out, &park)
                    }
                    Err(refusal) => end_task(s, out, End::Failed(refusal.to_string())),
                }
            }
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
        wire::lookup_caller(out, &tasks::prefix(&t.id))?;
        let now = h.mono_ns();
        if now >= t.lease_due_ns {
            wire::store_caller(
                out,
                &tasks::lease_key(&t.id),
                &[],
                tasks::RUN_LEASE_MS / 1000,
            )?;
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
            .find(|(k, _)| k.as_slice() == tasks::prefix(&t.id).as_bytes())
            .map(|(_, v)| v);
        if held.as_deref() == Some(t.own.as_slice()) {
            return wire::wake_at(out, h.mono_ns().saturating_add(RUNNER_TICK_NS));
        }
        t.settling = true;
        wire::up_cut(out)?;
        if s.channel == Channel::Calling {
            let cancelled = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {
                    "requestId": format!("{}.{}", s.slot, s.round),
                    "reason": "the task was cancelled",
                },
            });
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

/// The call a continuation runs: the published name, the arguments as admitted (the answers to busbar's own
/// asks merged in), and the caller's `_meta` (its capabilities), its progress token cut (nobody is listening
/// for the continuation's progress).
pub(crate) fn run_params(admitted: &AdmittedCall, params: Option<&crate::raw::Raw>) -> Value {
    // seam (lane C): params as written; lane C reads `_meta` without a tree.
    let params = params.map(crate::raw::Raw::to_value);
    let params = params.as_ref();
    let mut out = Map::new();
    out.insert("name", admitted.entry.namespaced.as_str());
    out.insert("arguments", admitted.arguments.to_value());
    if let Some(responses) = &admitted.initial_input_responses {
        out.insert("inputResponses", responses.to_value());
    }
    if let Some(mut meta) = params.and_then(|p| p.get("_meta")).cloned() {
        if let Some(m) = meta.as_object_mut() {
            m.remove(&"progressToken");
        }
        out.insert("_meta", meta);
    }
    Value::from(out)
}
