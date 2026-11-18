// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEP-2663, THE TASKS EXTENSION, as the plane keeps it on core's records, pure: the task's state, its two
//! wire shapes, the lifecycle transitions as record operations, and how a task is read back from the records
//! under its key. The flow that runs a task is `task_flow`.
//!
//! A `tools/call` on a tool whose operator declared `task_support`, from a caller that declared the
//! extension, is answered with a `CreateTaskResult`; the caller polls `tasks/get` until the task is terminal,
//! the result INLINED. `tasks/update` delivers input; `tasks/cancel` stops it. There is no `tasks/result`
//! and no `tasks/list` (the v2 wire removed both).
//!
//! A tool that RAN and reported a failure is `completed` with `result.isError: true`; `failed` is a
//! PROTOCOL-level error, inlining `error` and never `result`.
//!
//! THE TASK RECORD IS THE ONLY CROSS-REPLICA TRUTH (IF 8.6 mapping row, 16.159). Every key is in the
//! caller's scope, under `task/<id>`:
//!
//! | key | value |
//! |-----|-------|
//! | `task/<id>` | [`State`]: status, generation, last update, result chunk count: exact, so a `PRED_EQUALS` on it is |
//! | `task/<id>/meta` | [`Meta`]: created-at and the digest of the call it runs |
//! | `task/<id>/lease` | present while a runner holds the task (ttl [`RUN_LEASE_MS`]) |
//! | `task/<id>/run/<gen>` | the one-time run claim of generation `gen` (`PRED_ABSENT`) |
//! | `task/<id>/r/<n>` | the terminal value, in chunks |
//! | `task/<id>/q/<gen>/<n>` | the [`Park`] document of the park at `gen`, in chunks |
//! | `task/<id>/a/<h>`, `task/<id>/x/<h>` | one answer to the task's own ask, or to its upstream's ask |
//!
//! Every verb and the runner move the state by a `COMMIT` predicated on the state bytes it read, so a
//! cancel committed first always wins and a late result never overwrites it.

use std::collections::BTreeMap;

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};

use crate::ask::CallerAsk;

/// How long a terminal task's records stand, and the `ttlMs` its wire shape states.
pub const TASK_TTL_MS: u64 = 300_000;

/// The poll cadence busbar suggests. Advisory: a client that polls faster is not refused.
pub const TASK_POLL_INTERVAL_MS: u64 = 250;

/// How long an ACTIVE task's state stands untouched: past it the record expires, which is the abandonment
/// ceiling (a parked task waiting on a human legitimately sits for hours, not for days).
pub const ACTIVE_TASK_ABANDON_MS: u64 = 86_400_000;

/// THE CEILING ON DISTINCT ANSWER KEYS one task retains: `tasks/update` delivers `inputResponses` under keys
/// of the caller's own choosing, so without a ceiling a parked task could grow without bound. The answers of
/// one update are written by one commit (`commit::MAX_OPS` is 64), so the ceiling leaves room for its
/// predicates, state, claim and lease.
pub const MAX_TASK_ANSWERS: usize = 48;

/// The JSON-RPC code a `failed` task inlines: `-32603` (internal error), because what is reported is that
/// busbar could not carry the dispatch to an answer, and the caller has no parameter to correct.
pub const TASK_PROTOCOL_ERROR_CODE: i64 = -32603;

/// How long a continuation's one-time run claim stands: past any live task's abandonment and its retention
/// after, so a task cannot be run twice while it can still be found.
const RUN_CLAIM_TTL_MS: u64 = ACTIVE_TASK_ABANDON_MS + TASK_TTL_MS;

/// How long the state a task's relayed ask is answered under stands, in seconds: as long as the task may
/// stay parked on its caller, a human's answer included.
pub const TASK_RELAY_TTL_SECS: u64 = ACTIVE_TASK_ABANDON_MS / 1000;

/// The bytes of one record of a chunked value (a result, a park document).
pub const RESULT_CHUNK_BYTES: usize = 480;

/// The most chunks one value is written in: a task whose result is longer settles `failed`, in words
/// ([`kept_bytes`]), never held only in hand.
pub const MAX_RESULT_CHUNKS: usize = 480;

/// How long a runner may go unheard from before another reader takes its task as left behind (the process
/// running it gone): beyond its member's own timeout. Re-stored every third of it.
pub const RUN_LEASE_MS: u64 = 300_000;

/// How often a runner reads its task's record: a cancel from any replica stops it within one of these.
pub const RUNNER_TICK_NS: u64 = 1_000_000_000;

/// The most records one `LOOKUP` of a task's prefix reads.
pub const READ_LIMIT: u32 = 1_024;

/// The most bytes a task keeps in the records, its result or one park document.
#[must_use]
pub const fn kept_bytes() -> usize {
    RESULT_CHUNK_BYTES * MAX_RESULT_CHUNKS
}

/// A task's lifecycle state, as the wire spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Running.
    Working,
    /// Parked on input busbar asked its caller for. `tasks/update` is what un-parks it.
    InputRequired,
    /// The tool RAN. Whether it reported success or an error of its own is in `result.isError`.
    Completed,
    /// A PROTOCOL-level failure. Carries `error`, never `result`.
    Failed,
    /// Cancelled by `tasks/cancel` (or abandoned, or its runner was cut).
    Cancelled,
}

impl Status {
    /// The wire token.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Status::Working => "working",
            Status::InputRequired => "input_required",
            Status::Completed => "completed",
            Status::Failed => "failed",
            Status::Cancelled => "cancelled",
        }
    }

    /// The status a token names.
    #[must_use]
    fn of_token(token: &str) -> Option<Self> {
        [
            Status::Working,
            Status::InputRequired,
            Status::Completed,
            Status::Failed,
            Status::Cancelled,
        ]
        .into_iter()
        .find(|s| s.token() == token)
    }

    /// Terminal states are the three a task never leaves. `tasks/cancel` on one of them is an idempotent
    /// no-op rather than an error.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Completed | Status::Failed | Status::Cancelled)
    }
}

/// `task/<id>`: the whole of what a `PRED_EQUALS` compares, so it is small and exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// Where the task is.
    pub status: Status,
    /// The run generation: starts at 1, and a `tasks/update` that resumes the task makes it the next.
    pub gen: u64,
    /// When it last moved (Unix ms).
    pub at_ms: u64,
    /// How many result chunks a terminal state is read back from.
    pub chunks: u32,
}

impl State {
    /// A working state at `gen`, moved at `at_ms`.
    #[must_use]
    pub fn working(gen: u64, at_ms: u64) -> Self {
        State {
            status: Status::Working,
            gen,
            at_ms,
            chunks: 0,
        }
    }

    /// The same generation in `status`, moved at `at_ms`.
    #[must_use]
    pub fn moved(self, status: Status, at_ms: u64) -> Self {
        State {
            status,
            at_ms,
            ..self
        }
    }

    /// The record's bytes: `<status>.<gen>.<at>.<chunks>`.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!(
            "{}.{}.{}.{}",
            self.status.token(),
            self.gen,
            self.at_ms,
            self.chunks
        )
        .into_bytes()
    }

    /// A state read back; `None` for bytes that are not one.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(bytes).ok()?.split('.');
        let state = State {
            status: Status::of_token(parts.next()?)?,
            gen: parts.next()?.parse().ok()?,
            at_ms: parts.next()?.parse().ok()?,
            chunks: parts.next()?.parse().ok()?,
        };
        parts.next().is_none().then_some(state)
    }

    /// The record's time to live in seconds: a terminal task is kept for its retention, an active one until
    /// it is abandoned.
    #[must_use]
    pub fn ttl_s(&self) -> u64 {
        if self.status.is_terminal() {
            TASK_TTL_MS / 1000
        } else {
            ACTIVE_TASK_ABANDON_MS / 1000
        }
    }
}

/// `task/<id>/meta`: what never changes after the create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    /// When the task was created (Unix ms).
    pub created_ms: u64,
    /// The digest of the call it runs ([`run_digest`]).
    pub digest: String,
}

impl Meta {
    /// The record's bytes: `m1|<created>|<digest>`.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!("m1|{}|{}", self.created_ms, self.digest).into_bytes()
    }

    /// A meta read back; `None` for bytes that are not one.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(bytes).ok()?.split('|');
        if parts.next()? != "m1" {
            return None;
        }
        let meta = Meta {
            created_ms: parts.next()?.parse().ok()?,
            digest: parts.next()?.to_owned(),
        };
        parts.next().is_none().then_some(meta)
    }
}

/// THE DIGEST of the call a task runs (the published name, the arguments as admitted and the caller's
/// `_meta`), written in the task's meta by the creating call.
#[must_use]
pub fn run_digest(params: &Value) -> String {
    busbar_contract::redacted::sha256_hex(&json::to_vec(params).unwrap_or_default())
}

/// The prefix every record of task `id` is keyed under (and the key of its state).
#[must_use]
pub fn prefix(id: &str) -> String {
    format!("task/{id}")
}

/// The key of task `id`'s meta.
#[must_use]
fn meta_key(id: &str) -> String {
    format!("task/{id}/meta")
}

/// The key of task `id`'s lease.
#[must_use]
pub fn lease_key(id: &str) -> String {
    format!("task/{id}/lease")
}

/// The key of the run claim of generation `gen` of task `id`.
#[must_use]
pub fn run_key(id: &str, gen: u64) -> String {
    format!("task/{id}/run/{gen}")
}

/// The key of chunk `n` of task `id`'s terminal value: ordered, so a listing reads them back in order.
#[must_use]
fn chunk_key(id: &str, n: u32) -> String {
    format!("task/{id}/r/{n:04}")
}

/// The key of chunk `n` of the park document of generation `gen`.
#[must_use]
fn park_key(id: &str, gen: u64, n: u32) -> String {
    format!("task/{id}/q/{gen}/{n:04}")
}

/// The key one answer to `key` is kept under: `relay` answers belong to the task's upstream's ask, the others
/// to its own.
#[must_use]
fn answer_key(id: &str, relay: bool, key: &str) -> String {
    let digest = busbar_contract::redacted::sha256_hex(key.as_bytes());
    format!(
        "task/{id}/{}/{}",
        if relay { 'x' } else { 'a' },
        &digest[..16]
    )
}

/// The record one answer is kept in: `[key, value]`, written by the facade.
#[must_use]
fn answer_record(key: &str, value: &impl serde::Serialize) -> Vec<u8> {
    json::to_vec(&(key, value)).unwrap_or_default()
}

/// One record: key and value.
pub type Records = Vec<(String, Vec<u8>)>;

/// `value`'s bytes cut into records of at most [`RESULT_CHUNK_BYTES`], keyed `key(n)`; `Err` its length in
/// bytes when it would take more than [`MAX_RESULT_CHUNKS`].
///
/// # Errors
///
/// The value's length, when the records do not keep it.
pub fn chunked(key: impl Fn(u32) -> String, value: &Value) -> Result<Records, usize> {
    let bytes = json::to_vec(value).unwrap_or_default();
    if bytes.len() > kept_bytes() {
        return Err(bytes.len());
    }
    Ok(bytes
        .chunks(RESULT_CHUNK_BYTES)
        .enumerate()
        .map(|(n, chunk)| (key(u32::try_from(n).unwrap_or(u32::MAX)), chunk.to_vec()))
        .collect())
}

/// THE RESULT IN CHUNKS: the terminal value (`{"result": ...}` or `{"error": ...}`) cut into records.
///
/// # Errors
///
/// The value's length, when the records do not keep it.
pub fn result_chunks(id: &str, terminal: &Value) -> Result<Records, usize> {
    chunked(|n| chunk_key(id, n), terminal)
}

/// The first JSON document the chunks' bytes hold (an earlier, longer value's chunks past it are not read);
/// `None` when they hold none.
#[must_use]
pub fn read_document<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Option<Value> {
    let bytes: Vec<u8> = chunks.flatten().copied().collect();
    // The first document of the stream: the bytes after it are never read.
    json::Deserializer::from_slice(&bytes)
        .use_rawnumber()
        .into_stream::<Value>()
        .next()?
        .ok()
}

/// What an upstream's ask a task is parked on keeps: busbar's sealed state the retry presents, and the keys
/// the upstream asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    /// Busbar's sealed state the retry presents.
    pub state: String,
    /// The upstream's `inputRequests` keys, in its order.
    pub keys: Vec<String>,
}

/// THE PARK DOCUMENT: why a task is `input_required`, and the call its resume runs.
#[derive(Clone, Debug, PartialEq)]
pub struct Park {
    /// The asks of the round, in the operator's (or the upstream's) own order, as `inputRequests` carries
    /// them.
    pub requests: Vec<(String, Value)>,
    /// Set when the asks are the upstream's, relayed.
    pub relay: Option<Relay>,
    /// The round of the task's own asks it is parked on (0 for a relayed park).
    pub round: usize,
    /// The call the resume runs.
    pub params: Value,
    /// The digest of the arguments as the caller sent them, which a relayed state is bound to.
    pub digest: String,
}

impl Park {
    /// A park on a round of the task's own asks.
    #[must_use]
    pub fn asks(round: usize, asks: Vec<CallerAsk>, params: Value) -> Self {
        let requests = asks
            .into_iter()
            .map(|a| {
                let (key, method, ask_params) = a.into_parts();
                // The operator's params, as the ask holds them: read in the order they are written.
                let ask_params: Value = json::parse(ask_params.as_bytes()).unwrap_or_default();
                (key, json!({ "method": method, "params": ask_params }))
            })
            .collect();
        Park {
            requests,
            relay: None,
            round,
            params,
            digest: String::new(),
        }
    }

    /// A park on the upstream's ask, relayed: its `inputRequests` verbatim and in its order, under busbar's
    /// sealed `state`; the retry runs `params`.
    #[must_use]
    pub fn relayed(requests: &Map, state: String, params: Value, digest: String) -> Self {
        Park {
            requests: requests
                .iter()
                .map(|(k, v)| (k.to_owned(), v.clone()))
                .collect(),
            relay: Some(Relay {
                state,
                keys: requests.iter().map(|(k, _)| k.to_owned()).collect(),
            }),
            round: 0,
            params,
            digest,
        }
    }

    /// The document.
    #[must_use]
    pub fn document(&self) -> Value {
        json!({
            "requests": self.requests.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "relay": self.relay.as_ref().map(|r| json!({ "state": r.state, "keys": r.keys })),
            "round": self.round,
            "params": self.params,
            "digest": self.digest,
        })
    }

    /// A park read back from its document; `None` for a document that is not one.
    #[must_use]
    pub fn read(document: &Value) -> Option<Self> {
        let requests = document
            .get("requests")?
            .as_array()?
            .iter()
            .filter_map(|p| {
                let pair = p.as_array()?;
                Some((pair.first()?.as_str()?.to_owned(), pair.get(1)?.clone()))
            })
            .collect();
        let relay = match document.get("relay").filter(|r| r.is_object()) {
            Some(r) => Some(Relay {
                state: r.get("state")?.as_str()?.to_owned(),
                keys: r
                    .get("keys")?
                    .as_array()?
                    .iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect(),
            }),
            _ => None,
        };
        Some(Park {
            requests,
            relay,
            round: usize::try_from(document.get("round")?.as_u64()?).ok()?,
            params: document.get("params")?.clone(),
            digest: document.get("digest")?.as_str()?.to_owned(),
        })
    }

    /// The records the document is written in, for the park at generation `gen` of task `id`.
    ///
    /// # Errors
    ///
    /// The document's length, when the records do not keep it.
    pub fn records(&self, id: &str, gen: u64) -> Result<Records, usize> {
        chunked(|n| park_key(id, gen, n), &self.document())
    }
}

/// What a read of task `id`'s records found, before it is judged.
#[derive(Clone, Debug, Default)]
pub struct Rows {
    state_raw: Vec<u8>,
    state: Option<State>,
    meta: Option<Meta>,
    leased: bool,
    result: BTreeMap<String, Vec<u8>>,
    park: BTreeMap<String, Vec<u8>>,
    own: BTreeMap<String, Value>,
    relayed: BTreeMap<String, Value>,
}

impl Rows {
    /// The records one prefix `LOOKUP` of `task/<id>` answered, `(key, value)` each.
    #[must_use]
    pub fn read<'a>(id: &str, hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Self {
        let base = prefix(id);
        let mut rows = Rows::default();
        for (key, value) in hits {
            let Some(rest) = std::str::from_utf8(key)
                .ok()
                .and_then(|k| k.strip_prefix(base.as_str()))
            else {
                continue;
            };
            match rest {
                "" => {
                    rows.state = State::read(value);
                    rows.state_raw = value.to_vec();
                }
                "/meta" => rows.meta = Meta::read(value),
                "/lease" => rows.leased = true,
                _ => {
                    let Some(rest) = rest.strip_prefix('/') else {
                        continue;
                    };
                    let (kind, tail) = rest.split_once('/').unwrap_or((rest, ""));
                    match kind {
                        "r" => {
                            rows.result.insert(tail.to_owned(), value.to_vec());
                        }
                        "q" => {
                            rows.park.insert(tail.to_owned(), value.to_vec());
                        }
                        "a" | "x" => {
                            if let Some((k, v)) = json::parse_value(value).ok().and_then(|d| {
                                Some((d.get(0)?.as_str()?.to_owned(), d.get(1)?.clone()))
                            }) {
                                let held = if kind == "x" {
                                    &mut rows.relayed
                                } else {
                                    &mut rows.own
                                };
                                held.insert(k, v);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        rows
    }

    /// The task, if the records hold one.
    #[must_use]
    pub fn task(self, id: &str) -> Option<Task> {
        let state = self.state?;
        let meta = self.meta?;
        let terminal = if state.status.is_terminal() && state.chunks > 0 {
            let chunks = self
                .result
                .values()
                .take(usize::try_from(state.chunks).unwrap_or(usize::MAX))
                .map(Vec::as_slice);
            read_document(chunks)
        } else {
            None
        };
        let park = if state.status == Status::InputRequired {
            let prefix = format!("{}/", state.gen);
            let doc = read_document(
                self.park
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(_, v)| v.as_slice()),
            );
            doc.as_ref().and_then(Park::read)
        } else {
            None
        };
        Some(Task {
            id: id.to_owned(),
            state,
            raw: self.state_raw,
            meta,
            leased: self.leased,
            terminal,
            park,
            own: self.own,
            relayed: self.relayed,
        })
    }
}

/// ONE MCP TASK, as its records read back.
#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    /// The `taskId`.
    pub id: String,
    /// Where it is.
    pub state: State,
    /// The exact bytes of its state record.
    pub raw: Vec<u8>,
    /// What never changed.
    pub meta: Meta,
    leased: bool,
    /// The terminal value, `{"result": ...}` or `{"error": ...}`; `None` for a task with neither.
    terminal: Option<Value>,
    /// What it is parked on, when it is `input_required`.
    pub park: Option<Park>,
    /// The answers to its own asks, by key.
    own: BTreeMap<String, Value>,
    /// The answers to its upstream's ask, by key.
    relayed: BTreeMap<String, Value>,
}

impl Task {
    /// A task as its creator holds it the moment it is created: no records read, nothing parked.
    #[must_use]
    pub fn new(id: &str, state: State, meta: Meta) -> Self {
        Task {
            id: id.to_owned(),
            raw: state.bytes(),
            state,
            meta,
            leased: true,
            terminal: None,
            park: None,
            own: BTreeMap::new(),
            relayed: BTreeMap::new(),
        }
    }

    /// The task as it stands once `state` is written, with `terminal` the value a terminal state carries.
    #[must_use]
    pub fn moved(&self, state: State, terminal: Option<Value>) -> Self {
        Task {
            raw: state.bytes(),
            state,
            leased: false,
            terminal,
            park: None,
            ..self.clone()
        }
    }

    /// Whether a runner holds it.
    #[must_use]
    pub fn leased(&self) -> bool {
        self.leased
    }

    /// Its status.
    #[must_use]
    pub fn status(&self) -> Status {
        self.state.status
    }

    /// The asks of the park not yet answered, in order.
    #[must_use]
    pub fn remaining(&self) -> Vec<(String, Value)> {
        let Some(park) = &self.park else {
            return Vec::new();
        };
        let held = if park.relay.is_some() {
            &self.relayed
        } else {
            &self.own
        };
        park.requests
            .iter()
            .filter(|(k, _)| !held.contains_key(k))
            .cloned()
            .collect()
    }

    /// The answers to its own asks, to merge into the tool arguments.
    #[must_use]
    pub fn answers(&self) -> Map {
        self.own.iter().collect()
    }

    /// The answers to its upstream's ask, to carry back to the member that asked.
    #[must_use]
    pub fn relay_answers(&self) -> Map {
        self.relayed.iter().collect()
    }

    /// The `DetailedTask` a `tasks/get` answers with, minus the `resultType` the response builder stamps.
    /// `requestState` is ABSENT and its absence is load-bearing: SEP-2663 removed it from the v2 wire.
    #[must_use]
    pub fn detailed(&self) -> Value {
        let mut obj = self.shape();
        if let Some(terminal) = &self.terminal {
            if let Some(result) = terminal.get("result") {
                obj.insert("result", result.clone());
            }
            if let Some(error) = terminal.get("error") {
                obj.insert("error", error.clone());
            }
        }
        let remaining = self.remaining();
        if !remaining.is_empty() {
            obj.insert(
                "inputRequests",
                remaining.iter().map(|(k, v)| (k, v)).collect::<Map>(),
            );
        }
        Value::from(obj)
    }

    /// The `CreateTaskResult` a `tools/call` answers with: a FLAT `Result & Task` intersection, carrying none
    /// of `result`, `error` or `inputRequests` (those are `tasks/get`'s), and an EMPTY `content`: the base
    /// revision's `CallToolResult` makes `content` required.
    #[must_use]
    pub fn created(&self) -> Value {
        let mut obj = self.shape();
        obj.insert("content", Value::new_array());
        Value::from(obj)
    }

    /// The fields both task shapes carry.
    fn shape(&self) -> Map {
        let mut shape = Map::new();
        for (k, v) in [
            ("taskId", json!(self.id)),
            ("status", json!(self.state.status.token())),
            ("createdAt", json!(iso8601_ms(self.meta.created_ms))),
            ("lastUpdatedAt", json!(iso8601_ms(self.state.at_ms))),
            ("ttlMs", json!(TASK_TTL_MS)),
            ("pollIntervalMs", json!(TASK_POLL_INTERVAL_MS)),
        ] {
            shape.insert(k, v);
        }
        shape
    }
}

/// How a task ended: the tool's own result, or a protocol failure in words.
#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// The tool RAN. `result` is its own answer, `isError` and all.
    Completed(Value),
    /// A PROTOCOL-level failure.
    Failed(String),
}

impl End {
    /// The terminal value its chunks carry: `{"result": ...}` or `{"error": ...}`.
    #[must_use]
    pub fn terminal(&self) -> Value {
        match self {
            End::Completed(result) => json!({ "result": result }),
            End::Failed(message) => {
                json!({ "error": { "code": TASK_PROTOCOL_ERROR_CODE, "message": message } })
            }
        }
    }

    /// The status it settles the task in.
    #[must_use]
    pub fn status(&self) -> Status {
        match self {
            End::Completed(_) => Status::Completed,
            End::Failed(_) => Status::Failed,
        }
    }

    /// The end as the records keep it: a result longer than they keep settles the task `failed` in words, the
    /// same on every node; a failure's words longer than they keep are cut to what they keep.
    #[must_use]
    pub fn kept(self, id: &str) -> End {
        match result_chunks(id, &self.terminal()) {
            Ok(_) => self,
            Err(bytes) => match self {
                End::Completed(_) => End::Failed(not_kept("result", bytes)),
                // A char is at most 4 UTF-8 bytes and 6 once JSON-escaped (`\u001f`): an eighth of the kept
                // bytes in chars leaves room for the escaping and the error's envelope.
                End::Failed(message) => {
                    End::Failed(message.chars().take(kept_bytes() / 8).collect())
                }
            },
        }
    }
}

/// The words of a value the records do not keep.
#[must_use]
pub fn not_kept(what: &str, bytes: usize) -> String {
    format!(
        "this task's {what} is {bytes} bytes, more than the {} bytes the records keep",
        kept_bytes()
    )
}

/// A predicate of a [`Op::Pred`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pred {
    /// The key holds nothing.
    Absent,
    /// The key holds exactly these bytes.
    Equals(Vec<u8>),
}

/// One operation of a `COMMIT`, every key in the caller's scope. Predicates come first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Hold only if the key satisfies the predicate.
    Pred(String, Pred),
    /// Write `value` under the key, expiring after `ttl_s` seconds.
    Put(String, Vec<u8>, u64),
    /// Delete the key.
    Del(String),
}

fn put_state(id: &str, state: &State) -> Op {
    Op::Put(prefix(id), state.bytes(), state.ttl_s())
}

/// START: claim the id, write the state, the meta and (for a task that runs) generation 1's run claim and the
/// lease.
#[must_use]
pub fn start_ops(id: &str, state: &State, meta: &Meta, runs: bool) -> Vec<Op> {
    let mut ops = vec![
        Op::Pred(prefix(id), Pred::Absent),
        put_state(id, state),
        Op::Put(meta_key(id), meta.bytes(), ACTIVE_TASK_ABANDON_MS / 1000),
    ];
    if runs {
        ops.push(Op::Put(
            run_key(id, state.gen),
            Vec::new(),
            RUN_CLAIM_TTL_MS / 1000,
        ));
        ops.push(Op::Put(lease_key(id), Vec::new(), RUN_LEASE_MS / 1000));
    }
    ops
}

/// CANCEL a task read as `seen`: only if it still is, to `cancelled`, its lease dropped.
#[must_use]
pub fn cancel_ops(id: &str, seen: &Task, now_ms: u64) -> Vec<Op> {
    transition_ops(id, &seen.raw, seen.state.moved(Status::Cancelled, now_ms))
}

/// Move a task whose state record holds exactly `seen` to `next`, dropping its lease: a settle, a cancel or a
/// park, whichever `next` says. The runner's own writes all go through here, so a cancel committed first
/// always wins.
#[must_use]
pub fn transition_ops(id: &str, seen: &[u8], next: State) -> Vec<Op> {
    vec![
        Op::Pred(prefix(id), Pred::Equals(seen.to_vec())),
        put_state(id, &next),
        Op::Del(lease_key(id)),
    ]
}

/// What a `tasks/update` came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Update {
    /// The words of an update refused whole.
    Refused(String),
    /// Nothing to change: the task is terminal, or not parked, or no answer names an ask it holds.
    Ack,
    /// The records to commit, and what the node does when they land.
    Commit {
        /// The commit.
        ops: Vec<Op>,
        /// The task after it.
        next: Next,
    },
}

/// What follows a landed `tasks/update`.
#[derive(Clone, Debug, PartialEq)]
pub enum Next {
    /// Some asks remain: the task stays parked.
    Parked,
    /// Every ask is answered: this node continues the task at `gen`, running the park's call.
    Continue {
        /// The new generation, whose run claim the commit took.
        gen: u64,
        /// The park resumed.
        park: Park,
        /// The state the commit wrote (exact: the runner predicates on it).
        state: State,
    },
}

/// PLAN `tasks/update` over a task read as `task`: the answers `responses` give, kept only for the asks it
/// holds; refused whole past [`MAX_TASK_ANSWERS`] distinct keys or an answer a record cannot hold; and, once
/// every ask is answered, the commit that resumes the task under the next generation's one-time claim.
#[must_use]
pub fn plan_update(task: &Task, responses: &Map, now_ms: u64) -> Update {
    if task.status() != Status::InputRequired {
        return Update::Ack;
    }
    let Some(park) = &task.park else {
        return Update::Ack;
    };
    let relay = park.relay.is_some();
    let remaining = task.remaining();
    let accepted: Vec<(&str, &Value)> = responses
        .iter()
        .filter(|(k, _)| remaining.iter().any(|(r, _)| r == *k))
        .collect();
    let held = if relay { &task.relayed } else { &task.own };
    let new_keys = accepted
        .iter()
        .filter(|(k, _)| !held.contains_key(*k))
        .count();
    if held.len() + new_keys > MAX_TASK_ANSWERS {
        return Update::Refused(format!(
            "this task already holds {} answer keys, the most one task retains. `inputResponses` may \
             still update any of its existing keys, but adding a new one past that ceiling is refused.",
            held.len()
        ));
    }
    let mut ops = vec![Op::Pred(prefix(&task.id), Pred::Equals(task.raw.clone()))];
    let mut puts = Vec::new();
    for (key, value) in &accepted {
        let bytes = answer_record(key, value);
        if bytes.len() > RESULT_CHUNK_BYTES {
            return Update::Refused(format!(
                "the answer to `{key}` is {} bytes, more than the {RESULT_CHUNK_BYTES} bytes one answer keeps",
                bytes.len()
            ));
        }
        puts.push(Op::Put(
            answer_key(&task.id, relay, key),
            bytes,
            ACTIVE_TASK_ABANDON_MS / 1000,
        ));
    }
    if accepted.is_empty() {
        return Update::Ack;
    }
    let complete = remaining.iter().all(|(k, _)| responses.contains_key(k));
    if complete {
        let gen = task.state.gen + 1;
        let state = State::working(gen, now_ms);
        ops.push(Op::Pred(run_key(&task.id, gen), Pred::Absent));
        ops.extend(puts);
        ops.push(put_state(&task.id, &state));
        ops.push(Op::Put(
            run_key(&task.id, gen),
            Vec::new(),
            RUN_CLAIM_TTL_MS / 1000,
        ));
        ops.push(Op::Put(
            lease_key(&task.id),
            Vec::new(),
            RUN_LEASE_MS / 1000,
        ));
        Update::Commit {
            ops,
            next: Next::Continue {
                gen,
                park: park.clone(),
                state,
            },
        }
    } else {
        ops.extend(puts);
        ops.push(put_state(
            &task.id,
            &task.state.moved(Status::InputRequired, now_ms),
        ));
        Update::Commit {
            ops,
            next: Next::Parked,
        }
    }
}

/// The arguments a continuation calls with: the admitted arguments, with the caller's gathered ask answers
/// merged in under the operator's own keys, and NEVER over an argument the call was admitted with (the hooks
/// and the argument guard judged the admitted arguments; an answer may never rewrite one). A clone, never a
/// mutation.
#[must_use]
pub fn merge_answers(arguments: &Value, answers: &Map) -> Value {
    if answers.is_empty() {
        return arguments.clone();
    }
    let mut merged = arguments.as_object().cloned().unwrap_or_default();
    for (key, value) in answers {
        if !merged.contains_key(&key) {
            merged.insert(key, value.clone());
        }
    }
    Value::from(merged)
}

/// The task-scoped ask rounds for a tool, filtered to what this caller declared it can answer. A round left
/// EMPTY by the filter is dropped rather than parked on.
#[must_use]
pub fn task_ask_rounds(
    rounds: &[crate::tools_config::AskRoundCfg],
    capabilities: &crate::raw::Raw,
) -> Vec<Vec<CallerAsk>> {
    rounds
        .iter()
        .map(|round| crate::ask::asks_for_round(round, capabilities))
        .filter(|round| !round.is_empty())
        .collect()
}

/// The first round at or after `from` that still has an unanswered ask under `answers`: its index and its
/// asks (the answered ones left out). `None` = every remaining round is answered and the task runs.
#[must_use]
pub fn next_round(
    rounds: &[Vec<CallerAsk>],
    from: usize,
    answers: &Map,
) -> Option<(usize, Vec<CallerAsk>)> {
    rounds
        .iter()
        .enumerate()
        .skip(from)
        .map(|(i, asks)| {
            let open: Vec<CallerAsk> = asks
                .iter()
                .filter(|a| !answers.contains_key(&a.key()))
                .cloned()
                .collect();
            (i, open)
        })
        .find(|(_, open)| !open.is_empty())
}

/// The `CreateTaskResult` envelope: the flat task shape with `resultType: task`, under the caller's id.
#[must_use]
pub fn task_result(id: &Value, mut created: Value) -> Vec<u8> {
    if let Some(obj) = created.as_object_mut() {
        obj.insert("resultType", "task");
    }
    busbar_contract::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&created))
}

/// Unix milliseconds as an ISO-8601 UTC instant, `YYYY-MM-DDTHH:MM:SS.mmmZ`.
#[must_use]
pub fn iso8601_ms(ms: u64) -> String {
    let ms = i64::try_from(ms).unwrap_or(i64::MAX);
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = busbar_contract::civil::civil_from_days(days);
    let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
}

#[cfg(test)]
#[path = "tests/tool_tasks_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/tool_tasks_pins.rs"]
mod pins;
