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
//! | `task/<id>` | [`State`]: status, generation, last update, and parked revision or terminal chunk count: exact, so a `PRED_EQUALS` on it is |
//! | `task/<id>/meta` | [`Meta`]: created-at and the digest of the call it runs |
//! | `task/<id>/lease` | present while a runner holds the task (ttl [`RUN_LEASE_MS`]) |
//! | `task/<id>/run/<gen>` | the one-time run claim of generation `gen` (`PRED_ABSENT`) |
//! | `task/<id>/result`, `task/<id>/rg/<digest>/<n>` | committed terminal reference and immutable chunks (legacy `r/<n>` is still read) |
//! | `task/<id>/q/<gen>/<n>` | the [`Park`] document of the park at `gen`, in chunks |
//! | `task/<id>/a/<h>`, `task/<id>/xg/<gen>/<h>` | own answers, or upstream answers scoped to one generation (legacy `x/<h>` remains readable) |
//!
//! Every verb and the runner move the state by a `COMMIT` predicated on the state bytes it read, so a
//! cancel committed first always wins and a late result never overwrites it.

use std::collections::BTreeMap;
use std::fmt;

use busbar_contract::json;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::records::Out;
use serde::{ser::SerializeMap as _, Serialize};

use crate::ask::CallerAsk;
use crate::checks::{elements, member, text_member, text_of};
use crate::raw::Raw;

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

// The seal uses whole Unix seconds at issue. Keep the same clock origin for the task.
fn relay_deadline(issued_ms: u64) -> u64 {
    (issued_ms / 1000)
        .saturating_add(TASK_RELAY_TTL_SECS)
        .saturating_mul(1000)
}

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
    /// Partial update revision while parked, result chunk count when terminal, otherwise zero.
    /// Older records used zero for every parked state.
    pub count: u32,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.status.token(),
            self.gen,
            self.at_ms,
            self.count
        )
    }
}

impl State {
    /// A working state at `gen`, moved at `at_ms`.
    #[must_use]
    pub fn working(gen: u64, at_ms: u64) -> Self {
        State {
            status: Status::Working,
            gen,
            at_ms,
            count: 0,
        }
    }

    /// The same generation in `status`, moved at `at_ms`.
    #[must_use]
    pub fn moved(self, status: Status, at_ms: u64) -> Self {
        State {
            status,
            at_ms: self.at_ms.max(at_ms),
            count: 0,
            ..self
        }
    }

    /// Each accepted partial update changes the state predicate, even within one clock tick.
    #[must_use]
    pub fn partial(self, at_ms: u64) -> Self {
        State {
            count: self.count.wrapping_add(1),
            ..self.moved(Status::InputRequired, at_ms)
        }
    }

    /// The record's bytes ([`State`]'s `Display`): `<status>.<gen>.<at>.<count>`; what a session keeps of the
    /// state it last wrote.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!("{self}").into_bytes()
    }

    /// A state read back; `None` for bytes that are not one.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(bytes).ok()?.split('.');
        let state = State {
            status: Status::of_token(parts.next()?)?,
            gen: parts.next()?.parse().ok()?,
            at_ms: parts.next()?.parse().ok()?,
            count: parts.next()?.parse().ok()?,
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

impl fmt::Display for Meta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m1|{}|{}", self.created_ms, self.digest)
    }
}

impl Meta {
    /// The record's bytes ([`Meta`]'s `Display`): `m1|<created>|<digest>`.
    #[cfg(test)]
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        format!("{self}").into_bytes()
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
pub fn run_digest(params: &Raw) -> String {
    busbar_contract::redacted::sha256_hex(params.as_bytes())
}

/// The key of task `id`'s state and the prefix every record of the task is keyed under, as a `String`
/// (what a test's store holds); the plane hands the key over as format arguments.
#[cfg(test)]
#[must_use]
pub fn prefix(id: &str) -> String {
    format!("task/{id}")
}

/// The key of task `id`'s lease.
#[cfg(test)]
#[must_use]
pub fn lease_key(id: &str) -> String {
    format!("task/{id}/lease")
}

/// The key of the run claim of generation `gen` of task `id`.
#[cfg(test)]
#[must_use]
pub fn run_key(id: &str, gen: u64) -> String {
    format!("task/{id}/run/{gen}")
}

/// The key of chunk `n` of task `id`'s terminal value: ordered, so a listing reads them back in order.
#[cfg(test)]
struct ChunkKey<'a>(&'a str, u32);

#[cfg(test)]
impl fmt::Display for ChunkKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task/{}/r/{:04}", self.0, self.1)
    }
}

/// Immutable chunks shared only by terminal documents with identical bytes.
struct ResultChunkKey<'a>(&'a str, &'a str, u32);

impl fmt::Display for ResultChunkKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task/{}/rg/{}/{:04}", self.0, self.1, self.2)
    }
}

/// The key of chunk `n` of the park document of generation `gen`.
struct ParkKey<'a>(&'a str, u64, u32);

impl fmt::Display for ParkKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task/{}/q/{}/{:04}", self.0, self.1, self.2)
    }
}

/// The key one answer to `key` is kept under: `relay` answers belong to the task's upstream's ask, the others
/// to its own.
struct AnswerKey<'a> {
    id: &'a str,
    relay: bool,
    generation: Option<u64>,
    key: &'a str,
}

impl fmt::Display for AnswerKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = busbar_contract::redacted::sha256_hex(self.key.as_bytes());
        if let Some(generation) = self.generation.filter(|_| self.relay) {
            return write!(f, "task/{}/xg/{generation}/{}", self.id, &digest[..16]);
        }
        write!(
            f,
            "task/{}/{}/{}",
            self.id,
            if self.relay { 'x' } else { 'a' },
            &digest[..16]
        )
    }
}

/// [`ChunkKey`] as a `String`.
#[cfg(test)]
#[must_use]
fn chunk_key(id: &str, n: u32) -> String {
    format!("{}", ChunkKey(id, n))
}

/// [`ParkKey`] as a `String`.
#[cfg(test)]
#[must_use]
fn park_key(id: &str, gen: u64, n: u32) -> String {
    format!("{}", ParkKey(id, gen, n))
}

/// [`AnswerKey`] as a `String`.
#[cfg(test)]
#[must_use]
fn answer_key(id: &str, relay: bool, key: &str) -> String {
    format!(
        "{}",
        AnswerKey {
            id,
            relay,
            generation: None,
            key
        }
    )
}

/// The record one answer is kept in: `[key, value]`, written by the facade.
#[cfg(test)]
#[must_use]
fn answer_record(key: &str, value: &impl serde::Serialize) -> Vec<u8> {
    json::to_vec(&(key, value)).unwrap_or_default()
}

/// The key of task `id` (`task/<id>`), the prefix every record of the task is keyed under, written into the
/// call's buffer `buf`.
pub(crate) fn key_prefix<'b>(buf: &'b mut Vec<u8>, id: &str) -> &'b str {
    buf.clear();
    buf.extend_from_slice(b"task/");
    buf.extend_from_slice(id.as_bytes());
    std::str::from_utf8(buf).unwrap_or_default()
}

/// Whether `key` is the key of task `id` (`task/<id>`).
pub(crate) fn is_prefix(key: &[u8], id: &str) -> bool {
    key.strip_prefix(b"task/".as_slice()) == Some(id.as_bytes())
}

/// STORE the lease of task `id`: a runner holds the task while it stands.
///
/// # Errors
///
/// A record the host's buffer cannot take.
pub(crate) fn store_lease(out: &mut Out<'_>, buf: &mut Vec<u8>, id: &str) -> Result<(), Fail> {
    crate::commit_writer::store_caller_key(
        out,
        buf,
        format_args!("task/{id}/lease"),
        &[],
        RUN_LEASE_MS / 1000,
    )
}

/// One record: key and value.
#[cfg(test)]
pub type Records = Vec<(String, Vec<u8>)>;

/// `value` as the bytes a task keeps it in (cut into records of [`RESULT_CHUNK_BYTES`] by the store
/// calls); `Err` its length in bytes when it would take more than [`MAX_RESULT_CHUNKS`] records.
///
/// # Errors
///
/// The value's length, when the records do not keep it.
pub fn document(value: &impl Serialize) -> Result<Vec<u8>, usize> {
    let bytes = json::to_vec(value).unwrap_or_default();
    if bytes.len() > kept_bytes() {
        return Err(bytes.len());
    }
    Ok(bytes)
}

/// STORE the terminal document `bytes` of task `id` in chunks, in the caller's scope: the number of records.
///
/// # Errors
///
/// A record the host's buffer cannot take.
pub(crate) fn store_result(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    id: &str,
    bytes: &[u8],
) -> Result<(u32, String), Fail> {
    let digest = busbar_contract::redacted::sha256_hex(bytes);
    let count = store_chunks(
        out,
        buf,
        bytes,
        |n| ResultChunkKey(id, &digest, n),
        TASK_TTL_MS / 1000,
    )?;
    Ok((count, digest))
}

/// STORE the park document `bytes` of generation `gen` of task `id` in chunks, in the caller's scope.
///
/// # Errors
///
/// A record the host's buffer cannot take.
pub(crate) fn store_park(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    id: &str,
    gen: u64,
    bytes: &[u8],
) -> Result<(), Fail> {
    store_chunks(
        out,
        buf,
        bytes,
        |n| ParkKey(id, gen, n),
        RUN_CLAIM_TTL_MS / 1000,
    )
    .map(|_| ())
}

/// Keep every immutable dependency needed by the next active state. These are STOREs,
/// not transaction operations: a supported park can exceed the SDK's 64-op commit cap.
/// A losing updater refreshes identical bytes only; accepted new answers remain predicated.
pub(crate) fn refresh_dependencies(
    task: &Task,
    mut keep: impl FnMut(fmt::Arguments<'_>, &[u8], u64) -> Result<(), Fail>,
) -> Result<(), Fail> {
    let ttl = RUN_CLAIM_TTL_MS / 1000;
    if let Some(park) = &task.park {
        let bytes = park.kept().map_err(|_| Fail::unsupported())?;
        for (index, chunk) in bytes.chunks(RESULT_CHUNK_BYTES).enumerate() {
            let key = ParkKey(
                &task.id,
                task.state.gen,
                u32::try_from(index).map_err(|_| Fail::unsupported())?,
            );
            keep(format_args!("{key}"), chunk, ttl)?;
        }
    }
    for (relay, answers) in [(false, &task.own), (true, &task.relayed)] {
        if answers.len() > MAX_TASK_ANSWERS {
            return Err(Fail::unsupported());
        }
        for (key, value) in answers {
            let record = document(&(key, value)).map_err(|_| Fail::unsupported())?;
            if record.len() > RESULT_CHUNK_BYTES {
                return Err(Fail::unsupported());
            }
            let key = AnswerKey {
                id: &task.id,
                relay,
                generation: Some(relay_generation(task.state)),
                key,
            };
            keep(format_args!("{key}"), &record, ttl)?;
        }
    }
    Ok(())
}

/// `bytes` stored in records of at most [`RESULT_CHUNK_BYTES`], keyed `key(n)`: how many.
fn store_chunks<K: fmt::Display>(
    out: &mut Out<'_>,
    buf: &mut Vec<u8>,
    bytes: &[u8],
    key: impl Fn(u32) -> K,
    ttl_s: u64,
) -> Result<u32, Fail> {
    let mut count = 0u32;
    for chunk in bytes.chunks(RESULT_CHUNK_BYTES) {
        let key = key(count);
        crate::commit_writer::store_caller_key(out, buf, format_args!("{key}"), chunk, ttl_s)?;
        count += 1;
    }
    Ok(count)
}

/// `value`'s bytes cut into records of at most [`RESULT_CHUNK_BYTES`], keyed `key(n)`.
///
/// # Errors
///
/// The value's length, when the records do not keep it.
#[cfg(test)]
pub fn chunked(key: impl Fn(u32) -> String, value: &impl Serialize) -> Result<Records, usize> {
    let bytes = document(value)?;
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
#[cfg(test)]
pub fn result_chunks(id: &str, terminal: &impl Serialize) -> Result<Records, usize> {
    chunked(|n| chunk_key(id, n), terminal)
}

/// The chunks' bytes as one buffer: the one chunk itself, or the chunks joined.
fn joined<'a>(mut chunks: impl Iterator<Item = &'a [u8]>) -> std::borrow::Cow<'a, [u8]> {
    let Some(first) = chunks.next() else {
        return std::borrow::Cow::Borrowed(&[]);
    };
    let Some(second) = chunks.next() else {
        return std::borrow::Cow::Borrowed(first);
    };
    let mut all = Vec::from(first);
    all.extend_from_slice(second);
    for chunk in chunks {
        all.extend_from_slice(chunk);
    }
    std::borrow::Cow::Owned(all)
}

/// The first JSON document the chunks' bytes hold (an earlier, longer value's chunks past it are not read),
/// as the facade writes it; `None` when they hold none.
#[must_use]
pub fn read_document<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Option<Raw> {
    let bytes = joined(chunks);
    let end = busbar_contract::spans::value_end(&bytes, 0)?;
    json::parse::<Raw>(bytes.get(..end)?).ok()
}
/// What an upstream's ask a task is parked on keeps: busbar's sealed state the retry presents, and the keys
/// the upstream asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    /// Exclusive Unix millisecond deadline of the sealed continuation. Older park documents omit it.
    pub expires_ms: Option<u64>,
    // Recovered from the caller's original ask record. Keep historical park bytes immutable.
    legacy_deadline_ms: Option<u64>,
    /// Busbar's sealed state the retry presents.
    pub state: String,
    /// The upstream's `inputRequests` keys, in its order.
    pub keys: Vec<String>,
}

impl Relay {
    pub(crate) fn deadline_ms(&self) -> u64 {
        self.expires_ms.or(self.legacy_deadline_ms).unwrap_or(0)
    }
}

/// THE PARK DOCUMENT: why a task is `input_required`, and the call its resume runs.
#[derive(Clone, Debug, PartialEq)]
pub struct Park {
    /// The asks of the round, in the operator's (or the upstream's) own order, as `inputRequests` carries
    /// them.
    pub requests: Vec<(String, Raw)>,
    /// Set when the asks are the upstream's, relayed.
    pub relay: Option<Relay>,
    /// The round of the task's own asks it is parked on (0 for a relayed park).
    pub round: usize,
    /// The call the resume runs, as written.
    pub params: Raw,
    /// The digest of the arguments as the caller sent them, which a relayed state is bound to.
    pub digest: String,
}

impl Park {
    /// A park on a round of the task's own asks.
    #[must_use]
    pub fn asks(round: usize, asks: Vec<CallerAsk>, params: Raw) -> Self {
        let requests = asks
            .into_iter()
            .map(|a| {
                let (key, method, ask_params) = a.into_parts();
                // The operator's params, as the ask holds them: read in the order they are written.
                let ask_params: Raw = json::parse(ask_params.as_bytes()).unwrap_or_default();
                (
                    key,
                    Raw::of(&AskRequest {
                        method,
                        params: ask_params,
                    }),
                )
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
    pub fn relayed(
        result: &Raw,
        state: String,
        params: Raw,
        digest: String,
        issued_ms: u64,
    ) -> Self {
        let bytes = member(result.as_bytes(), "inputRequests").unwrap_or_default();
        let requests: Vec<(String, Raw)> = busbar_contract::spans::members(bytes, 0)
            .into_iter()
            .flat_map(|object| object.members)
            .filter_map(|m| {
                let value = bytes.get(m.value_start..m.value_end)?;
                Some((m.key, Raw::from_written(value)))
            })
            .collect();
        Park {
            relay: Some(Relay {
                expires_ms: Some(relay_deadline(issued_ms)),
                legacy_deadline_ms: None,
                state,
                keys: requests.iter().map(|(k, _)| k.clone()).collect(),
            }),
            requests,
            round: 0,
            params,
            digest,
        }
    }

    /// The document, as it is written.
    fn doc(&self) -> ParkDoc<'_> {
        ParkDoc {
            digest: &self.digest,
            params: &self.params,
            relay: self.relay.as_ref().map(|r| RelayDoc {
                expires_ms: r.expires_ms,
                keys: &r.keys,
                state: &r.state,
            }),
            requests: Pairs(&self.requests),
            round: self.round,
        }
    }

    /// The document's bytes, which a park keeps in chunks ([`store_park`]).
    ///
    /// # Errors
    ///
    /// The document's length, when the records do not keep it.
    pub fn kept(&self) -> Result<Vec<u8>, usize> {
        document(&self.doc())
    }

    /// A park read back from the document's bytes (the first document the chunks hold); `None` for a
    /// document that is not one.
    #[must_use]
    pub fn read(document: &[u8]) -> Option<Self> {
        let requests = elements(member(document, "requests")?)?
            .filter_map(|pair| {
                let mut pair = elements(pair)?;
                let key = text_of(pair.next()?)?;
                let value = json::parse::<Raw>(pair.next()?).ok()?;
                Some((key.into_owned(), value))
            })
            .collect();
        let relay = match member(document, "relay").filter(|r| r.first() == Some(&b'{')) {
            Some(r) => Some(Relay {
                legacy_deadline_ms: None,
                expires_ms: match member(r, "expires_ms") {
                    Some(value) => Some(std::str::from_utf8(value).ok()?.parse().ok()?),
                    None => None,
                },
                state: text_member(r, "state")?.into_owned(),
                keys: elements(member(r, "keys")?)?
                    .filter_map(|k| text_of(k).map(std::borrow::Cow::into_owned))
                    .collect(),
            }),
            _ => None,
        };
        Some(Park {
            requests,
            relay,
            round: std::str::from_utf8(member(document, "round")?)
                .ok()?
                .parse()
                .ok()?,
            params: json::parse::<Raw>(member(document, "params")?).ok()?,
            digest: text_member(document, "digest")?.into_owned(),
        })
    }

    /// The records the document is written in, for the park at generation `gen` of task `id`.
    ///
    /// # Errors
    ///
    /// The document's length, when the records do not keep it.
    #[cfg(test)]
    pub fn records(&self, id: &str, gen: u64) -> Result<Records, usize> {
        chunked(|n| park_key(id, gen, n), &self.doc())
    }
}

/// One ask of a park, as its document keeps it. Members in byte order.
#[derive(Serialize)]
struct AskRequest {
    method: String,
    params: Raw,
}

/// The park document as it is written. Members in byte order.
#[derive(Serialize)]
struct ParkDoc<'a> {
    digest: &'a str,
    params: &'a Raw,
    relay: Option<RelayDoc<'a>>,
    requests: Pairs<'a>,
    round: usize,
}

/// The relay member of a park document. Members in byte order.
#[derive(Serialize)]
struct RelayDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_ms: Option<u64>,
    keys: &'a [String],
    state: &'a str,
}

/// Members under their keys, written as one object in the order given (the callers give byte order).
struct Members<I>(I);

impl<'a, I: Iterator<Item = (&'a str, &'a Raw)> + Clone> Serialize for Members<I> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.0.clone() {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// The answers `held`, with the `accepted` members of a written object (`bytes`) set over them, as one object
/// in key order.
struct Merged<'a, I> {
    held: &'a BTreeMap<String, Raw>,
    accepted: I,
    bytes: &'a [u8],
}

impl<'a, I: Iterator<Item = &'a busbar_contract::spans::Member> + Clone> Serialize
    for Merged<'a, I>
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let mut map = serializer.serialize_map(None)?;
        let mut held = self.held.iter().peekable();
        let mut accepted = self.accepted.clone().peekable();
        loop {
            let take_held = match (held.peek(), accepted.peek()) {
                (Some((h, _)), Some(a)) => {
                    if **h == a.key {
                        held.next();
                        false
                    } else {
                        h.as_str() < a.key.as_str()
                    }
                }
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            if take_held {
                if let Some((k, v)) = held.next() {
                    map.serialize_entry(k, v)?;
                }
            } else if let Some(m) = accepted.next() {
                let value = self
                    .bytes
                    .get(m.value_start..m.value_end)
                    .ok_or_else(|| S::Error::custom("a member outside its object"))?;
                let value: busbar_contract::json::LazyValue<'_> =
                    json::parse(value).map_err(S::Error::custom)?;
                map.serialize_entry(&m.key, &value)?;
            }
        }
        map.end()
    }
}

/// A park's requests written as an array of `[key, value]` arrays.
struct Pairs<'a>(&'a [(String, Raw)]);

impl Serialize for Pairs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|(key, value)| (key.as_str(), value)))
    }
}

/// The relay answers belong to the current park, or to the park just resumed.
pub(crate) fn relay_generation(state: State) -> u64 {
    if state.status == Status::Working {
        state.gen.saturating_sub(1)
    } else {
        state.gen
    }
}

/// A terminal document reference is a full SHA-256 digest.
pub(crate) fn result_reference(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value)
        .ok()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What a read of task `id`'s records found, before it is judged.
#[derive(Clone, Debug, Default)]
pub struct Rows<'a> {
    legacy_seal: Option<(&'a [u8], &'a [u8])>,
    state_raw: &'a [u8],
    state: Option<State>,
    meta: Option<Meta>,
    leased: bool,
    result: BTreeMap<&'a str, &'a [u8]>,
    park: BTreeMap<&'a str, &'a [u8]>,
    own: BTreeMap<String, Raw>,
    relayed: BTreeMap<String, Raw>,
    relay_version: bool,
    generations: BTreeMap<u64, BTreeMap<String, Raw>>,
    result_ref: Option<&'a str>,
    versioned_result: BTreeMap<&'a str, &'a [u8]>,
}

impl<'a> Rows<'a> {
    /// The records one prefix `LOOKUP` of `task/<id>` answered, `(key, value)` each; the rows borrow them.
    #[must_use]
    pub fn read(id: &str, hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Self {
        let mut rows = Rows::default();
        for (key, value) in hits {
            if let Some(id) = key.strip_prefix(b"ask/") {
                rows.legacy_seal = Some((id, value));
                continue;
            }
            let Some(rest) = std::str::from_utf8(key)
                .ok()
                .and_then(|k| k.strip_prefix("task/"))
                .and_then(|k| k.strip_prefix(id))
            else {
                continue;
            };
            match rest {
                "" => {
                    rows.state = State::read(value);
                    rows.state_raw = value;
                }
                "/meta" => rows.meta = Meta::read(value),
                "/lease" => rows.leased = true,
                "/relay_version" => rows.relay_version = true,
                "/result" => rows.result_ref = result_reference(value),
                _ => {
                    let Some(rest) = rest.strip_prefix('/') else {
                        continue;
                    };
                    let (kind, tail) = rest.split_once('/').unwrap_or((rest, ""));
                    match kind {
                        "r" => {
                            rows.result.insert(tail, value);
                        }
                        "rg" => {
                            rows.versioned_result.insert(tail, value);
                        }
                        "xg" => {
                            if let Some((generation, _)) = tail.split_once('/') {
                                if let (Ok(generation), Some((k, v))) = (
                                    generation.parse::<u64>(),
                                    elements(value).and_then(|mut pair| {
                                        Some((
                                            text_of(pair.next()?)?.into_owned(),
                                            json::parse::<Raw>(pair.next()?).ok()?,
                                        ))
                                    }),
                                ) {
                                    rows.generations.entry(generation).or_default().insert(k, v);
                                }
                            }
                        }
                        "q" => {
                            rows.park.insert(tail, value);
                        }
                        "a" | "x" => {
                            if let Some((k, v)) = elements(value).and_then(|mut pair| {
                                let key = text_of(pair.next()?)?.into_owned();
                                Some((key, json::parse::<Raw>(pair.next()?).ok()?))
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
    pub fn task(mut self, id: &str) -> Option<Task> {
        let state = self.state?;
        let meta = self.meta?;
        let terminal = if state.status.is_terminal() && state.count > 0 {
            if let Some(reference) = self.result_ref {
                read_document(
                    self.versioned_result
                        .iter()
                        .filter(|(key, _)| {
                            key.split_once('/')
                                .is_some_and(|(digest, _)| digest == reference)
                        })
                        .take(state.count as usize)
                        .map(|(_, value)| *value),
                )
            } else {
                read_document(self.result.values().take(state.count as usize).copied())
            }
        } else {
            None
        };
        let mut park = if state.status == Status::InputRequired {
            let chunks = joined(
                self.park
                    .iter()
                    .filter(|(k, _)| {
                        k.split_once('/')
                            .and_then(|(gen, _)| gen.parse::<u64>().ok())
                            == Some(state.gen)
                    })
                    .map(|(_, v)| *v),
            );
            busbar_contract::spans::value_end(&chunks, 0)
                .and_then(|end| chunks.get(..end))
                .and_then(Park::read)
        } else {
            None
        };
        if let Some((id, bytes)) = self.legacy_seal {
            if let Some(relay) = park
                .as_mut()
                .and_then(|p| p.relay.as_mut())
                .filter(|r| r.expires_ms.is_none() && r.state.as_bytes() == id)
            {
                if let Ok(seal) = json::parse::<crate::ask::AskState>(bytes) {
                    relay.legacy_deadline_ms = Some(seal.expires_at().saturating_mul(1000));
                }
            }
        }
        if self.relay_version {
            self.relayed.clear();
        }
        let generation = relay_generation(state);
        if let Some(answers) = self.generations.remove(&generation) {
            self.relayed.extend(answers);
        }
        Some(Task {
            id: id.to_owned(),
            state,
            raw: Vec::from(self.state_raw),
            meta,
            leased: self.leased,
            terminal,
            park,
            own: self.own,
            relayed: self.relayed,
            relay_version: self.relay_version,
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
    terminal: Option<Raw>,
    /// What it is parked on, when it is `input_required`.
    pub park: Option<Park>,
    /// The answers to its own asks, by key.
    own: BTreeMap<String, Raw>,
    /// The answers to its upstream's ask, by key.
    relayed: BTreeMap<String, Raw>,
    relay_version: bool,
}

impl Task {
    /// A relay with no surviving continuation has deadline zero.
    pub(crate) fn relay_deadline_ms(&self) -> Option<u64> {
        if self.status() != Status::InputRequired {
            return None;
        }
        let relay = self.park.as_ref()?.relay.as_ref()?;
        Some(relay.deadline_ms())
    }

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
            relay_version: true,
        }
    }

    /// The task as it stands once `state` is written, with `terminal` the value a terminal state carries.
    #[must_use]
    pub fn moved(&self, state: State, terminal: Option<Raw>) -> Self {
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
    fn open_asks(&self) -> impl Iterator<Item = &(String, Raw)> + Clone {
        let held = match &self.park {
            Some(park) if park.relay.is_some() => &self.relayed,
            _ => &self.own,
        };
        self.park
            .iter()
            .flat_map(|park| park.requests.iter())
            .filter(move |(k, _)| !held.contains_key(k))
    }

    /// [`Task::open_asks`] as a list.
    #[cfg(test)]
    #[must_use]
    pub fn remaining(&self) -> Vec<(String, Raw)> {
        self.open_asks().cloned().collect()
    }

    /// The answers to its own asks, to merge into the tool arguments, as one written object.
    #[must_use]
    pub fn answers(&self) -> Raw {
        Raw::of(&Members(self.own.iter().map(|(k, v)| (k.as_str(), v))))
    }

    /// The answers to its upstream's ask, to carry back to the member that asked, as one written object.
    #[must_use]
    pub fn relay_answers(&self) -> Raw {
        Raw::of(&Members(self.relayed.iter().map(|(k, v)| (k.as_str(), v))))
    }

    /// The answers held on one side (`relay`: the upstream's, else its own) with those of `responses` (an
    /// object as written) that name an ask still open added, an answer to a held key replacing it.
    #[must_use]
    pub fn answered(&self, relay: bool, responses: &Raw) -> Raw {
        let held = if relay { &self.relayed } else { &self.own };
        let given = busbar_contract::spans::members(responses.as_bytes(), 0);
        let given: &[busbar_contract::spans::Member] = given.as_ref().map_or(&[], |o| &o.members);
        // The held answers, then the accepted ones, merged in key order (both are in it already).
        let accepted = given
            .iter()
            .filter(|m| self.open_asks().any(|(k, _)| *k == m.key));
        Raw::of(&Merged {
            held,
            accepted: accepted.clone(),
            bytes: responses.as_bytes(),
        })
    }

    /// The `DetailedTask` a `tasks/get` answers with, minus the `resultType` the response builder stamps
    /// ([`Detailed::complete`]). `requestState` is ABSENT and its absence is load-bearing: SEP-2663 removed
    /// it from the v2 wire.
    #[must_use]
    pub fn detailed(&self) -> Detailed {
        let terminal = self.terminal.as_ref().map(Raw::as_bytes);
        let open = self.open_asks();
        Detailed {
            created_at: Iso8601(self.meta.created_ms),
            error: terminal
                .and_then(|t| member(t, "error"))
                .map(Raw::from_written),
            input_requests: open
                .clone()
                .next()
                .is_some()
                .then(|| Raw::of(&Members(open.map(|(k, v)| (k.as_str(), v))))),
            last_updated_at: Iso8601(self.state.at_ms),
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            result: terminal
                .and_then(|t| member(t, "result"))
                .map(Raw::from_written),
            result_type: None,
            status: self.state.status.token(),
            task_id: self.id.clone(),
            ttl_ms: TASK_TTL_MS,
        }
    }

    /// The `CreateTaskResult` a `tools/call` answers with: a FLAT `Result & Task` intersection, carrying none
    /// of `result`, `error` or `inputRequests` (those are `tasks/get`'s), and an EMPTY `content`: the base
    /// revision's `CallToolResult` makes `content` required.
    #[must_use]
    pub fn created(&self) -> Created {
        Created {
            content: [],
            created_at: Iso8601(self.meta.created_ms),
            last_updated_at: Iso8601(self.state.at_ms),
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            result_type: None,
            status: self.state.status.token(),
            task_id: self.id.clone(),
            ttl_ms: TASK_TTL_MS,
        }
    }
}

/// A `tasks/get` answer's result. Members in byte order.
#[derive(Serialize)]
pub struct Detailed {
    #[serde(rename = "createdAt")]
    created_at: Iso8601,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Raw>,
    #[serde(rename = "inputRequests", skip_serializing_if = "Option::is_none")]
    input_requests: Option<Raw>,
    #[serde(rename = "lastUpdatedAt")]
    last_updated_at: Iso8601,
    #[serde(rename = "pollIntervalMs")]
    poll_interval_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Raw>,
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
    status: &'static str,
    #[serde(rename = "taskId")]
    task_id: String,
    #[serde(rename = "ttlMs")]
    ttl_ms: u64,
}

impl Detailed {
    /// With the `resultType` a successful answer carries.
    #[must_use]
    pub fn complete(mut self) -> Self {
        self.result_type = Some(crate::codec::RESULT_TYPE_COMPLETE);
        self
    }
}

/// A `CreateTaskResult`. Members in byte order.
#[derive(Serialize)]
pub struct Created {
    content: [u8; 0],
    #[serde(rename = "createdAt")]
    created_at: Iso8601,
    #[serde(rename = "lastUpdatedAt")]
    last_updated_at: Iso8601,
    #[serde(rename = "pollIntervalMs")]
    poll_interval_ms: u64,
    #[serde(rename = "resultType", skip_serializing_if = "Option::is_none")]
    result_type: Option<&'static str>,
    status: &'static str,
    #[serde(rename = "taskId")]
    task_id: String,
    #[serde(rename = "ttlMs")]
    ttl_ms: u64,
}

/// How a task ended: the tool's own result, or a protocol failure in words.
#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// The tool RAN. `result` is its own answer, `isError` and all, as written.
    Completed(Raw),
    /// A PROTOCOL-level failure.
    Failed(std::borrow::Cow<'static, str>),
}

/// `{"result": ...}`.
#[derive(Serialize)]
struct ResultTerminal<'a> {
    result: &'a Raw,
}

/// `{"error": {"code", "message"}}`. Members in byte order.
#[derive(Serialize)]
struct ErrorTerminal<'a> {
    error: ErrorBody<'a>,
}

/// The body of a failure terminal.
#[derive(Serialize)]
struct ErrorBody<'a> {
    code: i64,
    message: &'a str,
}

impl End {
    /// The terminal value its chunks carry: `{"result": ...}` or `{"error": ...}`.
    #[must_use]
    pub fn terminal(&self) -> Raw {
        match self {
            End::Completed(result) => Raw::of(&ResultTerminal { result }),
            End::Failed(message) => Raw::of(&ErrorTerminal {
                error: ErrorBody {
                    code: TASK_PROTOCOL_ERROR_CODE,
                    message: message.as_ref(),
                },
            }),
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
    pub fn kept(self) -> End {
        match document(&self.terminal()) {
            Ok(_) => self,
            Err(bytes) => match self {
                End::Completed(_) => End::Failed(not_kept("result", bytes).into()),
                // A char is at most 4 UTF-8 bytes and 6 once JSON-escaped (`\u001f`): an eighth of the kept
                // bytes in chars leaves room for the escaping and the error's envelope.
                End::Failed(message) => {
                    let cut = message
                        .char_indices()
                        .nth(kept_bytes() / 8)
                        .map_or(message.len(), |(at, _)| at);
                    End::Failed(match message {
                        std::borrow::Cow::Borrowed(text) => {
                            std::borrow::Cow::Borrowed(&text[..cut])
                        }
                        std::borrow::Cow::Owned(mut text) => {
                            text.truncate(cut);
                            std::borrow::Cow::Owned(text)
                        }
                    })
                }
            },
        }
    }
}

/// The words of a value the records do not keep.
#[must_use]
pub fn not_kept(what: &str, bytes: usize) -> String {
    crate::cold::owned!(
        "this task's {what} is {bytes} bytes, more than the {} bytes the records keep",
        kept_bytes()
    )
}

/// WHERE A COMMIT'S OPERATIONS ARE WRITTEN: each key (and a formatted value) is handed over as format
/// arguments, so a writer formats it straight into the record it is building
/// ([`crate::commit_writer::CommitWriter`]) and no key is a `String` of its own.
pub(crate) trait Ops {
    /// The key must hold nothing.
    fn pred_absent(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail>;
    /// The key must hold exactly `expected`.
    fn pred_equals(&mut self, key: fmt::Arguments<'_>, expected: &[u8]) -> Result<(), Fail>;
    /// Write `value` under the key, expiring after `ttl_s` seconds.
    fn put(&mut self, key: fmt::Arguments<'_>, value: &[u8], ttl_s: u64) -> Result<(), Fail>;
    /// Write the formatted `value` under the key, expiring after `ttl_s` seconds.
    fn put_args(
        &mut self,
        key: fmt::Arguments<'_>,
        value: fmt::Arguments<'_>,
        ttl_s: u64,
    ) -> Result<(), Fail>;
    /// Write the JSON of `value` under the key, expiring after `ttl_s` seconds.
    fn put_json<T: Serialize + ?Sized>(
        &mut self,
        key: fmt::Arguments<'_>,
        value: &T,
        ttl_s: u64,
    ) -> Result<(), Fail>;
    /// Delete the key.
    fn del(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail>;
}

fn put_state(o: &mut impl Ops, id: &str, state: &State) -> Result<(), Fail> {
    o.put_args(
        format_args!("task/{id}"),
        format_args!("{state}"),
        state.ttl_s(),
    )
}

/// START: claim the id, write the state, the meta and (for a task that runs) generation 1's run claim and the
/// lease.
pub(crate) fn start_ops(
    o: &mut impl Ops,
    id: &str,
    state: &State,
    meta: &Meta,
    runs: bool,
) -> Result<(), Fail> {
    o.pred_absent(format_args!("task/{id}"))?;
    put_state(o, id, state)?;
    o.put_args(
        format_args!("task/{id}/meta"),
        format_args!("{meta}"),
        ACTIVE_TASK_ABANDON_MS / 1000,
    )?;
    o.put(format_args!("task/{id}/relay_version"), b"1", state.ttl_s())?;
    if runs {
        o.put(
            format_args!("task/{id}/run/{}", state.gen),
            &[],
            RUN_CLAIM_TTL_MS / 1000,
        )?;
        o.put(format_args!("task/{id}/lease"), &[], RUN_LEASE_MS / 1000)?;
    }
    Ok(())
}

/// CANCEL a task read as `seen`: only if it still is, to `cancelled`, its lease dropped.
pub(crate) fn cancel_ops(o: &mut impl Ops, id: &str, seen: &Task, now_ms: u64) -> Result<(), Fail> {
    transition_with_meta(
        o,
        id,
        &seen.raw,
        seen.state
            .moved(Status::Cancelled, now_ms.max(seen.meta.created_ms)),
        &seen.meta,
    )
}

/// Move a task whose state record holds exactly `seen` to `next`, dropping its lease: a settle, a cancel or a
/// park, whichever `next` says. The runner's own writes all go through here, so a cancel committed first
/// always wins.
pub(crate) fn transition_ops(
    o: &mut impl Ops,
    id: &str,
    seen: &[u8],
    next: State,
) -> Result<(), Fail> {
    o.pred_equals(format_args!("task/{id}"), seen)?;
    put_state(o, id, &next)?;
    o.del(format_args!("task/{id}/lease"))
}

/// Refresh immutable metadata whenever the state receives a new expiry.
fn put_meta(o: &mut impl Ops, id: &str, meta: &Meta, ttl_s: u64) -> Result<(), Fail> {
    o.put_args(
        format_args!("task/{id}/meta"),
        format_args!("{meta}"),
        ttl_s,
    )
}

/// Move state and renew its metadata together under the observed-state predicate.
pub(crate) fn transition_with_meta(
    o: &mut impl Ops,
    id: &str,
    seen: &[u8],
    next: State,
    meta: &Meta,
) -> Result<(), Fail> {
    transition_ops(o, id, seen, next)?;
    put_meta(o, id, meta, next.ttl_s())?;
    o.put(format_args!("task/{id}/relay_version"), b"1", next.ttl_s())
}

/// Only the winning state transaction publishes its immutable document reference.
pub(crate) fn terminal_ops(
    o: &mut impl Ops,
    id: &str,
    seen: &[u8],
    next: State,
    meta: &Meta,
    reference: &str,
) -> Result<(), Fail> {
    transition_with_meta(o, id, seen, next, meta)?;
    o.put(
        format_args!("task/{id}/result"),
        reference.as_bytes(),
        next.ttl_s(),
    )
}

/// `value` (written bytes) as a borrowed value that serializes as itself.
fn lazy(value: &[u8]) -> Option<json::LazyValue<'_>> {
    json::parse(value).ok()
}

/// The length of the JSON of `value`, counted as it is written.
fn json_len(value: &impl Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    if json::to_writer(&mut count, value).is_err() {
        return usize::MAX;
    }
    count.0
}

/// The answers `accepted` (`(key, value bytes)`), each written as its `[key, value]` record.
fn put_answers<'a>(
    o: &mut impl Ops,
    id: &str,
    relay: bool,
    generation: u64,
    accepted: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), Fail> {
    for (key, value) in accepted {
        o.put_json(
            format_args!(
                "{}",
                AnswerKey {
                    id,
                    relay,
                    generation: Some(generation),
                    key
                }
            ),
            &(key, lazy(value)),
            ACTIVE_TASK_ABANDON_MS / 1000,
        )?;
    }
    Ok(())
}

/// What a `tasks/update` came to.
#[derive(Clone, Debug, PartialEq)]
pub enum Update {
    /// The words of an update refused whole.
    Refused(String),
    /// Nothing to change: the task is terminal, or not parked, or no answer names an ask it holds.
    Ack,
    /// The operations were written, and this is what the node does when they land.
    Commit {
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
/// The operations are written to `o` only when the update commits.
///
/// # Errors
///
/// A writer that cannot take an operation.
pub(crate) fn plan_update(
    o: &mut impl Ops,
    task: &Task,
    responses: &Raw,
    now_ms: u64,
) -> Result<Update, Fail> {
    if task.status() != Status::InputRequired {
        return Ok(Update::Ack);
    }
    let Some(park) = &task.park else {
        return Ok(Update::Refused(crate::cold::owned!(
            "the parked task input is no longer available; start a new task"
        )));
    };
    let relay = park.relay.is_some();
    let held = if relay { &task.relayed } else { &task.own };
    let open = |key: &str| {
        park.requests
            .iter()
            .any(|(k, _)| k == key && !held.contains_key(key))
    };
    let given = busbar_contract::spans::members(responses.as_bytes(), 0);
    let given: &[busbar_contract::spans::Member] = given.as_ref().map_or(&[], |o| &o.members);
    let accepted = || {
        given.iter().filter(|m| open(&m.key)).filter_map(|m| {
            let value = responses.as_bytes().get(m.value_start..m.value_end)?;
            Some((m.key.as_str(), value))
        })
    };
    let new_keys = accepted().count();
    if held.len() + new_keys > MAX_TASK_ANSWERS {
        return Ok(Update::Refused(crate::cold::owned!(
            "this task already holds {} answer keys, the most one task retains. `inputResponses` may \
             still update any of its existing keys, but adding a new one past that ceiling is refused.",
            held.len()
        )));
    }
    for (key, value) in accepted() {
        let size = json_len(&(key, lazy(value)));
        if size > RESULT_CHUNK_BYTES {
            return Ok(Update::Refused(crate::cold::owned!(
                "the answer to `{key}` is {size} bytes, more than the {RESULT_CHUNK_BYTES} bytes one answer keeps"
            )));
        }
    }
    let complete = if new_keys == 0 {
        // Older concurrent partial updates could leave every answer stored under a still-parked state.
        if park.requests.is_empty() || task.open_asks().next().is_some() {
            return Ok(Update::Ack);
        }
        true
    } else {
        task.open_asks()
            .all(|(k, _)| given.iter().any(|m| m.key == *k))
    };
    let id = task.id.as_str();
    o.pred_equals(format_args!("task/{id}"), &task.raw)?;
    let now_ms = now_ms.max(task.meta.created_ms).max(task.state.at_ms);
    if complete {
        let gen = task.state.gen + 1;
        let state = State::working(gen, now_ms);
        o.pred_absent(format_args!("task/{id}/run/{gen}"))?;
        put_answers(o, id, relay, task.state.gen, accepted())?;
        put_state(o, id, &state)?;
        put_meta(o, id, &task.meta, state.ttl_s())?;
        o.put(format_args!("task/{id}/relay_version"), b"1", state.ttl_s())?;
        o.put(
            format_args!("task/{id}/run/{gen}"),
            &[],
            RUN_CLAIM_TTL_MS / 1000,
        )?;
        o.put(format_args!("task/{id}/lease"), &[], RUN_LEASE_MS / 1000)?;
        Ok(Update::Commit {
            next: Next::Continue {
                gen,
                park: park.clone(),
                state,
            },
        })
    } else {
        put_answers(o, id, relay, task.state.gen, accepted())?;
        let state = task.state.partial(now_ms);
        // Storage takes whole seconds. The read path enforces the exact deadline in the final second.
        let ttl = task.relay_deadline_ms().map_or(state.ttl_s(), |end| {
            end.saturating_sub(now_ms)
                .div_ceil(1000)
                .clamp(1, state.ttl_s())
        });
        o.put_args(format_args!("task/{id}"), format_args!("{state}"), ttl)?;
        put_meta(o, id, &task.meta, ttl)?;
        if task.relay_version {
            o.put(format_args!("task/{id}/relay_version"), b"1", ttl)?;
        }
        Ok(Update::Commit { next: Next::Parked })
    }
}

/// The arguments a continuation calls with: the admitted arguments, with the caller's gathered ask answers
/// merged in under the operator's own keys, and NEVER over an argument the call was admitted with (the hooks
/// and the argument guard judged the admitted arguments; an answer may never rewrite one). A clone, never a
/// mutation.
#[must_use]
pub fn merge_answers(arguments: &Raw, answers: &Raw) -> Raw {
    let Some(extra) = busbar_contract::spans::members(answers.as_bytes(), 0) else {
        return arguments.clone();
    };
    if extra.members.is_empty() {
        return arguments.clone();
    }
    let empty = Raw::from_written(b"{}");
    let base = if arguments.as_bytes().first() == Some(&b'{') {
        arguments
    } else {
        &empty
    };
    let Some(held) = busbar_contract::spans::members(base.as_bytes(), 0) else {
        return arguments.clone();
    };
    Raw::of(&Overlay {
        base: base.as_bytes(),
        held: &held.members,
        extra: answers.as_bytes(),
        added: &extra.members,
    })
}

/// The members of a written object `base`, then those of `extra` it does not already hold, as one object in
/// key order (both are in it already).
struct Overlay<'a> {
    base: &'a [u8],
    held: &'a [busbar_contract::spans::Member],
    extra: &'a [u8],
    added: &'a [busbar_contract::spans::Member],
}

impl Serialize for Overlay<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        fn value<'b, E: serde::ser::Error>(
            bytes: &'b [u8],
            m: &busbar_contract::spans::Member,
        ) -> Result<&'b [u8], E> {
            bytes
                .get(m.value_start..m.value_end)
                .ok_or_else(|| E::custom("a member outside its object"))
        }
        let mut map = serializer.serialize_map(None)?;
        let mut held = self.held.iter().peekable();
        let mut added = self.added.iter().peekable();
        loop {
            let (bytes, member) = match (held.peek(), added.peek()) {
                (Some(h), Some(a)) if a.key < h.key => (self.extra, added.next()),
                (Some(h), Some(a)) if a.key == h.key => {
                    added.next();
                    (self.base, held.next())
                }
                (Some(_), _) => (self.base, held.next()),
                (None, Some(_)) => (self.extra, added.next()),
                (None, None) => break,
            };
            if let Some(m) = member {
                let raw: json::LazyValue<'_> =
                    json::parse(value::<S::Error>(bytes, m)?).map_err(S::Error::custom)?;
                map.serialize_entry(&m.key, &raw)?;
            }
        }
        map.end()
    }
}

/// The task-scoped ask rounds for a tool, filtered to what this caller declared it can answer. A round left
/// EMPTY by the filter is dropped rather than parked on.
pub fn task_ask_rounds<'a>(
    rounds: &'a [crate::tools_config::AskRoundCfg],
    capabilities: &'a crate::raw::Raw,
) -> impl Iterator<Item = Vec<CallerAsk>> + 'a {
    rounds
        .iter()
        .map(|round| crate::ask::asks_for_round(round, capabilities))
        .filter(|round| !round.is_empty())
}

/// The first round at or after `from` that still has an unanswered ask under `answers`: its index and its
/// asks (the answered ones left out). `None` = every remaining round is answered and the task runs.
#[must_use]
pub fn next_round(
    rounds: impl Iterator<Item = Vec<CallerAsk>>,
    from: usize,
    answers: &Raw,
) -> Option<(usize, Vec<CallerAsk>)> {
    rounds.enumerate().skip(from).find_map(|(i, mut asks)| {
        asks.retain(|a| member(answers.as_bytes(), a.key()).is_none());
        (!asks.is_empty()).then_some((i, asks))
    })
}

/// The `CreateTaskResult` envelope: the flat task shape with `resultType: task`, under the caller's id.
#[must_use]
pub fn task_result(id: &impl Serialize, mut created: Created) -> Vec<u8> {
    created.result_type = Some("task");
    busbar_contract::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&created))
}

/// Unix milliseconds as an ISO-8601 UTC instant, `YYYY-MM-DDTHH:MM:SS.mmmZ`, written as the string it is
/// without building one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Iso8601(u64);

impl fmt::Display for Iso8601 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = i64::try_from(self.0).unwrap_or(i64::MAX);
        let secs = ms.div_euclid(1000);
        let millis = ms.rem_euclid(1000);
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400);
        let (y, m, d) = busbar_contract::civil::civil_from_days(days);
        let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
        write!(f, "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
    }
}

impl Serialize for Iso8601 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// [`Iso8601`] as a `String`.
#[cfg(test)]
#[must_use]
pub fn iso8601_ms(ms: u64) -> String {
    format!("{}", Iso8601(ms))
}

#[cfg(test)]
#[path = "tests/tool_tasks_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/tool_tasks_pins.rs"]
mod pins;
