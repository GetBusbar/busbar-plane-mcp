// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEP-2663 task state machine, wire shapes, and caller-scoped record layout under `task/<id>`.
//! Transitions use `PRED_EQUALS` on state bytes so concurrent cancels and late results cannot race.

mod active;
pub(crate) use active::{ActiveV2, ParkBundle, ParkRead, Progress, RelayPermit, HEARTBEAT_CHECK};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use busbar_plugin_sdk::json;

use busbar_plugin_sdk::fail::Fail;
use serde::{ser::SerializeMap as _, Deserialize, Serialize};

use crate::ask::CallerAsk;
use crate::catalogue::ToolEntry;
#[cfg(test)]
use crate::checks::text_of;
use crate::checks::{elements, member, text_member};
use crate::raw::Raw;
use crate::tools_config::{AskRoundCfg, TaskSupport};

pub const TASK_TTL_MS: u64 = 300_000;
pub const TASK_POLL_INTERVAL_MS: u64 = 250;

/// Abandonment TTL for untouched active tasks.
pub const ACTIVE_TASK_ABANDON_MS: u64 = 86_400_000;

/// Distinct answer ceiling leaving headroom within `commit::MAX_OPS` (64).
pub const MAX_TASK_ANSWERS: usize = 48;

/// JSON-RPC internal error code (`-32603`) for protocol-level task failures.
pub const TASK_PROTOCOL_ERROR_CODE: i64 = -32603;

/// Outlives active abandonment plus terminal retention to prevent duplicate execution.
const RUN_CLAIM_TTL_MS: u64 = ACTIVE_TASK_ABANDON_MS + TASK_TTL_MS;

pub const TASK_RELAY_TTL_SECS: u64 = ACTIVE_TASK_ABANDON_MS / 1000;
pub const RESULT_CHUNK_BYTES: usize = 480;
pub const MAX_RESULT_CHUNKS: usize = 480;

/// Terminal chunks share one COMMIT with the terminal state and fit its operation limit.
const TERMINAL_CHUNK_BYTES: usize = 4_096;
const TERMINAL_LAYOUT_MARKER: &[u8] = b"r1";

/// Lease expiry for abandoned-runner detection; renewed every third of this interval.
pub const RUN_LEASE_MS: u64 = 300_000;

/// Polling interval for cross-replica cancel detection.
pub const RUNNER_TICK_NS: u64 = 1_000_000_000;

#[must_use]
pub const fn kept_bytes() -> usize {
    RESULT_CHUNK_BYTES * MAX_RESULT_CHUNKS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Working,
    InputRequired,
    /// Tool executed (tool-level errors use `result.isError: true`).
    Completed,
    /// Protocol-level failure carrying `error`, never `result`.
    Failed,
    Cancelled,
}

impl Status {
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

    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Completed | Status::Failed | Status::Cancelled)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub status: Status,
    pub gen: u64,
    pub at_ms: u64,
    pub chunks: u32,
    pub(crate) active: Option<ActiveV2>,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(active) = self.active {
            return write!(
                f,
                "v2.{:032x}.{}.{}.{}.{}.{}.{}",
                active.incarnation,
                self.status.token(),
                self.gen,
                active.revision,
                self.at_ms,
                active.chunks(),
                active.park_bytes
            );
        }
        write!(
            f,
            "{}.{}.{}.{}",
            self.status.token(),
            self.gen,
            self.at_ms,
            self.chunks
        )
    }
}

impl State {
    #[must_use]
    pub fn working(gen: u64, at_ms: u64) -> Self {
        State {
            status: Status::Working,
            gen,
            at_ms,
            chunks: 0,
            active: None,
        }
    }

    #[must_use]
    pub fn moved(self, status: Status, at_ms: u64) -> Self {
        State {
            status,
            at_ms,
            active: if status.is_terminal() {
                None
            } else {
                self.active
            },
            ..self
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = std::io::Write::write_fmt(&mut out, format_args!("{self}"));
        out
    }

    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"v2.") {
            return ActiveV2::decode(bytes);
        }
        let mut parts = std::str::from_utf8(bytes).ok()?.split('.');
        let state = State {
            status: Status::of_token(parts.next()?)?,
            gen: parts.next()?.parse().ok()?,
            at_ms: parts.next()?.parse().ok()?,
            chunks: parts.next()?.parse().ok()?,
            active: None,
        };
        parts.next().is_none().then_some(state)
    }

    #[must_use]
    pub fn ttl_s(&self) -> u64 {
        if self.status.is_terminal() {
            TASK_TTL_MS / 1000
        } else {
            ACTIVE_TASK_ABANDON_MS / 1000
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub created_ms: u64,
    pub digest: RunDigest,
}

/// Inline 64-byte hex digest storage to avoid heap allocations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RunDigest {
    bytes: [u8; 64],
    len: u8,
}

impl Default for RunDigest {
    fn default() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
        }
    }
}

impl RunDigest {
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let mut bytes = [0u8; 64];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(Self {
            bytes,
            len: u8::try_from(text.len()).ok()?,
        })
    }

    fn of_sha256(digest: &[u8; 32]) -> Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut bytes = [0u8; 64];
        for ([high, low], byte) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
            *high = DIGITS[usize::from(byte >> 4)];
            *low = DIGITS[usize::from(byte & 0x0f)];
        }
        Self { bytes, len: 64 }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        let bytes = self.bytes.get(..usize::from(self.len)).unwrap_or_default();
        std::str::from_utf8(bytes).unwrap_or_default()
    }
}

impl fmt::Display for RunDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for RunDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Meta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m1|{}|{}", self.created_ms, self.digest)
    }
}

impl Meta {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = std::io::Write::write_fmt(&mut out, format_args!("{self}"));
        out
    }

    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(bytes).ok()?.split('|');
        if parts.next()? != "m1" {
            return None;
        }
        let meta = Meta {
            created_ms: parts.next()?.parse().ok()?,
            digest: RunDigest::new(parts.next()?)?,
        };
        parts.next().is_none().then_some(meta)
    }
}

#[must_use]
pub fn run_digest(params: &Raw) -> RunDigest {
    RunDigest::of_sha256(&crate::digest::sha256(params.as_bytes()))
}

#[cfg(test)]
#[must_use]
pub fn prefix(id: &str) -> String {
    format!("task/{id}")
}

#[cfg(test)]
#[must_use]
pub fn lease_key(id: &str) -> String {
    format!("task/{id}/lease")
}

#[cfg(test)]
#[must_use]
pub fn run_key(id: &str, gen: u64) -> String {
    format!("task/{id}/run/{gen}")
}

#[cfg(test)]
struct ParkKey<'a>(&'a str, u64, u32);

#[cfg(test)]
impl fmt::Display for ParkKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task/{}/q/{}/{:04}", self.0, self.1, self.2)
    }
}

#[cfg(test)]
struct AnswerKey<'a> {
    id: &'a str,
    relay: bool,
    key: &'a str,
}

#[cfg(test)]
impl fmt::Display for AnswerKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digest = crate::digest::sha256_hex(self.key.as_bytes());
        write!(
            f,
            "task/{}/{}/{}",
            self.id,
            if self.relay { 'x' } else { 'a' },
            &digest[..16]
        )
    }
}

#[cfg(test)]
#[must_use]
fn chunk_key(id: &str, n: u32) -> String {
    format!("task/{id}/r/{n:04}")
}

#[cfg(test)]
#[must_use]
fn park_key(id: &str, gen: u64, n: u32) -> String {
    format!("{}", ParkKey(id, gen, n))
}

#[cfg(test)]
#[must_use]
pub(crate) fn answer_key(id: &str, relay: bool, key: &str) -> String {
    crate::cold::owned!("{}", AnswerKey { id, relay, key })
}

#[cfg(test)]
#[must_use]
fn answer_record(key: &str, value: &impl serde::Serialize) -> Vec<u8> {
    json::to_vec(&(key, value)).unwrap_or_default()
}

pub(crate) fn key_prefix<'b>(buf: &'b mut Vec<u8>, id: &str) -> &'b str {
    buf.clear();
    buf.extend_from_slice(b"task/");
    buf.extend_from_slice(id.as_bytes());
    std::str::from_utf8(buf).unwrap_or_default()
}

pub(crate) fn is_prefix(key: &[u8], id: &str) -> bool {
    key.strip_prefix(b"task/".as_slice()) == Some(id.as_bytes())
}

#[cfg(test)]
pub type Records = Vec<(String, Vec<u8>)>;

#[cfg(test)]
pub fn document(value: &impl Serialize) -> Result<Vec<u8>, usize> {
    let bytes = json::to_vec(value).unwrap_or_default();
    if bytes.len() > kept_bytes() {
        return Err(bytes.len());
    }
    Ok(bytes)
}

#[cfg(test)]
pub fn chunked(key: impl Fn(u32) -> String, value: &impl Serialize) -> Result<Records, usize> {
    let bytes = document(value)?;
    Ok(bytes
        .chunks(RESULT_CHUNK_BYTES)
        .enumerate()
        .map(|(n, chunk)| (key(u32::try_from(n).unwrap_or(u32::MAX)), chunk.to_vec()))
        .collect())
}

#[cfg(test)]
pub fn result_chunks(id: &str, terminal: &impl Serialize) -> Result<Records, usize> {
    chunked(|n| chunk_key(id, n), terminal)
}

#[cfg(test)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TerminalLayout {
    Atomic,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct LookupPrefix<'a>(&'a str);

impl fmt::Display for LookupPrefix<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task/{}/r/!", self.0)
    }
}

impl LookupPrefix<'_> {
    pub(crate) fn suffix_of<'k>(&self, key: &'k [u8]) -> Option<&'k [u8]> {
        key.strip_prefix(b"task/")?
            .strip_prefix(self.0.as_bytes())?
            .strip_prefix(b"/r/!")
    }
}

impl TerminalLayout {
    pub(crate) fn from_records(state: &[u8], marker: Option<&[u8]>) -> Option<Self> {
        // Signed chunk count and layout marker are published atomically in one commit.
        let atomic = state.rsplit(|&byte| byte == b'.').next()?.starts_with(b"+");
        match (atomic, marker) {
            (true, Some(bytes)) if bytes == TERMINAL_LAYOUT_MARKER => Some(Self::Atomic),
            _ => None,
        }
    }

    pub(crate) fn lookup_prefix(self, id: &str) -> LookupPrefix<'_> {
        match self {
            Self::Atomic => LookupPrefix(id),
        }
    }

    pub(crate) fn chunk_bytes(self) -> usize {
        match self {
            Self::Atomic => TERMINAL_CHUNK_BYTES,
        }
    }

    pub(crate) fn limit(self, state: State) -> Option<u32> {
        let max = u32::try_from(kept_bytes().div_ceil(self.chunk_bytes())).ok()?;
        (1..=max).contains(&state.chunks).then_some(state.chunks)
    }

    pub(crate) fn document<'a>(
        self,
        id: &str,
        state: State,
        hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Option<Raw> {
        let expected = match state.status {
            Status::Completed => "result",
            Status::Failed => "error",
            _ => return None,
        };
        let count = usize::try_from(self.limit(state)?).ok()?;
        let prefix = self.lookup_prefix(id);
        let digits = match self {
            Self::Atomic => 4,
        };
        let mut chunks = vec![None; count];
        for (key, value) in hits {
            let Some(suffix) = prefix.suffix_of(key) else {
                continue;
            };
            if suffix.len() != digits || !suffix.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let index: usize = std::str::from_utf8(suffix).ok()?.parse().ok()?;
            if let Some(chunk) = chunks.get_mut(index) {
                if chunk.replace(value).is_some() {
                    return None;
                }
            }
        }
        let chunk_bytes = self.chunk_bytes();
        let mut document = Vec::with_capacity((count * chunk_bytes).min(kept_bytes()));
        for (index, chunk) in chunks.into_iter().enumerate() {
            let chunk = chunk?;
            let remaining = kept_bytes() - document.len();
            if chunk.is_empty()
                || chunk.len() > chunk_bytes.min(remaining)
                || (index + 1 < count && chunk.len() != chunk_bytes)
            {
                return None;
            }
            document.extend_from_slice(chunk);
        }
        let object = busbar_plugin_sdk::spans::members(&document, 0)?;
        if object.close + 1 != document.len()
            || !matches!(object.members.as_slice(), [member] if member.key == expected)
        {
            return None;
        }
        json::parse::<Raw>(&document).ok()
    }
}

#[must_use]
#[cfg(test)]
pub fn read_document<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Option<Raw> {
    let bytes = joined(chunks);
    let end = busbar_plugin_sdk::spans::value_end(&bytes, 0)?;
    json::parse::<Raw>(bytes.get(..end)?).ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct OperatorBinding {
    contract_digest: String,
    server: String,
    tool: String,
}

impl OperatorBinding {
    pub(crate) fn capture(entry: &ToolEntry, caller_ask_cap: u32) -> Option<Self> {
        Some(Self {
            contract_digest: Self::contract_digest(entry, caller_ask_cap)?,
            server: crate::cold::text(&entry.server),
            tool: crate::cold::text(&entry.tool),
        })
    }

    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    pub(crate) fn matches_identity(&self, entry: &ToolEntry) -> bool {
        entry.key() == (self.server.as_str(), self.tool.as_str())
    }

    pub(crate) fn matches(&self, entry: &ToolEntry, caller_ask_cap: u32) -> bool {
        self.matches_identity(entry)
            && Self::contract_digest(entry, caller_ask_cap)
                .is_some_and(|digest| digest == self.contract_digest)
    }

    fn contract_digest(entry: &ToolEntry, caller_ask_cap: u32) -> Option<String> {
        let bytes = json::to_vec(&OperatorContract {
            ask_caller: OrderedRounds(&entry.ask_caller),
            caller_ask_cap: (!entry.ask_caller.is_empty()).then_some(caller_ask_cap),
            input_schema: lazy(entry.configured_schema())?,
            schema_hash: entry.schema_hash.as_deref(),
            task_ask_caller: OrderedRounds(&entry.task_ask_caller),
            task_support: entry.task_support,
            version: 1,
        })
        .ok()?;
        // Sort object members inside ask params and the input schema while preserving array order.
        let mut canonical = Vec::with_capacity(bytes.len());
        crate::codec::wire_json::canonical(&bytes, &mut canonical).ok()?;
        Some(crate::digest::sha256_hex(&canonical))
    }
}

#[derive(Serialize)]
struct OperatorContract<'a> {
    ask_caller: OrderedRounds<'a>,
    caller_ask_cap: Option<u32>,
    input_schema: json::LazyValue<'a>,
    schema_hash: Option<&'a str>,
    task_ask_caller: OrderedRounds<'a>,
    task_support: TaskSupport,
    version: u8,
}

struct OrderedRounds<'a>(&'a [AskRoundCfg]);

impl Serialize for OrderedRounds<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(OrderedRound))
    }
}

// Ask order is significant. Encode each round as an array of ordered key/entry pairs.
struct OrderedRound<'a>(&'a AskRoundCfg);

impl Serialize for OrderedRound<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

/// Operator answers that actually entered the admitted arguments. The current own
/// round's epoch also covers roots it asks for but has not received yet.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OperatorInputs {
    pub(crate) answers: Option<Raw>,
    pub(crate) roots_epoch: Option<u64>,
    pub(crate) issued_epoch: Option<u64>,
}

impl OperatorInputs {
    pub(crate) fn admitted(call: &crate::call::AdmittedCall) -> Self {
        Self {
            answers: call.operator_answers.clone(),
            roots_epoch: call.roots_epoch,
            issued_epoch: None,
        }
    }

    pub(crate) fn epoch(&self) -> Option<u64> {
        self.roots_epoch.or(self.issued_epoch)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Park {
    pub requests: Requests,
    pub relay: Option<Relay>,
    pub round: usize,
    pub params: Raw,
    pub digest: String,
    pub(crate) operator: Option<Arc<OperatorBinding>>,
    pub(crate) inputs: Option<OperatorInputs>,
}

/// Compact `[[key, ask], ...]` JSON array iterated in place without allocating entries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Requests(Raw);

impl Requests {
    fn of<K: Serialize, V: Serialize>(pairs: impl Iterator<Item = (K, V)> + Clone) -> Option<Self> {
        struct Pairs<I>(I);
        impl<K: Serialize, V: Serialize, I: Iterator<Item = (K, V)> + Clone> Serialize for Pairs<I> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_seq(self.0.clone())
            }
        }
        Raw::built(|buf| json::to_writer(buf, &Pairs(pairs)))
            .ok()
            .map(Self)
    }

    #[must_use]
    pub fn iter(&self) -> RequestPairs<'_> {
        RequestPairs {
            doc: self.0.as_bytes(),
            at: 1,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
}

impl Serialize for Requests {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

#[derive(Clone)]
pub struct RequestPairs<'a> {
    doc: &'a [u8],
    at: usize,
}

impl<'a> Iterator for RequestPairs<'a> {
    type Item = (std::borrow::Cow<'a, str>, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        use busbar_plugin_sdk::spans::{value_end, Span};
        let doc = self.doc;
        if doc.get(self.at) != Some(&b'[') {
            return None;
        }
        let end = value_end(doc, self.at)?;
        let pair = doc.get(self.at..end)?;
        self.at = if doc.get(end) == Some(&b',') {
            end + 1
        } else {
            end
        };
        let key_end = value_end(pair, 1)?;
        let key = crate::codec::wire_json::text(pair, Span::new(1, key_end))?;
        let value_start = key_end.checked_add(1)?;
        let value = pair.get(value_start..value_end(pair, value_start)?)?;
        Some((key, value))
    }
}

impl Park {
    #[must_use]
    pub(crate) fn asks(
        round: usize,
        asks: &[CallerAsk],
        params: Raw,
        operator: Arc<OperatorBinding>,
    ) -> Self {
        let requests = Requests::of(asks.iter().map(|ask| {
            let params: Raw = json::parse(ask.params().as_bytes()).unwrap_or_default();
            (
                ask.key(),
                AskRequest {
                    method: ask.method(),
                    params,
                },
            )
        }))
        .unwrap_or_default();
        Park {
            requests,
            relay: None,
            round,
            params,
            digest: String::new(),
            operator: Some(operator),
            inputs: None,
        }
    }

    #[must_use]
    pub(crate) fn relayed(
        result: &Raw,
        state: String,
        params: Raw,
        digest: String,
        operator: Option<Arc<OperatorBinding>>,
    ) -> Self {
        let bytes = member(result.as_bytes(), "inputRequests").unwrap_or_default();
        let members = busbar_plugin_sdk::spans::members(bytes, 0);
        let requests = Requests::of(members.iter().flat_map(|object| {
            object.members.iter().filter_map(|m| {
                let value = bytes.get(m.value_start..m.value_end)?;
                Some((m.key.as_str(), lazy(value)))
            })
        }))
        .unwrap_or_default();
        Park {
            relay: Some(Relay { state }),
            requests,
            round: 0,
            params,
            digest,
            operator,
            inputs: None,
        }
    }

    pub(crate) fn asks_roots(&self) -> bool {
        self.relay.is_none()
            && self
                .requests
                .iter()
                .any(|(_, req)| ask_method(req).as_deref() == Some(crate::tools_config::ASK_ROOTS))
    }

    /// Capture the exact accepted map at publication and anchor this round's actual own asks.
    pub(crate) fn bind_inputs(
        &mut self,
        admitted: &crate::call::AdmittedCall,
        observation: crate::roots::Observed,
        fresh: impl FnOnce() -> Option<[u8; 8]>,
    ) -> Result<Option<crate::roots::Binding>, crate::ask::Rejected> {
        let mut inputs = OperatorInputs::admitted(admitted);
        let asking = self.asks_roots();
        let binding = if asking || inputs.roots_epoch.is_some() {
            let binding = observation.bind(inputs.roots_epoch, fresh)?;
            inputs.issued_epoch = asking.then_some(binding.epoch);
            Some(binding)
        } else {
            None
        };
        self.inputs = Some(inputs);
        Ok(binding)
    }

    /// A task answer only contributes provenance if it actually entered the arguments.
    /// Existing inputs win the merge, even when an issued key has the same spelling.
    pub(crate) fn continued_inputs(&self, answers: &Raw) -> Option<OperatorInputs> {
        let mut inputs = self.inputs.clone().unwrap_or_default();
        let issued_epoch = inputs.issued_epoch.take();
        if self.relay.is_some() {
            return Some(inputs);
        }
        let original = member(self.params.as_bytes(), "arguments").unwrap_or(b"{}");
        let mut accepted = inputs
            .answers
            .as_ref()
            .map_or_else(BTreeMap::new, |a| crate::ask::read::map_of(a.as_bytes()));
        for (key, req) in self.requests.iter() {
            let value = member(answers.as_bytes(), &key)?;
            if member(original, &key).is_none() {
                let roots = ask_method(req).as_deref() == Some(crate::tools_config::ASK_ROOTS);
                accepted.insert(key, crate::ask::read::Verbatim(value));
                if roots {
                    inputs.roots_epoch = Some(issued_epoch?);
                }
            }
        }
        inputs.answers = (!accepted.is_empty()).then(|| Raw::of(&accepted));
        Some(inputs)
    }

    fn doc(&self) -> ParkDoc<'_> {
        ParkDoc {
            digest: &self.digest,
            operator_v1: self.operator.as_deref().map(|binding| OperatorParkDoc {
                binding,
                params: &self.params,
            }),
            params: self.operator.is_none().then_some(&self.params),
            relay: self.relay.as_ref().map(|r| RelayDoc {
                keys: Keys(self.requests.iter()),
                state: &r.state,
            }),
            requests: &self.requests,
            round: self.round,
        }
    }

    #[cfg(test)]
    pub fn kept(&self) -> Result<Vec<u8>, usize> {
        document(&self.doc())
    }

    /// Decode one complete legacy or bound park. Each request and relay key participates in the
    /// continuation, so accepting a subset would change which questions the caller must answer.
    #[must_use]
    pub fn read(document: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StoredPark {
            digest: String,
            params: Option<Raw>,
            operator_v1: Option<StoredOperator>,
            relay: Option<StoredRelay>,
            requests: Vec<(String, Raw)>,
            round: usize,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StoredRelay {
            state: String,
            keys: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StoredOperator {
            binding: OperatorBinding,
            params: Raw,
        }

        if busbar_plugin_sdk::spans::value_end(document, 0)? != document.len() {
            return None;
        }
        let stored: StoredPark = json::parse(document).ok()?;
        let (params, operator) = match (stored.params, stored.operator_v1) {
            (Some(params), None) if member(document, "operator_v1").is_none() => (params, None),
            (None, Some(bound)) if member(document, "params").is_none() => {
                let binding = bound.binding;
                if binding.server.is_empty()
                    || binding.tool.is_empty()
                    || binding.contract_digest.len() != 64
                    || !binding
                        .contract_digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return None;
                }
                (bound.params, Some(Arc::new(binding)))
            }
            _ => return None,
        };
        let container = member(document, "operator_v1").unwrap_or(document);
        let params_bytes = member(container, "params")?;
        if !unique_object_members(params_bytes) {
            return None;
        }
        if text_member(params_bytes, "name")?.is_empty()
            || ["arguments", "_meta", "inputResponses"]
                .iter()
                .any(|key| member(params_bytes, key).is_some_and(|v| v.first() != Some(&b'{')))
            || stored.requests.is_empty()
        {
            return None;
        }
        let mut names = std::collections::BTreeSet::new();
        let mut pairs = elements(member(document, "requests")?)?;
        for (key, _) in &stored.requests {
            let mut pair = elements(pairs.next()?)?;
            pair.next()?;
            let bytes = pair.next()?;
            if pair.next().is_some() || !unique_object_members(bytes) {
                return None;
            }
            let method = text_member(bytes, "method")?;
            if !names.insert(key)
                || !crate::tools_config::ASK_METHODS.contains(&method.as_ref())
                || match stored.relay {
                    None => member(bytes, "params").is_none(),
                    Some(_) => member(bytes, "params").is_some_and(|v| v.first() != Some(&b'{')),
                }
            {
                return None;
            }
        }
        if let Some(relay) = &stored.relay {
            if relay.state.is_empty()
                || stored.round != 0
                || !relay
                    .keys
                    .iter()
                    .eq(stored.requests.iter().map(|(key, _)| key))
            {
                return None;
            }
        }
        Some(Park {
            requests: Requests::of(stored.requests.iter().map(|(key, ask)| (key.as_str(), ask)))?,
            relay: stored.relay.map(|relay| Relay { state: relay.state }),
            round: stored.round,
            params,
            digest: stored.digest,
            operator,
            inputs: None,
        })
    }

    #[cfg(test)]
    pub fn records(&self, id: &str, gen: u64) -> Result<Records, usize> {
        chunked(|n| park_key(id, gen, n), &self.doc())
    }
}

/// Rejects duplicate keys so canonicalization cannot silently select a different name or method.
fn unique_object_members(bytes: &[u8]) -> bool {
    let Some(object) = busbar_plugin_sdk::spans::members(bytes, 0) else {
        return false;
    };
    let mut names = std::collections::BTreeSet::new();
    object
        .members
        .iter()
        .all(|field| names.insert(field.key.as_str()))
}

#[derive(Serialize)]
struct AskRequest<'a> {
    method: &'a str,
    params: Raw,
}

#[derive(Serialize)]
struct ParkDoc<'a> {
    digest: &'a str,
    // Nested under `operator_v1` so legacy readers requiring top-level `params` reject bound parks.
    #[serde(skip_serializing_if = "Option::is_none")]
    operator_v1: Option<OperatorParkDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a Raw>,
    relay: Option<RelayDoc<'a>>,
    requests: &'a Requests,
    round: usize,
}

#[derive(Serialize)]
struct OperatorParkDoc<'a> {
    binding: &'a OperatorBinding,
    params: &'a Raw,
}

#[derive(Serialize)]
struct RelayDoc<'a> {
    keys: Keys<RequestPairs<'a>>,
    state: &'a str,
}

struct Members<I>(I);

impl<K: AsRef<str>, V: Serialize, I: Iterator<Item = (K, V)> + Clone> Serialize for Members<I> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.0.clone() {
            map.serialize_entry(key.as_ref(), &value)?;
        }
        map.end()
    }
}

struct Keys<I>(I);

impl<'a, I: Iterator<Item = (std::borrow::Cow<'a, str>, &'a [u8])> + Clone> Serialize for Keys<I> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.clone().map(|(key, _)| key))
    }
}

fn ask_method(ask: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    crate::codec::wire_json::text(ask, crate::codec::wire_json::at(ask, "/method")?)
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct Rows<'a> {
    state_raw: Option<&'a [u8]>,
    meta_raw: Option<&'a [u8]>,
    leased: bool,
    park: BTreeMap<&'a str, &'a [u8]>,
    own: BTreeMap<String, Raw>,
    relayed: BTreeMap<String, Raw>,
}

#[cfg(test)]
impl<'a> Rows<'a> {
    #[must_use]
    pub fn read(id: &str, hits: impl IntoIterator<Item = (&'a [u8], &'a [u8])>) -> Self {
        let mut rows = Rows::default();
        for (key, value) in hits {
            let Some(rest) = std::str::from_utf8(key)
                .ok()
                .and_then(|k| k.strip_prefix("task/"))
                .and_then(|k| k.strip_prefix(id))
            else {
                continue;
            };
            match rest {
                "" => rows.state_raw = Some(value),
                "/meta" => rows.meta_raw = Some(value),
                "/lease" => rows.leased = true,
                _ => {
                    let Some(rest) = rest.strip_prefix('/') else {
                        continue;
                    };
                    let (kind, tail) = rest.split_once('/').unwrap_or((rest, ""));
                    match kind {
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

    #[must_use]
    pub fn task(self, id: &str) -> Option<Task> {
        let state_raw = self.state_raw?;
        let state = State::read(state_raw)?;
        let meta_raw = self.meta_raw?;
        let meta = Meta::read(meta_raw)?;
        let park = if state.status == Status::InputRequired {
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
            busbar_plugin_sdk::spans::value_end(&chunks, 0)
                .and_then(|end| chunks.get(..end))
                .and_then(Park::read)
        } else {
            None
        };
        Some(Task {
            id: TaskId::new(id)?,
            state,
            raw: state_raw.to_vec(),
            meta,
            meta_raw: meta_raw.to_vec(),
            leased: self.leased,
            bundle: None,
            terminal: None,
            park,
            own: self.own,
            relayed: self.relayed,
        })
    }
}

/// Inline 64-byte task ID to avoid heap allocations.
#[derive(Clone, Copy)]
pub struct TaskId {
    bytes: [u8; 64],
    len: u8,
}

impl TaskId {
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        if !crate::task_flow::well_formed(id) {
            return None;
        }
        let mut bytes = [0u8; 64];
        bytes.get_mut(..id.len())?.copy_from_slice(id.as_bytes());
        Some(Self {
            bytes,
            len: u8::try_from(id.len()).ok()?,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        let bytes = self.bytes.get(..usize::from(self.len)).unwrap_or_default();
        std::str::from_utf8(bytes).unwrap_or_default()
    }
}

impl std::ops::Deref for TaskId {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for TaskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for TaskId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl PartialEq for TaskId {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Serialize for TaskId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub id: TaskId,
    pub state: State,
    pub raw: Vec<u8>,
    pub meta: Meta,
    meta_raw: Vec<u8>,
    leased: bool,
    bundle: Option<ParkBundle>,
    terminal: Option<Raw>,
    pub park: Option<Park>,
    own: BTreeMap<String, Raw>,
    relayed: BTreeMap<String, Raw>,
}

impl Task {
    /// Decodes the caller-scoped header; active tasks require a versioned v2 header.
    pub(crate) fn from_header(id: &str, raw: Vec<u8>, meta_raw: Vec<u8>) -> Option<Self> {
        let state = State::read(&raw)?;
        if !state.status.is_terminal() && state.active.is_none() {
            return None;
        }
        Some(Self {
            id: TaskId::new(id)?,
            state,
            meta: Meta::read(&meta_raw)?,
            raw,
            meta_raw,
            leased: false,
            bundle: None,
            terminal: None,
            park: None,
            own: BTreeMap::new(),
            relayed: BTreeMap::new(),
        })
    }

    pub(crate) fn meta_matches(&self, bytes: &[u8]) -> bool {
        self.meta_raw == bytes
    }

    #[must_use]
    pub fn new(id: TaskId, state: State, meta: Meta) -> Self {
        Task {
            id,
            raw: state.bytes(),
            state,
            meta_raw: meta.bytes(),
            meta,
            leased: true,
            bundle: None,
            terminal: None,
            park: None,
            own: BTreeMap::new(),
            relayed: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn moved(&self, state: State, terminal: Option<Raw>) -> Self {
        Task {
            raw: state.bytes(),
            state,
            leased: false,
            bundle: None,
            relayed: BTreeMap::new(),
            terminal,
            park: None,
            ..self.clone()
        }
    }

    pub(crate) fn with_terminal(mut self, document: Raw) -> Self {
        self.terminal = Some(document);
        self
    }

    #[must_use]
    pub fn leased(&self) -> bool {
        self.leased
    }

    #[must_use]
    pub fn status(&self) -> Status {
        self.state.status
    }

    fn open_asks(&self) -> impl Iterator<Item = (std::borrow::Cow<'_, str>, &[u8])> + Clone {
        let held = match &self.park {
            Some(park) if park.relay.is_some() => &self.relayed,
            _ => &self.own,
        };
        self.park
            .iter()
            .flat_map(|park| park.requests.iter())
            .filter(move |(k, _)| !held.contains_key(k.as_ref()))
    }

    #[cfg(test)]
    #[must_use]
    pub fn remaining(&self) -> Vec<(String, Raw)> {
        self.open_asks()
            .map(|(k, v)| (k.into_owned(), Raw::from_written(v)))
            .collect()
    }

    #[must_use]
    pub fn answers(&self) -> Raw {
        Raw::of(&Members(self.own.iter().map(|(k, v)| (k.as_str(), v))))
    }

    #[must_use]
    pub fn relay_answers(&self) -> Raw {
        Raw::of(&Members(self.relayed.iter().map(|(k, v)| (k.as_str(), v))))
    }

    /// SEP-2663 v2 `DetailedTask` (`requestState` intentionally omitted).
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
                .then(|| Raw::of(&Members(open.map(|(k, v)| (k, lazy(v)))))),
            last_updated_at: Iso8601(self.state.at_ms),
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            result: terminal
                .and_then(|t| member(t, "result"))
                .map(Raw::from_written),
            result_type: None,
            status: self.state.status.token(),
            task_id: self.id,
            ttl_ms: TASK_TTL_MS,
        }
    }

    /// Flat `CreateTaskResult` with empty `content` required by `CallToolResult`.
    #[must_use]
    pub fn created(&self) -> Created {
        Created {
            content: [],
            created_at: Iso8601(self.meta.created_ms),
            last_updated_at: Iso8601(self.state.at_ms),
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            result_type: None,
            status: self.state.status.token(),
            task_id: self.id,
            ttl_ms: TASK_TTL_MS,
        }
    }
}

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
    task_id: TaskId,
    #[serde(rename = "ttlMs")]
    ttl_ms: u64,
}

impl Detailed {
    #[must_use]
    pub fn complete(mut self) -> Self {
        self.result_type = Some(crate::codec::RESULT_TYPE_COMPLETE);
        self
    }
}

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
    task_id: TaskId,
    #[serde(rename = "ttlMs")]
    ttl_ms: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum End {
    Completed(Raw),
    Failed(std::borrow::Cow<'static, str>),
}

#[derive(Serialize)]
struct ResultTerminal<'a> {
    result: &'a Raw,
}

#[derive(Serialize)]
struct ErrorTerminal<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: i64,
    message: &'a str,
}

fn failed_document(message: &str) -> Result<Raw, Fail> {
    Raw::built(|bytes| {
        json::to_writer(
            bytes,
            &ErrorTerminal {
                error: ErrorBody {
                    code: TASK_PROTOCOL_ERROR_CODE,
                    message,
                },
            },
        )
    })
    .map_err(|_| Fail::unsupported())
}

impl End {
    fn terminal(&self) -> Result<Raw, Fail> {
        match self {
            End::Completed(result) => {
                Raw::built(|bytes| json::to_writer(bytes, &ResultTerminal { result }))
                    .map_err(|_| Fail::unsupported())
            }
            End::Failed(message) => failed_document(message),
        }
    }

    #[must_use]
    fn status(&self) -> Status {
        match self {
            End::Completed(_) => Status::Completed,
            End::Failed(_) => Status::Failed,
        }
    }

    /// The end as the records keep it. Oversized results become protocol failures. Oversized failure
    /// messages are truncated at a character boundary.
    fn kept(&self) -> Result<(Status, Raw), Fail> {
        let document = self.terminal()?;
        let size = document.as_bytes().len();
        if size <= kept_bytes() {
            return Ok((self.status(), document));
        }
        let words = match self {
            End::Completed(_) => not_kept("result", size).into(),
            End::Failed(message) => {
                // A JSON-escaped character takes up to six bytes. Leave space for the error envelope.
                let cut = message
                    .char_indices()
                    .nth(kept_bytes() / 8)
                    .map_or(message.len(), |(at, _)| at);
                std::borrow::Cow::Borrowed(&message[..cut])
            }
        };
        Ok((Status::Failed, failed_document(&words)?))
    }
}

pub(crate) struct TerminalRecord {
    pub(crate) state: State,
    pub(crate) document: Raw,
}

impl TerminalRecord {
    pub(crate) fn new(task: &Task, at_ms: u64, end: &End) -> Result<Self, Fail> {
        if task.state.status != Status::Working {
            return Err(Fail::unsupported());
        }
        let at_ms = at_ms.max(task.state.at_ms).max(task.meta.created_ms);
        let (status, document) = end.kept()?;
        let chunks = u32::try_from(document.as_bytes().len().div_ceil(TERMINAL_CHUNK_BYTES))
            .map_err(|_| Fail::unsupported())?;
        Ok(Self {
            state: State {
                chunks,
                ..task.state.moved(status, at_ms)
            },
            document,
        })
    }
}

/// A runner can settle the state it owns. A recovery also requires the lease to be absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settle {
    Runner,
    MissingLease,
}

#[must_use]
pub fn not_kept(what: &str, bytes: usize) -> String {
    crate::cold::owned!(
        "this task's {what} is {bytes} bytes, more than the {} bytes the records keep",
        kept_bytes()
    )
}

pub(crate) trait Ops {
    fn pred_absent(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail>;
    fn pred_equals(&mut self, key: fmt::Arguments<'_>, expected: &[u8]) -> Result<(), Fail>;
    fn put(&mut self, key: fmt::Arguments<'_>, value: &[u8], ttl_s: u64) -> Result<(), Fail>;
    fn put_args(
        &mut self,
        key: fmt::Arguments<'_>,
        value: fmt::Arguments<'_>,
        ttl_s: u64,
    ) -> Result<(), Fail>;
    #[cfg(test)]
    fn put_json<T: Serialize + ?Sized>(
        &mut self,
        key: fmt::Arguments<'_>,
        value: &T,
        ttl_s: u64,
    ) -> Result<(), Fail>;
    fn del(&mut self, key: fmt::Arguments<'_>) -> Result<(), Fail>;
}

fn put_state(o: &mut impl Ops, id: &str, state: &State) -> Result<(), Fail> {
    o.put_args(
        format_args!("task/{id}"),
        format_args!("{state}"),
        state.ttl_s(),
    )
}

#[cfg(test)]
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

pub(crate) fn cancel_ops(o: &mut impl Ops, id: &str, seen: &Task, now_ms: u64) -> Result<(), Fail> {
    let state = seen.state.moved(
        Status::Cancelled,
        now_ms.max(seen.state.at_ms).max(seen.meta.created_ms),
    );
    o.pred_equals(format_args!("task/{id}"), &seen.raw)?;
    put_state(o, id, &state)?;
    o.put(
        format_args!("task/{id}/meta"),
        &seen.meta_raw,
        state.ttl_s(),
    )?;
    o.del(format_args!("{}", seen.state.lease_key(id)))
}

#[cfg(test)]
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

pub(crate) fn terminal_ops(
    o: &mut impl Ops,
    task: &Task,
    expected: &[u8],
    terminal: &TerminalRecord,
    settle: Settle,
) -> Result<(), Fail> {
    let id = &task.id;
    o.pred_equals(format_args!("task/{id}"), expected)?;
    if settle == Settle::MissingLease {
        o.pred_absent(format_args!("{}", task.state.lease_key(id)))?;
    }
    let state = terminal.state;
    let ttl_s = state.ttl_s();
    let State {
        status,
        gen,
        at_ms,
        chunks,
        ..
    } = state;
    o.put_args(
        format_args!("task/{id}"),
        format_args!("{}.{gen}.{at_ms}.+{chunks}", status.token()),
        ttl_s,
    )?;
    o.put(format_args!("task/{id}/meta"), &task.meta_raw, ttl_s)?;
    o.put(
        format_args!("task/{id}/layout"),
        TERMINAL_LAYOUT_MARKER,
        ttl_s,
    )?;
    for (index, chunk) in terminal
        .document
        .as_bytes()
        .chunks(TERMINAL_CHUNK_BYTES)
        .enumerate()
    {
        o.put(format_args!("task/{id}/r/!{index:04}"), chunk, ttl_s)?;
    }
    o.del(format_args!("{}", task.state.lease_key(id)))
}

fn lazy(value: &[u8]) -> Option<json::LazyValue<'_>> {
    json::parse(value).ok()
}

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

#[cfg(test)]
fn put_answers<'a>(
    o: &mut impl Ops,
    id: &str,
    relay: bool,
    accepted: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), Fail> {
    for (key, value) in accepted {
        o.put_json(
            format_args!("{}", AnswerKey { id, relay, key }),
            &(key, lazy(value)),
            ACTIVE_TASK_ABANDON_MS / 1000,
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
#[cfg(test)]
pub enum Update {
    Unavailable,
    Unanswerable,
    Refused(String),
    Ack,
    Commit {
        // Next task transition to commit.
        next: Next,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Next {
    #[cfg(test)]
    Parked,
    Continue {
        gen: u64,
        park: Box<Park>,
        state: Box<State>,
    },
}

#[cfg(test)]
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
        return Ok(Update::Unavailable);
    };
    if park.requests.len() > MAX_TASK_ANSWERS {
        return Ok(Update::Unanswerable);
    }
    let relay = park.relay.is_some();
    let held = if relay { &task.relayed } else { &task.own };
    if !relay {
        let outstanding = park
            .requests
            .iter()
            .filter(|(key, _)| !held.contains_key(key.as_ref()))
            .count();
        if held.len().saturating_add(outstanding) > MAX_TASK_ANSWERS {
            return Ok(Update::Unanswerable);
        }
    }
    let open = |key: &str| {
        park.requests
            .iter()
            .any(|(k, _)| k == key && !held.contains_key(key))
    };
    let given = busbar_plugin_sdk::spans::members(responses.as_bytes(), 0);
    let given: &[busbar_plugin_sdk::spans::Member] = given.as_ref().map_or(&[], |o| &o.members);
    let accepted = || {
        given.iter().filter(|m| open(&m.key)).filter_map(|m| {
            let value = responses.as_bytes().get(m.value_start..m.value_end)?;
            Some((m.key.as_str(), value))
        })
    };
    let new_keys = accepted().filter(|(k, _)| !held.contains_key(*k)).count();
    if held.len() + new_keys > MAX_TASK_ANSWERS {
        return Ok(Update::Refused(crate::cold::owned!(
            "This task already holds {} answers. Adding the requested answers would exceed the limit of \
             {MAX_TASK_ANSWERS} distinct keys. Previously accepted answers remain in place.",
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
    if accepted().next().is_none() {
        if task.open_asks().next().is_none() {
            return Ok(Update::Unavailable);
        }
        return Ok(Update::Ack);
    }
    let id = task.id.as_str();
    let complete = park
        .requests
        .iter()
        .filter(|(k, _)| !held.contains_key(k.as_ref()))
        .all(|(k, _)| given.iter().any(|m| m.key == *k));
    o.pred_equals(format_args!("task/{id}"), &task.raw)?;
    if complete {
        let Some(gen) = task.state.gen.checked_add(1) else {
            return Ok(Update::Unavailable);
        };
        let state = State::working(gen, now_ms);
        o.pred_absent(format_args!("task/{id}/run/{gen}"))?;
        put_answers(o, id, relay, accepted())?;
        put_state(o, id, &state)?;
        o.put(
            format_args!("task/{id}/run/{gen}"),
            &[],
            RUN_CLAIM_TTL_MS / 1000,
        )?;
        o.put(format_args!("task/{id}/lease"), &[], RUN_LEASE_MS / 1000)?;
        Ok(Update::Commit {
            next: Next::Continue {
                gen,
                park: Box::new(park.clone()),
                state: Box::new(state),
            },
        })
    } else {
        put_answers(o, id, relay, accepted())?;
        put_state(o, id, &task.state.moved(Status::InputRequired, now_ms))?;
        Ok(Update::Commit { next: Next::Parked })
    }
}

/// Merges ask answers into arguments without overwriting caller-admitted keys.
#[must_use]
pub fn merge_answers(arguments: &Raw, answers: &Raw) -> Raw {
    let Some(extra) = busbar_plugin_sdk::spans::members(answers.as_bytes(), 0) else {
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
    let Some(held) = busbar_plugin_sdk::spans::members(base.as_bytes(), 0) else {
        return arguments.clone();
    };
    Raw::of(&Overlay {
        base: base.as_bytes(),
        held: &held.members,
        extra: answers.as_bytes(),
        added: &extra.members,
    })
}

struct Overlay<'a> {
    base: &'a [u8],
    held: &'a [busbar_plugin_sdk::spans::Member],
    extra: &'a [u8],
    added: &'a [busbar_plugin_sdk::spans::Member],
}

impl Serialize for Overlay<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        fn value<'b, E: serde::ser::Error>(
            bytes: &'b [u8],
            m: &busbar_plugin_sdk::spans::Member,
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

pub fn task_ask_rounds<'a>(
    rounds: &'a [crate::tools_config::AskRoundCfg],
    capabilities: &'a crate::raw::Raw,
) -> impl Iterator<Item = impl Iterator<Item = crate::ask::RoundAsk<'a>> + Clone + 'a> + 'a {
    rounds
        .iter()
        .map(move |round| crate::ask::asks_for_round(round, capabilities))
        .filter(|round| round.clone().next().is_some())
}

pub trait PendingAsk {
    fn key(&self) -> &str;
    fn into_caller_ask(self) -> CallerAsk;
}

impl PendingAsk for crate::ask::RoundAsk<'_> {
    fn key(&self) -> &str {
        crate::ask::RoundAsk::key(self)
    }

    fn into_caller_ask(self) -> CallerAsk {
        crate::ask::RoundAsk::into_caller_ask(self)
    }
}

impl PendingAsk for CallerAsk {
    fn key(&self) -> &str {
        CallerAsk::key(self)
    }

    fn into_caller_ask(self) -> CallerAsk {
        self
    }
}

#[must_use]
pub fn next_round<A: PendingAsk>(
    rounds: impl Iterator<Item = impl IntoIterator<Item = A>>,
    from: usize,
    answers: &Raw,
) -> Option<(usize, Vec<CallerAsk>)> {
    rounds.enumerate().skip(from).find_map(|(i, round)| {
        let mut asks = Vec::new();
        asks.extend(
            round
                .into_iter()
                .filter(|ask| member(answers.as_bytes(), ask.key()).is_none())
                .map(PendingAsk::into_caller_ask),
        );
        (!asks.is_empty()).then_some((i, asks))
    })
}

#[must_use]
pub fn task_result(id: &impl Serialize, mut created: Created) -> Vec<u8> {
    created.result_type = Some("task");
    busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&created))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Iso8601(u64);

impl fmt::Display for Iso8601 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = i64::try_from(self.0).unwrap_or(i64::MAX);
        let secs = ms.div_euclid(1000);
        let millis = ms.rem_euclid(1000);
        let days = secs.div_euclid(86_400);
        let tod = secs.rem_euclid(86_400);
        let (y, m, d) = busbar_plugin_sdk::date::civil_from_days(days);
        let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
        write!(f, "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{millis:03}Z")
    }
}

impl Serialize for Iso8601 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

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
