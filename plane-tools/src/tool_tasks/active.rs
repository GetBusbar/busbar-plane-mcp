// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! V2 active states name one incarnation, progress revision and park document geometry.
//! State, metadata and all dependencies of a parked state have the same publication and TTL.

use super::*;
use std::collections::BTreeSet;

pub(crate) const HEARTBEAT_CHECK: u32 = 3;
const PARK_CHUNK: usize = 16 * 1024;
/// The most bytes the answers of one bag take together: they enter the call's arguments, and a park
/// document keeps those within the same bound.
pub(crate) const BAG_BYTES: usize = kept_bytes();
/// The bytes one record of a bag holds: a record value is at most 64 KiB.
const BAG_CHUNK: usize = 48 * 1024;
/// The most records one bag is written in, its header included.
pub(crate) const BAG_CHUNKS: usize = (BAG_BYTES + BAG_HEADER).div_ceil(BAG_CHUNK);
const BAG_HEADER: usize = 64;
const ASK_BYTES: usize = 64 * 1024;
const TTL: u64 = ACTIVE_TASK_ABANDON_MS / 1000;

const OWNER: &str = "owner";
const RELAY: &str = "relay";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveV2 {
    pub(super) incarnation: u128,
    pub(super) revision: u64,
    pub(super) park_bytes: usize,
}

// A full V2 park has at most 15 document chunks and two bags of at most 5 records. A repark with a
// relay and a roots anchor, and a resume that deletes all of them and writes the next generation's
// bag, both fit all predicates and mutations.
const _: () = assert!(
    kept_bytes().div_ceil(PARK_CHUNK) + 3 * BAG_CHUNKS + 12
        <= busbar_plugin_sdk::records::commit::MAX_OPS as usize
);

impl ActiveV2 {
    pub(super) fn chunks(self) -> usize {
        self.park_bytes.div_ceil(PARK_CHUNK)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<State> {
        if bytes.len() > 140 {
            return None;
        }
        let mut parts = std::str::from_utf8(bytes).ok()?.split('.');
        parts.next()?;
        let incarnation = u128::from_str_radix(parts.next()?, 16).ok()?;
        let status = Status::of_token(parts.next()?)?;
        let gen = parts.next()?.parse().ok()?;
        let revision = parts.next()?.parse().ok()?;
        let at_ms = parts.next()?.parse().ok()?;
        let chunks = parts.next()?.parse::<usize>().ok()?;
        let park_bytes = parts.next()?.parse().ok()?;
        let active = Self {
            incarnation,
            revision,
            park_bytes,
        };
        if parts.next().is_some()
            || gen == 0
            || revision >= MAX_TASK_ANSWERS as u64
            || park_bytes > kept_bytes()
            || chunks != active.chunks()
            || !matches!(
                (status, park_bytes),
                (Status::Working, 0) | (Status::InputRequired, 1..)
            )
            || (status == Status::Working && revision != 0)
        {
            return None;
        }
        let state = State {
            status,
            gen,
            at_ms,
            active: Some(active),
            chunks: 0,
        };
        (state.bytes() == bytes).then_some(state)
    }
}

impl State {
    pub(crate) fn new_active(at_ms: u64, nonce: [u8; 16]) -> Self {
        Self {
            active: Some(ActiveV2 {
                incarnation: u128::from_be_bytes(nonce),
                revision: 0,
                park_bytes: 0,
            }),
            ..Self::working(1, at_ms)
        }
    }

    pub(crate) fn park_identity(self) -> (Option<u128>, u64) {
        (self.active.map(|v| v.incarnation), self.gen)
    }

    pub(crate) fn lease_key(self, id: &str) -> String {
        match self.active {
            Some(v) => crate::cold::owned!("task/{id}/v2/{:032x}/lease", v.incarnation),
            None => crate::cold::owned!("task/{id}/lease"),
        }
    }

    fn generation_key(self, id: &str) -> Result<String, Fail> {
        let active = self.active.ok_or_else(Fail::unsupported)?;
        Ok(crate::cold::owned!(
            "task/{id}/v2/{:032x}/{}",
            active.incarnation,
            self.gen
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RelayPermit {
    digest: String,
    pub(crate) expires_at: u64,
}

impl RelayPermit {
    pub(crate) fn from_ask(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > ASK_BYTES {
            return None;
        }
        let ask: crate::ask::AskState = json::parse(bytes).ok()?;
        // A task update may write its next state before the resumed call is admitted.
        // Only independently resumable in-band asks can authorize that transition.
        if ask.upstream.as_ref()?.child.is_some() || ask.ttl_secs != TASK_RELAY_TTL_SECS {
            return None;
        }
        Some(Self {
            digest: crate::digest::sha256_hex(bytes),
            expires_at: ask.issued_at.checked_add(ask.ttl_secs)?,
        })
    }
}

#[derive(Serialize)]
struct Envelope<'a> {
    park: ParkDoc<'a>,
    permit: Option<&'a RelayPermit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<&'a OperatorInputs>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ParkBundle {
    document: Vec<u8>,
    pub(crate) permit: Option<RelayPermit>,
    // Present after the exact live ask lookup. Compare it in every updating CAS.
    ask_record: Option<Vec<u8>>,
}

impl ParkBundle {
    pub(crate) fn encode(park: &Park, permit: Option<RelayPermit>) -> Option<Self> {
        if park.params.as_bytes().len() > kept_bytes()
            || park.relay.is_some() != permit.is_some()
            || (park.relay.is_some() && park.operator.is_none())
            || park
                .inputs
                .as_ref()
                .is_some_and(|inputs| !inputs.fit_park(park))
            || !representable(park)
        {
            return None;
        }
        let envelope = Envelope {
            park: park.doc(),
            permit: permit.as_ref(),
            inputs: park.inputs.as_ref(),
        };
        if json_len(&envelope) > kept_bytes() {
            return None;
        }
        // Use the same representation the durable reader reconstructs for nested Raw
        // values. An admitted merge can write caller fields before operator fields.
        let written = json::to_vec(&envelope).ok()?;
        let document = json::parse::<Raw>(&written).ok()?.into_bytes();
        if document.is_empty() || document.len() > kept_bytes() {
            return None;
        }
        Some(Self {
            document,
            permit,
            ask_record: None,
        })
    }

    /// The document's length, when it is more than the records keep.
    pub(crate) fn oversized(park: &Park) -> Option<usize> {
        let size = json_len(&Envelope {
            park: park.doc(),
            permit: None,
            inputs: park.inputs.as_ref(),
        })
        .max(park.params.as_bytes().len());
        (size > kept_bytes()).then_some(size)
    }
}

impl OperatorInputs {
    fn fit_park(&self, park: &Park) -> bool {
        if park.operator.is_none()
            || self.epoch() == Some(0)
            || self.issued_epoch.is_some() != park.asks_roots()
            || self
                .roots_epoch
                .zip(self.issued_epoch)
                .is_some_and(|(old, issued)| old != issued)
        {
            return false;
        }
        let Some(answers) = &self.answers else {
            return self.roots_epoch.is_none();
        };
        if answers.as_bytes().len() > kept_bytes() || !unique_object_members(answers.as_bytes()) {
            return false;
        }
        let arguments =
            crate::ask::read::map_of(member(park.params.as_bytes(), "arguments").unwrap_or(b"{}"));
        let accepted = crate::ask::read::map_of(answers.as_bytes());
        (self.roots_epoch.is_none() || !accepted.is_empty())
            && accepted
                .iter()
                .all(|(key, value)| arguments.get(key).is_some_and(|arg| arg.0 == value.0))
    }
}

fn representable(park: &Park) -> bool {
    let mut unique = BTreeSet::new();
    !park.requests.is_empty()
        && park.requests.len() <= MAX_TASK_ANSWERS
        && park.requests.iter().all(|(key, ask)| {
            json_len(&(&key, 0)) <= RESULT_CHUNK_BYTES
                && unique.insert(key)
                && super::ask_method(ask)
                    .is_some_and(|m| crate::tools_config::ASK_METHODS.contains(&m.as_ref()))
                && match (park.relay.is_some(), member(ask, "params")) {
                    (false, params) => params.is_some(),
                    (true, params) => params.is_none_or(|p| p.first() == Some(&b'{')),
                }
        })
}

type Answers = BTreeMap<String, Raw>;

/// The bytes `answers` take in a bag.
fn answers_len(answers: &Answers) -> usize {
    answers
        .iter()
        .fold(2, |sum, pair| sum + json_len(&pair).saturating_add(1))
}

/// A bag's header. A bag of one record is written `<tag>2|<gen>|`; a longer one states its length, so a
/// reader that misses a record knows it.
fn bag_header(tag: &str, gen: u64, len: usize) -> String {
    let single = crate::cold::owned!("{tag}2|{gen}|");
    if single.len() + len <= BAG_CHUNK {
        return single;
    }
    crate::cold::owned!("{tag}3|{gen}|{len}|")
}

/// The bytes of a bag, which [`put_bag`] cuts into records of [`BAG_CHUNK`].
fn bag(tag: &str, gen: u64, answers: &Answers) -> Result<Vec<u8>, Fail> {
    if answers.len() > MAX_TASK_ANSWERS || answers_len(answers) > BAG_BYTES {
        return Err(Fail::unsupported());
    }
    struct Pairs<'a>(&'a Answers);
    impl Serialize for Pairs<'_> {
        fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
            writer.collect_seq(self.0.iter())
        }
    }
    let mut bytes = bag_header(tag, gen, json_len(&Pairs(answers))).into_bytes();
    json::to_writer(&mut bytes, &Pairs(answers)).map_err(|_| Fail::unsupported())?;
    Ok(bytes)
}

fn read_bag(tag: &str, gen: u64, value: &[u8]) -> Option<Answers> {
    let single = crate::cold::owned!("{tag}2|{gen}|");
    let bytes = match value.strip_prefix(single.as_bytes()) {
        Some(bytes) => bytes,
        None => {
            let rest = value.strip_prefix(crate::cold::owned!("{tag}3|{gen}|").as_bytes())?;
            let end = rest.iter().position(|b| *b == b'|')?;
            rest.get(end + 1..)?
        }
    };
    if bytes.len() > BAG_BYTES {
        return None;
    }
    let mut answers = Answers::new();
    for pair in elements(bytes)? {
        if answers.len() >= MAX_TASK_ANSWERS {
            return None;
        }
        let (key, answer): (String, Raw) = json::parse(pair).ok()?;
        if answers.insert(key, answer).is_some() {
            return None;
        }
    }
    // The written length is part of the bytes compared, so a bag missing a record does not match.
    (bag(tag, gen, &answers).ok()? == value).then_some(answers)
}

/// The key of record `n` of the bag at `key`: the first record is under the bag's own key, which is the
/// prefix all of them are looked up by.
struct BagKey<'a>(&'a str, usize);

impl fmt::Display for BagKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.1 {
            0 => f.write_str(self.0),
            n => write!(f, "{}/{n:02}", self.0),
        }
    }
}

/// Write one bag. Answers are only ever added within a generation, so no record of a longer earlier
/// bag stays behind.
fn put_bag(
    o: &mut impl Ops,
    key: &str,
    tag: &str,
    gen: u64,
    answers: &Answers,
) -> Result<(), Fail> {
    for (n, part) in bag(tag, gen, answers)?.chunks(BAG_CHUNK).enumerate() {
        o.put(format_args!("{}", BagKey(key, n)), part, TTL)?;
    }
    Ok(())
}

/// The records of one bag as a prefix lookup answers them, by number.
#[derive(Debug)]
struct BagRead {
    key: String,
    parts: BTreeMap<usize, Vec<u8>>,
}

impl BagRead {
    fn new(key: String) -> Self {
        Self {
            key,
            parts: BTreeMap::new(),
        }
    }

    /// Keep one record; whether it is one this bag can hold.
    fn hit(&mut self, key: &[u8], value: &[u8]) -> bool {
        let number = match key.strip_prefix(self.key.as_bytes()) {
            Some(b"") => Some(0),
            Some([b'/', digits @ ..]) if digits.len() == 2 => std::str::from_utf8(digits)
                .ok()
                .and_then(|digits| digits.parse::<usize>().ok())
                .filter(|n| *n > 0),
            _ => None,
        };
        number.is_some_and(|n| {
            n < BAG_CHUNKS
                && value.len() <= BAG_CHUNK
                && self.parts.insert(n, Vec::from(value)).is_none()
        })
    }

    fn finish(self, tag: &str, gen: u64) -> Option<Answers> {
        let mut parts = self.parts.into_iter();
        let (0, mut bytes) = parts.next()? else {
            return None;
        };
        let mut last = 0;
        for (n, part) in parts {
            if n != last + 1 {
                return None;
            }
            bytes.extend(part);
            last = n;
        }
        read_bag(tag, gen, &bytes)
    }
}

/// The first lookups of a park's read: each bag, by prefix, at most [`BAG_CHUNKS`] records.
pub(crate) const PARK_BAGS: usize = 2;

/// Indexed exact reads of the committed chunks and both required bags.
#[derive(Debug)]
pub(crate) struct ParkRead {
    pub(crate) task: Box<Task>,
    bags: [BagRead; PARK_BAGS],
    slots: Vec<(String, usize, Option<Vec<u8>>)>,
    invalid: bool,
}

impl ParkRead {
    pub(crate) fn new(task: Task) -> Option<Self> {
        let active = task.state.active?;
        let base = task.state.generation_key(&task.id).ok()?;
        let mut read = Self {
            task: Box::new(task),
            bags: [OWNER, RELAY].map(|bag| BagRead::new(crate::cold::owned!("{base}/{bag}"))),
            slots: Vec::with_capacity(active.chunks()),
            invalid: false,
        };
        read.slots.extend((0..active.chunks()).map(|i| {
            (
                crate::cold::owned!("{base}/park/{i:02}"),
                (active.park_bytes - i * PARK_CHUNK).min(PARK_CHUNK),
                None,
            )
        }));
        Some(read)
    }

    /// The keys to look up, in the order [`ParkRead::hit`] numbers them: the bags', then the chunks'.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.bags
            .iter()
            .map(|bag| bag.key.as_str())
            .chain(self.slots.iter().map(|(key, _, _)| key.as_str()))
    }

    pub(crate) fn hit(&mut self, index: usize, key: &[u8], value: &[u8]) {
        if let Some(bag) = self.bags.get_mut(index) {
            self.invalid |= !bag.hit(key, value);
            return;
        }
        let Some((expected, limit, slot)) = index
            .checked_sub(PARK_BAGS)
            .and_then(|index| self.slots.get_mut(index))
        else {
            self.invalid = true;
            return;
        };
        if key != expected.as_bytes() || value.len() != *limit || slot.is_some() {
            self.invalid = true;
        } else {
            *slot = Some(Vec::from(value));
        }
    }

    pub(crate) fn finish(self) -> Option<Task> {
        if self.invalid {
            return None;
        }
        let mut task = *self.task;
        let [owner, relay] = self.bags;
        let slots = self.slots.into_iter().map(|(_, _, v)| v);
        task.own = owner.finish("o", task.state.gen)?;
        task.relayed = relay.finish("r", task.state.gen)?;
        let mut bytes = Vec::with_capacity(task.state.active?.park_bytes);
        for value in slots {
            bytes.extend(value?);
        }
        let doc = member(&bytes, "park")?;
        let count = elements(member(doc, "requests")?)?
            .take(MAX_TASK_ANSWERS + 1)
            .count();
        if count == 0 || count > MAX_TASK_ANSWERS {
            return None;
        }
        if let Some(relay_keys) = member(doc, "relay").and_then(|r| member(r, "keys")) {
            if elements(relay_keys)?.take(MAX_TASK_ANSWERS + 1).count() != count {
                return None;
            }
        }
        let mut park = Park::read(doc)?;
        if let Some(inputs) = member(&bytes, "inputs") {
            park.inputs = Some(json::parse(inputs).ok()?);
        }
        let permit = json::parse::<Option<RelayPermit>>(member(&bytes, "permit")?).ok()?;
        let bundle = ParkBundle::encode(&park, permit)?;
        if bundle.document != bytes
            || !task.relayed.keys().all(|k| {
                park.relay.is_some() && park.requests.iter().any(|(key, _)| key == k.as_str())
            })
        {
            return None;
        }
        task.bundle = Some(bundle);
        task.park = Some(park);
        let open = task.open_asks().count();
        if task.capacity_exceeded()
            || open == 0
            || task.state.active?.revision > (count - open) as u64
        {
            return None;
        }
        Some(task)
    }
}

impl Task {
    pub(crate) fn set_versioned_lease(&mut self, leased: bool) {
        self.leased = leased;
    }

    pub(crate) fn relay_permit(&self) -> Option<(&str, &RelayPermit)> {
        Some((
            &self.park.as_ref()?.relay.as_ref()?.state,
            self.bundle.as_ref()?.permit.as_ref()?,
        ))
    }

    pub(crate) fn confirm_ask(&mut self, bytes: Vec<u8>) -> bool {
        let Some(bundle) = self.bundle.as_mut() else {
            return false;
        };
        if bundle.permit.is_none() || RelayPermit::from_ask(&bytes) != bundle.permit {
            return false;
        }
        bundle.ask_record = Some(bytes);
        true
    }

    pub(crate) fn publish_start(
        &self,
        o: &mut impl Ops,
        roots: Option<crate::roots::Binding>,
    ) -> Result<(), Fail> {
        if self.park.as_ref().is_some_and(|park| {
            park.inputs.as_ref().and_then(OperatorInputs::epoch) != roots.map(|r| r.epoch)
        }) {
            return Err(Fail::unsupported());
        }
        o.pred_absent(format_args!("task/{}", self.id))?;
        if let Some(binding) = roots {
            binding.check(o)?;
            binding.renew(o)?;
        }
        self.write_bundle(o)?;
        if self.state.status == Status::Working {
            self.write_run(o)?;
        }
        Ok(())
    }

    pub(crate) fn parked(&self, at_ms: u64, park: Park, bundle: ParkBundle) -> Option<Self> {
        let mut state = self.state;
        state.at_ms = at_ms.max(state.at_ms).max(self.meta.created_ms);
        state.status = Status::InputRequired;
        let active = state.active.as_mut()?;
        active.park_bytes = bundle.document.len();
        active.revision = 0;
        let mut task = self.moved(state, None);
        if park.relay.is_none()
            && task.own.len()
                + park
                    .requests
                    .iter()
                    .filter(|(k, _)| !task.own.contains_key(k.as_ref()))
                    .count()
                > MAX_TASK_ANSWERS
        {
            return None;
        }
        task.park = Some(park);
        task.bundle = Some(bundle);
        Some(task)
    }

    pub(crate) fn publish_park(
        &self,
        o: &mut impl Ops,
        expected: &[u8],
        mint: Option<&crate::session::Minted>,
        roots: Option<crate::roots::Binding>,
    ) -> Result<(), Fail> {
        if self
            .park
            .as_ref()
            .and_then(|park| park.inputs.as_ref())
            .and_then(OperatorInputs::epoch)
            != roots.map(|r| r.epoch)
        {
            return Err(Fail::unsupported());
        }
        o.pred_equals(format_args!("task/{}", self.id), expected)?;
        let ask_key = mint.map(|m| crate::session::AskKey(&m.id));
        if let Some(key) = &ask_key {
            o.pred_absent(format_args!("{key}"))?;
        }
        if let Some(binding) = roots {
            binding.check(o)?;
            binding.renew(o)?;
        }
        self.write_bundle(o)?;
        if let (Some(key), Some(m)) = (&ask_key, mint) {
            o.put(format_args!("{key}"), &m.value, m.ttl)?;
        }
        o.del(format_args!("{}", self.state.lease_key(&self.id)))
    }

    fn write_bundle(&self, o: &mut impl Ops) -> Result<(), Fail> {
        let base = self.state.generation_key(&self.id)?;
        put_state(o, &self.id, &self.state)?;
        o.put(format_args!("task/{}/meta", self.id), &self.meta_raw, TTL)?;
        put_bag(
            o,
            &crate::cold::owned!("{base}/{OWNER}"),
            "o",
            self.state.gen,
            &self.own,
        )?;
        if let Some(bundle) = &self.bundle {
            put_bag(
                o,
                &crate::cold::owned!("{base}/{RELAY}"),
                "r",
                self.state.gen,
                &self.relayed,
            )?;
            for (i, chunk) in bundle.document.chunks(PARK_CHUNK).enumerate() {
                o.put(format_args!("{base}/park/{i:02}"), chunk, TTL)?;
            }
        }
        Ok(())
    }

    fn write_run(&self, o: &mut impl Ops) -> Result<(), Fail> {
        let base = self.state.generation_key(&self.id)?;
        o.put(format_args!("{base}/run"), &[], RUN_CLAIM_TTL_MS / 1000)?;
        o.put(
            format_args!("{}", self.state.lease_key(&self.id)),
            &self.raw,
            RUN_LEASE_MS / 1000,
        )
    }

    pub(crate) fn renew_lease(&self, o: &mut impl Ops) -> Result<(), Fail> {
        let key = self.state.lease_key(&self.id);
        let expected = if self.state.active.is_some() {
            self.raw.as_slice()
        } else {
            &[]
        };
        o.pred_equals(format_args!("task/{}", self.id), &self.raw)?;
        o.pred_equals(format_args!("{key}"), expected)?;
        o.put(format_args!("{key}"), expected, RUN_LEASE_MS / 1000)
    }
}

impl State {
    /// Delete the answers and park document published with this state. Nothing can name them once the
    /// task has left the generation, and they hold the caller's arguments and answers.
    pub(super) fn drop_documents(&self, o: &mut impl Ops, id: &str) -> Result<(), Fail> {
        let Some(active) = self.active else {
            return Ok(());
        };
        let base = self.generation_key(id)?;
        let parked = self.status == Status::InputRequired;
        for bag in [Some(OWNER), parked.then_some(RELAY)].into_iter().flatten() {
            let key = crate::cold::owned!("{base}/{bag}");
            for n in 0..BAG_CHUNKS {
                o.del(format_args!("{}", BagKey(&key, n)))?;
            }
        }
        for i in 0..active.chunks() {
            o.del(format_args!("{base}/park/{i:02}"))?;
        }
        Ok(())
    }
}

pub(crate) enum Progress {
    Ack,
    Refused(String),
    Unavailable,
    Partial,
    Declined,
    Resume {
        local: Box<Task>,
        park: Park,
        relay: Raw,
    },
}

impl Task {
    pub(crate) fn capacity_exceeded(&self) -> bool {
        let Some(park) = self.park.as_ref() else {
            return false;
        };
        let held = if park.relay.is_some() {
            &self.relayed
        } else {
            &self.own
        };
        held.len()
            + park
                .requests
                .iter()
                .filter(|(k, _)| !held.contains_key(k.as_ref()))
                .count()
            > MAX_TASK_ANSWERS
    }

    /// Write one CAS derived from a single validated set of distinct, newly accepted keys.
    pub(crate) fn progress(
        &self,
        o: &mut impl Ops,
        responses: &Raw,
        now: u64,
    ) -> Result<Progress, Fail> {
        let Some(park) = self.park.as_ref() else {
            return Ok(Progress::Unavailable);
        };
        let Some(given) = busbar_plugin_sdk::spans::members(responses.as_bytes(), 0) else {
            return Ok(Progress::Unavailable);
        };
        let mut after = self.clone();
        let answers = if park.relay.is_some() {
            &mut after.relayed
        } else {
            &mut after.own
        };
        // The asked names, read once: the caller chooses how many names it sends.
        let mut asked = BTreeSet::new();
        let mut elicitations = BTreeSet::new();
        for (key, req) in park.requests.iter() {
            if park.relay.is_none()
                && crate::checks::text_member(req, "method").as_deref()
                    == Some(crate::tools_config::ASK_ELICITATION)
            {
                elicitations.insert(key.clone());
            }
            asked.insert(key);
        }
        let mut seen = BTreeSet::new();
        let mut changed = false;
        let mut declined: Option<String> = None;
        for item in &given.members {
            if !seen.insert(&item.key) {
                return Ok(Progress::Refused("Response names must be unique.".into()));
            }
            if answers.contains_key(&item.key) || !asked.contains(item.key.as_str()) {
                continue;
            }
            let Some(value) = responses.as_bytes().get(item.value_start..item.value_end) else {
                return Ok(Progress::Unavailable);
            };
            if elicitations.contains(item.key.as_str())
                && crate::checks::text_member(value, "action").as_deref() != Some("accept")
            {
                declined.get_or_insert_with(|| item.key.clone());
                continue;
            }
            answers.insert(item.key.clone(), Raw::from_written(value));
            changed = true;
        }
        if let Some(key) = declined {
            let at_ms = now.max(self.state.at_ms).max(self.meta.created_ms);
            let end = End::Failed(crate::cold::owned!("the caller declined `{key}`").into());
            let terminal = TerminalRecord::new(self, at_ms, &end)?;
            terminal_ops(o, self, &self.raw, &terminal, Settle::Runner)?;
            return Ok(Progress::Declined);
        }

        if answers.len() > MAX_TASK_ANSWERS {
            return Ok(Progress::Unavailable);
        }
        if answers_len(answers) > BAG_BYTES {
            return Ok(Progress::Refused(crate::cold::owned!(
                "This task's answers would exceed the {BAG_BYTES} bytes it keeps."
            )));
        }
        let complete = asked.iter().all(|key| answers.contains_key(key.as_ref()));
        if !changed {
            return Ok(Progress::Ack);
        }
        let at_ms = now.max(self.state.at_ms).max(self.meta.created_ms);
        let Some(mut active) = self.state.active else {
            return Ok(Progress::Unavailable);
        };
        let Some(next_revision) = active.revision.checked_add(1) else {
            return Ok(Progress::Unavailable);
        };
        active.revision = next_revision;
        let mut state = State {
            at_ms,
            active: Some(active),
            ..self.state
        };
        if complete {
            let Some(gen) = state.gen.checked_add(1) else {
                return Ok(Progress::Unavailable);
            };
            state = State {
                active: Some(ActiveV2 {
                    revision: 0,
                    park_bytes: 0,
                    ..active
                }),
                ..State::working(gen, at_ms)
            };
        }
        let epoch = park.inputs.as_ref().and_then(OperatorInputs::epoch);
        let roots = epoch.map(|epoch| crate::roots::Binding {
            expected: crate::roots::Predicate::Equals(epoch.to_le_bytes()),
            epoch,
        });
        o.pred_equals(format_args!("task/{}", self.id), &self.raw)?;
        if let Some(relay) = &park.relay {
            let Some(bytes) = self.bundle.as_ref().and_then(|b| b.ask_record.as_ref()) else {
                return Ok(Progress::Unavailable);
            };
            o.pred_equals(
                format_args!("{}", crate::session::AskKey(&relay.state)),
                bytes,
            )?;
        }
        if let Some(binding) = roots {
            binding.check(o)?;
        }
        if complete {
            let base = state.generation_key(&self.id)?;
            o.pred_absent(format_args!("{base}/run"))?;
            let relay = after.relay_answers();
            let local = Box::new(after.moved(state, None));
            if let Some(binding) = roots {
                binding.renew(o)?;
            }
            self.state.drop_documents(o, &self.id)?;
            local.write_bundle(o)?;
            local.write_run(o)?;
            Ok(Progress::Resume {
                local,
                park: park.clone(),
                relay,
            })
        } else {
            after.state = state;
            after.raw = state.bytes();
            if let Some(binding) = roots {
                binding.renew(o)?;
            }
            after.write_bundle(o)?;
            Ok(Progress::Partial)
        }
    }
}
