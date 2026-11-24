// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! V2 active states name one incarnation, progress revision and park document geometry.
//! State, metadata and all dependencies of a parked state have the same publication and TTL.

use super::*;
use std::collections::BTreeSet;

pub(crate) const HEARTBEAT_CHECK: u32 = 3;
const PARK_CHUNK: usize = 16 * 1024;
const BAG_BYTES: usize = MAX_TASK_ANSWERS * (RESULT_CHUNK_BYTES + 1) + 1;
const ASK_BYTES: usize = 64 * 1024;
const TTL: u64 = ACTIVE_TASK_ABANDON_MS / 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveV2 {
    pub(super) incarnation: u128,
    pub(super) revision: u64,
    pub(super) park_bytes: usize,
}

// A full V2 park has at most 15 document chunks. Even a repark with a relay and a
// roots anchor fits all predicates and mutations. Legacy proofs are charged separately.
const _: () = assert!(
    kept_bytes().div_ceil(PARK_CHUNK) + 10 <= busbar_plugin_abi::records::commit::MAX_OPS as usize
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
            digest: busbar_contract::redacted::sha256_hex(bytes),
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
            unique.insert(key)
                && json_len(&(key, 0)) <= RESULT_CHUNK_BYTES
                && ask
                    .text_at("/method")
                    .is_some_and(|m| crate::tools_config::ASK_METHODS.contains(&m.as_ref()))
                && match (park.relay.is_some(), member(ask.as_bytes(), "params")) {
                    (false, params) => params.is_some(),
                    (true, params) => params.is_none_or(|p| p.first() == Some(&b'{')),
                }
        })
        && park
            .relay
            .as_ref()
            .is_none_or(|r| r.keys.iter().eq(park.requests.iter().map(|(k, _)| k)))
}

type Answers = BTreeMap<String, Raw>;

fn bag(tag: &str, gen: u64, answers: &Answers) -> Result<Vec<u8>, Fail> {
    if answers.len() > MAX_TASK_ANSWERS
        || answers
            .iter()
            .any(|pair| json_len(&pair) > RESULT_CHUNK_BYTES)
    {
        return Err(Fail::unsupported());
    }
    let mut bytes = crate::cold::owned!("{tag}|{gen}|").into_bytes();
    let header = bytes.len();
    struct Pairs<'a>(&'a Answers);
    impl Serialize for Pairs<'_> {
        fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
            writer.collect_seq(self.0.iter())
        }
    }
    json::to_writer(&mut bytes, &Pairs(answers)).map_err(|_| Fail::unsupported())?;
    if bytes.len() - header > BAG_BYTES {
        return Err(Fail::unsupported());
    }
    Ok(bytes)
}

fn read_bag(tag: &str, gen: u64, value: &[u8]) -> Option<Answers> {
    let bytes = value.strip_prefix(crate::cold::owned!("{tag}|{gen}|").as_bytes())?;
    if bytes.len() > BAG_BYTES {
        return None;
    }
    let mut answers = Answers::new();
    for pair in elements(bytes)? {
        if pair.len() > RESULT_CHUNK_BYTES || answers.len() >= MAX_TASK_ANSWERS {
            return None;
        }
        let (key, answer): (String, Raw) = json::parse(pair).ok()?;
        if answers.insert(key, answer).is_some() {
            return None;
        }
    }
    (bag(tag, gen, &answers).ok()? == value).then_some(answers)
}

/// Indexed exact reads of the committed chunks and both required bags.
#[derive(Debug)]
pub(crate) struct ParkRead {
    pub(crate) task: Box<Task>,
    slots: Vec<(String, usize, Option<Vec<u8>>)>,
    invalid: bool,
}

impl ParkRead {
    pub(crate) fn new(task: Task) -> Option<Self> {
        let active = task.state.active?;
        let base = task.state.generation_key(&task.id).ok()?;
        let mut slots = vec![
            (crate::cold::owned!("{base}/owner"), BAG_BYTES + 32, None),
            (crate::cold::owned!("{base}/relay"), BAG_BYTES + 32, None),
        ];
        for i in 0..active.chunks() {
            slots.push((
                crate::cold::owned!("{base}/park/{i:02}"),
                (active.park_bytes - i * PARK_CHUNK).min(PARK_CHUNK),
                None,
            ));
        }
        Some(Self {
            task: Box::new(task),
            slots,
            invalid: false,
        })
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.slots.iter().map(|(key, _, _)| key.as_str())
    }

    pub(crate) fn hit(&mut self, index: usize, key: &[u8], value: &[u8]) {
        let Some((expected, limit, slot)) = self.slots.get_mut(index) else {
            self.invalid = true;
            return;
        };
        if key != expected.as_bytes()
            || value.len() > *limit
            || slot.is_some()
            || (index >= 2 && value.len() != *limit)
        {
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
        let mut slots = self.slots.into_iter().map(|(_, _, v)| v);
        task.own = read_bag("o2", task.state.gen, &slots.next()??)?;
        task.relayed = read_bag("r2", task.state.gen, &slots.next()??)?;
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
            || !task
                .relayed
                .keys()
                .all(|k| park.relay.as_ref().is_some_and(|r| r.keys.contains(k)))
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
                    .filter(|(k, _)| !task.own.contains_key(k))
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
        let ask_key = mint.map(|m| crate::session::ask_key(&m.id));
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
        o.put(
            format_args!("{base}/owner"),
            &bag("o2", self.state.gen, &self.own)?,
            TTL,
        )?;
        if let Some(bundle) = &self.bundle {
            o.put(
                format_args!("{base}/relay"),
                &bag("r2", self.state.gen, &self.relayed)?,
                TTL,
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

pub(crate) enum Progress {
    Ack,
    Refused(String),
    Unavailable,
    Restart,
    Partial,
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
                .filter(|(k, _)| !held.contains_key(k))
                .count()
            > MAX_TASK_ANSWERS
    }

    pub(crate) fn prepare_legacy(&mut self, nonce: [u8; 16], ask: Option<Vec<u8>>) -> bool {
        let Some(park) = self.park.as_ref() else {
            return false;
        };
        let permit = ask.as_deref().and_then(RelayPermit::from_ask);
        let Some(mut bundle) = ParkBundle::encode(park, permit) else {
            return false;
        };
        bundle.ask_record = ask;
        self.state.active = Some(ActiveV2 {
            incarnation: u128::from_be_bytes(nonce),
            revision: 0,
            park_bytes: bundle.document.len(),
        });
        self.bundle = Some(bundle);
        true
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
        let Some(given) = busbar_contract::spans::members(responses.as_bytes(), 0) else {
            return Ok(Progress::Unavailable);
        };
        let mut after = self.clone();
        let answers = if park.relay.is_some() {
            &mut after.relayed
        } else {
            &mut after.own
        };
        let mut seen = BTreeSet::new();
        let mut changed = false;
        for item in &given.members {
            if !seen.insert(&item.key) {
                return Ok(Progress::Refused("Response names must be unique.".into()));
            }
            if answers.contains_key(&item.key) || !park.requests.iter().any(|(k, _)| k == &item.key)
            {
                continue;
            }
            let Some(value) = responses.as_bytes().get(item.value_start..item.value_end) else {
                return Ok(Progress::Unavailable);
            };
            let value = Raw::from_written(value);
            if json_len(&(&item.key, &value)) > RESULT_CHUNK_BYTES {
                return Ok(Progress::Refused(crate::cold::owned!(
                    "An answer exceeds the {RESULT_CHUNK_BYTES}-byte record limit."
                )));
            }
            answers.insert(item.key.clone(), value);
            changed = true;
        }

        if answers.len() > MAX_TASK_ANSWERS {
            return Ok(Progress::Unavailable);
        }
        let complete = park.requests.iter().all(|(k, _)| answers.contains_key(k));
        let migrating = !self.raw.starts_with(b"v2.");
        if !changed && !(complete && migrating) {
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
        if migrating {
            let base = crate::cold::owned!("task/{}/q/{}/", self.id, self.state.gen);
            let chunk_proof = self
                .legacy_answer_proof
                .iter()
                .any(|(k, v)| k.starts_with(&base) && v.is_some());
            // Base ops include state CAS, both views on partial, or two claim predicates on completion.
            let operations = if complete { 8 } else { 5 + active.chunks() };
            let total = operations
                + 1
                + usize::from(park.relay.is_some())
                + 2 * usize::from(roots.is_some())
                + self.legacy_answer_proof.len();
            if !chunk_proof || total > busbar_plugin_abi::records::commit::MAX_OPS as usize {
                return Ok(Progress::Restart);
            }
            o.pred_equals(format_args!("task/{}/meta", self.id), &self.meta_raw)?;
            for (key, bytes) in &self.legacy_answer_proof {
                match bytes {
                    Some(bytes) => o.pred_equals(format_args!("{key}"), bytes)?,
                    None => o.pred_absent(format_args!("{key}"))?,
                }
            }
            if complete {
                o.pred_absent(format_args!("task/{}/run/{}", self.id, state.gen))?;
            }
        }
        o.pred_equals(format_args!("task/{}", self.id), &self.raw)?;
        if let Some(relay) = &park.relay {
            let Some(bytes) = self.bundle.as_ref().and_then(|b| b.ask_record.as_ref()) else {
                return Ok(Progress::Unavailable);
            };
            o.pred_equals(
                format_args!("{}", crate::session::ask_key(&relay.state)),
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
