// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The legacy state names a park generation but commits neither its length nor an answer inventory.

use super::*;
use crate::tool_tasks::Ops as _;
use std::collections::{BTreeMap, BTreeSet};

/// A hundred legacy slots, even at the host's 64 KiB per hit, fit in one native callback.
const GROUP: usize = 100;
/// At most 240 native hits of up to 66,576 framed bytes fit under the 16 MiB callback limit.
const PARK_SCAN: u32 = 240;
const GROUPS_PER_READ: usize = 2;
const ANSWER_SCAN: [u32; 3] = [128, 52, 52];
/// A predicate-only commit has room for the state comparison and this many exact answer slots.
const ANSWERS_PER_BATCH: usize = tasks::MAX_TASK_ANSWERS;
/// Unversioned relay answers have no generation. Bound the history inspected to prove their origin.
const MAX_PRIOR_PARKS: u64 = 48;

#[derive(Debug)]
pub(super) enum ActiveRead {
    Lease {
        task: Task,
        key: String,
        present: bool,
    },
    Park(ParkRead),
    Answers(AnswerRead),
    Inventory(AnswerInventory),
    Confirm {
        task: Task,
        valid: bool,
        confirmed: [Option<bool>; 2],
    },
}

impl ActiveRead {
    fn wait(self, s: &mut Call) {
        if let Some(t) = s.task.as_mut() {
            t.read = TaskRead::Active(Box::new(self));
        }
        s.stage = Stage::TaskRead;
        s.waiting |= wait::LOOKUP;
    }

    pub(super) fn lease(s: &mut Call, out: &mut Out<'_>, task: Task) -> Result<(), Fail> {
        let key = task.state.lease_key(&task.id);
        wire::lookup_caller(out, &key)?;
        Self::Lease {
            task,
            key,
            present: false,
        }
        .wait(s);
        Ok(())
    }

    pub(super) fn park(s: &mut Call, out: &mut Out<'_>, task: Task) -> Result<(), Fail> {
        let generation = task.state.gen;
        ParkRead::new(task, generation, None).lookup(s, out)
    }

    pub(super) fn confirm(
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
        valid: bool,
    ) -> Result<(), Fail> {
        wire::lookup_caller(out, tasks::key_prefix(&mut s.scratch, &task.id))?;
        wire::lookup_caller(out, &crate::cold::owned!("task/{}/meta", task.id))?;
        Self::Confirm {
            task,
            valid,
            confirmed: [None; 2],
        }
        .wait(s);
        Ok(())
    }

    pub(super) fn hit(&mut self, lookup: u32, key: &[u8], value: &[u8]) -> bool {
        match self {
            Self::Lease {
                key: expected,
                present,
                ..
            } => {
                lookup == 0
                    && key == expected.as_bytes()
                    && value.is_empty()
                    && !std::mem::replace(present, true)
            }
            Self::Park(read) => read.take_chunk(lookup, key, value),
            Self::Inventory(inventory) => inventory.take(lookup, key, value),
            Self::Answers(read) => {
                let Some(slot) = usize::try_from(lookup)
                    .ok()
                    .and_then(|i| read.batch_mut().get_mut(i))
                else {
                    return false;
                };
                if slot.key.as_bytes() != key
                    || slot.bytes.is_some()
                    || value.len() > tasks::RESULT_CHUNK_BYTES
                {
                    return false;
                }
                slot.bytes = Some(Vec::from(value));
                true
            }
            Self::Confirm {
                task, confirmed, ..
            } => match lookup {
                0 if tasks::is_prefix(key, &task.id) => {
                    confirmed[0].replace(value == task.raw.as_slice()).is_none()
                }
                1 if key
                    .strip_suffix(b"/meta")
                    .is_some_and(|k| tasks::is_prefix(k, &task.id)) =>
                {
                    confirmed[1].replace(task.meta_matches(value)).is_none()
                }
                _ => false,
            },
        }
    }
}

#[derive(Debug)]
enum HistoryFor {
    OwnerInventory,
    RelayOrigin,
}

#[derive(Debug)]
struct History {
    purpose: HistoryFor,
    current_relay: BTreeSet<String>,
    overlapping: BTreeSet<String>,
    owners: BTreeSet<String>,
}

#[derive(Debug)]
pub(super) struct ParkRead {
    task: Task,
    generation: u64,
    group: Option<usize>,
    namespace: String,
    chunks: BTreeMap<usize, Vec<u8>>,
    history: Option<History>,
}

impl ParkRead {
    fn new(task: Task, generation: u64, history: Option<History>) -> Self {
        let namespace = crate::cold::owned!("task/{}/q/{generation}/", task.id);
        Self {
            task,
            generation,
            group: None,
            namespace,
            chunks: BTreeMap::new(),
            history,
        }
    }

    fn lookup(self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        if let Some(first) = self.group {
            for group in
                first..(first + GROUPS_PER_READ).min(tasks::MAX_RESULT_CHUNKS.div_ceil(GROUP))
            {
                let prefix = crate::cold::owned!("{}{:02}", self.namespace, group);
                wire::lookup_prefix_caller(out, &prefix, 101)?;
            }
        } else {
            // One successful, unsaturated lookup covers even a trailing empty hundred group.
            wire::lookup_prefix_caller(out, &self.namespace, PARK_SCAN)?;
        }
        ActiveRead::Park(self).wait(s);
        Ok(())
    }

    fn take_chunk(&mut self, lookup: u32, key: &[u8], bytes: &[u8]) -> bool {
        let Some(suffix) = key.strip_prefix(self.namespace.as_bytes()) else {
            return false;
        };
        if suffix.len() != 4
            || !suffix.iter().all(u8::is_ascii_digit)
            || bytes.is_empty()
            || bytes.len() > tasks::RESULT_CHUNK_BYTES
        {
            return false;
        }
        let i = suffix
            .iter()
            .fold(0usize, |n, b| n * 10 + usize::from(*b - b'0'));
        let expected = match self.group {
            None => lookup == 0 && self.chunks.len() < PARK_SCAN as usize,
            Some(first) => lookup < GROUPS_PER_READ as u32 && i / GROUP == first + lookup as usize,
        };
        expected
            && i < tasks::MAX_RESULT_CHUNKS
            && self.chunks.insert(i, Vec::from(bytes)).is_none()
    }

    fn document(&self) -> Option<Park> {
        let mut bytes = Vec::new();
        for (expected, (&index, chunk)) in self.chunks.iter().enumerate() {
            if index != expected
                || (index + 1 < self.chunks.len() && chunk.len() != tasks::RESULT_CHUNK_BYTES)
            {
                return None;
            }
            bytes.extend_from_slice(chunk);
        }
        Park::read(&bytes)
    }
}

#[derive(Debug)]
pub(super) struct ParkTail {
    read: ParkRead,
    park: Park,
    missing: Vec<usize>,
}

#[derive(Debug)]
struct Slot {
    key: String,
    name: String,
    relay: bool,
    required: bool,
    bytes: Option<Vec<u8>>,
    seen_in: u8,
}

/// The pinned native store lists keys in byte order and discards every hit of an unsuccessful
/// lookup. A positive hit certifies that this particular lookup succeeded. A short list then
/// covers the namespace; a full list covers keys through its final returned key.
#[derive(Debug)]
struct PrefixScan {
    prefix: String,
    count: u32,
    limit: u32,
    last: Vec<u8>,
}

impl PrefixScan {
    fn take(&mut self, key: &[u8]) -> bool {
        if self.count == self.limit
            || !key.starts_with(self.prefix.as_bytes())
            || key.len() > 1024
            || key <= self.last.as_slice()
        {
            return false;
        }
        self.count += 1;
        self.last.clear();
        self.last.extend_from_slice(key);
        true
    }

    fn covers(&self, key: &[u8]) -> bool {
        self.count > 0
            && key.starts_with(self.prefix.as_bytes())
            && (self.count < self.limit || key <= self.last.as_slice())
    }
}

#[derive(Debug)]
pub(super) struct AnswerInventory {
    read: AnswerRead,
    scans: Vec<PrefixScan>,
}

impl AnswerInventory {
    fn lookup(s: &mut Call, out: &mut Out<'_>, read: AnswerRead) -> Result<(), Fail> {
        let mut scans = Vec::with_capacity(3);
        for (i, suffix) in ["", "a/", "x/"].into_iter().enumerate() {
            if i > 0 && !read.slots.iter().any(|slot| slot.relay == (i == 2)) {
                continue;
            }
            scans.push(PrefixScan {
                prefix: crate::cold::owned!("task/{}/{}", read.task.id, suffix),
                count: 0,
                limit: ANSWER_SCAN[i],
                last: Vec::new(),
            });
        }
        for scan in &scans {
            wire::lookup_prefix_caller(out, &scan.prefix, scan.limit)?;
        }
        ActiveRead::Inventory(Self { read, scans }).wait(s);
        Ok(())
    }

    fn take(&mut self, lookup: u32, key: &[u8], bytes: &[u8]) -> bool {
        let Some(scan) = self.scans.get_mut(lookup as usize) else {
            return false;
        };
        if !scan.take(key) {
            return false;
        }
        let Ok(i) = self
            .read
            .slots
            .binary_search_by(|slot| slot.key.as_bytes().cmp(key))
        else {
            return true;
        };
        let slot = &mut self.read.slots[i];
        if bytes.len() > tasks::RESULT_CHUNK_BYTES {
            return false;
        }
        if let Some(previous) = &slot.bytes {
            if previous != bytes {
                return false;
            }
        } else {
            slot.bytes = Some(Vec::from(bytes));
        }
        slot.seen_in |= 1 << lookup;
        true
    }
}

#[derive(Debug)]
pub(super) struct AnswerRead {
    task: Task,
    slots: Vec<Slot>,
    start: usize,
    saw_relay: bool,
    /// If history was needed to enumerate old operator answers, reuse its relay evidence too.
    overlapping: Option<BTreeSet<String>>,
}

impl AnswerRead {
    fn batch_mut(&mut self) -> &mut [Slot] {
        let end = self.slots.len().min(self.start + ANSWERS_PER_BATCH);
        &mut self.slots[self.start..end]
    }

    fn lookup(mut self, s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
        for slot in self.batch_mut() {
            wire::lookup_caller(out, &slot.key)?;
        }
        ActiveRead::Answers(self).wait(s);
        Ok(())
    }
}

impl Mcp {
    pub(super) fn active_read_done(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        read: ActiveRead,
        bad: bool,
    ) -> Result<(), Fail> {
        match read {
            ActiveRead::Confirm {
                task,
                valid,
                confirmed,
            } => {
                if bad || confirmed.contains(&None) {
                    return unavailable(s, out);
                }
                if confirmed.contains(&Some(false)) {
                    return self.task_read_retry(s, out);
                }
                if !valid {
                    return unavailable(s, out);
                }
                self.confirmed_task_ready(s, out, task)
            }
            ActiveRead::Lease {
                mut task, present, ..
            } => {
                if present {
                    task.set_leased();
                }
                ActiveRead::confirm(s, out, task, !bad)
            }
            ActiveRead::Park(mut read) => {
                if bad {
                    return ActiveRead::confirm(s, out, read.task, false);
                }
                if let Some(first) = read.group {
                    let next = first + GROUPS_PER_READ;
                    if next * GROUP < tasks::MAX_RESULT_CHUNKS {
                        read.group = Some(next);
                        return read.lookup(s, out);
                    }
                } else if read.chunks.len() == PARK_SCAN as usize {
                    // The first scan reached its native reply limit. Read all canonical groups
                    // separately; keep neither the partial document nor duplicates from the scan.
                    read.chunks.clear();
                    read.group = Some(0);
                    return read.lookup(s, out);
                }
                let Some(park) = read.document() else {
                    return ActiveRead::confirm(s, out, read.task, false);
                };
                let mut missing = Vec::new();
                if read.group.is_some() {
                    for first in (0..tasks::MAX_RESULT_CHUNKS).step_by(GROUP) {
                        let range = first..(first + GROUP).min(tasks::MAX_RESULT_CHUNKS);
                        if read.chunks.range(range.clone()).next().is_none() {
                            missing.extend(range);
                        }
                    }
                }
                self.prove_park_tail(
                    s,
                    out,
                    ParkTail {
                        read,
                        park,
                        missing,
                    },
                )
            }
            ActiveRead::Inventory(inventory) => self.inventory_done(s, out, inventory, bad),
            ActiveRead::Answers(read) => {
                if bad {
                    return ActiveRead::confirm(s, out, read.task, false);
                }
                let start = read.start;
                let end = read.slots.len().min(start + ANSWERS_PER_BATCH);
                if read.slots[start..end]
                    .iter()
                    .all(|slot| slot.bytes.is_some())
                {
                    return self.answer_batch_proved(s, out, read);
                }
                if s.may_screen_task_writes() {
                    return self.task_read_retry(s, out);
                }
                // All positive read-only witnesses were exhausted. Only an eligible route can
                // distinguish these last exact misses with a predicate-only transaction.
                commit(out, &mut s.scratch, |w| {
                    w.pred_equals(format_args!("task/{}", read.task.id), &read.task.raw)?;
                    for slot in &read.slots[start..end] {
                        if slot.bytes.is_none() {
                            w.pred_absent(format_args!("{}", slot.key))?;
                        }
                    }
                    Ok(())
                })?;
                self.task_commit(s, Then::AnswerProof(Box::new(read)), None);
                Ok(())
            }
        }
    }

    pub(super) fn prove_park_tail(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        mut tail: ParkTail,
    ) -> Result<(), Fail> {
        if !tail.missing.is_empty() {
            // A refused group and an empty group both produce zero hits. Compare all canonical
            // slots in the unobserved groups. A projected route cannot await this standalone write.
            if s.may_screen_task_writes() {
                return self.task_read_retry(s, out);
            }
            let n = tail.missing.len().min(ANSWERS_PER_BATCH);
            commit(out, &mut s.scratch, |w| {
                w.pred_equals(
                    format_args!("task/{}", tail.read.task.id),
                    &tail.read.task.raw,
                )?;
                for i in tail.missing.drain(..n) {
                    w.pred_absent(format_args!("{}{:04}", tail.read.namespace, i))?;
                }
                Ok(())
            })?;
            self.task_commit(s, Then::ParkProof(Box::new(tail)), None);
            return Ok(());
        }
        let ParkTail { mut read, park, .. } = tail;
        if s.task
            .as_ref()
            .is_some_and(|t| t.verb == Some(Verb::Update))
        {
            let count = read.chunks.len();
            for (index, bytes) in read.chunks {
                if !read.task.keep_legacy_predicate(
                    crate::cold::owned!("{}{:04}", read.namespace, index),
                    Some(bytes),
                ) {
                    break;
                }
            }
            if count < tasks::MAX_RESULT_CHUNKS {
                read.task.keep_legacy_predicate(
                    crate::cold::owned!("{}{:04}", read.namespace, count),
                    None,
                );
            }
        }
        if let Some(mut history) = read.history {
            if park.relay.is_some() {
                for (name, _) in park.requests {
                    if history.current_relay.contains(&name) {
                        history.overlapping.insert(name);
                    }
                }
            } else {
                history
                    .owners
                    .extend(park.requests.into_iter().map(|(name, _)| name));
                if history.owners.len() > tasks::MAX_TASK_ANSWERS {
                    return ActiveRead::confirm(s, out, read.task, false);
                }
            }
            let next = read.generation + 1;
            if next < read.task.state.gen {
                return ParkRead::new(read.task, next, Some(history)).lookup(s, out);
            }
            return match history.purpose {
                HistoryFor::OwnerInventory => self.read_answers(s, out, read.task, Some(history)),
                HistoryFor::RelayOrigin => {
                    let valid = !history
                        .overlapping
                        .iter()
                        .any(|name| read.task.has_relay_answer(name));
                    ActiveRead::confirm(s, out, read.task, valid)
                }
            };
        }
        read.task.park = Some(park);
        self.read_answers(s, out, read.task, None)
    }

    fn inventory_done(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        inventory: AnswerInventory,
        bad: bool,
    ) -> Result<(), Fail> {
        let AnswerInventory { mut read, scans } = inventory;
        if bad {
            return ActiveRead::confirm(s, out, read.task, false);
        }
        let update = s
            .task
            .as_ref()
            .is_some_and(|t| t.verb == Some(Verb::Update));
        let mut remaining = Vec::new();
        for mut slot in std::mem::take(&mut read.slots) {
            let covered = scans.iter().enumerate().fold(0u8, |mask, (i, scan)| {
                if scan.covers(slot.key.as_bytes()) {
                    mask | (1 << i)
                } else {
                    mask
                }
            });
            if covered == 0 {
                remaining.push(slot);
            } else if slot.seen_in != 0 && slot.seen_in != covered {
                // Two individually successful reads saw different answer inventories.
                return self.task_read_retry(s, out);
            } else if !absorb_answer(&mut read.task, &mut read.saw_relay, &mut slot, update) {
                return ActiveRead::confirm(s, out, read.task, false);
            }
        }
        read.slots = remaining;
        if read.slots.is_empty() {
            self.answer_batch_proved(s, out, read)
        } else {
            read.lookup(s, out)
        }
    }

    fn history(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
        purpose: HistoryFor,
    ) -> Result<(), Fail> {
        if task.state.gen.saturating_sub(1) > MAX_PRIOR_PARKS {
            return ActiveRead::confirm(s, out, task, false);
        }
        let mut current_relay = BTreeSet::new();
        if let Some(park) = task.park.as_ref().filter(|p| p.relay.is_some()) {
            current_relay.extend(park.requests.iter().map(|(name, _)| name.clone()));
        }
        let history = History {
            purpose,
            current_relay,
            overlapping: BTreeSet::new(),
            owners: BTreeSet::new(),
        };
        ParkRead::new(task, 1, Some(history)).lookup(s, out)
    }

    fn read_answers(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        task: Task,
        history: Option<History>,
    ) -> Result<(), Fail> {
        let Some(park) = &task.park else {
            return ActiveRead::confirm(s, out, task, false);
        };
        let relay = park.relay.is_some();
        let update = s
            .task
            .as_ref()
            .is_some_and(|t| t.verb == Some(Verb::Update));
        if update && park.requests.len() > tasks::MAX_TASK_ANSWERS {
            // Capacity is already determined by the validated, distinct current requests.
            return ActiveRead::confirm(s, out, task, true);
        }
        // Every earlier generation had to finish its own park to advance. The bound producing
        // contract enumerates all possible operator keys, including ones in earlier ask rounds.
        let mut names = BTreeMap::new();
        for (name, _) in &park.requests {
            names.insert((relay, name.clone()), false);
        }
        let mut overlapping = None;
        if update && task.state.gen > 1 {
            if let Some(history) = history {
                for name in history.owners {
                    names.insert((false, name), true);
                }
                overlapping = Some(history.overlapping);
            } else {
                let entry = park
                    .params
                    .text_at("/name")
                    .and_then(|name| self.projected_tool(s, &name))
                    .filter(|entry| {
                        park.operator.as_ref().is_some_and(|binding| {
                            binding.matches(entry, self.caller_ask_cap(&entry.server))
                        })
                    });
                let Some(entry) = entry else {
                    return self.history(s, out, task, HistoryFor::OwnerInventory);
                };
                for round in &entry.task_ask_caller {
                    for name in round.keys() {
                        names.insert((false, name.clone()), false);
                        // Legacy registrations may exceed today's capacity. Only actual prior
                        // parks can then provide a bounded inventory of the relevant old answers.
                        if names.len() > 2 * tasks::MAX_TASK_ANSWERS {
                            return self.history(s, out, task, HistoryFor::OwnerInventory);
                        }
                    }
                }
            }
        }
        let mut by_key = BTreeMap::new();
        for ((relay, name), required) in names {
            let key = tasks::answer_key(&task.id, relay, &name);
            if by_key.contains_key(&key) {
                return ActiveRead::confirm(s, out, task, false);
            }
            by_key.insert(
                key.clone(),
                Slot {
                    key,
                    name,
                    relay,
                    required,
                    bytes: None,
                    seen_in: 0,
                },
            );
        }
        let mut slots = Vec::with_capacity(by_key.len());
        slots.extend(by_key.into_values());
        AnswerInventory::lookup(
            s,
            out,
            AnswerRead {
                task,
                slots,
                start: 0,
                saw_relay: false,
                overlapping,
            },
        )
    }

    pub(super) fn answer_batch_proved(
        &self,
        s: &mut Call,
        out: &mut Out<'_>,
        mut read: AnswerRead,
    ) -> Result<(), Fail> {
        let end = read.slots.len().min(read.start + ANSWERS_PER_BATCH);
        let update = s
            .task
            .as_ref()
            .is_some_and(|t| t.verb == Some(Verb::Update));
        for slot in &mut read.slots[read.start..end] {
            if !absorb_answer(&mut read.task, &mut read.saw_relay, slot, update) {
                return ActiveRead::confirm(s, out, read.task, false);
            }
        }
        read.start = end;
        if read.start < read.slots.len() {
            return read.lookup(s, out);
        }
        if read.task.state.gen > 1 && read.saw_relay {
            if let Some(overlap) = read.overlapping {
                let valid = !overlap.iter().any(|name| read.task.has_relay_answer(name));
                return ActiveRead::confirm(s, out, read.task, valid);
            }
            return self.history(s, out, read.task, HistoryFor::RelayOrigin);
        }
        ActiveRead::confirm(s, out, read.task, true)
    }
}

fn absorb_answer(task: &mut Task, saw_relay: &mut bool, slot: &mut Slot, update: bool) -> bool {
    match &slot.bytes {
        Some(bytes) if task.take_answer(slot.relay, &slot.name, bytes) => *saw_relay |= slot.relay,
        None if !slot.required => {}
        _ => return false,
    }
    if update {
        task.keep_legacy_predicate(std::mem::take(&mut slot.key), slot.bytes.take());
    }
    true
}

fn unavailable(s: &mut Call, out: &mut Out<'_>) -> Result<(), Fail> {
    let Some(t) = s.task.as_ref() else {
        return Ok(());
    };
    let refusal = unreadable_task(&t.rpc_id);
    s.refuse(out, &refusal)
}
