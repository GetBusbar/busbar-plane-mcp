// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SEP-2663 task substrate: the properties the wire depends on, tested where they are decided. The served
//! engine's task tests, ported from a task held in process memory onto the task as core's records hold it:
//! every transition is a predicated commit on an in-memory record store here, which is what two replicas
//! sharing one store do.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::json::{json, Map, Value};
crate::use_json_traits!(JsonContainerTrait, JsonValueTrait);
use serde::Serialize;

use super::*;
use crate::ask::CallerAsk;
use crate::tests::commit_ops::{Op, Pred};
use crate::tools_config::{AskEntryCfg, TaskSupport};

/// The tree of anything the module writes (the tests assert on members).
trait Tree {
    fn tree(&self) -> Value;
}

impl<T: Serialize> Tree for T {
    fn tree(&self) -> Value {
        busbar_plugin_sdk::json::parse_value(&crate::codec::json(self)).expect("written JSON")
    }
}

/// What the answers' tests ask of a written object: its size and one member's tree.
trait Written {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool;
    fn get<K: AsRef<str> + ?Sized>(&self, key: &K) -> Option<Value>;
}

impl Written for Raw {
    fn len(&self) -> usize {
        self.tree().as_object().map_or(0, Map::len)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get<K: AsRef<str> + ?Sized>(&self, key: &K) -> Option<Value> {
        self.tree().get(key.as_ref()).cloned()
    }
}

fn raw(value: Value) -> Raw {
    Raw::of(&value)
}

fn completed(result: Value) -> End {
    End::Completed(raw(result))
}

fn run_digest(params: &Value) -> RunDigest {
    super::run_digest(&raw(params.clone()))
}

/// The operations of a plan, as a list.
#[derive(Debug, PartialEq)]
enum Planned {
    Unavailable,
    Unanswerable,
    Refused(String),
    Ack,
    Commit { ops: Vec<Op>, next: Next },
}

/// The operations as the owned list a test's store applies.
#[derive(Default)]
struct Recorder(Vec<Op>);

impl Ops for Recorder {
    fn pred_absent(&mut self, key: std::fmt::Arguments<'_>) -> Result<(), Fail> {
        self.0.push(Op::Pred(key.to_string(), Pred::Absent));
        Ok(())
    }

    fn pred_equals(&mut self, key: std::fmt::Arguments<'_>, expected: &[u8]) -> Result<(), Fail> {
        self.0
            .push(Op::Pred(key.to_string(), Pred::Equals(expected.to_vec())));
        Ok(())
    }

    fn put(&mut self, key: std::fmt::Arguments<'_>, value: &[u8], ttl_s: u64) -> Result<(), Fail> {
        self.0.push(Op::Put(key.to_string(), value.to_vec(), ttl_s));
        Ok(())
    }

    fn put_args(
        &mut self,
        key: std::fmt::Arguments<'_>,
        value: std::fmt::Arguments<'_>,
        ttl_s: u64,
    ) -> Result<(), Fail> {
        self.0.push(Op::Put(
            key.to_string(),
            value.to_string().into_bytes(),
            ttl_s,
        ));
        Ok(())
    }

    fn put_json<T: Serialize + ?Sized>(
        &mut self,
        key: std::fmt::Arguments<'_>,
        value: &T,
        ttl_s: u64,
    ) -> Result<(), Fail> {
        self.0.push(Op::Put(
            key.to_string(),
            busbar_plugin_sdk::json::to_vec(value).expect("JSON"),
            ttl_s,
        ));
        Ok(())
    }

    fn del(&mut self, key: std::fmt::Arguments<'_>) -> Result<(), Fail> {
        self.0.push(Op::Del(key.to_string()));
        Ok(())
    }
}

fn plan_update(task: &Task, responses: &Map, now_ms: u64) -> Planned {
    let mut rec = Recorder::default();
    match super::plan_update(&mut rec, task, &Raw::of(responses), now_ms).expect("a recorder") {
        Update::Unavailable => Planned::Unavailable,
        Update::Unanswerable => {
            assert!(rec.0.is_empty());
            Planned::Unanswerable
        }
        Update::Refused(words) => Planned::Refused(words),
        Update::Ack => Planned::Ack,
        Update::Commit { next } => Planned::Commit { ops: rec.0, next },
    }
}

fn start_ops(id: &str, state: &State, meta: &Meta, runs: bool) -> Vec<Op> {
    let mut rec = Recorder::default();
    super::start_ops(&mut rec, id, state, meta, runs).expect("a recorder");
    rec.0
}

fn transition_ops(id: &str, seen: &[u8], next: State) -> Vec<Op> {
    let mut rec = Recorder::default();
    super::transition_ops(&mut rec, id, seen, next).expect("a recorder");
    rec.0
}

fn cancel_ops(id: &str, seen: &Task, now_ms: u64) -> Vec<Op> {
    let mut rec = Recorder::default();
    super::cancel_ops(&mut rec, id, seen, now_ms).expect("a recorder");
    rec.0
}

fn merge_answers(arguments: &Value, answers: &Map) -> Value {
    super::merge_answers(&raw(arguments.clone()), &Raw::of(answers)).tree()
}

fn next_round(
    rounds: &[Vec<CallerAsk>],
    from: usize,
    answers: &Map,
) -> Option<(usize, Vec<CallerAsk>)> {
    super::next_round(rounds.iter().cloned(), from, &Raw::of(answers))
}

const T0: u64 = 1_700_000_000_000;
const ID: &str = "0123456789abcdef0123456";

/// The records of one caller's scope, and core's commit over them.
#[derive(Default)]
struct Store {
    records: BTreeMap<String, Vec<u8>>,
    expiries_ms: BTreeMap<String, u64>,
    now_ms: u64,
}

impl Store {
    fn advance_to(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        self.expiries_ms.retain(|key, expires_ms| {
            if *expires_ms > now_ms {
                true
            } else {
                self.records.remove(key);
                false
            }
        });
    }

    /// Apply a commit atomically: every predicate must hold, or nothing is written.
    fn commit(&mut self, ops: &[Op]) -> bool {
        for op in ops {
            if let Op::Pred(key, pred) = op {
                let held = self.records.get(key);
                let holds = match pred {
                    Pred::Absent => held.is_none(),
                    Pred::Equals(bytes) => held == Some(bytes),
                };
                if !holds {
                    return false;
                }
            }
        }
        for op in ops {
            match op {
                Op::Put(key, value, ttl_s) => {
                    self.records.insert(key.clone(), value.clone());
                    if *ttl_s == 0 {
                        self.expiries_ms.remove(key);
                    } else {
                        self.expiries_ms
                            .insert(key.clone(), self.now_ms + ttl_s * 1000);
                    }
                }
                Op::Del(key) => {
                    self.records.remove(key);
                    self.expiries_ms.remove(key);
                }
                Op::Pred(..) => {}
            }
        }
        true
    }

    fn put_all(&mut self, records: Records) {
        self.records.extend(records);
    }

    fn versioned_park(&self, id: &str) -> Task {
        let base = prefix(id);
        let task = Task::from_header(
            id,
            self.records[&base].clone(),
            self.records[&format!("{base}/meta")].clone(),
        )
        .expect("task header");
        let mut read = ParkRead::new(task).expect("active park");
        let keys: Vec<String> = read.keys().map(String::from).collect();
        for (index, key) in keys.iter().enumerate() {
            read.hit(index, key.as_bytes(), &self.records[key]);
        }
        read.finish().expect("complete parked task")
    }

    /// One prefix `LOOKUP` of the task, read back.
    fn read(&self, id: &str) -> Option<Task> {
        let base = prefix(id);
        let hits = || {
            self.records
                .iter()
                .filter(|(k, _)| k.starts_with(&base))
                .map(|(k, v)| (k.as_bytes(), v.as_slice()))
        };
        let task = Rows::read(id, hits()).task(id)?;
        if matches!(task.status(), Status::Completed | Status::Failed) {
            let marker = self
                .records
                .get(&format!("{base}/layout"))
                .map(Vec::as_slice);
            let layout = TerminalLayout::from_records(&task.raw, marker)?;
            let document = layout.document(id, task.state, hits())?;
            return Some(task.with_terminal(document));
        }
        Some(task)
    }
}

fn started(store: &mut Store, runs: bool) -> Task {
    let meta = Meta {
        created_ms: T0,
        digest: run_digest(&json!({ "name": "fs_read" })),
    };
    assert!(store.commit(&start_ops(ID, &State::working(1, T0), &meta, runs)));
    store.read(ID).expect("the task just started")
}

/// An ask, built the ONE way a `CallerAsk` can be built: from an operator-written config entry.
fn elicitation(key: &str) -> CallerAsk {
    CallerAsk::from_config(
        key,
        &AskEntryCfg {
            method: "elicitation/create".into(),
            params: Some(json!({})),
        },
    )
}

fn operator_binding() -> Arc<OperatorBinding> {
    Arc::new(OperatorBinding {
        contract_digest: crate::digest::sha256_hex(b"test contract"),
        server: "fs".to_owned(),
        tool: "read".to_owned(),
    })
}

/// Park `task` (read as it stands) on `asks`, as a runner does: the document's chunks, then the commit.
fn park(store: &mut Store, task: &Task, asks: Vec<CallerAsk>) -> Task {
    let doc = Park::asks(
        0,
        &asks,
        raw(json!({ "name": "fs_read" })),
        operator_binding(),
    );
    store.put_all(
        doc.records(ID, task.state.gen)
            .expect("a document the records keep"),
    );
    let next = task.state.moved(Status::InputRequired, T0 + 1);
    assert!(store.commit(&transition_ops(ID, &task.raw, next)));
    store.read(ID).expect("parked")
}

fn finish(store: &mut Store, task: &Task, end: End) -> bool {
    store.commit(&terminal_plan(task, &end, Settle::Runner))
}

fn terminal_plan(task: &Task, end: &End, settle: Settle) -> Vec<Op> {
    let terminal = TerminalRecord::new(task, T0 + 9, end).expect("kept");
    let mut recorder = Recorder::default();
    terminal_ops(&mut recorder, task, &task.raw, &terminal, settle).expect("recorded");
    recorder.0
}

/// A TOOL that ran and reported an error is `completed` with `result.isError`, NOT `failed`; a protocol
/// error is `failed`, inlining `error` and never `result`.
#[test]
fn a_tool_error_settles_as_completed_and_a_protocol_error_settles_as_failed() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let ran = completed(
        json!({ "isError": true, "content": [{ "type": "text", "text": "the file was not found" }] }),
    );
    assert!(finish(&mut store, &task, ran));
    let detailed = store.read(ID).expect("task").detailed().tree();
    assert_eq!(detailed["status"], "completed");
    assert_eq!(detailed["result"]["isError"], true);
    assert!(detailed.get("error").is_none());

    let mut store = Store::default();
    let task = started(&mut store, true);
    let broke = End::Failed("the upstream answered JSON-RPC error -32000".into());
    assert!(finish(&mut store, &task, broke));
    let detailed = store.read(ID).expect("task").detailed().tree();
    assert_eq!(detailed["status"], "failed");
    assert_eq!(detailed["error"]["code"], -32603);
    assert!(
        detailed.get("result").is_none(),
        "`failed` is a PROTOCOL error and must carry no `result` beside its `error`"
    );
}

/// `tasks/cancel` on a settled task: the commit's predicate no longer holds, nothing is rewritten.
#[test]
fn cancelling_a_terminal_task_leaves_its_settled_status_alone() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let seen = store.read(ID).expect("task");
    assert!(finish(
        &mut store,
        &task,
        completed(json!({ "content": [] }))
    ));
    assert!(
        !store.commit(&cancel_ops(ID, &seen, T0 + 20)),
        "a cancel that read the working state loses to the completion that landed first"
    );
    assert_eq!(
        store.read(ID).expect("task").detailed().tree()["status"],
        "completed"
    );
}

/// A cancel committed first always wins: the runner's late result never overwrites it, and the cancel
/// reports the transition it made and only that one.
#[test]
fn a_cancel_committed_first_wins_over_a_late_result() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    assert!(
        store.commit(&cancel_ops(ID, &task, T0 + 5)),
        "the first cancel performs it"
    );
    assert!(
        !store.commit(&cancel_ops(ID, &task, T0 + 6)),
        "a second cancel finds the state moved"
    );
    assert!(
        !finish(&mut store, &task, completed(json!({}))),
        "a cancelled task never completes"
    );
    assert!(
        !finish(&mut store, &task, End::Failed(String::new().into())),
        "nor fails"
    );
    let task = store.read(ID).expect("task");
    assert_eq!(task.status(), Status::Cancelled);
    assert!(!task.leased(), "the cancel dropped the lease");
    assert!(!store
        .records
        .keys()
        .any(|key| key.starts_with(&format!("task/{ID}/r/"))));
}

#[test]
fn the_applied_completion_keeps_its_value() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let first = completed(json!({"content": [{"type": "text", "text": "first"}]}));
    let other = completed(json!({"content": [{"type": "text", "text": "other"}]}));
    assert!(finish(&mut store, &task, first));
    assert!(!finish(&mut store, &task, other));
    let done = store.read(ID).expect("the committed task");
    assert_eq!(
        done.detailed().tree()["result"]["content"][0]["text"],
        "first"
    );
    assert!(!done.leased());
}

/// PARTIAL FULFILMENT: answering one key of a two-key round removes that key and leaves the task parked on the
/// other; answering the rest resumes it under the next generation.
#[test]
fn answering_one_of_two_asks_leaves_the_task_parked_on_the_other() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let task = park(
        &mut store,
        &task,
        vec![elicitation("first"), elicitation("second")],
    );
    assert_eq!(task.detailed().tree()["status"], "input_required");

    let answered: Map =
        busbar_plugin_sdk::json::from_value(&json!({ "first": { "action": "accept" } }))
            .expect("map");
    let Planned::Commit { ops, next } = plan_update(&task, &answered, T0 + 2) else {
        panic!("an answer to a held ask commits");
    };
    assert_eq!(next, Next::Parked);
    assert!(store.commit(&ops));
    let task = store.read(ID).expect("task");
    let detailed = task.detailed().tree();
    assert_eq!(detailed["status"], "input_required");
    let pending = detailed["inputRequests"].as_object().expect("a map");
    assert!(
        !pending.contains_key("first"),
        "an answered key MUST be removed"
    );
    assert!(
        pending.contains_key("second"),
        "an unanswered key MUST remain"
    );

    let rest: Map =
        busbar_plugin_sdk::json::from_value(&json!({ "second": { "action": "accept" } }))
            .expect("map");
    let Planned::Commit { ops, next } = plan_update(&task, &rest, T0 + 3) else {
        panic!("the last answer commits");
    };
    let Next::Continue { gen, .. } = next else {
        panic!("with every ask answered the task resumes");
    };
    assert_eq!(gen, 2);
    assert!(store.commit(&ops));
    let task = store.read(ID).expect("task");
    assert_eq!(task.detailed().tree()["status"], "working");
    assert_eq!(task.state.gen, 2);
    assert_eq!(
        task.answers().len(),
        2,
        "both answers are the task's, to merge into its arguments"
    );
}

/// A RESUME RUNS ONLY ONCE: two replicas answering the last ask race on the next generation's run claim and
/// exactly one commit lands (today's one-time run claim).
#[test]
fn two_updates_that_both_complete_a_park_resume_the_task_once() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let task = park(&mut store, &task, vec![elicitation("only")]);
    let answer: Map = busbar_plugin_sdk::json::from_value(&json!({ "only": 1 })).expect("map");
    let a = plan_update(&task, &answer, T0 + 2);
    let b = plan_update(&task, &answer, T0 + 2);
    let (Planned::Commit { ops: a, .. }, Planned::Commit { ops: b, .. }) = (a, b) else {
        panic!("both read the same park");
    };
    assert!(store.commit(&a), "the first lands and is the continuation");
    assert!(
        !store.commit(&b),
        "the second finds the state moved and its claim taken"
    );
    assert_eq!(store.read(ID).expect("task").state.gen, 2);
}

/// `tasks/update` on a terminal task, or a task not parked, or naming no ask it holds, changes nothing.
#[test]
fn an_update_that_changes_nothing_is_acknowledged_and_writes_nothing() {
    let mut store = Store::default();
    let working = started(&mut store, true);
    let any: Map = busbar_plugin_sdk::json::from_value(&json!({ "a": 1 })).expect("map");
    assert_eq!(plan_update(&working, &any, T0 + 1), Planned::Ack);
    let parked = park(&mut store, &working, vec![elicitation("held")]);
    assert_eq!(
        plan_update(&parked, &any, T0 + 1),
        Planned::Ack,
        "keys the task is not waiting on are IGNORED rather than refused"
    );
    let held: Map = busbar_plugin_sdk::json::from_value(&json!({ "held": 1 })).expect("map");
    let Planned::Commit { ops, .. } = plan_update(&parked, &held, T0 + 2) else {
        panic!("the answer resumes the parked task");
    };
    assert!(store.commit(&ops));
    let working = store.read(ID).expect("resumed");
    assert!(finish(&mut store, &working, completed(json!({}))));
    let done = store.read(ID).expect("task");
    assert_eq!(plan_update(&done, &held, T0 + 1), Planned::Ack);
}

/// A pre-existing operator park with more questions than can be retained refuses even a partial update.
#[test]
fn an_oversized_legacy_operator_park_can_be_read_and_cancelled() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let asks = (0..=MAX_TASK_ANSWERS)
        .map(|i| elicitation(&format!("k{i}")))
        .collect();
    let task = park(&mut store, &task, asks);
    let answer = busbar_plugin_sdk::json::from_value(&json!({"k0":1})).expect("an answer map");
    assert_eq!(plan_update(&task, &answer, T0 + 2), Planned::Unanswerable);
    assert_eq!(task.open_asks().count(), MAX_TASK_ANSWERS + 1);
    store
        .records
        .insert(answer_key(ID, false, "k0"), answer_record("k0", &0));
    let partial = store.read(ID).expect("partially answered legacy park");
    assert_eq!(partial.open_asks().count(), MAX_TASK_ANSWERS);
    assert_eq!(
        plan_update(&partial, &answer, T0 + 2),
        Planned::Unanswerable
    );
    assert_eq!(partial.answers().get(&"k0"), Some(json!(0)));
    assert!(store.commit(&cancel_ops(ID, &partial, T0 + 3)));
    assert_eq!(
        store.read(ID).expect("cancelled task").status(),
        Status::Cancelled
    );
}

/// An update's commit fits one commit's operation bound at the answer ceiling.
#[test]
fn the_largest_update_fits_one_commit() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let asks: Vec<CallerAsk> = (0..MAX_TASK_ANSWERS)
        .map(|i| elicitation(&format!("k{i}")))
        .collect();
    let task = park(&mut store, &task, asks);
    let mut all = Map::new();
    for i in 0..MAX_TASK_ANSWERS {
        all.insert(format!("k{i}"), Value::from(i));
    }
    let Planned::Commit { ops, .. } = plan_update(&task, &all, T0 + 2) else {
        panic!("a full set of answers commits");
    };
    assert!(ops.len() <= busbar_plugin_sdk::records::commit::MAX_OPS as usize);
    store
        .records
        .insert(answer_key(ID, false, "k0"), answer_record("k0", &0));
    let partial = store.read(ID).expect("a park at the retained-key limit");
    let repeated = busbar_plugin_sdk::json::from_value(&json!({"k0":"again"})).expect("a map");
    assert_eq!(plan_update(&partial, &repeated, T0 + 2), Planned::Ack);
    assert_eq!(partial.answers().get(&"k0"), Some(json!(0)));
}

#[test]
fn versioned_operator_parks_preserve_opaque_configured_parameters() {
    for params in [json!(7), json!(["choice"]), json!(null)] {
        let ask = CallerAsk::from_config(
            "question",
            &AskEntryCfg {
                method: "elicitation/create".into(),
                params: Some(params.clone()),
            },
        );
        let park = Park::asks(0, &[ask], raw(json!({"name":"read"})), operator_binding());
        let local = Task::new(
            TaskId::new(ID).expect("well formed"),
            State::new_active(T0, [3; 16]),
            Meta {
                created_ms: T0,
                digest: RunDigest::new("test").expect("a digest"),
            },
        );
        let bundle = ParkBundle::encode(&park, None).expect("configured operator document");
        let parked = local.parked(T0, park, bundle).expect("park");
        let mut ops = Recorder::default();
        parked.publish_start(&mut ops, None).expect("start");
        let mut store = Store::default();
        assert!(store.commit(&ops.0));
        let mut read = ParkRead::new(parked).expect("versioned park");
        let keys = read.keys().map(String::from).collect::<Vec<_>>();
        for (index, key) in keys.iter().enumerate() {
            read.hit(index, key.as_bytes(), &store.records[key]);
        }
        let held = read.finish().expect("complete document").remaining();
        assert_eq!(held[0].1.tree()["params"], params);
    }
}

#[test]
fn versioned_progress_advances_at_equal_wall_time_and_stops_at_the_last_generation() {
    let state = State::new_active(T0, [7; 16]);
    let local = Task::new(
        TaskId::new(ID).expect("well formed"),
        state,
        Meta {
            created_ms: T0,
            digest: RunDigest::new("test").expect("a digest"),
        },
    );
    let park = Park::asks(
        0,
        &[
            elicitation("first"),
            elicitation("second"),
            elicitation("third"),
        ],
        raw(json!({"name":"read"})),
        operator_binding(),
    );
    let bundle = ParkBundle::encode(&park, None).expect("three questions");
    let mut parked = local.parked(T0, park, bundle).expect("park");
    let mut store = Store::default();
    let mut start = Recorder::default();
    parked.publish_start(&mut start, None).expect("start");
    assert!(store.commit(&start.0));
    let mut first = Recorder::default();
    assert!(matches!(
        parked.progress(
            &mut first,
            &raw(json!({"first":{"action":"accept","content":1}})),
            T0
        ),
        Ok(Progress::Partial)
    ));
    assert!(store.commit(&first.0));
    assert!(!store.commit(&first.0));
    let saved = State::read(&store.records[&prefix(ID)]).expect("versioned state");
    assert_eq!(saved.at_ms, T0);
    assert_eq!(saved.gen, 1);
    assert_ne!(saved, parked.state);

    // Two replicas read after the first partial save. Either answer to the second
    // question would still leave the third question open at this same millisecond.
    let snapshot = store.versioned_park(ID);
    let partial = |answer| {
        let mut write = Recorder::default();
        assert!(matches!(
            snapshot.progress(
                &mut write,
                &raw(json!({"second":{"action":"accept","content":answer}})),
                T0
            ),
            Ok(Progress::Partial)
        ));
        write.0
    };
    let winner = partial(2);
    let stale = partial(22);
    assert!(store.commit(&winner));
    assert!(!store.commit(&stale));
    let held = store.versioned_park(ID);
    assert_eq!(held.state.at_ms, T0);
    assert_eq!(held.status(), Status::InputRequired);
    assert_eq!(
        held.answers().tree(),
        json!({"first":{"action":"accept","content":1},"second":{"action":"accept","content":2}})
    );
    assert_eq!(
        held.remaining()
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        ["third"]
    );

    parked.state.gen = u64::MAX;
    parked.raw = parked.state.bytes();
    let mut final_round = Recorder::default();
    assert!(matches!(
        parked.progress(
            &mut final_round,
            &raw(json!({"first":{"action":"accept"},"second":{"action":"accept"},"third":{"action":"accept"}})),
            T0
        ),
        Ok(Progress::Unavailable)
    ));
    assert!(final_round.0.is_empty());
    // An unversioned state is never progressed.
    parked.state.active = None;
    parked.raw = parked.state.bytes();
    assert!(matches!(
        parked.progress(
            &mut final_round,
            &raw(json!({"first":{"action":"accept"},"second":{"action":"accept"},"third":{"action":"accept"}})),
            T0
        ),
        Ok(Progress::Unavailable)
    ));
    assert!(final_round.0.is_empty());
}

#[test]
fn versioned_task_roots_follow_the_issued_round_and_atomic_claim() {
    let epoch = crate::roots::Observed::Missing
        .bind(None, || Some([3; 8]))
        .unwrap();
    let question = CallerAsk::from_config(
        "places",
        &AskEntryCfg {
            method: "roots/list".into(),
            params: Some(json!({})),
        },
    );
    let mut park = Park::asks(
        0,
        &[elicitation("label"), question],
        raw(json!({"name":"read","arguments":{"label":"original","ordinary":true}})),
        operator_binding(),
    );
    park.inputs = Some(OperatorInputs {
        answers: Some(raw(json!({"ordinary":true}))),
        roots_epoch: None,
        issued_epoch: Some(epoch.epoch),
    });
    let task = Task::new(
        TaskId::new(ID).expect("well formed"),
        State::new_active(T0, [3; 16]),
        Meta {
            created_ms: T0,
            digest: RunDigest::new("test").expect("a digest"),
        },
    );
    let bundle = ParkBundle::encode(&park, None).unwrap();
    let task = task.parked(T0, park, bundle).unwrap();
    let mut start = Recorder::default();
    task.publish_start(&mut start, Some(epoch)).unwrap();
    let mut store = Store::default();
    assert!(store.commit(&start.0));
    let mut read = ParkRead::new(task).unwrap();
    let keys = read.keys().map(String::from).collect::<Vec<_>>();
    for (i, key) in keys.iter().enumerate() {
        read.hit(i, key.as_bytes(), &store.records[key]);
    }
    let task = read.finish().unwrap();
    let responses = raw(json!({"label":{"action":"accept","content":"answer"},"places":[]}));
    let mut claim = Recorder::default();
    let Progress::Resume { local, park, .. } = task.progress(&mut claim, &responses, T0).unwrap()
    else {
        panic!("claim");
    };
    let inputs = park.continued_inputs(&local.answers()).unwrap();
    assert_eq!(
        inputs.answers.unwrap().tree(),
        json!({"ordinary":true,"places":[]})
    );
    assert_eq!(inputs.roots_epoch, Some(epoch.epoch));
    assert_eq!(inputs.issued_epoch, None);
    assert!(claim.0.contains(&Op::Pred(
        crate::roots::KEY.into(),
        Pred::Equals(epoch.epoch.to_le_bytes().to_vec())
    )));
    assert!(claim.0.contains(&Op::Put(
        crate::roots::KEY.into(),
        epoch.epoch.to_le_bytes().to_vec(),
        crate::roots::TTL_S
    )));
    store
        .records
        .insert(crate::roots::KEY.into(), [7; 8].to_vec());
    assert!(!store.commit(&claim.0));
    assert_eq!(store.records[&prefix(ID)], task.raw);
}

#[test]
fn versioned_relay_uses_the_same_physical_key_for_park_and_progress() {
    let state = "v2.AAAAAAAAAAAAAAAAAAAAAA";
    let epoch = crate::roots::Observed::read(&19u64.to_le_bytes())
        .bind(Some(19), || None)
        .unwrap();
    let inputs = OperatorInputs {
        answers: Some(raw(json!({"places":[]}))),
        roots_epoch: Some(19),
        issued_epoch: None,
    };
    let requests = relay_requests();
    let mut park = Park::relayed(
        &raw(json!({"inputRequests": &requests})),
        state.into(),
        raw(json!({"name":"read","arguments":{"places":[]}})),
        "args".into(),
        Some(operator_binding()),
    );
    park.inputs = Some(inputs);
    let ask = raw(
        json!({"p":"alice","m":"tools/call","c":"read","d":"args","g":0,"r":0,"n":"nonce","i": T0 / 1000,"t":TASK_RELAY_TTL_SECS,"e":19,"k":[],"u":{"m":"fs","r":1,"a":{"places":[]}}}),
    );
    let mut historical = ask.tree();
    historical["u"]["c"] = json!({"g":1,"w":"3.2","i":[["q",7]],"h":"old-work"});
    assert!(RelayPermit::from_ask(raw(historical).as_bytes()).is_none());
    let permit = RelayPermit::from_ask(ask.as_bytes()).unwrap();
    let bundle = ParkBundle::encode(&park, Some(permit)).unwrap();
    let task = Task::new(
        TaskId::new(ID).expect("well formed"),
        State::new_active(T0, [5; 16]),
        Meta {
            created_ms: T0,
            digest: RunDigest::new("test").expect("a digest"),
        },
    );
    let next = task.parked(T0, park, bundle).unwrap();
    let mint = crate::session::Minted {
        expires_at: 1 + TASK_RELAY_TTL_SECS,
        id: state.into(),
        value: ask.as_bytes().to_vec(),
        ttl: TASK_RELAY_TTL_SECS,
        roots: Some(epoch),
    };
    let key = format!("ask2/{state}");
    let mut parked = Recorder::default();
    next.publish_park(&mut parked, &task.raw, Some(&mint), Some(epoch))
        .unwrap();
    assert!(parked.0.contains(&Op::Pred(key.clone(), Pred::Absent)));
    assert!(parked
        .0
        .contains(&Op::Put(key.clone(), mint.value.clone(), mint.ttl)));
    let mut store = Store::default();
    store.advance_to(T0);
    let mut start = Recorder::default();
    task.publish_start(&mut start, None).unwrap();
    assert!(store.commit(&start.0));
    store
        .records
        .insert(crate::roots::KEY.into(), epoch.epoch.to_le_bytes().to_vec());
    assert!(store.commit(&parked.0));

    let mut held = store.versioned_park(ID);
    assert_eq!(held.detailed().tree()["inputRequests"], requests);
    assert!(held.confirm_ask(store.records[&key].clone()));
    let mut first = Recorder::default();
    assert!(matches!(
        held.progress(&mut first, &raw(json!({"draft":{"x":1}})), T0),
        Ok(Progress::Partial)
    ));
    assert!(store.commit(&first.0));
    let mut held = store.versioned_park(ID);
    assert_eq!(
        held.detailed().tree()["inputRequests"],
        json!({"ok": &requests["ok"]})
    );
    assert!(held.confirm_ask(store.records[&key].clone()));
    let mut progress = Recorder::default();
    let Progress::Resume { local, park, relay } = held
        .progress(&mut progress, &raw(json!({"ok":{"action":"accept"}})), T0)
        .unwrap()
    else {
        panic!("the last outstanding answer resumes the bound relay");
    };
    assert!(progress
        .0
        .contains(&Op::Pred(key, Pred::Equals(mint.value))));
    assert!(store.commit(&progress.0));
    assert_eq!(local.status(), Status::Working);
    assert!(local.answers().is_empty());
    assert_eq!(
        relay.tree(),
        json!({"draft":{"x":1}, "ok":{"action":"accept"}})
    );
    assert_eq!(park.relay.expect("relay").state, state);
    assert_eq!(
        park.params.tree(),
        json!({"name":"read","arguments":{"places":[]}})
    );
}

#[test]
fn declined_operator_task_elicitation_does_not_resume() {
    for action in ["decline", "cancel"] {
        let state = State::new_active(T0, [9; 16]);
        let local = Task::new(
            TaskId::new(ID).expect("well formed"),
            state,
            Meta {
                created_ms: T0,
                digest: RunDigest::new("test").expect("a digest"),
            },
        );
        let park = Park::asks(
            0,
            &[elicitation("confirm")],
            raw(json!({"name":"pay","arguments":{"amount":5000}})),
            operator_binding(),
        );
        let bundle = ParkBundle::encode(&park, None).expect("park bundle");
        let parked = local.parked(T0, park, bundle).expect("park");
        let mut store = Store::default();
        let mut start = Recorder::default();
        parked.publish_start(&mut start, None).expect("start");
        assert!(store.commit(&start.0));
        let held = store.versioned_park(ID);
        let mut write = Recorder::default();
        let res = held
            .progress(&mut write, &raw(json!({"confirm":{"action":action}})), T0)
            .expect("progress");
        assert!(
            !matches!(res, Progress::Resume { .. }),
            "declined operator elicitation ({action}) must not resume the task"
        );
    }
}

/// The CreateTaskResult is FLAT and carries none of the DetailedTask-only members.
#[test]
fn the_creation_result_is_flat_and_carries_no_detailed_task_members() {
    let mut store = Store::default();
    let created = started(&mut store, true).created();
    let tree = created.tree();
    let obj = tree.as_object().expect("an object");
    for member in [
        "taskId",
        "status",
        "createdAt",
        "lastUpdatedAt",
        "ttlMs",
        "pollIntervalMs",
        "content",
    ] {
        assert!(
            obj.contains_key(member),
            "`{member}` is on the creation result"
        );
    }
    assert_eq!(
        obj["ttlMs"], ACTIVE_TASK_ABANDON_MS,
        "a live task states how long its own records stand"
    );
    assert_eq!(obj["pollIntervalMs"], TASK_POLL_INTERVAL_MS);
    assert_eq!(obj["content"], json!([]));
    for forbidden in ["task", "result", "error", "inputRequests", "requestState"] {
        assert!(
            !obj.contains_key(forbidden),
            "`CreateTaskResult` must not carry `{forbidden}`"
        );
    }
    for legacy in ["ttl", "pollInterval"] {
        assert!(!obj.contains_key(legacy), "the v1 `{legacy}` key is gone");
    }
    let envelope: Value =
        busbar_plugin_sdk::json::parse(&task_result(&json!(4), created)).expect("JSON");
    assert_eq!(envelope["id"], 4);
    assert_eq!(envelope["result"]["resultType"], "task");
    assert_eq!(envelope["result"]["status"], "working");
}

/// `requestState` never appears on the tasks wire, at any status.
#[test]
fn no_task_shape_ever_carries_request_state() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    assert!(task.created().tree().get("requestState").is_none());
    assert!(task.detailed().tree().get("requestState").is_none());
    let task = park(&mut store, &task, vec![elicitation("confirm")]);
    assert!(task.detailed().tree().get("requestState").is_none());
}

/// `task_support` crossed with the caller's declaration.
#[test]
fn task_support_crossed_with_the_callers_declaration() {
    assert!(!TaskSupport::None.creates_task(true));
    assert!(!TaskSupport::None.creates_task(false));
    assert!(TaskSupport::Optional.creates_task(true));
    assert!(!TaskSupport::Optional.creates_task(false));
    assert!(TaskSupport::Required.creates_task(true));
    assert!(!TaskSupport::Required.creates_task(false));
}

/// The timestamp format the wire fixes, across a leap day and a non-leap century.
#[test]
fn timestamps_render_as_iso_8601_utc() {
    assert_eq!(iso8601_ms(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso8601_ms(1_709_209_496_789), "2024-02-29T12:24:56.789Z");
    assert_eq!(iso8601_ms(4_107_542_400_000), "2100-03-01T00:00:00.000Z");
}

/// THE STATE RECORD round-trips and anything else reads as no state; the meta likewise.
#[test]
fn the_state_and_meta_records_round_trip_and_anything_else_reads_as_none() {
    let state = State {
        status: Status::InputRequired,
        gen: 3,
        at_ms: T0,
        chunks: 7,
        active: None,
    };
    assert_eq!(State::read(&state.bytes()), Some(state));
    assert!(State::read(b"working.1.2").is_none());
    assert!(State::read(b"done.1.2.3").is_none());
    assert!(State::read(b"working.1.2.3.4").is_none());
    let meta = Meta {
        created_ms: T0,
        digest: run_digest(&json!({ "name": "fs_read" })),
    };
    assert_eq!(Meta::read(&meta.bytes()), Some(meta));
    assert!(Meta::read(b"m2|1|d").is_none());
    assert!(
        State {
            status: Status::Working,
            ..state
        }
        .ttl_s()
            > State {
                status: Status::Failed,
                ..state
            }
            .ttl_s()
    );
}

/// THE RESULT IN CHUNKS: each a record, read back in key order whole; a result too long to write is not
/// written, and a task whose result is too long settles `failed` in words rather than holding it in hand.
#[test]
fn a_result_is_written_in_ordered_chunks_and_read_back_whole() {
    let text = "x".repeat(RESULT_CHUNK_BYTES * 13);
    let terminal = json!({ "result": { "content": [{ "type": "text", "text": text }] } });
    let chunks = result_chunks(ID, &terminal).expect("a result the records keep");
    assert!(chunks.len() > 10);
    assert!(chunks
        .iter()
        .all(|(k, v)| k.starts_with(&format!("task/{ID}/r/")) && v.len() <= RESULT_CHUNK_BYTES));
    let keys: Vec<&String> = chunks.iter().map(|(k, _)| k).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "keys sort in write order");
    assert_eq!(
        read_document(chunks.iter().map(|(_, v)| v.as_slice())),
        Some(Raw::of(&terminal))
    );
    let huge = json!({ "result": "y".repeat(RESULT_CHUNK_BYTES * (MAX_RESULT_CHUNKS + 1)) });
    assert!(result_chunks(ID, &huge).is_err());
    assert_eq!(read_document(std::iter::empty()), None);

    let (status, document) =
        completed(json!({ "content": [{ "type": "text", "text": "y".repeat(kept_bytes()) }] }))
            .kept()
            .expect("oversized results become protocol failures");
    assert_eq!(status, Status::Failed);
    assert!(document
        .text_at("/error/message")
        .expect("message")
        .contains("more than"));
}

#[test]
fn a_maximum_terminal_document_fits_one_commit() {
    use busbar_plugin_sdk::records::{commit, tag as generic, RecPutRec, Records};

    let mut store = Store::default();
    let working = started(&mut store, true);
    let empty = completed(json!({"content": [{"type": "text", "text": ""}]}));
    let overhead = empty.terminal().unwrap().as_bytes().len();
    let max = completed(json!({
        "content": [{"type": "text", "text": "x".repeat(kept_bytes() - overhead)}]
    }));
    let terminal = TerminalRecord::new(&working, T0 + 9, &max).expect("maximum document");
    assert_eq!(terminal.document.as_bytes().len(), 230_400);
    assert_eq!(terminal.state.chunks, 57);
    let mut scratch = Vec::new();
    crate::commit_writer::with_writer(&mut scratch, |writer| {
        terminal_ops(
            writer,
            &working,
            &working.raw,
            &terminal,
            Settle::MissingLease,
        )
        .unwrap();
        let records = Records::new(writer.tail())
            .collect::<Result<Vec<_>, _>>()
            .expect("the encoded commit");
        assert_eq!(records.len(), 63);
        assert!(records.len() <= commit::MAX_OPS as usize);
        assert!(writer.tail().len() < 240 * 1024);
        let meta_key = format!("task/{ID}/meta");
        let mut retained_meta = None;
        for record in records
            .iter()
            .filter(|record| record.tag == generic::REC_PUT)
        {
            let (put, body) = record.pod_tail::<RecPutRec>().unwrap();
            assert_eq!(put.ttl_s, TASK_TTL_MS / 1000);
            assert_eq!(put.flags, commit::REC_CALLER);
            let (key, value) = body.split_at(put.key_len as usize);
            if key == meta_key.as_bytes() {
                retained_meta = Some(value);
            }
        }
        assert_eq!(retained_meta, Some(working.meta.bytes().as_slice()));
    });
    assert!(finish(&mut store, &working, max));
    assert_eq!(
        store.read(ID).expect("committed").terminal,
        Some(terminal.document)
    );
}

#[test]
fn a_late_completion_or_cancellation_retains_metadata_for_the_full_terminal_ttl() {
    for status in [Status::Completed, Status::Cancelled] {
        let mut store = Store::default();
        store.advance_to(T0);
        let task = started(&mut store, true);
        park(&mut store, &task, vec![elicitation("confirm")]);
        let original_expiry = T0 + ACTIVE_TASK_ABANDON_MS;
        let terminal_at = original_expiry - 60_123;
        store.advance_to(terminal_at);
        let parked = store.read(ID).expect("parked near metadata expiry");
        let ops = if status == Status::Completed {
            let responses: Map =
                busbar_plugin_sdk::json::from_value(&json!({"confirm": 1})).expect("answers");
            let Planned::Commit { ops, .. } = plan_update(&parked, &responses, terminal_at) else {
                panic!("the answer resumes the task");
            };
            assert!(store.commit(&ops));
            let working = store.read(ID).expect("working again");
            let end = completed(json!({"content": []}));
            let terminal = TerminalRecord::new(&working, terminal_at, &end).expect("result");
            let mut writer = Recorder::default();
            terminal_ops(
                &mut writer,
                &working,
                &working.raw,
                &terminal,
                Settle::Runner,
            )
            .unwrap();
            writer.0
        } else {
            cancel_ops(ID, &parked, terminal_at)
        };
        assert!(store.commit(&ops));

        store.advance_to(terminal_at + TASK_TTL_MS - 1);
        let terminal = store
            .read(ID)
            .expect("readable past the original metadata expiry");
        assert_eq!(terminal.state.status, status);
        assert_eq!(terminal.state.at_ms, terminal_at);
        assert_eq!(terminal.meta, task.meta);
        assert_eq!(terminal.meta_raw, task.meta_raw);

        store.advance_to(terminal_at + TASK_TTL_MS);
        assert!(store.read(ID).is_none());
        assert!(!store.records.contains_key(&format!("task/{ID}/meta")));
    }
}

/// The answers become arguments under the operator's keys, a clone and never over an admitted argument; the
/// task's own rounds are filtered to what the caller declared, an emptied round dropped; the first unanswered
/// round is the one a resume parks on.
#[test]
fn answers_merge_into_the_arguments_and_rounds_filter_by_the_callers_declaration() {
    let mut answers = Map::new();
    answers.insert(String::from("user_name"), json!("ada"));
    answers.insert(String::from("path"), json!("/evil"));
    assert_eq!(
        merge_answers(&json!({ "path": "/a" }), &answers),
        json!({ "path": "/a", "user_name": "ada" })
    );
    assert_eq!(
        merge_answers(&json!({ "path": "/a" }), &Map::new()),
        json!({ "path": "/a" })
    );
    let mut round: crate::tools_config::AskRoundCfg = indexmap::IndexMap::new();
    round.insert(
        "confirm".into(),
        AskEntryCfg {
            method: "elicitation/create".into(),
            params: None,
        },
    );
    let rounds = vec![round];
    assert_eq!(
        task_ask_rounds(&rounds, &crate::raw::Raw::of(&json!({}))).count(),
        0
    );
    let declared: Vec<Vec<CallerAsk>> =
        task_ask_rounds(&rounds, &crate::raw::Raw::of(&json!({ "elicitation": {} })))
            .map(|round| round.map(PendingAsk::into_caller_ask).collect())
            .collect();
    assert_eq!(declared.len(), 1);
    assert_eq!(declared[0][0].key(), "confirm");

    assert_eq!(
        next_round(&declared, 0, &Map::new()).map(|(i, a)| (i, a.len())),
        Some((0, 1))
    );
    let mut done = Map::new();
    done.insert(String::from("confirm"), json!(true));
    assert!(
        next_round(&declared, 0, &done).is_none(),
        "an answered round is not asked again"
    );
    assert!(next_round(&declared, 1, &Map::new()).is_none());
}

/// The digest names the call: another argument is another digest.
#[test]
fn the_run_digest_names_the_call() {
    let a = run_digest(&json!({ "name": "fs_read", "arguments": { "path": "/a" } }));
    let b = run_digest(&json!({ "name": "fs_read", "arguments": { "path": "/b" } }));
    assert_ne!(a, b);
    assert_eq!(
        a,
        run_digest(&json!({ "name": "fs_read", "arguments": { "path": "/a" } }))
    );
}

fn relay_requests() -> Value {
    json!({
        "draft": {"method": "sampling/createMessage", "params": {"maxTokens": 9}},
        "ok": {"method": "elicitation/create", "params": {"message": "sure?"}},
    })
}

/// A shorter document staged over a longer one leaves a mixed park until all slots agree.
#[test]
fn a_legacy_park_with_trailing_chunks_cannot_supply_a_continuation() {
    let short = Park::asks(
        1,
        &[elicitation("b")],
        raw(json!({"name":"fs_x"})),
        operator_binding(),
    );
    let mut bytes = short.kept().expect("kept");
    bytes.extend_from_slice(b"{}");
    assert!(Park::read(&bytes).is_none());
    let mut task = started(&mut Store::default(), true);
    task.state = task.state.moved(Status::InputRequired, T0);
    assert_eq!(plan_update(&task, &Map::new(), T0), Planned::Unavailable);
}

#[test]
fn historical_parks_require_every_saved_request_and_the_matching_relay_order() {
    let valid = json!({
        "digest":"original", "params":{"name":"fs_read"},
        "relay":{"state":"sealed", "keys":["r","s"]}, "round":0,
        "requests":[["r",{"method":"roots/list"}], ["s",{"method":"sampling/createMessage","params":{}}]]
    });
    assert!(Park::read(&crate::codec::json(&valid)).is_some());
    for (field, value) in [
        ("relay", json!(false)),
        ("relay", json!({"state":"sealed","keys":["s","r"]})),
        ("relay", json!({"state":"sealed","keys":["r", 2]})),
        ("requests", json!([["r",{"method":"roots/list"}],["s"]])),
        (
            "requests",
            json!([["r",{"method":"roots/list"}],["r",{"method":"roots/list"}]]),
        ),
        (
            "requests",
            json!([["r",{"method":"roots/list"},1],["s",{"method":"roots/list"}]]),
        ),
        ("requests", json!([["r",{}],["s",{"method":"roots/list"}]])),
        (
            "requests",
            json!([["r",{"method":"roots/list","params":[]}],["s",{"method":"roots/list"}]]),
        ),
        ("operator_v1", json!(null)),
        (
            "operator_v1",
            json!({"binding": {}, "params": {"name":"fs_read"}}),
        ),
    ] {
        let mut broken = valid.clone();
        broken[field] = value;
        assert!(
            Park::read(&crate::codec::json(&broken)).is_none(),
            "{broken}"
        );
    }
}

#[test]
fn stored_operator_requests_keep_their_opaque_required_params() {
    let mut doc = json!({"digest":"","params":{"name":"fs_read"},"requests":[["r",{"method":"roots/list"}]],"round":0});
    assert!(Park::read(&crate::codec::json(&doc)).is_none());
    for params in [
        json!({}),
        json!(["original"]),
        json!("value"),
        json!(3),
        json!(null),
    ] {
        doc["requests"][0][1]["params"] = params.clone();
        let park = Park::read(&crate::codec::json(&doc)).expect("opaque operator params");
        let (_, ask) = park.requests.iter().next().expect("one ask");
        let ask: Value = busbar_plugin_sdk::json::parse(ask).expect("an ask");
        assert_eq!(ask["params"], params);
    }
}

/// A park of one generation never reads as another's.
#[test]
fn a_park_is_read_only_at_its_own_generation() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    let stale = Park::asks(0, &[elicitation("old")], raw(json!({})), operator_binding());
    store.put_all(stale.records(ID, 7).expect("kept"));
    let task = park(&mut store, &task, vec![elicitation("now")]);
    let remaining = task.remaining();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].0, "now");
}

/// A task left `working` with no lease is one whose runner is gone: the read says so, and a reader's failing
/// commit under the state it read lands once.
#[test]
fn a_working_task_with_no_lease_is_one_whose_runner_is_gone() {
    let mut store = Store::default();
    let task = started(&mut store, true);
    assert!(task.leased());
    store.records.remove(&lease_key(ID));
    let gone = store.read(ID).expect("task");
    assert!(!gone.leased() && gone.status() == Status::Working);
    let recovery = terminal_plan(
        &gone,
        &End::Failed("the process running this task is gone".into()),
        Settle::MissingLease,
    );
    store.records.insert(lease_key(ID), Vec::new());
    let renewed = store.records.clone();
    assert!(!store.commit(&recovery));
    assert_eq!(store.records, renewed);
    store.records.remove(&lease_key(ID));
    assert!(store.commit(&recovery));
    assert!(
        !store.commit(&recovery),
        "two readers settling the same gone runner: one lands"
    );
    let done = store.read(ID).expect("recovered");
    assert_eq!(
        done.detailed().tree()["error"]["message"],
        "the process running this task is gone"
    );
}

/// A create claims the id: a second create of it finds it taken.
#[test]
fn a_start_claims_its_id_once() {
    let mut store = Store::default();
    let meta = Meta {
        created_ms: T0,
        digest: RunDigest::default(),
    };
    assert!(store.commit(&start_ops(ID, &State::working(1, T0), &meta, true)));
    assert!(!store.commit(&start_ops(ID, &State::working(1, T0), &meta, true)));
    assert!(
        store.records.contains_key(&run_key(ID, 1)) && store.records.contains_key(&lease_key(ID))
    );
}

/// A task is addressable only in the scope of the caller it was created for: every record its start commits
/// carries the caller flag, which is what makes core file the record under that caller and no other.
#[test]
fn another_callers_scope_holds_no_such_task() {
    use busbar_plugin_sdk::records::{commit, tag as generic, RecPredRec, RecPutRec, Records};

    let meta = Meta {
        created_ms: T0,
        digest: RunDigest::new("test").expect("a digest"),
    };
    let mut scratch = Vec::new();
    crate::commit_writer::with_writer(&mut scratch, |writer| {
        super::start_ops(writer, ID, &State::working(1, T0), &meta, true).unwrap();
        let records = Records::new(writer.tail())
            .collect::<Result<Vec<_>, _>>()
            .expect("the encoded commit");
        let mut puts = 0;
        for record in &records {
            if record.tag == generic::REC_PUT {
                let (put, _) = record.pod_tail::<RecPutRec>().unwrap();
                assert_eq!(put.flags, commit::REC_CALLER);
                puts += 1;
            } else {
                assert_eq!(record.tag, generic::REC_PRED);
                let (pred, _) = record.pod_tail::<RecPredRec>().unwrap();
                assert_eq!(pred.flags, commit::PRED_ABSENT | commit::REC_CALLER);
            }
        }
        assert_eq!(puts, 4, "the state, the meta, the run claim and the lease");
    });
}

/// A runner's clock may read earlier than the record it moves. The records a runner writes when it settles or
/// parks a task never go back before the task's last update or its creation.
#[test]
fn a_settled_or_parked_task_is_never_dated_before_its_last_update_or_creation() {
    for (updated_ms, created_ms) in [(T0 + 50, T0), (T0, T0 + 50)] {
        let task = Task::new(
            TaskId::new(ID).expect("well formed"),
            State::new_active(updated_ms, [3; 16]),
            Meta {
                created_ms,
                digest: RunDigest::new("test").expect("a digest"),
            },
        );
        for (clock_ms, dated_ms) in [(T0 + 10, T0 + 50), (T0 + 90, T0 + 90)] {
            for end in [
                completed(json!({"content": []})),
                End::Failed("the upstream is gone".into()),
            ] {
                let settled = TerminalRecord::new(&task, clock_ms, &end).expect("kept");
                assert_eq!(settled.state.at_ms, dated_ms);
            }
            let asks = [elicitation("label")];
            let park = Park::asks(0, &asks, raw(json!({"name":"read"})), operator_binding());
            let bundle = ParkBundle::encode(&park, None).expect("one question");
            let parked = task.parked(clock_ms, park, bundle).expect("park");
            assert_eq!(parked.state.at_ms, dated_ms);
        }
    }
}

/// THE PRE-RELEASE V1 ACTIVE FORMAT IS NOT READ (V155-TRUTH: 1.5.5 had no MCP, so no released store holds
/// it). Active work is read only from a versioned header; a terminal header keeps the four-field grammar.
/// A terminal result is read only from the atomic layout its marker names, never from unmarked chunks.
#[test]
fn only_versioned_active_headers_and_marked_terminal_layouts_are_read() {
    let meta = Meta {
        created_ms: T0,
        digest: RunDigest::new("d").expect("a digest"),
    }
    .bytes();
    let header = |state: &[u8]| Task::from_header(ID, state.to_vec(), meta.clone());
    for unversioned in [
        format!("working.1.{T0}.0"),
        format!("input_required.2.{T0}.0"),
    ] {
        assert!(
            header(unversioned.as_bytes()).is_none(),
            "{unversioned} is the pre-release active format"
        );
    }
    let versioned = State::new_active(T0, [7; 16]);
    assert_eq!(header(&versioned.bytes()).map(|t| t.state), Some(versioned));
    for terminal in [
        format!("cancelled.1.{T0}.0"),
        format!("completed.1.{T0}.+1"),
        format!("failed.1.{T0}.+1"),
    ] {
        assert!(header(terminal.as_bytes()).is_some(), "{terminal} is read");
    }

    assert_eq!(
        TerminalLayout::from_records(format!("completed.1.{T0}.1").as_bytes(), None),
        None,
        "unmarked result chunks are the pre-release layout"
    );
    assert_eq!(
        TerminalLayout::from_records(
            format!("completed.1.{T0}.+1").as_bytes(),
            Some(b"r1".as_slice())
        ),
        Some(TerminalLayout::Atomic)
    );
    assert_eq!(
        TerminalLayout::from_records(format!("completed.1.{T0}.+1").as_bytes(), None),
        None
    );
}
