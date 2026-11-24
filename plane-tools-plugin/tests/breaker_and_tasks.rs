// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PS-7 (PRODUCT C76, MCP half; C72): what the site and `docs/mcp.md` ("What a tripped upstream returns", the
//! error-code table, the tasks extension, the interactive asks) promise of this plane, driven through the SDK's
//! safe test host as `tests/flows.rs` drives it: the plane image is admitted and opened by
//! `busbar_plugin_test::suites::harness::Harness` and driven through its `PlanePort` exactly as the kernel's
//! session task drives it. No `unsafe`.
//!
//! The breaker is core's (one FSM, a cell per tool server, consulted before any socket). This file plays the
//! rest of core, its breaker cell included, so the plane's half is what is proven: a tool server's failing
//! answers are stated as failed attempts, and once core's walk refuses a call for want of an available server
//! the client is answered `503` with JSON-RPC `-32030` and `data` {`reason`, `server`, `retry_after_ms`}, the
//! seconds being the ones core's exhausted piece carries (the plane reads no clock and keeps no breaker state).
//! Core stamps `Retry-After` onto that head from the same wait (core:
//! `an_exhausted_walk_s_wait_rides_on_the_refusal_the_client_gets`). The played cell uses core's pool defaults
//! (`busbar-kernel` `config/pools.rs`: `DEFAULT_BREAKER_CONSECUTIVE_N` 3, `DEFAULT_BREAKER_BASE_COOLDOWN_SECS`
//! 15) and the clock is the test's input.
//!
//! Cases: (1) [`breaker_a_a_tripped_server_answers_503_and_minus_32030_with_its_data_and_is_not_dialled`];
//! (2) [`breaker_b_a_missing_client_capability_stays_minus_32021_while_the_server_is_tripped`];
//! (3) [`breaker_c_after_the_cooldown_one_probe_goes_out_and_a_healthy_server_serves_again`];
//! (4) [`tasks_a_a_declared_caller_gets_a_task_reads_it_receives_its_result_and_can_cancel_it`];
//! (5) [`asks_a_a_granted_elicitation_reaches_the_caller_and_its_answer_reaches_the_server_under_its_own_key`].
//! The deny side of the asks is `tests/promised_security.rs` (C13).

use busbar_contract::json::{JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::json::{json, Value};
use busbar_plugin_abi::fail::{fact, refused};
use busbar_plugin_abi::plane as p;
use busbar_plugin_abi::records::{
    commit, tag as generic, RecDelRec, RecPredRec, RecPutRec, Records, Reply, Writer,
};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_abi::vocab::route1;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::codec::plane::{
    encode_committed, encode_entitle_answers, encode_judged, encode_lookup_hits, encode_refusal,
    encode_trust_answers, encode_upstream_head,
};
use busbar_ports::plane::{PlaneIn, PlaneOut, PlanePort, PlaneSession, TargetIn, TrustAnswer};
use busbar_ports::{FactRef, PortError};

/// What core writes in `PlaneReq.auth` for a verified holder on a data route: the mask its caller class
/// stands for (`route1::caller_mask`, the one class-to-mask rule; the plane states classes, never a mask).
const HOLDER_MASK: u32 = route1::caller_mask(p::CALLER_HOLDER, 0);

/// `describe::id`: the endpoint.
const ROUTE_MCP: u32 = 2;

/// The members: `fs` (core's upstream) with a plain tool, a tool that may run as a task and one that must;
/// `eli`, granted the elicitation ask.
const CONFIG: &[u8] = br#"{"format": 2, "servers": {
  "fs": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {
      "read_file": {"schema_hash": "sha256:aa"},
      "slow": {"schema_hash": "sha256:dd", "task_support": "optional"},
      "must": {"schema_hash": "sha256:de", "task_support": "required"}}},
  "eli": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "grants": {"elicitation": true},
    "tools_allow": {"work": {"schema_hash": "sha256:b2"}}}}}"#;

/// The tasks extension a caller declares to be answered with a task.
const TASKS: &str = "io.modelcontextprotocol/tasks";

/// The member's answer to a call: an empty tool result.
const RESULT_JSON: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

/// Each member's live tool list, as a healthy member answers a look (verify-on-call): every configured tool is on
/// it, so the look sights the tool the call names.
const FS_TOOLS: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}},{"name":"slow","inputSchema":{"type":"object"}},{"name":"must","inputSchema":{"type":"object"}}]}}"#;
const ELI_TOOLS: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"work","inputSchema":{"type":"object"}}]}}"#;
const APP_TOOLS: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"slow","inputSchema":{"type":"object"}}]}}"#;

/// The live tool list `member` answers a look with.
fn listing(member: &str) -> &'static [u8] {
    match member {
        "fs" => FS_TOOLS,
        "eli" => ELI_TOOLS,
        "app" => APP_TOOLS,
        other => panic!("breaker_and_tasks: no tool list fixture for {other}"),
    }
}

/// Whether an attempt's answer is a look: its one request is the member's `tools/list`, and no exchange of its
/// own carried a call.
fn is_look(told: &Told) -> bool {
    told.exchanges.is_empty()
        && matches!(told.up_bodies.as_slice(), [body] if {
            let text = String::from_utf8_lossy(body);
            text.contains("tools/list") && !text.contains("tools/call")
        })
}

/// A member's answer as pieces: a head with `status`, then `pieces` as body, then (with `end`) its end.
fn answer_pieces(status: u16, pieces: &[&[u8]], end: bool) -> Vec<(u32, Vec<u8>)> {
    let mut head = Reply::new();
    encode_upstream_head(&mut head, status, &[], None, None).expect("a head fits");
    let mut steps = vec![(p::P_HEAD, head.as_bytes().to_vec())];
    steps.extend(pieces.iter().map(|piece| (p::P_BODY, piece.to_vec())));
    if end {
        steps.push((p::P_END, Vec::new()));
    }
    steps
}

/// The text core writes for an exhausted walk (`refused_row(R_NO_ROUTE)` in core's `refusal.rs`).
const NO_ROUTE_TEXT: &str = "no upstream is available for this request";

/// The code `docs/mcp.md` promises a tripped server answers with.
const CODE_UPSTREAM_UNAVAILABLE: i64 = -32030;
/// MCP `MissingRequiredClientCapability`.
const CODE_MISSING_CLIENT_CAPABILITY: i64 = -32021;

// ---- the core this file plays ----

/// One COMMIT operation, owned.
enum Op {
    Pred {
        flags: u32,
        key: Vec<u8>,
        expected: Vec<u8>,
    },
    Put {
        flags: u32,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Del {
        flags: u32,
        key: Vec<u8>,
    },
}

fn ops_of(ops: Records<'_>) -> Vec<Op> {
    let mut owned = Vec::new();
    for rec in ops.flatten() {
        match rec.tag {
            generic::REC_PRED => {
                let (head, tail) = rec.pod_tail::<RecPredRec>().expect("a predicate");
                let (key, expected) = tail.split_at(head.key_len as usize);
                owned.push(Op::Pred {
                    flags: head.flags,
                    key: key.to_vec(),
                    expected: expected.to_vec(),
                });
            }
            generic::REC_PUT => {
                let (head, tail) = rec.pod_tail::<RecPutRec>().expect("a put");
                let (key, value) = tail.split_at(head.key_len as usize);
                owned.push(Op::Put {
                    flags: head.flags,
                    key: key.to_vec(),
                    value: value.to_vec(),
                });
            }
            generic::REC_DEL => {
                let (head, tail) = rec.pod_tail::<RecDelRec>().expect("a delete");
                owned.push(Op::Del {
                    flags: head.flags,
                    key: tail.to_vec(),
                });
            }
            other => panic!("breaker_and_tasks: a COMMIT carried record {other:#x}"),
        }
    }
    owned
}

/// What one answer (a request, an upstream, a piece or an end) told core to do, owned.
#[derive(Default)]
struct Told {
    status: Option<u16>,
    body: Vec<u8>,
    forward: bool,
    member: Option<String>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    stores: Vec<(u32, Vec<u8>, Vec<u8>)>,
    deletes: Vec<(u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    judges: Vec<(u32, String)>,
    trusts: Vec<u32>,
    commits: Vec<(u32, Vec<Op>)>,
    audits: Vec<(u32, String)>,
    detached: bool,
    woken: bool,
    finished: bool,
    cut: bool,
    unserved: Vec<&'static str>,
    /// The bodies of the requests written to members (`UpBody`).
    up_bodies: Vec<Vec<u8>>,
    /// The exchanges the plane opened beside exchange 0 (`UpNew`).
    exchanges: Vec<u32>,
    /// The verdict and failure class of each ATTEMPT record.
    attempts: Vec<(u32, u32)>,
}

impl Told {
    fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Respond { status } => self.status = Some(status),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::Forward { .. } => self.forward = true,
            PlaneOut::Want(code, FactRef::Text(member))
            | PlaneOut::Fact(code, FactRef::Text(member))
                if code == p::W_UPSTREAM =>
            {
                self.member = Some(member.to_owned());
            }
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()));
            }
            PlaneOut::Store {
                flags, key, value, ..
            } => self.stores.push((flags, key.to_vec(), value.to_vec())),
            PlaneOut::Delete { flags, key } => self.deletes.push((flags, key.to_vec())),
            PlaneOut::Entitle { check, grant } => self.entitles.push((check, grant.to_owned())),
            PlaneOut::Judge { check, dest, .. } => self.judges.push((check, dest.to_owned())),
            PlaneOut::Trust { check, .. } => self.trusts.push(check),
            PlaneOut::Commit { check, ops } => self.commits.push((check, ops_of(ops))),
            PlaneOut::Audit {
                verdict, action, ..
            } => {
                self.audits.push((verdict, action.to_owned()));
            }
            // A caller's upstream connection is core's: a plane that states CONNECT fails every case.
            PlaneOut::Connect { .. } => self.unserved.push("CONNECT"),
            PlaneOut::Detach { .. } => self.detached = true,
            PlaneOut::WakeAt(_) => self.woken = true,
            PlaneOut::Finish => self.finished = true,
            PlaneOut::UpCut => self.cut = true,
            // Nor does it ask core for a credential, in the retired form (MINT) or its 1.6 successor
            // (I_ISSUE_FOR_RESOURCE): the MCP plane issues nothing, so either fails every case.
            PlaneOut::Mint { .. } => self.unserved.push("MINT"),
            PlaneOut::IssueForResource { .. } => self.unserved.push("I_ISSUE_FOR_RESOURCE"),
            PlaneOut::Sign { .. } => self.unserved.push("SIGN"),
            PlaneOut::Work { .. } => self.unserved.push("WORK"),
            PlaneOut::UpBody(bytes) => self.up_bodies.push(bytes.to_vec()),
            PlaneOut::UpNew { exchange, .. } => self.exchanges.push(exchange),
            PlaneOut::Attempt { verdict, class, .. } => self.attempts.push((verdict, class)),
            _ => {}
        }
    }

    fn absorb(&mut self, next: Told) {
        self.status = next.status.or(self.status);
        self.body.extend(next.body);
        self.forward |= next.forward;
        self.member = next.member.or(self.member.take());
        self.lookups.extend(next.lookups);
        self.stores.extend(next.stores);
        self.deletes.extend(next.deletes);
        self.entitles.extend(next.entitles);
        self.judges.extend(next.judges);
        self.trusts.extend(next.trusts);
        self.commits.extend(next.commits);
        self.audits.extend(next.audits);
        self.detached |= next.detached;
        self.woken |= next.woken;
        self.finished |= next.finished;
        self.cut |= next.cut;
        self.unserved.extend(next.unserved);
        self.up_bodies.extend(next.up_bodies);
        self.exchanges.extend(next.exchanges);
        self.attempts.extend(next.attempts);
    }

    fn wants_core(&self) -> bool {
        !(self.lookups.is_empty()
            && self.entitles.is_empty()
            && self.judges.is_empty()
            && self.trusts.is_empty()
            && self.commits.is_empty())
    }

    /// The client's answer as JSON (the last line of an event stream, or the body).
    fn json(&self) -> Value {
        let text = String::from_utf8_lossy(&self.body);
        let data = text
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .next_back()
            .map(str::to_owned)
            .unwrap_or_else(|| text.into_owned());
        busbar_contract::json::parse_str(&data).unwrap_or_default()
    }
}

/// The first string under `key` anywhere in `value`.
fn find_str(value: &Value, key: &str) -> Option<String> {
    if let Some(map) = value.as_object() {
        map.get(&key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| map.iter().find_map(|(_, v)| find_str(v, key)))
    } else if let Some(items) = value.as_array() {
        items.iter().find_map(|v| find_str(v, key))
    } else {
        None
    }
}

/// Whether `hay` holds `needle`.
fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// The scope a record lives in: the verified subject's for LK_CALLER / REC_CALLER, the instance's otherwise.
fn scope(caller: bool, subject: &str) -> String {
    if caller {
        subject.to_owned()
    } else {
        String::new()
    }
}

/// The rest of core: one store under the node, the grants. Every destination is allowed and every tool trusted.
struct Core {
    harness: Harness,
    records: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    grants: BTreeSet<(String, String)>,
    projected: bool,
    refuse_next_commit: bool,
    miss_lookup_once: Option<Vec<u8>>,
}

impl Core {
    fn new() -> Core {
        let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).unwrap_or_else(
            |refusal| panic!("breaker_and_tasks: the image was refused: {refusal:?}"),
        );
        Core {
            harness,
            records: BTreeMap::new(),
            grants: BTreeSet::new(),
            projected: false,
            refuse_next_commit: false,
            miss_lookup_once: None,
        }
    }

    /// One plane instance (a node).
    fn node(&self) -> Arc<dyn PlanePort> {
        self.node_with("node-a", CONFIG, &[])
    }

    fn node_with(&self, name: &str, config: &[u8], callers: &[Box<str>]) -> Arc<dyn PlanePort> {
        let mut spec = self.harness.spec(name, config);
        spec.caller_upstreams = callers;
        self.harness
            .block_on(self.harness.registry().open_plane(
                &spec,
                &self.harness.needs_arc(),
                &self.harness.refs_arc(),
            ))
            .unwrap_or_else(|error| panic!("breaker_and_tasks: open: {error:?}"))
    }

    fn grant(&mut self, subject: &str, grants: &[&str]) {
        for grant in grants {
            self.grants
                .insert((subject.to_owned(), (*grant).to_owned()));
        }
    }

    fn apply_writes(&mut self, subject: &str, told: &mut Told) {
        for (flags, key, value) in told.stores.drain(..) {
            // An LK_CHAIN append belongs to the audit chain, which no case here reads.
            if flags & p::LK_CHAIN != 0 {
                continue;
            }
            self.records
                .insert((scope(flags & p::LK_CALLER != 0, subject), key), value);
        }
        for (flags, key) in told.deletes.drain(..) {
            let at = scope(flags & p::LK_CALLER != 0, subject);
            if flags & p::LK_PREFIX != 0 {
                self.records
                    .retain(|(s, k), _| !(*s == at && k.starts_with(&key)));
            } else {
                self.records.remove(&(at, key));
            }
        }
    }

    fn commit(&mut self, subject: &str, ops: &[Op]) -> u32 {
        let at = |flags: u32| scope(flags & commit::REC_CALLER != 0, subject);
        for op in ops {
            if let Op::Pred {
                flags,
                key,
                expected,
            } = op
            {
                let held = self.records.get(&(at(*flags), key.clone()));
                let holds = match flags & commit::PRED_MASK {
                    commit::PRED_ABSENT => held.is_none(),
                    commit::PRED_PRESENT => held.is_some(),
                    commit::PRED_EQUALS => held.is_some_and(|v| v == expected),
                    other => panic!("breaker_and_tasks: predicate {other}"),
                };
                if !holds {
                    return commit::CONFLICT;
                }
            }
        }
        for op in ops {
            match op {
                Op::Put { flags, key, value } => {
                    self.records
                        .insert((at(*flags), key.clone()), value.clone());
                }
                Op::Del { flags, key } => {
                    self.records.remove(&(at(*flags), key.clone()));
                }
                Op::Pred { .. } => {}
            }
        }
        commit::APPLIED
    }

    /// Answer every intent `told` holds with one FROM_CORE piece, after applying its writes.
    fn answer(
        &mut self,
        port: &dyn PlanePort,
        session: &mut PlaneSession,
        subject: &str,
        told: &mut Told,
    ) -> Told {
        self.apply_writes(subject, told);
        let mut flags = 0u32;
        let mut reply = Reply::new();
        if !told.lookups.is_empty() {
            flags |= p::P_LOOKUP;
            let mut hits: Vec<(u32, Vec<u8>, Vec<u8>)> = Vec::new();
            for (index, (lookup_flags, limit, key)) in told.lookups.iter().enumerate() {
                if self.miss_lookup_once.as_deref() == Some(key.as_slice()) {
                    self.miss_lookup_once = None;
                    continue;
                }
                let at = scope(lookup_flags & p::LK_CALLER != 0, subject);
                let index = index as u32;
                hits.extend(
                    self.records
                        .iter()
                        .filter(|((s, k), _)| {
                            *s == at
                                && if lookup_flags & p::LK_PREFIX != 0 {
                                    k.starts_with(key)
                                } else {
                                    k == key
                                }
                        })
                        .take(*limit as usize)
                        .map(|((_, k), v)| (index, k.clone(), v.clone())),
                );
            }
            let borrowed: Vec<(u32, &[u8], &[u8])> = hits
                .iter()
                .map(|(i, k, v)| (*i, k.as_slice(), v.as_slice()))
                .collect();
            encode_lookup_hits(&mut reply, &borrowed).expect("hits fit");
        }
        if !told.entitles.is_empty() {
            flags |= p::P_ENTITLE;
            let answers: Vec<(u32, bool)> = told
                .entitles
                .iter()
                .map(|(check, grant)| {
                    (
                        *check,
                        self.grants.contains(&(subject.to_owned(), grant.clone())),
                    )
                })
                .collect();
            encode_entitle_answers(&mut reply, &answers).expect("answers fit");
        }
        if !told.judges.is_empty() {
            flags |= p::P_JUDGED;
            let answers: Vec<(u32, u32)> = told
                .judges
                .iter()
                .map(|(check, _)| (*check, p::DEST_ALLOWED))
                .collect();
            encode_judged(&mut reply, &answers).expect("verdicts fit");
        }
        if !told.trusts.is_empty() {
            flags |= p::P_TRUST;
            let answers: Vec<TrustAnswer<'_>> = told
                .trusts
                .iter()
                .map(|check| TrustAnswer {
                    check: *check,
                    verdict: p::DISTRUST_NONE,
                    // A verdict-only answer: this core keeps no catalogue digest beside it.
                    catalog: None,
                    items: &[],
                    named: "",
                })
                .collect();
            encode_trust_answers(&mut reply, &answers).expect("verdicts fit");
        }
        if !told.commits.is_empty() {
            flags |= p::P_COMMITTED;
            let commits = std::mem::take(&mut told.commits);
            let answers: Vec<(u32, u32, u32, u32)> = commits
                .iter()
                .map(|(check, ops)| {
                    if std::mem::take(&mut self.refuse_next_commit) {
                        (*check, 0, 0, refused::R_RATE_LIMITED)
                    } else {
                        (*check, self.commit(subject, ops), 0, 0)
                    }
                })
                .collect();
            encode_committed(&mut reply, &answers).expect("answers fit");
        }
        told.lookups.clear();
        told.entitles.clear();
        told.judges.clear();
        told.trusts.clear();
        let mut next = Told::default();
        port.piece(
            session,
            p::FROM_CORE,
            0,
            flags,
            reply.as_bytes(),
            &mut |out| next.take(out),
        )
        .unwrap_or_else(|error| panic!("breaker_and_tasks: piece(FROM_CORE): {}", why(&error)));
        next
    }

    /// Serve core's intents until the plane asks for nothing more.
    fn settle(
        &mut self,
        port: &dyn PlanePort,
        session: &mut PlaneSession,
        subject: &str,
        told: &mut Told,
    ) {
        for _ in 0..64 {
            if !told.wants_core() {
                self.apply_writes(subject, told);
                return;
            }
            let next = self.answer(port, session, subject, told);
            told.absorb(next);
        }
        panic!("breaker_and_tasks: the plane kept asking core after 64 rounds");
    }

    /// Whether any task record is held.
    fn holds_a_task(&self) -> bool {
        self.records.keys().any(|(_, k)| k.starts_with(b"task/"))
    }
}

fn why(error: &PortError) -> String {
    match error {
        PortError::Refused { code, text, .. } => format!("REFUSED {code}: {text}"),
        PortError::Failed { code, text, .. } => format!("FAILED {code}: {text}"),
        PortError::Call(error) => format!("call error: {error:?}"),
    }
}

// ---- core's breaker cell for one tool server, as the played core keeps it ----

/// Core's pool default `DEFAULT_BREAKER_CONSECUTIVE_N`: consecutive failures that open the cell.
const TRIP_AFTER: u32 = 3;
/// Core's pool default `DEFAULT_BREAKER_BASE_COOLDOWN_SECS`: how long an opened cell refuses before a probe.
const COOLDOWN_S: u64 = 15;

/// One cell: Closed (no `open_until_s`), Open (before it), HalfOpen (after it: one probe at a time).
#[derive(Default)]
struct Cell {
    failures: u32,
    open_until_s: Option<u64>,
    probing: bool,
}

/// What the cell says before any socket.
enum Admit {
    Dial,
    /// Refused; the remaining cooldown, when there is one.
    Refuse(Option<u64>),
}

impl Cell {
    fn admit(&mut self, now_s: u64) -> Admit {
        match self.open_until_s {
            None => Admit::Dial,
            Some(until) if now_s < until => Admit::Refuse(Some(until - now_s)),
            Some(_) if self.probing => Admit::Refuse(None),
            Some(_) => {
                self.probing = true;
                Admit::Dial
            }
        }
    }

    fn failed(&mut self, now_s: u64) {
        self.failures += 1;
        if self.probing || self.failures >= TRIP_AFTER {
            self.open_until_s = Some(now_s + COOLDOWN_S);
            self.probing = false;
        }
    }

    fn served(&mut self) {
        *self = Cell::default();
    }

    /// The wait a walk ending now states: the remaining cooldown of an open cell.
    fn wait(&self, now_s: u64) -> Option<u64> {
        self.open_until_s
            .filter(|until| *until > now_s)
            .map(|until| until - now_s)
    }
}

/// The stub tool server `fs` behind core: its cell and every connection made to it.
#[derive(Default)]
struct Server {
    cell: Cell,
    dials: u32,
}

// ---- requests ----

fn identity(subject: &str) -> Vec<u8> {
    let mut who = Reply::new();
    who.put_text(generic::ID_SUBJECT, subject)
        .expect("the identity fits");
    who.as_bytes().to_vec()
}

fn headers() -> [Pair<'static>; 2] {
    [
        Pair {
            name: Str::new("content-type"),
            value: Bytes::new(b"application/json"),
        },
        Pair {
            name: Str::new("mcp-protocol-version"),
            value: Bytes::new(b"2026-07-28"),
        },
    ]
}

/// One JSON-RPC request with `params` (its `_meta` added).
fn message(method: &str, mut params: Value, capabilities: Value) -> Vec<u8> {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    });
    busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
    )
    .expect("a document")
}

fn tools_call(name: &str, arguments: Value, extra: Value, capabilities: Value) -> Vec<u8> {
    let mut params = json!({"name": name, "arguments": arguments});
    if let (Some(into), Some(from)) = (params.as_object_mut(), extra.as_object()) {
        for (key, value) in from {
            into.insert(key, value.clone());
        }
    }
    message("tools/call", params, capabilities)
}

/// One session in flight.
struct Flight {
    port: Arc<dyn PlanePort>,
    session: Option<PlaneSession>,
    subject: String,
    told: Told,
    /// The exchange the attempt's call rides: 0, or the one the plane opened for it after a look.
    exchange: u32,
}

impl Flight {
    /// One POST to the endpoint, as `subject`.
    fn open(core: &mut Core, port: &Arc<dyn PlanePort>, subject: &str, body: &[u8]) -> Flight {
        let who = identity(subject);
        let heads = headers();
        let req = PlaneIn {
            route: ROUTE_MCP,
            flags: if core.projected { p::RQ_PROJECT } else { 0 },
            auth: HOLDER_MASK,
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &heads,
            identity: &who,
            request_id: 1,
            carrier: 0,
            work: "",
            ticket_record: &[],
        };
        let mut told = Told::default();
        let opened = port.request(&req, body, &mut |out| told.take(out));
        let mut session = match opened {
            Ok(session) => session,
            Err(error) => panic!(
                "breaker_and_tasks: request refused with no session: {}",
                why(&error)
            ),
        };
        core.settle(&**port, &mut session, subject, &mut told);
        Flight {
            port: Arc::clone(port),
            session: Some(session),
            subject: subject.to_owned(),
            told,
            exchange: 0,
        }
    }

    fn session(&mut self) -> &mut PlaneSession {
        self.session.as_mut().expect("the session is open")
    }

    /// Core's walk reached the member the plane named: `upstream` for attempt 0, the member healthy. When the
    /// attempt is a look (verify-on-call, docs/mcp.md: the server's live tool list is read before the call), the
    /// member answers its list, this core's trust book serves the tool on it, and the call that follows on its
    /// own exchange is the attempt; the look's own request is set aside.
    fn upstream(&mut self, core: &mut Core) {
        let told = self.reach(core);
        if !is_look(&told) {
            self.told.absorb(told);
            return;
        }
        let member = self.told.member.clone().expect("FORWARD named a member");
        let mut call = Told::default();
        for (flags, bytes) in answer_pieces(200, &[listing(&member)], true) {
            call.absorb(self.piece_told(core, p::FROM_UPSTREAM, flags, &bytes));
        }
        let [exchange] = call.exchanges.as_slice() else {
            panic!("the call goes out after the look, on one exchange of its own");
        };
        assert_ne!(*exchange, 0, "the call has its own exchange");
        let [request] = call.up_bodies.as_slice() else {
            panic!("one call follows the look");
        };
        let request: Value =
            busbar_contract::json::parse(request).expect("the call is one JSON-RPC request");
        assert_eq!(request["method"].as_str(), Some("tools/call"));
        self.exchange = *exchange;
        self.told.absorb(call);
    }

    /// Core's walk reached a member that is down: its answer is left to the case, a look's included (a down
    /// server answers its tool list as it answers a call).
    fn upstream_down(&mut self, core: &mut Core) {
        let told = self.reach(core);
        self.told.absorb(told);
    }

    /// `upstream` for attempt 0: what the plane told core, settled, not yet absorbed.
    fn reach(&mut self, core: &mut Core) -> Told {
        let member = self.told.member.clone().expect("FORWARD named a member");
        let target = TargetIn {
            attempt: 0,
            flags: 0,
            dialect: "",
            model: "",
            base_path: "",
            upstream: &member,
            provider: "",
            params: &[],
            admission: &[],
        };
        let port = Arc::clone(&self.port);
        let mut told = Told::default();
        port.upstream(self.session(), &target, &mut |out| told.take(out))
            .unwrap_or_else(|error| panic!("breaker_and_tasks: upstream: {}", why(&error)));
        let subject = self.subject.clone();
        core.settle(&*port, self.session(), &subject, &mut told);
        self.exchange = 0;
        told
    }

    /// One piece from `side` (a member's on the attempt's call exchange, core's on 0): what the plane told core,
    /// settled, not yet absorbed.
    fn piece_told(&mut self, core: &mut Core, side: u32, flags: u32, bytes: &[u8]) -> Told {
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let exchange = if side == p::FROM_UPSTREAM {
            self.exchange
        } else {
            0
        };
        let mut told = Told::default();
        port.piece(self.session(), side, exchange, flags, bytes, &mut |out| {
            told.take(out)
        })
        .unwrap_or_else(|error| panic!("breaker_and_tasks: piece({flags:#x}): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        told
    }

    /// One piece from `side`, absorbed.
    fn piece(&mut self, core: &mut Core, side: u32, flags: u32, bytes: &[u8]) {
        let told = self.piece_told(core, side, flags, bytes);
        self.told.absorb(told);
    }

    /// The member's answer on the attempt's call exchange: a head with `status`, then `pieces` as body, then
    /// (with `end`) its end.
    fn feed(&mut self, core: &mut Core, status: u16, pieces: &[&[u8]], end: bool) {
        for (flags, bytes) in answer_pieces(status, pieces, end) {
            self.piece(core, p::FROM_UPSTREAM, flags, &bytes);
        }
    }

    /// Core's walk found no member left: one REFUSAL (`503`, R_NO_ROUTE, core's text) under P_EXHAUSTED, then the
    /// walk's wait as `FACT_RETRY_AFTER_S` when it has one.
    fn exhausted(&mut self, core: &mut Core, wait_s: Option<u64>) {
        let mut refusal = Reply::new();
        encode_refusal(&mut refusal, 503, refused::R_NO_ROUTE, NO_ROUTE_TEXT)
            .expect("a refusal fits");
        if let Some(wait_s) = wait_s {
            refusal
                .put_fact(fact::FACT_RETRY_AFTER_S, wait_s)
                .expect("the wait fits");
        }
        self.piece(core, p::FROM_CORE, p::P_EXHAUSTED, refusal.as_bytes());
    }

    /// The session's WAKE_AT time passed.
    fn timer(&mut self, core: &mut Core) {
        self.piece(core, p::FROM_CORE, p::P_TIMER, &[]);
    }

    /// The request is over: `end`, and what the plane asked for in it.
    fn end(mut self, core: &mut Core) -> Told {
        let session = self.session.take().expect("the session is open");
        let mut last = Told::default();
        self.port
            .end(session, &mut |out| last.take(out))
            .unwrap_or_else(|error| panic!("breaker_and_tasks: end: {}", why(&error)));
        core.apply_writes(&self.subject, &mut last);
        self.told.absorb(last);
        assert!(
            self.told.unserved.is_empty(),
            "breaker_and_tasks: the plane asked core for {:?}",
            self.told.unserved
        );
        self.told
    }
}

/// One whole stateless request: its member (if FORWARDed) answers the call with `answer`.
fn one(
    core: &mut Core,
    port: &Arc<dyn PlanePort>,
    subject: &str,
    body: &[u8],
    answer: Option<&[u8]>,
) -> Told {
    let mut flight = Flight::open(core, port, subject, body);
    if flight.told.forward && flight.told.status.is_none() {
        flight.upstream(core);
        if let Some(answer) = answer {
            flight.feed(core, 200, &[answer], true);
        }
    }
    flight.end(core)
}

fn everyone(core: &mut Core, subject: &str) {
    core.grant(
        subject,
        &[
            "mcp_server:fs",
            "mcp_tool:fs_read_file",
            "mcp_tool:fs_slow",
            "mcp_tool:fs_must",
            "mcp_server:eli",
            "mcp_tool:eli_work",
        ],
    );
}

/// One `tools/call` to `fs_read_file` walked as core walks it: the cell first (a refusal is the exhausted piece
/// before any socket), then the dial; the stub answers `200` with a result when `healthy`, else `503`, which the
/// plane states as a failed attempt and core's one-member walk ends on.
fn call_fs(
    core: &mut Core,
    node: &Arc<dyn PlanePort>,
    fs: &mut Server,
    now_s: u64,
    healthy: bool,
) -> Told {
    let body = tools_call("fs_read_file", json!({}), json!({}), json!({}));
    let mut flight = Flight::open(core, node, "alice", &body);
    assert!(flight.told.forward, "the call is forwarded to core's walk");
    assert_eq!(flight.told.member.as_deref(), Some("fs"));
    assert!(
        flight.told.status.is_none(),
        "nothing is answered before the walk"
    );
    match fs.cell.admit(now_s) {
        Admit::Refuse(wait_s) => flight.exhausted(core, wait_s),
        Admit::Dial => {
            fs.dials += 1;
            if healthy {
                flight.upstream(core);
                flight.feed(core, 200, &[RESULT_JSON], true);
                fs.cell.served();
            } else {
                // A down server answers whatever the attempt asks first, the look at its tool list included:
                // either way the attempt fails and core's walk, not the plane, answers the caller.
                flight.upstream_down(core);
                flight.feed(core, 503, &[], false);
                assert_eq!(
                    flight.told.attempts,
                    [(p::ATT_RETRY, p::FC_OVERLOADED)],
                    "the plane reports the server's 503 as retryable overload, a failed attempt"
                );
                assert!(flight.told.status.is_none(), "core decides, not the plane");
                fs.cell.failed(now_s);
                let wait_s = fs.cell.wait(now_s);
                flight.exhausted(core, wait_s);
            }
        }
    }
    flight.end(core)
}

/// The fixture: a core granting alice everything, one node, the stub `fs` driven to its trip at 0..3 s.
fn tripped() -> (Core, Arc<dyn PlanePort>, Server, u64) {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let mut fs = Server::default();
    let mut now_s = 0;
    for _ in 0..TRIP_AFTER {
        let failed = call_fs(&mut core, &node, &mut fs, now_s, false);
        assert_eq!(failed.status, Some(503), "{}", failed.json());
        now_s += 1;
    }
    assert_eq!(fs.dials, TRIP_AFTER, "each failure was a connection");
    assert!(fs.cell.open_until_s.is_some(), "the cell is open");
    (core, node, fs, now_s)
}

/// The documented shape of an unavailable server's answer: `503`, an error (never a result) `-32030` whose `data`
/// names the reason and the server. Returns `data`.
fn assert_unavailable(told: &Told) -> Value {
    assert_eq!(told.status, Some(503), "core's status is the client's");
    let answer = told.json();
    assert!(answer.get("result").is_none(), "no result member: {answer}");
    assert_eq!(
        answer["error"]["code"],
        json!(CODE_UPSTREAM_UNAVAILABLE),
        "{answer}"
    );
    let data = answer["error"]["data"].clone();
    assert_eq!(data["reason"], "upstream_unavailable", "{answer}");
    assert_eq!(data["server"], "fs", "{answer}");
    data
}

// ---- (1)-(3) the breaker ----

#[test]
fn a_server_can_serve_the_next_call_after_one_sub_threshold_failure() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    assert_ne!(node.facts() & p::FB_TRIP_ONLY, 0);

    let mut fs = Server::default();
    let failed = call_fs(&mut core, &node, &mut fs, 0, false);
    assert_eq!(failed.status, Some(503));
    let served = call_fs(&mut core, &node, &mut fs, 0, true);
    assert_eq!(fs.dials, 2);
    assert_eq!(served.status, Some(200));
}

/// (1) The stub fails until its cell trips; the next `tools/call` is refused by core before any socket and the
/// client is answered `503`, `-32030`, `data` {reason, server, retry_after_ms} with the remaining cooldown core's
/// refusal carries (greater than 0), and the stub records no new connection.
#[test]
fn breaker_a_a_tripped_server_answers_503_and_minus_32030_with_its_data_and_is_not_dialled() {
    let (mut core, node, mut fs, now_s) = tripped();
    let remaining_s = fs.cell.wait(now_s).expect("the cell is still open");
    assert!(remaining_s > 0);
    let told = call_fs(&mut core, &node, &mut fs, now_s, true);
    assert_eq!(fs.dials, TRIP_AFTER, "the stub records no new connection");
    assert!(told.up_bodies.is_empty(), "nothing was written to a member");
    let data = assert_unavailable(&told);
    let wait_ms = data["retry_after_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("retry_after_ms is a number: {data}"));
    assert!(wait_ms > 0);
    assert_eq!(
        wait_ms,
        remaining_s * 1000,
        "the seconds are core's, as milliseconds"
    );
}

/// (2) A caller that did not declare the tasks extension a `task_support: required` tool needs is answered
/// `-32021` (`400`), its own code, even while the server's cell is open; nothing is forwarded or dialled.
#[test]
fn breaker_b_a_missing_client_capability_stays_minus_32021_while_the_server_is_tripped() {
    let (mut core, node, fs, _now_s) = tripped();
    let told = one(
        &mut core,
        &node,
        "alice",
        &tools_call("fs_must", json!({}), json!({}), json!({})),
        None,
    );
    assert!(!told.forward, "refused before the walk");
    assert_eq!(told.status, Some(400), "{}", told.json());
    let answer = told.json();
    assert_eq!(
        answer["error"]["code"],
        json!(CODE_MISSING_CLIENT_CAPABILITY),
        "{answer}"
    );
    assert_eq!(fs.dials, TRIP_AFTER);
    assert!(!core.holds_a_task());
}

/// (3) After the cooldown (the test moves the clock input) one probe goes out; a call that arrives while it is in
/// flight is refused `-32030` and, core having no wait to state, carries no `retry_after_ms`; the healthy server
/// answers the probe, the caller gets its result, and the next call is served again.
#[test]
fn breaker_c_after_the_cooldown_one_probe_goes_out_and_a_healthy_server_serves_again() {
    let (mut core, node, mut fs, _) = tripped();
    let now_s = fs.cell.open_until_s.expect("the cell is open");

    let body = tools_call("fs_read_file", json!({}), json!({}), json!({}));
    let mut probe = Flight::open(&mut core, &node, "alice", &body);
    assert!(probe.told.forward);
    assert!(matches!(fs.cell.admit(now_s), Admit::Dial), "one probe");
    fs.dials += 1;
    probe.upstream(&mut core);

    let meanwhile = call_fs(&mut core, &node, &mut fs, now_s, true);
    assert_eq!(fs.dials, TRIP_AFTER + 1, "only the probe went out");
    let data = assert_unavailable(&meanwhile);
    assert!(
        data.get("retry_after_ms").is_none(),
        "no wait is invented: {data}"
    );

    probe.feed(&mut core, 200, &[RESULT_JSON], true);
    fs.cell.served();
    let probed = probe.end(&mut core);
    assert_eq!(probed.status, Some(200), "{}", probed.json());
    assert_eq!(probed.json()["result"]["content"], json!([]));

    let served = call_fs(&mut core, &node, &mut fs, now_s + 1, true);
    assert_eq!(fs.dials, TRIP_AFTER + 2);
    assert_eq!(served.status, Some(200), "{}", served.json());
    assert_eq!(served.json()["result"]["content"], json!([]));
}

// ---- (4) the tasks extension (SEP-2663) ----

/// (4) A caller that declared the tasks extension gets a task for a long call, reads its state, receives its
/// result through `tasks/get`, and can cancel another; a caller that did not declare it gets `-32021` and no task
/// is created; caller B reading caller A's task gets the one not-found a task that never existed gets.
#[test]
fn tasks_a_a_declared_caller_gets_a_task_reads_it_receives_its_result_and_can_cancel_it() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    everyone(&mut core, "bob");
    let node = core.node();
    let tasks = json!({"extensions": {TASKS: {}}});
    let get = |task: &str| message("tasks/get", json!({"taskId": task}), tasks.clone());

    let undeclared = one(
        &mut core,
        &node,
        "alice",
        &tools_call("fs_must", json!({}), json!({}), json!({})),
        None,
    );
    assert_eq!(undeclared.status, Some(400), "{}", undeclared.json());
    assert_eq!(
        undeclared.json()["error"]["code"],
        json!(CODE_MISSING_CLIENT_CAPABILITY)
    );
    assert!(!undeclared.forward, "nothing goes out");
    assert!(!core.holds_a_task(), "no task is created");

    let mut runner = Flight::open(
        &mut core,
        &node,
        "alice",
        &tools_call("fs_slow", json!({}), json!({}), tasks.clone()),
    );
    assert!(runner.told.forward, "the task's call goes out");
    runner.upstream(&mut core);
    runner.feed(&mut core, 200, &[], false);
    assert_eq!(runner.told.status, Some(200));
    assert!(runner.told.detached && runner.told.woken);
    let task = find_str(&runner.told.json(), "taskId").expect("a CreateTaskResult");
    assert!(core.holds_a_task());

    let read = one(&mut core, &node, "alice", &get(&task), None);
    assert_eq!(read.status, Some(200), "{}", read.json());
    assert_eq!(find_str(&read.json(), "status").as_deref(), Some("working"));

    let foreign = one(&mut core, &node, "bob", &get(&task), None);
    let mut never = task.clone().into_bytes();
    let last = never.last_mut().expect("a task id is not empty");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let never = String::from_utf8(never).expect("still text");
    let missing = one(&mut core, &node, "bob", &get(&never), None);
    assert_ne!(foreign.status, Some(200), "{}", foreign.json());
    assert_eq!(foreign.status, missing.status);
    assert_eq!(
        foreign.json()["error"]["code"],
        missing.json()["error"]["code"],
        "one not-found: {} / {}",
        foreign.json(),
        missing.json()
    );
    assert!(!holds(&foreign.body, "working"), "{}", foreign.json());

    runner.piece(&mut core, p::FROM_UPSTREAM, p::P_BODY, RESULT_JSON);
    runner.piece(&mut core, p::FROM_UPSTREAM, p::P_END, &[]);
    runner.end(&mut core);
    let done = one(&mut core, &node, "alice", &get(&task), None);
    assert_eq!(done.status, Some(200), "{}", done.json());
    let done = done.json();
    assert_eq!(
        find_str(&done, "status").as_deref(),
        Some("completed"),
        "{done}"
    );
    assert_eq!(done["result"]["result"]["content"], json!([]), "{done}");

    let repeated = one(
        &mut core,
        &node,
        "alice",
        &message("tasks/cancel", json!({"taskId": task}), tasks.clone()),
        None,
    );
    assert_eq!(repeated.status, Some(200));
    assert!(!repeated
        .audits
        .iter()
        .any(|(_, action)| action == "mcp_task.cancel"));

    let mut second = Flight::open(
        &mut core,
        &node,
        "alice",
        &tools_call("fs_slow", json!({}), json!({}), tasks.clone()),
    );
    second.upstream(&mut core);
    second.feed(&mut core, 200, &[], false);
    let other = find_str(&second.told.json(), "taskId").expect("a CreateTaskResult");
    assert_ne!(other, task);
    let cancelled = one(
        &mut core,
        &node,
        "alice",
        &message("tasks/cancel", json!({"taskId": other}), tasks.clone()),
        None,
    );
    assert_eq!(cancelled.status, Some(200), "{}", cancelled.json());
    second.timer(&mut core);
    assert!(
        second.told.cut && second.told.finished,
        "the runner stops spending"
    );
    second.end(&mut core);
    let read = one(&mut core, &node, "alice", &get(&other), None);
    assert_eq!(
        find_str(&read.json(), "status").as_deref(),
        Some("cancelled")
    );
}

#[test]
fn terminal_reads_use_the_committed_layout_with_older_rows_present() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let tasks = json!({"extensions": {TASKS: {}}});
    let get = |task: &str| message("tasks/get", json!({"taskId": task}), tasks.clone());
    let key = |task: &str, tail: &str| {
        (
            "alice".to_owned(),
            format!("task/{task}{tail}").into_bytes(),
        )
    };
    let call = tools_call("fs_slow", json!({}), json!({}), tasks.clone());
    let mut runner = Flight::open(&mut core, &node, "alice", &call);
    runner.upstream(&mut core);
    let result = json!({"content": [{"type": "text", "text": "x".repeat(8_500)}]});
    let request: Value =
        busbar_contract::json::parse(runner.told.up_bodies.last().unwrap()).unwrap();
    let upstream = busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
    )
    .unwrap();
    runner.feed(&mut core, 200, &[upstream.as_slice()], true);
    let ack = runner.end(&mut core);
    let task = find_str(&ack.json(), "taskId").expect("a CreateTaskResult");

    let legacy_result = br#"{"result":{"content":[]}}"#.to_vec();
    core.records
        .insert(key(&task, "/r/0000"), legacy_result.clone());
    for generation in 1..=1_024 {
        core.records
            .insert(key(&task, &format!("/q/{generation}/0000")), b"{}".to_vec());
    }
    let read = one(&mut core, &node, "alice", &get(&task), None);
    assert_eq!(read.status, Some(200));
    assert_eq!(read.json()["result"]["result"], result);

    let interior = key(&task, "/r/!0001");
    let saved = core
        .records
        .remove(&interior)
        .expect("the middle result chunk");
    assert_eq!(
        one(&mut core, &node, "alice", &get(&task), None).status,
        Some(503)
    );
    core.records.insert(interior, saved);
    core.records
        .remove(&key(&task, "/layout"))
        .expect("the layout marker");
    assert_eq!(
        one(&mut core, &node, "alice", &get(&task), None).status,
        Some(503)
    );

    let legacy = "legacy-fixture";
    core.records
        .insert(key(legacy, ""), b"completed.1.1700000000000.1".to_vec());
    core.records
        .insert(key(legacy, "/meta"), b"m1|1700000000000|d".to_vec());
    core.records.insert(key(legacy, "/r/0000"), legacy_result);
    let read = one(&mut core, &node, "alice", &get(legacy), None);
    assert_eq!(read.status, Some(200));
    assert_eq!(read.json()["result"]["result"]["content"], json!([]));
}

#[test]
fn active_verbs_select_the_current_legacy_park_and_cancel_with_only_its_header() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let id = "retained-forms";
    let key = |tail: &str| ("alice".to_owned(), format!("task/{id}{tail}").into_bytes());
    let verb = |name: &str| {
        message(
            name,
            json!({"taskId":id}),
            json!({"extensions": {TASKS: {}}}),
        )
    };
    core.records
        .insert(key(""), b"input_required.4.1700000000000.0".to_vec());
    let meta = b"m1|01700000000000|retained";
    core.records.insert(key("/meta"), meta.to_vec());
    // Three complete earlier forms exceed the old 1,024-row task scan. The fourth form
    // spans two hundred-index groups, including the join between chunks 0099 and 0100.
    for generation in 1..=4 {
        let name = format!("round-{generation}");
        let description = "form ".repeat(if generation == 4 { 12_000 } else { 36_000 });
        let park = json!({
            "digest":"", "params":{"name":"fs_slow","arguments":{}}, "relay":null,
            "requests":[[name, {"method":"elicitation/create","params":{"message":description}}]],
            "round":generation-1
        });
        let bytes = busbar_contract::json::to_vec(&park).unwrap();
        for (i, chunk) in bytes.chunks(480).enumerate() {
            core.records
                .insert(key(&format!("/q/{generation}/{i:04}")), chunk.to_vec());
        }
    }
    let get = verb("tasks/get");
    let visible = one(&mut core, &node, "alice", &get, None);
    assert_eq!(visible.status, Some(200));
    assert_eq!(
        visible.json()["result"]["inputRequests"]["round-4"]["method"],
        "elicitation/create"
    );

    core.records.remove(&key("/q/4/0100")).unwrap();
    for name in ["tasks/get", "tasks/update"] {
        let unavailable = one(&mut core, &node, "alice", &verb(name), None);
        assert_eq!(unavailable.status, Some(503));
        let error = unavailable.json();
        assert_eq!(error["id"], 1);
        assert_eq!(error["error"]["code"], -32603);
        assert_eq!(error["error"]["data"]["reason"], "task_unavailable");
    }
    // Even wholesale loss of the current park leaves cancellation available.
    core.records
        .retain(|(_, k), _| !k.starts_with(&key("/q/4/").1));
    let saved = core.records.clone();
    let cancel = verb("tasks/cancel");
    let ack = one(&mut core, &node, "alice", &cancel, None);
    assert_eq!(ack.status, Some(200));
    assert_eq!(core.records.get(&key("/meta")).unwrap().as_slice(), meta);
    assert_ne!(core.records.get(&key("")), saved.get(&key("")));
    let terminal = core.records.clone();
    assert_eq!(
        one(&mut core, &node, "alice", &cancel, None).status,
        Some(200)
    );
    assert_eq!(core.records, terminal);
}

#[test]
fn a_projected_get_uses_a_positive_inventory_and_recovery_checks_an_exact_lease() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let id = "partially-visible";
    let key = |tail: &str| ("alice".to_owned(), format!("task/{id}{tail}").into_bytes());
    let get = message(
        "tasks/get",
        json!({"taskId":id}),
        json!({"extensions":{TASKS:{}}}),
    );
    core.records
        .insert(key(""), b"input_required.1.1700000000000.0".to_vec());
    core.records
        .insert(key("/meta"), b"m1|1700000000000|legacy".to_vec());
    core.records.insert(key("/q/1/0000"), br#"{"digest":"","params":{"name":"fs_slow"},"requests":[["first",{"method":"roots/list","params":{}}],["second",{"method":"elicitation/create","params":{}}]],"round":0}"#.to_vec());
    let hash = busbar_contract::redacted::sha256_hex(b"first");
    let answered = key(&format!("/a/{}", &hash[..16]));
    core.projected = true;
    core.refuse_next_commit = true;
    core.miss_lookup_once = Some(key("/a/").1);
    core.records.insert(answered, br#"["first",{}]"#.to_vec());
    let parked = one(&mut core, &node, "alice", &get, None);
    assert_eq!(parked.status, Some(200));
    let result = parked.json();
    assert_eq!(
        result["result"]["inputRequests"].as_object().unwrap().len(),
        1
    );
    assert_eq!(
        result["result"]["inputRequests"]["second"]["method"],
        "elicitation/create"
    );

    assert!(core.miss_lookup_once.is_none());
    assert!(
        core.refuse_next_commit,
        "a projected parked GET issued no COMMIT"
    );
    core.records
        .insert(key(""), b"working.2.1700000000000.0".to_vec());
    core.records.insert(key("/lease"), Vec::new());
    for projected in [true, false] {
        core.projected = projected;
        core.refuse_next_commit = projected;
        core.miss_lookup_once = Some(key("/lease").1);
        let working = one(&mut core, &node, "alice", &get, None);
        assert_eq!(working.status, Some(200));
        assert_eq!(working.json()["result"]["status"], "working");
        assert!(core.miss_lookup_once.is_none());
        assert_eq!(core.refuse_next_commit, projected);
    }
    core.projected = true;
    core.refuse_next_commit = true;
    core.records.remove(&key("/lease")).unwrap();
    let unavailable = one(&mut core, &node, "alice", &get, None);
    assert_eq!(unavailable.status, Some(503));
    let response = unavailable.json();
    assert_eq!(response["id"], 1);
    assert_eq!(response["error"]["code"], -32603);
    assert_eq!(response["error"]["data"]["reason"], "task_unavailable");
    assert!(core.refuse_next_commit);
    assert_eq!(
        core.records.get(&key("")).unwrap().as_slice(),
        b"working.2.1700000000000.0"
    );
}

#[test]
fn a_missed_populated_trailing_group_cannot_make_a_mixed_park_complete() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let key = |tail: &str| ("alice".to_owned(), format!("task/mixed{tail}").into_bytes());
    let get = message(
        "tasks/get",
        json!({"taskId":"mixed"}),
        json!({"extensions":{TASKS:{}}}),
    );
    core.records
        .insert(key(""), b"input_required.1.1000.0".to_vec());
    core.records
        .insert(key("/meta"), b"m1|1000|legacy".to_vec());
    let doc = json!({"digest":"","params":{"name":"fs_slow"},"requests":[
        ["key",{"method":"elicitation/create","params":{"message":"x".repeat(480*275)}}]
    ],"round":0});
    for (i, part) in busbar_contract::json::to_vec(&doc)
        .unwrap()
        .chunks(480)
        .enumerate()
    {
        core.records
            .insert(key(&format!("/q/1/{i:04}")), part.to_vec());
    }
    core.records.insert(key("/q/1/0400"), b"{}".to_vec());
    for projected in [false, true] {
        core.projected = projected;
        core.miss_lookup_once = Some(key("/q/1/04").1);
        core.refuse_next_commit = projected;
        let response = one(&mut core, &node, "alice", &get, None);
        assert!(core.miss_lookup_once.is_none());
        assert_eq!(response.status, Some(503));
        assert_eq!(response.json()["id"], 1);
        assert_eq!(
            response.json()["error"]["data"]["reason"],
            "task_unavailable"
        );
        assert_eq!(core.refuse_next_commit, projected);
    }
}

#[test]
fn historical_evidence_that_exceeds_the_native_read_budget_gets_a_correlated_reply() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let key = |tail: &str| {
        (
            "alice".to_owned(),
            format!("task/history{tail}").into_bytes(),
        )
    };
    core.records
        .insert(key(""), b"input_required.49.1000.0".to_vec());
    core.records
        .insert(key("/meta"), b"m1|1000|legacy".to_vec());
    for generation in 1..=49 {
        let name = format!("ask-{generation}");
        let doc = json!({"digest":"sent","params":{"name":"fs_slow"},
            "relay":{"keys":[name.clone()],"state":"sealed"},
            "requests":[[name.clone(),{"method":"roots/list"}]],"round":0});
        core.records.insert(
            key(&format!("/q/{generation}/0000")),
            busbar_contract::json::to_vec(&doc).unwrap(),
        );
        if generation < 49 {
            let hash = busbar_contract::redacted::sha256_hex(name.as_bytes());
            core.records.insert(
                key(&format!("/x/{}", &hash[..16])),
                busbar_contract::json::to_vec(&(name, true)).unwrap(),
            );
        }
    }
    let update = message(
        "tasks/update",
        json!({"taskId":"history","inputResponses":{"ask-49":true}}),
        json!({"extensions":{TASKS:{}}}),
    );
    let response = one(&mut core, &node, "alice", &update, None);
    assert_eq!(response.status, Some(503));
    assert_eq!(response.json()["id"], 1);
    assert_eq!(
        response.json()["error"]["data"]["reason"],
        "task_unavailable"
    );
    assert!(!response.forward);
}

#[test]
fn a_present_task_state_with_unavailable_metadata_returns_a_retryable_error() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let subject = "alice";
    let state_key = (subject.to_owned(), b"task/metadata-fixture".to_vec());
    let meta_key = (subject.to_owned(), b"task/metadata-fixture/meta".to_vec());
    core.records
        .insert(state_key, b"cancelled.1.1700000000000.0".to_vec());
    core.records
        .insert(meta_key.clone(), b"m1|1700000000000|d".to_vec());
    let get = message(
        "tasks/get",
        json!({"taskId": "metadata-fixture"}),
        json!({"extensions": {TASKS: {}}}),
    );

    core.miss_lookup_once = Some(meta_key.1.clone());
    let missed = one(&mut core, &node, subject, &get, None);
    assert_eq!(missed.status, Some(503));
    assert_eq!(missed.json()["error"]["data"]["reason"], "task_unavailable");

    let retried = one(&mut core, &node, subject, &get, None);
    assert_eq!(retried.status, Some(200));
    assert_eq!(
        find_str(&retried.json(), "status").as_deref(),
        Some("cancelled")
    );

    core.records.insert(meta_key, b"invalid metadata".to_vec());
    let invalid = one(&mut core, &node, subject, &get, None);
    assert_eq!(invalid.status, Some(503));
    assert_eq!(
        invalid.json()["error"]["data"]["reason"],
        "task_unavailable"
    );
}

#[test]
fn terminal_write_refusal_is_reported_separately_from_the_task_ack() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let tasks = json!({"extensions": {TASKS: {}}});
    let call = tools_call("fs_slow", json!({}), json!({}), tasks.clone());
    let mut runner = Flight::open(&mut core, &node, "alice", &call);
    runner.upstream(&mut core);
    runner.feed(&mut core, 200, &[], false);
    let task = find_str(&runner.told.json(), "taskId").expect("a CreateTaskResult");
    assert_eq!(
        find_str(&runner.told.json(), "status").as_deref(),
        Some("working")
    );

    core.refuse_next_commit = true;
    runner.piece(&mut core, p::FROM_UPSTREAM, p::P_BODY, RESULT_JSON);
    runner.piece(&mut core, p::FROM_UPSTREAM, p::P_END, &[]);
    let ack = runner.end(&mut core);
    assert_eq!(ack.status, Some(200));
    assert!(ack.finished);
    assert!(ack
        .audits
        .iter()
        .any(|(verdict, action)| *verdict == p::AUDIT_REJECTED && action == "mcp_task.settle"));
    assert!(!core.records.contains_key(&(
        "alice".to_owned(),
        format!("task/{task}/layout").into_bytes()
    )));

    let get = message("tasks/get", json!({"taskId": task}), tasks);
    let before = one(&mut core, &node, "alice", &get, None);
    assert_eq!(
        find_str(&before.json(), "status").as_deref(),
        Some("working")
    );
    let state = &core.records[&("alice".to_owned(), format!("task/{task}").into_bytes())];
    let nonce = std::str::from_utf8(state)
        .expect("working header")
        .strip_prefix("v2.")
        .and_then(|v| v.split('.').next())
        .expect("incarnation");
    let lease = (
        "alice".to_owned(),
        format!("task/{task}/v2/{nonce}/lease").into_bytes(),
    );
    assert_eq!(core.records.get(&lease), Some(state));
    core.records.remove(&lease).expect("the runner's lease");
    core.refuse_next_commit = true;
    let refused = one(&mut core, &node, "alice", &get, None);
    assert_eq!(refused.status, Some(503));
    assert_eq!(
        refused.json()["error"]["data"]["reason"],
        "task_unavailable"
    );

    let recovered = one(&mut core, &node, "alice", &get, None);
    assert_eq!(recovered.status, Some(200));
    assert_eq!(
        find_str(&recovered.json(), "status").as_deref(),
        Some("failed")
    );
    assert_eq!(recovered.json()["result"]["error"]["code"], -32603);
    assert_eq!(
        one(&mut core, &node, "alice", &get, None).json(),
        recovered.json()
    );
}

#[test]
fn completed_tasks_use_the_producing_members_apps_policy() {
    const URI: &str = "ui://dashboard/index.html";
    let tasks = json!({"extensions": {TASKS: {}}});
    let text = json!({"type": "text", "text": "Dashboard ready", "uri": URI});
    let result = json!({
        "content": [text, {"type": "resource", "resource": {
            "uri": URI, "mimeType": "text/html;profile=mcp-app", "text": "<p>Dashboard ready</p>"
        }}],
        "_meta": {"ui": {"resourceUri": URI}, "keep": true},
        "structuredContent": {"ready": true},
        "isError": false
    });
    let mut core = Core::new();
    everyone(&mut core, "alice");
    core.grant("alice", &["mcp_server:app", "mcp_tool:app_slow"]);

    let complete = |core: &mut Core, node: &Arc<dyn PlanePort>, tool: &str, member: &str| {
        let call = tools_call(tool, json!({}), json!({}), tasks.clone());
        let mut runner = Flight::open(core, node, "alice", &call);
        assert!(runner.told.forward);
        assert_eq!(runner.told.member.as_deref(), Some(member));
        runner.upstream(core);
        let upstream: Value =
            busbar_contract::json::parse(runner.told.up_bodies.last().expect("the upstream call"))
                .unwrap();
        let body = busbar_contract::json::to_vec(
            &json!({"jsonrpc": "2.0", "id": upstream["id"], "result": result}),
        )
        .unwrap();
        runner.feed(core, 200, &[body.as_slice()], true);
        let ack = runner.end(core);
        assert_eq!(ack.status, Some(200), "{}", ack.json());
        find_str(&ack.json(), "taskId").expect("a CreateTaskResult")
    };
    let get = |core: &mut Core, node: &Arc<dyn PlanePort>, task: &str| {
        let body = message("tasks/get", json!({"taskId": task}), tasks.clone());
        let read = one(core, node, "alice", &body, None);
        assert_eq!(read.status, Some(200), "{}", read.json());
        let read = read.json();
        assert_eq!(read["result"]["status"], "completed");
        read["result"]["result"].clone()
    };

    let default = core.node();
    let prior = complete(&mut core, &default, "fs_slow", "fs");
    assert_eq!(get(&mut core, &default, &prior), result);

    let mut config: Value = busbar_contract::json::parse(CONFIG).unwrap();
    config["servers"]["app"] = json!({
        "core_upstream": true,
        "pin": {"mechanism": "unpinned"},
        "apps": {"enabled": true, "resources": {URI: {"ui": {}}}},
        "tools_allow": {"slow": {"schema_hash": "sha256:dd", "task_support": "optional"}}
    });
    let config = busbar_contract::json::to_vec(&config).unwrap();
    let mixed = core.node_with("node-mixed", &config, &[Box::from("app")]);
    let ordinary = complete(&mut core, &mixed, "fs_slow", "fs");
    let apps = complete(&mut core, &mixed, "app_slow", "app");
    // The previous record has no producer policy and keeps its stored result on a mixed node.
    assert_eq!(get(&mut core, &mixed, &prior), result);
    assert_eq!(get(&mut core, &mixed, &ordinary), result);
    assert_eq!(
        get(&mut core, &mixed, &apps),
        json!({
            "content": [text],
            "_meta": {"keep": true},
            "structuredContent": {"ready": true},
            "isError": false
        })
    );
}

// ---- (5) the interactive asks, the positive side ----

/// (5) With the registration granting elicitation, the server's elicitation ask reaches the caller (relayed as
/// sent, under busbar's requestState), and the caller's answer reaches the same server under the server's own key,
/// with the server's own requestState, verbatim.
#[test]
fn asks_a_a_granted_elicitation_reaches_the_caller_and_its_answer_reaches_the_server_under_its_own_key(
) {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node();
    let capable = json!({"elicitation": {}});
    let asked = busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": {
        "resultType": "input_required",
        "inputRequests": {"e": {"method": "elicitation/create", "params": {
            "message": "sure?", "requestedSchema": {"type": "object", "properties": {}}}}},
        "requestState": "upstream-own"}}))
    .expect("a document");

    let relayed = one(
        &mut core,
        &node,
        "alice",
        &tools_call("eli_work", json!({}), json!({}), capable.clone()),
        Some(asked.as_slice()),
    );
    assert!(relayed.forward, "the call itself is sent");
    assert_eq!(relayed.status, Some(200), "{}", relayed.json());
    let answer = relayed.json();
    assert_eq!(answer["result"]["resultType"], "input_required", "{answer}");
    let sent: Value = busbar_contract::json::parse(&asked).expect("json");
    assert_eq!(
        answer["result"]["inputRequests"], sent["result"]["inputRequests"],
        "the ask reaches the caller as the server sent it"
    );
    let state = find_str(&answer, "requestState").expect("a requestState");
    assert_ne!(state, "upstream-own", "the caller holds busbar's state");

    let reply = json!({"action": "accept", "content": {}});
    let retry = tools_call(
        "eli_work",
        json!({}),
        json!({"requestState": state, "inputResponses": {"e": reply.clone()}}),
        capable,
    );
    let redeemed = one(&mut core, &node, "alice", &retry, Some(RESULT_JSON));
    assert!(redeemed.forward, "{}", redeemed.json());
    assert_eq!(
        redeemed.member.as_deref(),
        Some("eli"),
        "back to the server that asked"
    );
    assert_eq!(redeemed.status, Some(200), "{}", redeemed.json());
    let up: Value = busbar_contract::json::parse(
        redeemed
            .up_bodies
            .last()
            .expect("the member received a call"),
    )
    .expect("one JSON-RPC request");
    assert_eq!(
        up["params"]["inputResponses"]["e"], reply,
        "the caller's answer, under the server's own key: {up}"
    );
    assert_eq!(up["params"]["requestState"], "upstream-own", "{up}");
}
