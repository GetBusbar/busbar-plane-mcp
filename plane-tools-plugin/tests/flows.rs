// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The flows of ABI-MIN3-INTERFACE section 14's plane cases for this plane (C-MCP-ASK, C-MCP-ARGGUARD,
//! C-LINE-CARRIER, C-MCP-TASKS, the prompt ask and core's connect URL), driven through the SDK's safe test host: the
//! plane image is admitted and opened by `busbar_plugin_test::suites::harness::Harness` and driven through its
//! `PlanePort` exactly as the kernel's session task drives it (request, FROM_CORE answers, `upstream`,
//! FROM_UPSTREAM pieces, timers, `end`). No `unsafe`.
//!
//! The generic `suites::plane` driver serves LOOKUP, STORE, DELETE, ENTITLE and JUDGE in the instance scope
//! only (it refuses LK_CALLER, TRUST, COMMIT and CONNECT, which it leaves to dedicated cases), and runs each case
//! in one go. These flows need all of those and more than one node over one store, so this file plays the
//! rest of core itself: the records of every node in one table scoped per verified subject (LK_CALLER,
//! REC_CALLER), predicated COMMITs, the trust book's verdicts, a caller-mode exchange refused for want of a
//! connection, and the destinations the egress guard refuses. The plane states no CONNECT (core owns a caller's
//! upstream connection): one stated is an unserved intent and fails the flow. `tests/suites.rs` keeps the SDK's own plane and migrate suites.
//!
//! What only core's ledger can show (DETACH/SIGNAL fan-out across replicas, the channel's slot table, a
//! decode FAULT) is core's side of the same cases (`busbar-plugin-test/tests/c_mcp_*.rs`).

use busbar_contract::json::{JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::json::{json, Value};
use busbar_plugin_abi::plane as p;
use busbar_plugin_abi::records::{
    commit, tag as generic, RecDelRec, RecPredRec, RecPutRec, Records, Reply, Writer,
};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_abi::vocab::route1;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::codec::plane::{
    encode_chan_attach, encode_committed, encode_entitle_answers, encode_judged,
    encode_lookup_hits, encode_refusal, encode_trust_answers, encode_upstream_head,
};
use busbar_ports::plane::{PlaneIn, PlaneOut, PlanePort, PlaneSession, TargetIn, TrustAnswer};
use busbar_ports::{FactRef, PortError};

/// What core writes in `PlaneReq.auth` for a verified holder on a data route: the mask its caller class
/// stands for (`route1::caller_mask`, the one class-to-mask rule; the plane states classes, never a mask).
const HOLDER_MASK: u32 = route1::caller_mask(p::CALLER_HOLDER, 0);

/// `describe::id` (the ids `PlaneReq.route` carries): the endpoint and the process's line carrier.
const ROUTE_MCP: u32 = 2;
const ROUTE_LINE: u32 = 4;

/// The members: `fs` over http (core's upstream) with a tool that asks its caller, a tool that may run as a
/// task and a prompt that asks its caller; `gh`, bound to each caller's own connection.
const CONFIG: &[u8] = br#"{"format": 2, "servers": {
  "fs": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {
      "read_file": {"schema_hash": "sha256:aa", "input_schema": {"type": "object", "properties": {"url": {"type": "string", "format": "uri"}}}},
      "confirm": {"schema_hash": "sha256:cc", "ask_caller": [{"ok": {"method": "elicitation/create", "params": {"message": "sure?"}}}]},
      "slow": {"schema_hash": "sha256:dd", "task_support": "optional"}},
    "prompts_allow": {
      "greet": {"template": "Hello"},
      "careful": {"template": "Careful now", "ask_caller": [{"ok": {"method": "elicitation/create", "params": {"message": "sure?"}}}]}}},
  "gh": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {"issues": {"schema_hash": "sha256:ee"}}},
  "kid": {"core_upstream": true, "transport": "stdio", "pin": {"mechanism": "unpinned"}, "grants": {"sampling": true},
    "tools_allow": {"work": {"schema_hash": "sha256:ff"}}}}}"#;

/// The tasks extension a caller declares to be answered with a task.
const TASKS: &str = "io.modelcontextprotocol/tasks";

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
            other => panic!("flows: a COMMIT carried record {other:#x}"),
        }
    }
    owned
}

/// What one answer (a request, an upstream, a piece or an end) told core to do, owned.
#[derive(Default)]
struct Told {
    status: Option<u16>,
    body: Vec<u8>,
    ended: bool,
    forward: bool,
    member: Option<String>,
    lookups: Vec<(u32, Vec<u8>)>,
    stores: Vec<(u32, Vec<u8>, Vec<u8>)>,
    deletes: Vec<(u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    judges: Vec<(u32, String)>,
    /// Every JUDGE the plane stated, answered or not.
    judged: usize,
    trusts: Vec<(u32, String, Option<String>)>,
    commits: Vec<(u32, Vec<Op>)>,
    exchanges: Vec<u32>,
    detached: bool,
    woken: bool,
    finished: bool,
    cut: bool,
    /// The exchange a CHANNEL asked to attach, and the messages written to the channel (flags, bytes).
    channel: Option<u32>,
    sent: Vec<(u32, Vec<u8>)>,
    audits: Vec<(u32, String, String)>,
    emitted: Vec<(u64, Vec<u8>)>,
    unserved: Vec<&'static str>,
    /// The client response's head fields, in order (`Header` items).
    headers: Vec<(String, Vec<u8>)>,
    /// The last DEMUX the plane stated: (slot, flags).
    demux: Option<(u64, u32)>,
    /// The bodies of the requests written to members (`UpBody`).
    up_bodies: Vec<Vec<u8>>,
    /// Every EXPECT the plane stated beside a FORWARD: (class, amount, scale).
    expects: Vec<(String, u64, u32)>,
    /// How many ATTEMPT records the plane stated.
    attempts: usize,
}

impl Told {
    fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Respond { status } => self.status = Some(status),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ended = true,
            PlaneOut::Forward { .. } => self.forward = true,
            PlaneOut::Want(code, FactRef::Text(member))
            | PlaneOut::Fact(code, FactRef::Text(member))
                if code == p::W_UPSTREAM =>
            {
                self.member = Some(member.to_owned());
            }
            PlaneOut::Lookup { flags, key, .. } => self.lookups.push((flags, key.to_vec())),
            PlaneOut::Store {
                flags, key, value, ..
            } => self.stores.push((flags, key.to_vec(), value.to_vec())),
            PlaneOut::Delete { flags, key } => self.deletes.push((flags, key.to_vec())),
            PlaneOut::Entitle { check, grant } => self.entitles.push((check, grant.to_owned())),
            PlaneOut::Judge { check, dest, .. } => {
                self.judged += 1;
                self.judges.push((check, dest.to_owned()));
            }
            PlaneOut::Trust {
                check, party, item, ..
            } => self.trusts.push((
                check,
                party.to_owned(),
                item.map(|(name, _)| name.to_owned()),
            )),
            PlaneOut::Commit { check, ops } => self.commits.push((check, ops_of(ops))),
            // A caller's upstream connection is core's: a plane that states CONNECT fails every flow.
            PlaneOut::Connect { .. } => self.unserved.push("CONNECT"),
            PlaneOut::UpNew { exchange, .. } => self.exchanges.push(exchange),
            PlaneOut::Detach { .. } => self.detached = true,
            PlaneOut::WakeAt(_) => self.woken = true,
            PlaneOut::Finish => self.finished = true,
            PlaneOut::UpCut => self.cut = true,
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            PlaneOut::Emit { carrier, bytes } => self.emitted.push((carrier, bytes.to_vec())),
            // Nor does it ask core for a credential, in the retired form (MINT) or its 1.6 successor
            // (I_ISSUE_FOR_RESOURCE): the MCP plane issues nothing, so either fails every case.
            PlaneOut::Mint { .. } => self.unserved.push("MINT"),
            PlaneOut::IssueForResource { .. } => self.unserved.push("I_ISSUE_FOR_RESOURCE"),
            PlaneOut::Sign { .. } => self.unserved.push("SIGN"),
            PlaneOut::Channel { exchange, .. } => self.channel = Some(exchange),
            PlaneOut::ExMsg { flags, bytes, .. } => self.sent.push((flags, bytes.to_vec())),
            PlaneOut::Work { .. } => self.unserved.push("WORK"),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::Demux { slot, flags, .. } => self.demux = Some((slot, flags)),
            PlaneOut::UpBody(bytes) => self.up_bodies.push(bytes.to_vec()),
            PlaneOut::Attempt { .. } => self.attempts += 1,
            PlaneOut::Expect {
                class,
                amount,
                scale,
            } => self.expects.push((class.to_owned(), amount, scale)),
            _ => {}
        }
    }

    fn absorb(&mut self, next: Told) {
        self.status = next.status.or(self.status);
        self.body.extend(next.body);
        self.ended |= next.ended;
        self.forward |= next.forward;
        self.member = next.member.or(self.member.take());
        self.lookups.extend(next.lookups);
        self.stores.extend(next.stores);
        self.deletes.extend(next.deletes);
        self.entitles.extend(next.entitles);
        self.judges.extend(next.judges);
        self.judged += next.judged;
        self.trusts.extend(next.trusts);
        self.commits.extend(next.commits);
        self.exchanges.extend(next.exchanges);
        self.detached |= next.detached;
        self.woken |= next.woken;
        self.finished |= next.finished;
        self.cut |= next.cut;
        self.channel = next.channel.or(self.channel);
        self.sent.extend(next.sent);
        self.audits.extend(next.audits);
        self.emitted.extend(next.emitted);
        self.unserved.extend(next.unserved);
        self.headers.extend(next.headers);
        self.demux = next.demux.or(self.demux);
        self.up_bodies.extend(next.up_bodies);
        self.attempts += next.attempts;
        self.expects.extend(next.expects);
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

/// The scope a record lives in: the verified subject's for LK_CALLER / REC_CALLER, the instance's otherwise.
fn scope(caller: bool, subject: &str) -> String {
    if caller {
        subject.to_owned()
    } else {
        String::new()
    }
}

/// The rest of core: one store under every node, the grants, the trust book, the guard.
struct Core {
    harness: Harness,
    records: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    grants: BTreeSet<(String, String)>,
    distrust: BTreeMap<(String, String), u32>,
    refused: BTreeSet<String>,
    /// Whether a member answers a look (verify-on-call's `tools/list` ahead of a call) by itself, its answer set
    /// aside so the call reads as the attempt ([`Flight::reach`]); the verify-on-call cases turn it off and drive
    /// the look themselves.
    answers_looks: bool,
}

impl Core {
    fn new() -> Core {
        let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new())
            .unwrap_or_else(|refusal| panic!("flows: the image was refused: {refusal:?}"));
        Core {
            harness,
            records: BTreeMap::new(),
            grants: BTreeSet::new(),
            distrust: BTreeMap::new(),
            refused: BTreeSet::new(),
            answers_looks: true,
        }
    }

    /// One plane instance (a node); two opened from one core are two replicas over one store.
    fn node(&self, name: &str) -> Arc<dyn PlanePort> {
        self.open(name, CONFIG)
    }

    /// One plane instance (a node) over `config`.
    fn open(&self, name: &str, config: &[u8]) -> Arc<dyn PlanePort> {
        // IF §12.7: caller bindings are core inputs, never operator settings.
        let caller_upstreams = [Box::<str>::from("gh")];
        let mut spec = self.harness.spec(name, config);
        spec.caller_upstreams = &caller_upstreams;
        self.harness
            .block_on(self.harness.registry().open_plane(
                &spec,
                &self.harness.needs_arc(),
                &self.harness.refs_arc(),
            ))
            .unwrap_or_else(|error| panic!("flows: open {name}: {error:?}"))
    }

    fn grant(&mut self, subject: &str, grants: &[&str]) {
        for grant in grants {
            self.grants
                .insert((subject.to_owned(), (*grant).to_owned()));
        }
    }

    fn apply_writes(&mut self, subject: &str, told: &mut Told) {
        for (flags, key, value) in told.stores.drain(..) {
            // Core refuses an instance-wide host-chain write on a data unit (Task::checked): the plane
            // never states one.
            assert_eq!(
                flags & p::LK_CHAIN,
                0,
                "the plane stated an LK_CHAIN STORE of {:?}",
                String::from_utf8_lossy(&key)
            );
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
                    other => panic!("flows: predicate {other}"),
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
            for (index, (lookup_flags, key)) in told.lookups.iter().enumerate() {
                let at = scope(lookup_flags & p::LK_CALLER != 0, subject);
                let index = index as u32;
                for ((s, k), v) in &self.records {
                    let hit = *s == at
                        && if lookup_flags & p::LK_PREFIX != 0 {
                            k.starts_with(key)
                        } else {
                            k == key
                        };
                    if hit {
                        hits.push((index, k.clone(), v.clone()));
                    }
                }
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
                .map(|(check, dest)| {
                    let verdict = if self.refused.contains(dest) {
                        p::DEST_INTERNAL
                    } else {
                        p::DEST_ALLOWED
                    };
                    (*check, verdict)
                })
                .collect();
            encode_judged(&mut reply, &answers).expect("verdicts fit");
        }
        if !told.trusts.is_empty() {
            flags |= p::P_TRUST;
            let answers: Vec<TrustAnswer<'_>> = told
                .trusts
                .iter()
                .map(|(check, party, item)| TrustAnswer {
                    check: *check,
                    verdict: item
                        .as_ref()
                        .and_then(|item| self.distrust.get(&(party.clone(), item.clone())))
                        .copied()
                        .unwrap_or(p::DISTRUST_NONE),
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
                .map(|(check, ops)| (*check, self.commit(subject, ops), 0, 0))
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
        .unwrap_or_else(|error| panic!("flows: piece(FROM_CORE): {}", why(&error)));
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
        panic!("flows: the plane kept asking core after 64 rounds");
    }
}

fn why(error: &PortError) -> String {
    match error {
        PortError::Refused { code, text, .. } => format!("REFUSED {code}: {text}"),
        PortError::Failed { code, text, .. } => format!("FAILED {code}: {text}"),
        PortError::Call(error) => format!("call error: {error:?}"),
    }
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

fn meta(capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    })
}

/// One JSON-RPC request with `params` (its `_meta` added).
fn message(method: &str, mut params: Value, capabilities: Value) -> Vec<u8> {
    params["_meta"] = meta(capabilities);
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

/// One session in flight on one node.
struct Flight {
    port: Arc<dyn PlanePort>,
    session: Option<PlaneSession>,
    subject: String,
    told: Told,
}

impl Flight {
    /// One POST to the endpoint (or one line of carrier `carrier` on the line route), as `subject`.
    fn open(
        core: &mut Core,
        port: &Arc<dyn PlanePort>,
        subject: &str,
        route: u32,
        carrier: u64,
        body: &[u8],
    ) -> Flight {
        let who = identity(subject);
        let heads = headers();
        let req = PlaneIn {
            route,
            flags: 0,
            auth: HOLDER_MASK,
            method: "POST",
            path: "/mcp",
            query: "",
            headers: &heads,
            identity: &who,
            request_id: 1,
            carrier,
            work: "",
            ticket_record: &[],
        };
        let mut told = Told::default();
        let opened = port.request(&req, body, &mut |out| told.take(out));
        let mut session = match opened {
            Ok(session) => session,
            Err(error) => panic!("flows: request refused with no session: {}", why(&error)),
        };
        core.settle(&**port, &mut session, subject, &mut told);
        Flight {
            port: Arc::clone(port),
            session: Some(session),
            subject: subject.to_owned(),
            told,
        }
    }

    fn session(&mut self) -> &mut PlaneSession {
        self.session.as_mut().expect("the session is open")
    }

    /// Core's walk reached the member the plane named: `upstream` for attempt 0.
    fn upstream(&mut self, core: &mut Core) {
        self.reach(core, false);
    }

    /// Core's walk reached a stdio member the plane named: its channel is prepared by the plane's
    /// `channel` callback (slot 10, M_CHANNEL), never by `upstream` (#22).
    fn channel(&mut self, core: &mut Core) {
        self.reach(core, true);
    }

    fn reach(&mut self, core: &mut Core, channel: bool) {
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
            // No host-prepared resource records: this target carries no resource authority.
            admission: &[],
        };
        let port = Arc::clone(&self.port);
        let mut told = Told::default();
        let reached = if channel {
            port.channel(self.session(), &target, &mut |out| told.take(out))
        } else {
            port.upstream(self.session(), &target, &mut |out| told.take(out))
        };
        reached.unwrap_or_else(|error| {
            let call = if channel { "channel" } else { "upstream" };
            panic!("flows: {call}: {}", why(&error))
        });
        let subject = self.subject.clone();
        core.settle(&*port, self.session(), &subject, &mut told);
        if !channel && core.answers_looks && is_look(&told) {
            // VERIFY-ON-CALL (docs/mcp.md): the attempt lists the member's tools before the call. The member
            // answers its live list (this core's `distrust` holds the verdicts), the look's own request is set
            // aside, and what follows it (the call, on its own exchange) is the attempt.
            let mut call = self.answered(core, 0, 200, &[LISTED], true);
            call.exchanges.retain(|exchange| *exchange != LOOK_CALL);
            self.told.absorb(call);
            return;
        }
        self.told.absorb(told);
    }

    /// The member's answer on `exchange`: a head with `status`, then `pieces` as body, then (with `end`) its end.
    fn feed(&mut self, core: &mut Core, exchange: u32, status: u16, pieces: &[&[u8]], end: bool) {
        let told = self.answered(core, exchange, status, pieces, end);
        self.told.absorb(told);
    }

    /// What the plane told core across the member's answer on `exchange` ([`Self::feed`]).
    fn answered(
        &mut self,
        core: &mut Core,
        exchange: u32,
        status: u16,
        pieces: &[&[u8]],
        end: bool,
    ) -> Told {
        let mut all = Told::default();
        let mut head = Reply::new();
        encode_upstream_head(&mut head, status, &[], None, None).expect("a head fits");
        let mut steps: Vec<(u32, Vec<u8>)> = vec![(p::P_HEAD, head.as_bytes().to_vec())];
        steps.extend(pieces.iter().map(|piece| (p::P_BODY, piece.to_vec())));
        if end {
            steps.push((p::P_END, Vec::new()));
        }
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        for (flags, bytes) in steps {
            let mut told = Told::default();
            port.piece(
                self.session(),
                p::FROM_UPSTREAM,
                exchange,
                flags,
                &bytes,
                &mut |out| told.take(out),
            )
            .unwrap_or_else(|error| panic!("flows: piece(FROM_UPSTREAM): {}", why(&error)));
            core.settle(&*port, self.session(), &subject, &mut told);
            all.absorb(told);
        }
        all
    }

    /// Core attached the CHANNEL the plane asked for: the member's child (its generation 1) at `slot`, a fresh
    /// child the plane must greet.
    fn attach(&mut self, core: &mut Core, slot: u64) {
        let exchange = self.told.channel.expect("the plane asked for a channel");
        let mut attach = Reply::new();
        encode_chan_attach(&mut attach, 1, slot, true, &[]).expect("an attachment fits");
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_CORE,
            exchange,
            p::P_CHANNEL,
            attach.as_bytes(),
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(P_CHANNEL): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }

    /// One message from the member's child on the attached exchange (core's demux gave it to this session).
    fn child(&mut self, core: &mut Core, message: &[u8]) {
        let exchange = self.told.channel.expect("a channel is attached");
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_UPSTREAM,
            exchange,
            p::P_TEXT | p::P_FIN,
            message,
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(FROM_UPSTREAM text): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }

    /// The session's WAKE_AT time passed.
    fn timer(&mut self, core: &mut Core) {
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_CORE,
            0,
            p::P_TIMER,
            &[],
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(P_TIMER): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }

    /// The request is over: `end`, and what the plane asked for in it.
    fn end(mut self, core: &mut Core) -> Told {
        let session = self.session.take().expect("the session is open");
        let mut last = Told::default();
        self.port
            .end(session, &mut |out| last.take(out))
            .unwrap_or_else(|error| panic!("flows: end: {}", why(&error)));
        core.apply_writes(&self.subject, &mut last);
        self.told.absorb(last);
        assert!(
            self.told.unserved.is_empty(),
            "flows: the plane asked core for {:?}",
            self.told.unserved
        );
        self.told
    }
}

/// One whole stateless request: its member (if FORWARDed) answers exchange 0 with `answer`.
fn one(
    core: &mut Core,
    port: &Arc<dyn PlanePort>,
    subject: &str,
    body: &[u8],
    answer: Option<&[u8]>,
) -> Told {
    let mut flight = Flight::open(core, port, subject, ROUTE_MCP, 0, body);
    if flight.told.forward && flight.told.status.is_none() {
        flight.upstream(core);
        if let Some(answer) = answer {
            flight.feed(core, 0, 200, &[answer], true);
        }
    }
    flight.end(core)
}

fn everyone(core: &mut Core, subject: &str) {
    core.grant(
        subject,
        &[
            "mcp_server:fs",
            "mcp_server:gh",
            "mcp_tool:fs_read_file",
            "mcp_tool:fs_confirm",
            "mcp_tool:fs_slow",
            "mcp_tool:fs_greet",
            "mcp_tool:fs_careful",
            "mcp_tool:gh_issues",
            "mcp_server:kid",
            "mcp_tool:kid_work",
        ],
    );
}

// ---- C-MCP-ASK (IF section 14, round 15) ----

/// (a) an elicitation ask answers `InputRequiredResult` with a requestState, kept as a record in the asking
/// caller's scope; (b) the retry redeems it once (COMMIT with PRED_PRESENT) and the call goes out; (d) the same
/// state presented again is spent; (c) another subject presenting it misses (LK_CALLER).
#[test]
fn c_mcp_ask_a_b_c_d_an_ask_is_a_record_redeemed_once_by_its_own_caller() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    everyone(&mut core, "mallory");
    let node = core.node("node-a");
    let asked = one(
        &mut core,
        &node,
        "alice",
        &tools_call(
            "fs_confirm",
            json!({}),
            json!({}),
            json!({"elicitation": {}}),
        ),
        None,
    );
    assert_eq!(asked.status, Some(200));
    let answer = asked.json();
    assert_eq!(answer["result"]["resultType"], "input_required", "{answer}");
    let state = find_str(&answer, "requestState").expect("a requestState");
    assert!(
        core.records
            .keys()
            .any(|(s, k)| s == "alice" && k == format!("ask/{state}").as_bytes()),
        "the state is a record in alice's scope"
    );

    let retry = tools_call(
        "fs_confirm",
        json!({}),
        json!({"requestState": state, "inputResponses": {"ok": {"action": "accept"}}}),
        json!({"elicitation": {}}),
    );
    let stolen = one(&mut core, &node, "mallory", &retry, None);
    assert_eq!(stolen.status, Some(400), "another subject's retry misses");
    let resumed = one(
        &mut core,
        &node,
        "alice",
        &retry,
        Some(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#),
    );
    assert!(resumed.forward, "the redeemed call goes out");
    assert_eq!(resumed.status, Some(200));
    let spent = one(&mut core, &node, "alice", &retry, None);
    assert_eq!(spent.status, Some(400), "a state is redeemed once");
}

/// (f) a tampered or unknown requestState is refused the same way, without a store write.
#[test]
fn c_mcp_ask_f_an_unknown_state_is_refused_without_a_write() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    for state in ["spent", "expired", "dGFtcGVyZWQ"] {
        let body = tools_call(
            "fs_confirm",
            json!({}),
            json!({"requestState": state, "inputResponses": {"ok": {"action": "accept"}}}),
            json!({"elicitation": {}}),
        );
        let told = one(&mut core, &node, "alice", &body, None);
        assert_eq!(told.status, Some(400));
        assert!(!told.forward);
    }
    assert!(core.records.is_empty(), "nothing was written");
}

// ---- busbar's own ask before a prompt renders ----

/// A prompt whose operator asks its caller first answers `input_required` (no longer 501), and the retry that
/// answers the ask redeems the state once and is answered the rendered prompt.
#[test]
fn a_prompt_that_asks_its_caller_asks_then_renders() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let asked = one(
        &mut core,
        &node,
        "alice",
        &message(
            "prompts/get",
            json!({"name": "fs_careful"}),
            json!({"elicitation": {}}),
        ),
        None,
    );
    assert_eq!(asked.status, Some(200));
    let answer = asked.json();
    assert_eq!(answer["result"]["resultType"], "input_required", "{answer}");
    assert!(asked
        .audits
        .iter()
        .any(|(_, action, resource)| action == "mcp.caller_ask"
            && resource == "mcp_prompt:fs_careful"));
    let state = find_str(&answer, "requestState").expect("a requestState");

    let retry = message(
        "prompts/get",
        json!({"name": "fs_careful", "requestState": state, "inputResponses": {"ok": {"action": "accept"}}}),
        json!({"elicitation": {}}),
    );
    let rendered = one(&mut core, &node, "alice", &retry, None);
    assert_eq!(rendered.status, Some(200));
    let answer = rendered.json();
    assert!(answer["result"]["messages"].is_array(), "{answer}");
    assert!(
        !core.records.keys().any(|(_, k)| k.starts_with(b"ask/")),
        "the state was redeemed"
    );
    let again = one(&mut core, &node, "alice", &retry, None);
    assert_eq!(again.status, Some(400), "and is spent");

    // A prompt that asks nothing renders at once.
    let plain = one(
        &mut core,
        &node,
        "alice",
        &message("prompts/get", json!({"name": "fs_greet"}), json!({})),
        None,
    );
    assert_eq!(plain.status, Some(200));
}

// ---- C-MCP-ARGGUARD (IF section 14, round 16) ----

/// A call whose arguments name a refused destination never reaches the member: one JUDGE per destination,
/// and a refusing verdict answers the call itself (the member's scripted answer stays unread).
#[test]
fn c_mcp_argguard_a_refused_destination_never_reaches_the_member() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    for (url, host) in [
        ("http://169.254.169.254/latest/meta-data", "169.254.169.254"),
        ("http://10.0.0.5:8080/x", "10.0.0.5"),
    ] {
        // JUDGE takes host[:port], while the tool argument remains the full URL.
        core.refused.insert(host.to_owned());
        let body = tools_call("fs_read_file", json!({"url": url}), json!({}), json!({}));
        let told = one(&mut core, &node, "alice", &body, None);
        assert!(told.judged >= 1, "{url} is judged");
        assert!(!told.forward, "{url} never reaches the member");
        assert!(told.status.is_some());
    }
}

/// A public destination passes: the call reaches the member and its answer is the client's.
#[test]
fn c_mcp_argguard_b_a_public_destination_reaches_the_member() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let told = one(
        &mut core,
        &node,
        "alice",
        &body,
        Some(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#),
    );
    assert!(told.forward);
    assert_eq!(told.member.as_deref(), Some("fs"));
    assert_eq!(told.status, Some(200));
}

/// A tool the trust book holds quarantined is refused fail-closed: its stale server is re-verified first (the
/// look asks only for the live tool list), the book still refuses the sighting, and nothing of the call is sent.
#[test]
fn a_quarantined_tool_is_refused_fail_closed() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    core.distrust.insert(
        ("fs".to_owned(), "read_file".to_owned()),
        p::DISTRUST_QUARANTINED,
    );
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let told = one(&mut core, &node, "alice", &body, None);
    assert_eq!(
        told.status,
        Some(403),
        "{}",
        String::from_utf8_lossy(&told.body)
    );
    assert!(
        String::from_utf8_lossy(&told.body).contains("quarantined"),
        "the refusal names the quarantine: {}",
        String::from_utf8_lossy(&told.body)
    );
    assert!(told.exchanges.is_empty(), "no exchange carried the call");
    assert!(
        told.up_bodies
            .iter()
            .all(|b| !String::from_utf8_lossy(b).contains("tools/call")),
        "only the tool list was asked for"
    );
}

/// A drifted tool is re-verified on every call under `verify_ttl: 0s` and refused each time: repeated calls
/// never lift the refusal, and none of them is sent (docs/mcp.md "The trust lifecycle").
#[test]
fn a_drifted_tool_is_re_verified_and_refused_on_every_call() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let mut strict: Value = busbar_contract::json::parse(CONFIG).expect("CONFIG is one document");
    strict["servers"]["fs"]["verify_ttl"] = json!("0s");
    let strict = strict.to_string().into_bytes();
    let node = core.open("node-a", &strict);
    core.distrust.insert(
        ("fs".to_owned(), "read_file".to_owned()),
        p::DISTRUST_CHANGED,
    );
    // The cases drive the look themselves: the member's own tool list is what is read on each call.
    core.answers_looks = false;
    for round in 0..2 {
        let body = tools_call(
            "fs_read_file",
            json!({"url": "https://example.com/readme"}),
            json!({}),
            json!({}),
        );
        let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
        assert!(
            flight.told.forward && flight.told.status.is_none(),
            "call {round}: a drifted tool whose server is due is admitted on a look, not refused from the last sighting"
        );
        flight.upstream(&mut core);
        assert_eq!(
            flight.told.up_bodies.len(),
            1,
            "call {round}: one request is out"
        );
        let listing = String::from_utf8_lossy(&flight.told.up_bodies[0]).into_owned();
        assert!(
            listing.contains("tools/list") && !listing.contains("tools/call"),
            "call {round}: the drifted server's live tool list is read again: {listing}"
        );
        flight.feed(&mut core, 0, 200, &[FS_TOOLS], true);
        let told = flight.end(&mut core);
        assert_eq!(
            told.status,
            Some(403),
            "call {round}: {}",
            String::from_utf8_lossy(&told.body)
        );
        assert!(
            told.exchanges.is_empty(),
            "call {round}: no exchange carried the call"
        );
        assert_eq!(
            told.up_bodies.len(),
            1,
            "call {round}: only the tool list was asked for"
        );
    }
}

// ---- VERIFY-ON-CALL (docs/mcp.md "The trust lifecycle") ----

/// The exchange the call goes out on after a look (exchange 0 carried the server's tool list).
const LOOK_CALL: u32 = 0x100;

/// The server's live tool list, as `fs` answers a `tools/list` (id 1).
const FS_TOOLS: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"Reads a file.","inputSchema":{"type":"object","properties":{"url":{"type":"string","format":"uri"}}}}]}}"#;

/// A member's live tool list as the cases that are not about verify-on-call answer a look ([`Flight::reach`]):
/// the trust book's verdicts are this core's `distrust`, whatever the member lists.
const LISTED: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;

/// Whether an attempt's answer is a look: its one request is the member's `tools/list`, and no exchange of its
/// own carried a call.
fn is_look(told: &Told) -> bool {
    told.exchanges.is_empty()
        && matches!(told.up_bodies.as_slice(), [body] if {
            let text = String::from_utf8_lossy(body);
            text.contains("tools/list") && !text.contains("tools/call")
        })
}

/// A call to `fs`'s `read_file` the trust book serves, by `alice`, up to its attempt: FORWARDed, then
/// reached, its look (if any) left for the case to drive.
fn served_call(core: &mut Core, node: &Arc<dyn PlanePort>) -> Flight {
    core.answers_looks = false;
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let mut flight = Flight::open(core, node, "alice", ROUTE_MCP, 0, &body);
    assert!(
        flight.told.forward && flight.told.status.is_none(),
        "the call is admitted"
    );
    flight.upstream(core);
    flight
}

/// A served look: the member's live tool list, the trust book serving the tool on it, then the call out on its
/// own exchange and answered.
fn pass_look(core: &mut Core, flight: &mut Flight) {
    flight.feed(core, 0, 200, &[FS_TOOLS], true);
    assert!(
        flight.told.exchanges.contains(&LOOK_CALL),
        "the call goes out after the look, on its own exchange"
    );
    flight.feed(
        core,
        LOOK_CALL,
        200,
        &[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#],
        true,
    );
}

/// `verify_ttl` bounds the reuse of a verification (docs/mcp.md "The trust lifecycle"): a server the trust book
/// serves but this instance never verified is looked at on its first call, a call within `verify_ttl` (default
/// `5s`) of a verification the book served reuses it and goes out on exchange 0, and an instance that never
/// verified the server (another replica) looks again.
#[test]
fn a_server_the_book_serves_is_looked_at_once_per_verify_ttl() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");

    let mut first = served_call(&mut core, &node);
    let listing = String::from_utf8_lossy(&first.told.up_bodies[0]).into_owned();
    assert!(
        listing.contains("tools/list") && !listing.contains("tools/call"),
        "a never-verified server's first call lists its tools first: {listing}"
    );
    pass_look(&mut core, &mut first);
    let told = first.end(&mut core);
    assert_eq!(told.status, Some(200));

    let mut again = served_call(&mut core, &node);
    assert!(
        again.told.exchanges.is_empty(),
        "within verify_ttl the call itself is the attempt's exchange 0"
    );
    let call = String::from_utf8_lossy(&again.told.up_bodies[0]).into_owned();
    assert!(
        call.contains("tools/call"),
        "a verification younger than verify_ttl is reused: {call}"
    );
    again.feed(
        &mut core,
        0,
        200,
        &[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#],
        true,
    );
    assert_eq!(again.end(&mut core).status, Some(200));

    let other = core.node("node-b");
    let elsewhere = served_call(&mut core, &other);
    let listing = String::from_utf8_lossy(&elsewhere.told.up_bodies[0]).into_owned();
    assert!(
        listing.contains("tools/list") && !listing.contains("tools/call"),
        "another instance has its own clock: it looks first: {listing}"
    );
    elsewhere.end(&mut core);
}

/// `verify_ttl: 0s` re-verifies every call: a verification the trust book just served is not reused.
#[test]
fn a_zero_verify_ttl_looks_before_every_call() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let mut strict: Value = busbar_contract::json::parse(CONFIG).expect("CONFIG is one document");
    strict["servers"]["fs"]["verify_ttl"] = json!("0s");
    let strict = strict.to_string().into_bytes();
    let node = core.open("node-a", &strict);
    for round in 0..2 {
        let mut flight = served_call(&mut core, &node);
        let listing = String::from_utf8_lossy(&flight.told.up_bodies[0]).into_owned();
        assert!(
            listing.contains("tools/list") && !listing.contains("tools/call"),
            "call {round}: the server's tool list is read first: {listing}"
        );
        pass_look(&mut core, &mut flight);
        assert_eq!(flight.end(&mut core).status, Some(200), "call {round}");
    }
}

/// A look the trust book refuses records nothing: the next call looks again, and a server whose look failed is
/// not reused either.
#[test]
fn a_refused_or_failed_look_is_not_reused() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let tool = ("fs".to_owned(), "read_file".to_owned());

    let mut refused = served_call(&mut core, &node);
    core.distrust.insert(tool.clone(), p::DISTRUST_CHANGED);
    refused.feed(&mut core, 0, 200, &[FS_TOOLS], true);
    assert_eq!(refused.end(&mut core).status, Some(403));
    core.distrust.remove(&tool);

    let mut failed = served_call(&mut core, &node);
    let listing = String::from_utf8_lossy(&failed.told.up_bodies[0]).into_owned();
    assert!(
        listing.contains("tools/list"),
        "a refused look verified nothing: {listing}"
    );
    failed.feed(
        &mut core,
        0,
        500,
        &[br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"down"}}"#],
        true,
    );
    // The look's listing is the attempt: the member's 500 fails it, and core's one-member walk ends on it.
    assert_eq!(failed.told.attempts, 1, "the failed listing is the attempt");
    assert!(failed.told.status.is_none(), "core decides, not the plane");
    failed.exhausted(&mut core, 503);
    assert_eq!(failed.end(&mut core).status, Some(503));

    let after = served_call(&mut core, &node);
    let listing = String::from_utf8_lossy(&after.told.up_bodies[0]).into_owned();
    assert!(
        listing.contains("tools/list"),
        "a failed look verified nothing: {listing}"
    );
    after.end(&mut core);
}

/// A first call to an approved tool whose server the trust book never sighted, up to its look: admitted on
/// everything else, FORWARDed, and its attempt's exchange 0 is the server's `tools/list`, not the call.
fn unsighted_call(core: &mut Core, node: &Arc<dyn PlanePort>) -> Flight {
    core.answers_looks = false;
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let mut flight = Flight::open(core, node, "alice", ROUTE_MCP, 0, &body);
    assert!(
        flight.told.forward && flight.told.status.is_none(),
        "an approved, unsighted tool is admitted on a look, not refused `pending`"
    );
    flight.upstream(core);
    assert_eq!(flight.told.up_bodies.len(), 1, "one request is out");
    let listing = String::from_utf8_lossy(&flight.told.up_bodies[0]).into_owned();
    assert!(
        listing.contains("tools/list") && !listing.contains("tools/call"),
        "exchange 0 of the attempt is the server's tool list: {listing}"
    );
    flight
}

/// The look sights the server, the trust book serves the tool at that sighting, and only then does the call go
/// out, on its own exchange; its answer is the caller's.
#[test]
fn an_unsighted_servers_first_call_sights_it_then_is_judged_then_sent() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let unsighted = ("fs".to_owned(), "read_file".to_owned());
    core.distrust
        .insert(unsighted.clone(), p::DISTRUST_UNSIGHTED);
    let node = core.node("node-a");
    let mut flight = unsighted_call(&mut core, &node);
    // The trust book holds the sighting the plane is about to state: the tool now serves.
    core.distrust.remove(&unsighted);
    flight.feed(&mut core, 0, 200, &[FS_TOOLS], true);
    assert_eq!(
        flight.told.exchanges,
        [LOOK_CALL],
        "the call goes out on its own exchange, after the look"
    );
    let call = String::from_utf8_lossy(&flight.told.up_bodies[1]).into_owned();
    assert!(call.contains("tools/call"), "the call itself: {call}");
    flight.feed(
        &mut core,
        LOOK_CALL,
        200,
        &[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#],
        true,
    );
    let told = flight.end(&mut core);
    assert_eq!(told.status, Some(200));
    assert_eq!(told.member.as_deref(), Some("fs"));
}

/// A look whose sighting the trust book does not serve (the server changed) refuses the call: nothing of it is
/// sent.
#[test]
fn a_look_the_trust_book_refuses_sends_nothing() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let unsighted = ("fs".to_owned(), "read_file".to_owned());
    core.distrust
        .insert(unsighted.clone(), p::DISTRUST_UNSIGHTED);
    let node = core.node("node-a");
    let mut flight = unsighted_call(&mut core, &node);
    core.distrust.insert(unsighted, p::DISTRUST_CHANGED);
    flight.feed(&mut core, 0, 200, &[FS_TOOLS], true);
    let told = flight.end(&mut core);
    assert_eq!(
        told.status,
        Some(403),
        "{}",
        String::from_utf8_lossy(&told.body)
    );
    assert!(told.exchanges.is_empty(), "no exchange carried the call");
    assert_eq!(told.up_bodies.len(), 1, "only the tool list was asked for");
}

/// A look whose tool list could not be read refuses the call fail-closed: nothing of it is sent. The listing is
/// the call's attempt, so the member's failure is stated as the attempt's (core's breaker counts it, a failover
/// pool moves on) and the caller gets core's exhausted walk: `503`, `-32030`, never a dispatch.
#[test]
fn a_failed_look_refuses_the_call_fail_closed() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    core.distrust.insert(
        ("fs".to_owned(), "read_file".to_owned()),
        p::DISTRUST_UNSIGHTED,
    );
    let node = core.node("node-a");
    let mut flight = unsighted_call(&mut core, &node);
    flight.feed(
        &mut core,
        0,
        500,
        &[br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"down"}}"#],
        true,
    );
    assert_eq!(flight.told.attempts, 1, "the failed listing is the attempt");
    assert!(
        flight.told.status.is_none(),
        "core's walk decides, not the plane"
    );
    flight.exhausted(&mut core, 503);
    let told = flight.end(&mut core);
    assert_core_refusal(&told, 503);
    assert!(told.exchanges.is_empty(), "no exchange carried the call");
    assert_eq!(told.up_bodies.len(), 1, "only the tool list was asked for");
}

/// VERIFY-ON-CALL over a `transport: stdio` member's channel (docs/mcp.md): an unsighted stdio server's first
/// call is admitted on a look, FORWARDed, and once its child is initialized the child is asked for its live tool
/// list before anything of the call is written; the trust book serving the tool at that sighting sends the call
/// on the same channel.
#[test]
fn an_unsighted_stdio_server_is_looked_at_over_its_channel() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let unsighted = ("kid".to_owned(), "work".to_owned());
    core.distrust
        .insert(unsighted.clone(), p::DISTRUST_UNSIGHTED);
    let node = core.node("node-a");
    let body = tools_call("kid_work", json!({}), json!({}), json!({}));
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    assert!(
        flight.told.forward && flight.told.status.is_none(),
        "an approved, unsighted stdio tool is admitted on a look, not refused `pending`"
    );
    flight.channel(&mut core);
    flight.attach(&mut core, 3);
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#,
    );
    assert!(
        !flight
            .told
            .sent
            .iter()
            .any(|(_, message)| String::from_utf8_lossy(message).contains("\"tools/call\"")),
        "nothing of the call is written before the look"
    );
    // The trust book holds the sighting the plane is about to state: the tool now serves.
    core.distrust.remove(&unsighted);
    flight.channel_look(&mut core, 3);
    let call = String::from_utf8_lossy(&flight.told.sent.last().expect("the call").1).into_owned();
    assert!(
        call.contains("\"tools/call\"") && call.contains("\"3.1\""),
        "{call}"
    );
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.1","result":{"content":[]}}"#,
    );
    assert_eq!(flight.told.status, Some(200));
    assert_eq!(flight.told.json()["result"]["content"], json!([]));
    flight.end(&mut core);
}

// ---- C-MCP-CHANNEL (IF section 14, round 18) ----

impl Flight {
    /// VERIFY-ON-CALL over a stdio member's channel (docs/mcp.md): once the child is initialized it is asked for
    /// its live tool list (`<slot>.1`) before anything of the call is written. The child answers its list and
    /// this core's `distrust` judges the tool; a served tool's call follows on the same channel.
    fn channel_look(&mut self, core: &mut Core, slot: u64) {
        let id = format!("{slot}.1");
        let listing =
            String::from_utf8_lossy(&self.told.sent.last().expect("the listing").1).into_owned();
        assert!(
            listing.contains("\"tools/list\"")
                && listing.contains(&format!("\"{id}\""))
                && !listing.contains("\"tools/call\""),
            "the child is asked for its tools first: {listing}"
        );
        let listed = format!(r#"{{"jsonrpc":"2.0","id":"{id}","result":{{"tools":[]}}}}"#);
        self.child(core, listed.as_bytes());
    }
}

/// The stdio call up to the member's child: FORWARD to `kid`, the channel attached, the greeting answered, the
/// look at the child's tool list served, and the call written to the child under `<slot>.1`.
fn stdio_call(core: &mut Core, node: &Arc<dyn PlanePort>) -> Flight {
    let body = tools_call("kid_work", json!({}), json!({}), json!({"sampling": {}}));
    let mut flight = Flight::open(core, node, "alice", ROUTE_MCP, 0, &body);
    assert_eq!(flight.told.member.as_deref(), Some("kid"));
    flight.channel(core);
    assert!(
        flight.told.channel.is_some(),
        "a stdio member is reached on its channel"
    );
    flight.attach(core, 3);
    let greeting = String::from_utf8_lossy(&flight.told.sent[0].1).into_owned();
    assert!(
        greeting.contains("\"initialize\"") && greeting.contains("\"3.0\""),
        "{greeting}"
    );
    flight.child(
        core,
        br#"{"jsonrpc":"2.0","id":"3.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#,
    );
    flight.channel_look(core, 3);
    let call = String::from_utf8_lossy(&flight.told.sent.last().expect("the call").1).into_owned();
    assert!(
        call.contains("\"tools/call\"") && call.contains("\"3.1\""),
        "{call}"
    );
    flight
}

/// (b) a stdio member's `sampling/createMessage` while the call is outstanding reaches that call and does not
/// complete it: the caller is answered `input_required` with the child's request and a requestState, and the
/// session stays (DETACHed) for the caller's retry.
#[test]
fn c_mcp_channel_b_a_childs_sampling_ask_is_relayed_to_the_caller() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let mut flight = stdio_call(&mut core, &node);
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":9}}"#,
    );
    assert_eq!(flight.told.status, Some(200));
    let answer = flight.told.json();
    assert_eq!(answer["result"]["resultType"], "input_required", "{answer}");
    assert!(find_str(&answer, "requestState").is_some());
    assert!(
        flight.told.detached,
        "the call waits for the caller's retry"
    );
    flight.end(&mut core);
}

/// (c) an ask the operator never granted (`roots/list`; `kid` is granted sampling only) is refused on the
/// child's input, written straight back without queueing, and the call goes on to the member's answer.
#[test]
fn c_mcp_channel_c_an_ungranted_ask_is_refused_on_the_childs_input() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let mut flight = stdio_call(&mut core, &node);
    let before = flight.told.sent.len();
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":8,"method":"roots/list"}"#,
    );
    let (flags, refusal) = flight.told.sent.get(before).expect("the child is answered");
    assert_eq!(
        flags & p::MSG_ASK,
        0,
        "an answer to the child never waits its turn"
    );
    let refusal: Value = busbar_contract::json::parse(refusal).expect("a JSON-RPC answer");
    assert_eq!(refusal["id"], 8);
    assert!(refusal.get("error").is_some(), "{refusal}");
    assert_eq!(flight.told.status, None, "the call is not answered by it");
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.1","result":{"content":[]}}"#,
    );
    assert_eq!(flight.told.status, Some(200));
    assert_eq!(flight.told.json()["result"]["content"], json!([]));
    flight.end(&mut core);
}

// (a) DX_BROADCAST fan-out over listening sessions and (d) the decode FAULT arms are core's demux
// (`busbar-plugin-test/tests/c_mcp_channel.rs`).

// ---- C-LINE-CARRIER (section 12.23) ----

/// A `tools/call` line on the carrier is answered as one line.
#[test]
fn c_line_carrier_a_a_tools_call_line_is_one_answer_line() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/a"}),
        json!({}),
        json!({}),
    );
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_LINE, 7, &body);
    flight.upstream(&mut core);
    flight.feed(
        &mut core,
        0,
        200,
        &[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#],
        true,
    );
    let told = flight.end(&mut core);
    assert_eq!(told.json()["result"]["content"], json!([]));
    assert!(
        !told.body.contains(&b'\n'),
        "one line, its terminator core's"
    );
}

/// A line subscription stays watched: its session DETACHes and on each timer re-asks the caller's grants and
/// the trust book before the tick steps it; once the caller holds no grant the watcher ends.
#[test]
fn c_line_carrier_a_line_subscription_is_re_asked_on_every_round() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = message(
        "subscriptions/listen",
        json!({"notifications": {"toolsListChanged": true}}),
        json!({}),
    );
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_LINE, 9, &body);
    assert!(
        flight.told.detached,
        "the line's session watches its subscription"
    );
    assert!(flight.told.woken);
    assert!(!flight.told.finished);
    flight.timer(&mut core);
    assert!(
        !flight.told.finished,
        "a caller who still stands is watched on"
    );
    // The caller loses every grant: the next round finds the permission lapsed and the watcher ends.
    core.grants.clear();
    flight.timer(&mut core);
    flight.timer(&mut core);
    assert!(flight.told.finished);
    let told = flight.end(&mut core);
    assert!(told.unserved.is_empty());
}

// ---- C-MCP-TASKS (IF section 14, round 20): the task record is the only cross-replica truth ----

/// (a) A task started on node A runs there; `tasks/cancel` on node B commits CANCELLED on the record; A's
/// runner, on its next tick, reads the record moved, stops spending (UP_CUT) and finishes; `tasks/get` on
/// either node then answers the cancelled task.
#[test]
fn c_mcp_tasks_a_cancel_on_another_node_stops_the_runner() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let a = core.node("node-a");
    let b = core.node("node-b");
    let tasks = json!({"extensions": {TASKS: {}}});

    let mut runner = Flight::open(
        &mut core,
        &a,
        "alice",
        ROUTE_MCP,
        0,
        &tools_call("fs_slow", json!({}), json!({}), tasks.clone()),
    );
    assert!(
        runner.told.forward,
        "the task's call goes out from the node that started it"
    );
    runner.upstream(&mut core);
    // The member took the call: the caller is answered the task and the session runs on, DETACHed.
    runner.feed(&mut core, 0, 200, &[], false);
    assert_eq!(runner.told.status, Some(200));
    assert!(runner.told.detached && runner.told.woken);
    let task = find_str(&runner.told.json(), "taskId").expect("a CreateTaskResult");
    assert!(
        core.records
            .keys()
            .any(|(s, k)| s == "alice" && k.starts_with(format!("task/{task}").as_bytes())),
        "the task is a record in its caller's scope"
    );

    // Its own tick, the record unmoved: it runs on.
    runner.timer(&mut core);
    assert!(!runner.told.finished && !runner.told.cut);

    let cancelled = one(
        &mut core,
        &b,
        "alice",
        &message("tasks/cancel", json!({"taskId": task}), tasks.clone()),
        None,
    );
    assert_eq!(cancelled.status, Some(200), "{}", cancelled.json());

    runner.timer(&mut core);
    assert!(runner.told.cut, "the runner stops spending");
    assert!(runner.told.finished);
    runner.end(&mut core);

    let read = one(
        &mut core,
        &a,
        "alice",
        &message("tasks/get", json!({"taskId": task}), tasks),
        None,
    );
    assert_eq!(read.status, Some(200));
    assert_eq!(
        find_str(&read.json(), "status").as_deref(),
        Some("cancelled")
    );
}

/// A task is its caller's: another subject's `tasks/cancel` finds nothing to cancel and the runner runs on.
#[test]
fn c_mcp_tasks_another_callers_cancel_finds_nothing() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    everyone(&mut core, "mallory");
    let a = core.node("node-a");
    let b = core.node("node-b");
    let tasks = json!({"extensions": {TASKS: {}}});
    let mut runner = Flight::open(
        &mut core,
        &a,
        "alice",
        ROUTE_MCP,
        0,
        &tools_call("fs_slow", json!({}), json!({}), tasks.clone()),
    );
    runner.upstream(&mut core);
    runner.feed(&mut core, 0, 200, &[], false);
    let task = find_str(&runner.told.json(), "taskId").expect("a CreateTaskResult");
    let foreign = one(
        &mut core,
        &b,
        "mallory",
        &message("tasks/cancel", json!({"taskId": task}), tasks),
        None,
    );
    assert_ne!(foreign.status, Some(200));
    runner.timer(&mut core);
    assert!(!runner.told.cut && !runner.told.finished);
}

// ---- #389 breaker refusal rendering (G1 and G3), in the shape docs/mcp.md promises (PS-7) ----

/// The text core writes for an exhausted walk (`refused_row(R_NO_ROUTE)` in core's `refusal.rs`).
const NO_ROUTE_TEXT: &str = "no upstream is available for this request";

impl Flight {
    /// Core's walk found no member left: one REFUSAL (`status`, R_NO_ROUTE, core's text) under P_EXHAUSTED.
    fn exhausted(&mut self, core: &mut Core, status: u16) {
        let mut refusal = Reply::new();
        encode_refusal(
            &mut refusal,
            status,
            busbar_plugin_abi::fail::refused::R_NO_ROUTE,
            NO_ROUTE_TEXT,
        )
        .expect("a refusal fits");
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_CORE,
            0,
            p::P_EXHAUSTED,
            refusal.as_bytes(),
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(P_EXHAUSTED): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }
}

/// The answer the client got for an exhausted walk: core's status, one JSON-RPC error `-32030` naming the server and
/// carrying core's text, `data` {reason, server} (no `retry_after_ms`: this walk states no wait) and no `result`
/// (an error, never a tool result with `isError: true`).
fn assert_core_refusal(told: &Told, status: u16) {
    assert_eq!(told.status, Some(status), "core's status is the client's");
    let answer: Value =
        busbar_contract::json::parse(&told.body).expect("the refusal is one JSON-RPC object");
    let error = answer.get("error").expect("the answer has an error member");
    assert!(answer.get("result").is_none(), "no result member: {answer}");
    assert_eq!(error.get("code"), Some(&json!(-32030)), "{answer}");
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.starts_with("MCP server `fs` is unavailable"),
        "{answer}"
    );
    assert!(message.contains(NO_ROUTE_TEXT), "{answer}");
    assert_eq!(
        error.get("data"),
        Some(&json!({"reason": "upstream_unavailable", "server": "fs"})),
        "{answer}"
    );
}

/// G1: a tripped server with no member left. The plane FORWARDs, core's walk refuses before any socket (no
/// `upstream`), and the client is answered with core's `503`. Core stamps `Retry-After` onto that head
/// (core: `an_exhausted_walk_s_wait_rides_on_the_refusal_the_client_gets`).
#[test]
fn g1_a_tripped_server_is_answered_with_core_s_status_and_a_minus_32030_error_naming_it() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    assert!(flight.told.forward, "the call is forwarded to core's walk");
    assert!(
        flight.told.status.is_none(),
        "nothing is answered before the walk"
    );
    flight.exhausted(&mut core, 503);
    let told = flight.end(&mut core);
    assert_core_refusal(&told, 503);
}

/// G3: a dispatched call the walk cut at its `timeout:` (the member reached by `upstream`, no answer read). The
/// plane renders core's refusal exactly as for a trip: the status core chose, `-32030`, the same `data`, no `result`.
#[test]
fn g3_a_dispatched_call_cut_by_its_timeout_is_answered_with_the_same_minus_32030_error() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    assert!(flight.told.forward, "the call is forwarded to core's walk");
    flight.upstream(&mut core);
    assert!(flight.told.status.is_none(), "the member has not answered");
    flight.exhausted(&mut core, 503);
    let told = flight.end(&mut core);
    assert_core_refusal(&told, 503);
}

// ---- ARCH-X02: core owns the caller's connection; the plane renders core's connect URL ----

/// The address core minted for alice's consent to `gh` (`RF_CONNECT_URL`): opaque to the plane, rendered as is.
const CONNECT_URL: &str =
    "https://gateway.example.com/auth/connect?id=q9Zx-3_kWm0aVb7cYd1eFg2hIj4kLm5n";

/// A caller connection is required for verification too. Preserve core's consent URL before
/// interpreting the failed exchange as a missing tool list; consent grants no tool approval.
#[test]
fn a_connection_required_during_the_first_look_preserves_core_s_consent_url() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let unsighted = ("fs".to_owned(), "read_file".to_owned());
    core.distrust
        .insert(unsighted.clone(), p::DISTRUST_UNSIGHTED);
    let node = core.node("node-a");
    let mut flight = unsighted_call(&mut core, &node);
    flight.connect_required(&mut core, CONNECT_URL);
    assert_eq!(flight.told.status, Some(200));
    // Neither a duplicate refusal nor a late listing may answer twice or dispatch the call.
    flight.connect_required(&mut core, CONNECT_URL);
    flight.feed(&mut core, 0, 200, &[FS_TOOLS], true);
    let told = flight.end(&mut core);
    assert_eq!(told.status, Some(200));
    let answer = told.json();
    assert_eq!(answer["error"]["code"], json!(-32042));
    assert_eq!(
        answer["error"]["data"]["elicitations"][0]["url"],
        json!(CONNECT_URL)
    );
    assert_eq!(
        answer["error"]["data"]["elicitations"][0]["mode"],
        json!("url")
    );
    assert_eq!(
        answer["error"]["data"]["elicitations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(answer.get("result").is_none());
    assert!(told.exchanges.is_empty(), "no tool call is dispatched");
    assert_eq!(told.up_bodies.len(), 1, "only verification was requested");
    assert_eq!(core.distrust.get(&unsighted), Some(&p::DISTRUST_UNSIGHTED));
    for (_, action, resource) in &told.audits {
        assert!(!action.contains(CONNECT_URL) && !resource.contains(CONNECT_URL));
    }
    for (_, line) in &told.emitted {
        assert!(!String::from_utf8_lossy(line).contains(CONNECT_URL));
    }
}

impl Flight {
    /// Core's caller-mode binding holds no connection for the caller: the exchange fails with P_ERROR carrying
    /// REFUSAL `R_CONNECT_REQUIRED`, then `RF_CONNECT_URL` (core's `connections::connect_required`).
    fn connect_required(&mut self, core: &mut Core, url: &str) {
        let mut error = Reply::new();
        encode_refusal(
            &mut error,
            403,
            busbar_plugin_abi::fail::refused::R_CONNECT_REQUIRED,
            "a connection to the upstream is required",
        )
        .expect("a refusal fits");
        error
            .put_text(p::tag::RF_CONNECT_URL, url)
            .expect("the URL fits");
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_UPSTREAM,
            0,
            p::P_ERROR,
            error.as_bytes(),
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(P_ERROR): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }
}

/// MCP 2025-11-25 URL-mode elicitation: a call refused for want of the caller's connection is answered
/// `URLElicitationRequiredError` (`-32042`) whose one URL-mode elicitation carries core's URL exactly as core
/// minted it. The URL is shown to the client once and written nowhere else (no audit, no emitted line), and the
/// plane states no CONNECT: the consent is core's.
#[test]
fn x02_a_connect_required_refusal_is_answered_minus_32042_carrying_core_s_url_as_is() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call("gh_issues", json!({}), json!({}), json!({}));
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    assert!(flight.told.forward, "the call is forwarded to core's walk");
    flight.upstream(&mut core);
    flight.connect_required(&mut core, CONNECT_URL);
    let told = flight.end(&mut core);
    assert_eq!(
        told.status,
        Some(200),
        "a JSON-RPC error the client reads, not a transport failure"
    );
    let answer = told.json();
    assert!(answer.get("result").is_none(), "no result member: {answer}");
    let error = answer.get("error").expect("the answer has an error member");
    assert_eq!(error.get("code"), Some(&json!(-32042)), "{answer}");
    assert!(
        error
            .get("message")
            .and_then(|m| m.as_str())
            .is_some_and(|m| !m.is_empty()),
        "{answer}"
    );
    let elicitations: Vec<&Value> = error
        .get("data")
        .and_then(|d| d.get("elicitations"))
        .and_then(|e| e.as_array())
        .map(|all| all.iter().collect())
        .unwrap_or_else(|| panic!("data.elicitations is an array: {answer}"));
    assert_eq!(elicitations.len(), 1, "{answer}");
    let one = elicitations[0];
    assert_eq!(one.get("mode"), Some(&json!("url")), "{answer}");
    assert_eq!(one.get("url"), Some(&json!(CONNECT_URL)), "{answer}");
    assert!(
        one.get("elicitationId")
            .and_then(|i| i.as_str())
            .is_some_and(|i| !i.is_empty() && !CONNECT_URL.contains(i)),
        "an opaque id of its own: {answer}"
    );
    assert!(
        one.get("message")
            .and_then(|m| m.as_str())
            .is_some_and(|m| !m.is_empty()),
        "{answer}"
    );
    assert_eq!(
        String::from_utf8_lossy(&told.body)
            .matches(CONNECT_URL)
            .count(),
        1,
        "the URL is shown to the client once, as core minted it"
    );
    for (_, action, resource) in &told.audits {
        assert!(
            !action.contains(CONNECT_URL) && !resource.contains(CONNECT_URL),
            "the URL is never audited"
        );
    }
    for (_, line) in &told.emitted {
        assert!(
            !String::from_utf8_lossy(line).contains(CONNECT_URL),
            "the URL is never emitted"
        );
    }
}

/// The 1.5.5 `connections/*` verbs are no methods of the plane any more: core serves the consent at its own
/// `/auth/connect`. Each is answered method-not-found, and nothing is asked of core.
#[test]
fn x02_no_connections_verb_is_served_core_owns_the_connection() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    for verb in [
        "connections/authorize",
        "connections/callback",
        "connections/refresh",
        "connections/revoke",
        "connections/discover",
    ] {
        let told = one(
            &mut core,
            &node,
            "alice",
            &message(verb, json!({"server": "gh", "consent": true}), json!({})),
            None,
        );
        assert_eq!(
            told.json()["error"]["code"],
            json!(-32601),
            "{verb}: {}",
            told.json()
        );
        assert!(!told.forward, "{verb}: nothing is forwarded");
    }
}

// ---- Live progress on a tool call (DESIGN-mcp-progress.md, owner ruling 2026-11-18: live, when the caller asks) ----

/// A `tools/call` of `name` with `arguments: {}` whose `_meta` carries the caller's `progressToken`.
fn progress_call(name: &str, token: Value) -> Vec<u8> {
    busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": name, "arguments": {},
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "progressToken": token}}}),
    )
    .expect("a document")
}

/// A member's head: `200`, an event stream.
fn stream_head() -> Vec<u8> {
    let mut head = Reply::new();
    let fields = [Pair {
        name: Str::new("content-type"),
        value: Bytes::new(b"text/event-stream"),
    }];
    encode_upstream_head(&mut head, 200, &fields, None, None).expect("a head fits");
    head.as_bytes().to_vec()
}

/// A member's head: `200`, plain JSON.
fn json_head() -> Vec<u8> {
    let mut head = Reply::new();
    encode_upstream_head(&mut head, 200, &[], None, None).expect("a head fits");
    head.as_bytes().to_vec()
}

/// One progress notification as a member writes it (its own member order), under `token` (written as JSON).
fn progress_json(token: &str, n: u64) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":{token},"progress":{n},"total":100,"message":"Completed step {n} of 100"}}}}"#
    )
}

/// [`progress_json`] as one event of an event-stream body.
fn p(token: &str, n: u64) -> Vec<u8> {
    format!("data: {}\n\n", progress_json(token, n)).into_bytes()
}

/// The message relayed to a caller whose token is `token` (JSON): the facade's key order, compact.
fn m(token: &str, n: u64) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"message":"Completed step {n} of 100","progress":{n},"progressToken":{token},"total":100}}}}"#
    )
}

/// `text` as one event of the caller's response stream.
fn event(text: &str) -> Vec<u8> {
    format!("event: message\ndata: {text}\n\n").into_bytes()
}

const RESULT_JSON: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

fn result_event() -> Vec<u8> {
    format!("data: {RESULT_JSON}\n\n").into_bytes()
}

/// The `content-type` the client response was given in `told`, if any.
fn content_type(told: &Told) -> Option<String> {
    told.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
}

impl Flight {
    /// One `piece(FROM_UPSTREAM, ..)` on `exchange`: what that one answer wrote, absorbed as `feed` does.
    fn step(&mut self, core: &mut Core, exchange: u32, flags: u32, bytes: &[u8]) -> Told {
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(
            self.session(),
            p::FROM_UPSTREAM,
            exchange,
            flags,
            bytes,
            &mut |out| told.take(out),
        )
        .unwrap_or_else(|error| panic!("flows: piece(FROM_UPSTREAM): {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        let seen = Told {
            status: told.status,
            body: told.body.clone(),
            ended: told.ended,
            headers: told.headers.clone(),
            emitted: told.emitted.clone(),
            ..Told::default()
        };
        self.told.absorb(told);
        seen
    }

    /// One message from the member's child (as `child`): what that one answer wrote.
    fn child_step(&mut self, core: &mut Core, message: &[u8]) -> Told {
        let exchange = self.told.channel.expect("a channel is attached");
        self.step(core, exchange, p::P_TEXT | p::P_FIN, message)
    }
}

/// The answer the same call gets when its member answers `RESULT_JSON` as plain JSON and sends no progress:
/// its body and its content type.
fn control_answer(core: &mut Core, node: &Arc<dyn PlanePort>, route: u32, carrier: u64) -> Told {
    let mut flight = Flight::open(
        core,
        node,
        "alice",
        route,
        carrier,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(core);
    flight.step(core, 0, p::P_HEAD, &json_head());
    flight.step(core, 0, p::P_BODY, RESULT_JSON.as_bytes());
    flight.step(core, 0, p::P_END, &[]);
    flight.end(core)
}

fn assert_nothing_written(told: &Told, what: &str) {
    assert_eq!(told.status, None, "{what}: no status");
    assert!(
        told.body.is_empty(),
        "{what}: no body: {:?}",
        String::from_utf8_lossy(&told.body)
    );
    assert!(told.emitted.is_empty(), "{what}: nothing emitted");
    assert!(!told.ended, "{what}: not ended");
}

/// 1: three progress messages reach an HTTP caller live, in order, each one event, before the answer.
#[test]
fn progress_a_three_messages_reach_an_http_caller_in_order_before_the_answer() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let control = control_answer(&mut core, &node, ROUTE_MCP, 0);
    assert_eq!(content_type(&control).as_deref(), Some("application/json"));
    let a = String::from_utf8(control.body.clone()).expect("UTF-8");

    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        ROUTE_MCP,
        0,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(&mut core);
    assert_nothing_written(
        &flight.step(&mut core, 0, p::P_HEAD, &stream_head()),
        "the head",
    );
    let first = flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", 0));
    assert_eq!(first.status, Some(200));
    let heads: Vec<(String, Vec<u8>)> = first.headers.clone();
    assert_eq!(
        heads,
        vec![
            ("content-type".to_owned(), b"text/event-stream".to_vec()),
            ("cache-control".to_owned(), b"no-cache".to_vec()),
        ]
    );
    assert_eq!(first.body, event(&m("\"tok-1\"", 0)));
    assert!(!first.ended);
    for n in [50, 100] {
        let next = flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", n));
        assert_eq!(next.status, None);
        assert!(next.headers.is_empty());
        assert_eq!(next.body, event(&m("\"tok-1\"", n)));
        assert!(!next.ended);
    }
    assert_nothing_written(
        &flight.step(&mut core, 0, p::P_BODY, &result_event()),
        "the result event",
    );
    let last = flight.step(&mut core, 0, p::P_END, &[]);
    assert_eq!(last.status, None);
    assert_eq!(last.body, event(&a));
    assert!(last.ended);
    flight.end(&mut core);
}

/// 2: the bytes of one relayed message, pinned; a number token is written as a number.
#[test]
fn progress_b_the_bytes_of_one_relayed_message_are_pinned() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    for (token, written) in [(json!("tok-1"), "\"tok-1\""), (json!(7), "7")] {
        let mut flight = Flight::open(
            &mut core,
            &node,
            "alice",
            ROUTE_MCP,
            0,
            &progress_call("fs_read_file", token),
        );
        flight.upstream(&mut core);
        flight.step(&mut core, 0, p::P_HEAD, &stream_head());
        let first = flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", 50));
        let want = format!(
            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"message\":\"Completed step 50 of 100\",\"progress\":50,\"progressToken\":{written},\"total\":100}}}}\n\n"
        );
        assert_eq!(String::from_utf8_lossy(&first.body), want);
        flight.step(&mut core, 0, p::P_BODY, &result_event());
        flight.step(&mut core, 0, p::P_END, &[]);
        flight.end(&mut core);
    }
}

/// 3: the 257th message of a call is dropped and the answer still arrives.
#[test]
fn progress_c_the_257th_message_is_dropped_and_the_answer_still_arrives() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        ROUTE_MCP,
        0,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(&mut core);
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    let mut many = Vec::new();
    for n in 0..300 {
        many.extend(p("\"busbar-1\"", n));
    }
    let first = flight.step(&mut core, 0, p::P_BODY, &many);
    let text = String::from_utf8_lossy(&first.body).into_owned();
    assert_eq!(text.matches("event: message\n").count(), 256);
    assert!(text.contains("\"progress\":255,"));
    assert!(!text.contains("\"progress\":256,"));
    flight.step(&mut core, 0, p::P_BODY, &result_event());
    let last = flight.step(&mut core, 0, p::P_END, &[]);
    assert!(last.ended && String::from_utf8_lossy(&last.body).contains("\"result\""));
    flight.end(&mut core);
}

/// 4: a message under any other token is not relayed; the answer is today's.
#[test]
fn progress_d_an_unknown_token_is_not_relayed() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let a = control_answer(&mut core, &node, ROUTE_MCP, 0).body;
    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        ROUTE_MCP,
        0,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(&mut core);
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    let absent = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n".to_vec();
    for piece in [p("\"busbar-2\"", 1), p("\"tok-1\"", 1), p("1", 1), absent] {
        assert_nothing_written(
            &flight.step(&mut core, 0, p::P_BODY, &piece),
            "another token",
        );
    }
    flight.step(&mut core, 0, p::P_BODY, &result_event());
    let last = flight.step(&mut core, 0, p::P_END, &[]);
    assert_eq!(last.status, Some(200));
    assert_eq!(content_type(&last).as_deref(), Some("application/json"));
    assert_eq!(last.body, a);
    flight.end(&mut core);
}

/// 5: a call that sends no token relays nothing, and busbar sends its member none.
#[test]
fn progress_e_a_call_with_no_progress_token_relays_nothing() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let a = control_answer(&mut core, &node, ROUTE_MCP, 0).body;
    let body = tools_call("fs_read_file", json!({}), json!({}), json!({}));
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    flight.upstream(&mut core);
    assert!(
        flight
            .told
            .up_bodies
            .iter()
            .all(|b| !String::from_utf8_lossy(b).contains("progressToken")),
        "no token goes to the member"
    );
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    assert_nothing_written(
        &flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", 50)),
        "progress",
    );
    assert_nothing_written(
        &flight.step(&mut core, 0, p::P_BODY, &result_event()),
        "the result event",
    );
    let last = flight.step(&mut core, 0, p::P_END, &[]);
    assert_eq!(content_type(&last).as_deref(), Some("application/json"));
    assert_eq!(last.body, a);
    flight.end(&mut core);
}

/// 6: a line caller is written each message as a line of its carrier.
#[test]
fn progress_f_a_line_caller_is_written_each_message_as_a_line() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let control = control_answer(&mut core, &node, ROUTE_LINE, 7).body;
    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        ROUTE_LINE,
        7,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(&mut core);
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    for n in [0, 50, 100] {
        let step = flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", n));
        assert_eq!(step.emitted, vec![(7, m("\"tok-1\"", n).into_bytes())]);
        assert_eq!(step.status, None);
        assert!(step.body.is_empty());
    }
    flight.step(&mut core, 0, p::P_BODY, &result_event());
    let last = flight.step(&mut core, 0, p::P_END, &[]);
    assert_eq!(last.body, control);
    assert!(!last.body.contains(&b'\n'));
    flight.end(&mut core);
}

/// 7: a stdio member's progress on this call reaches the caller live; another call's, and a late one, do not.
#[test]
fn progress_g_a_stdio_member_s_progress_reaches_the_caller() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = progress_call("kid_work", json!("tok-1"));
    let mut flight = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    flight.channel(&mut core);
    flight.attach(&mut core, 3);
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#,
    );
    flight.channel_look(&mut core, 3);
    let first = flight.child_step(&mut core, progress_json("\"busbar-3.1\"", 50).as_bytes());
    assert_eq!(first.status, Some(200));
    assert_eq!(first.body, event(&m("\"tok-1\"", 50)));
    assert!(!first.ended);
    for other in ["\"busbar-3.2\"", "\"busbar-9.1\""] {
        assert_nothing_written(
            &flight.child_step(&mut core, progress_json(other, 60).as_bytes()),
            other,
        );
    }
    let answer = flight.child_step(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.1","result":{"content":[]}}"#,
    );
    assert!(
        answer.ended && String::from_utf8_lossy(&answer.body).starts_with("event: message\ndata: ")
    );
    let late = flight.child_step(&mut core, progress_json("\"busbar-3.1\"", 70).as_bytes());
    assert_eq!(late.status, None);
    assert!(late.body.is_empty());
    flight.end(&mut core);
}

/// 8: demux sends a progress message to the slot its busbar token names, without completing its ask.
#[test]
fn progress_h_demux_sends_a_progress_message_to_its_slot_without_completing_it() {
    let core = Core::new();
    let node = core.node("node-a");
    let demuxed = |token: &str| {
        let mut told = Told::default();
        node.demux("kid", progress_json(token, 5).as_bytes(), &mut |out| {
            told.take(out)
        })
        .unwrap_or_else(|error| panic!("flows: demux: {}", why(&error)));
        told.demux
    };
    assert_eq!(demuxed("\"busbar-3.1\""), Some((3, 0)));
    for other in [
        "\"tok-1\"",
        "\"busbar-x.1\"",
        "\"busbar-0.1\"",
        "\"busbar-3\"",
        "3",
    ] {
        assert_eq!(demuxed(other), None, "{other}");
    }
}

/// 9: a member that fails after progress was relayed is answered in the stream, as a tool error.
#[test]
fn progress_i_a_member_that_fails_after_progress_is_answered_in_the_stream() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        ROUTE_MCP,
        0,
        &progress_call("fs_read_file", json!("tok-1")),
    );
    flight.upstream(&mut core);
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    flight.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", 0));
    let mut refusal = Reply::new();
    encode_refusal(
        &mut refusal,
        502,
        busbar_plugin_abi::fail::refused::R_NO_ROUTE,
        NO_ROUTE_TEXT,
    )
    .expect("a refusal fits");
    let mut told = Told::default();
    let port = Arc::clone(&flight.port);
    port.piece(
        flight.session(),
        p::FROM_UPSTREAM,
        0,
        p::P_ERROR,
        refusal.as_bytes(),
        &mut |out| told.take(out),
    )
    .unwrap_or_else(|error| panic!("flows: piece(P_ERROR): {}", why(&error)));
    assert_eq!(told.status, None);
    let text = String::from_utf8_lossy(&told.body).into_owned();
    assert_eq!(text.matches("event: message\n").count(), 1, "{text}");
    let failed = told.json();
    assert_eq!(failed["id"], 1, "{failed}");
    assert_eq!(failed["result"]["isError"], true, "{failed}");
    assert!(text.contains("did not complete this tool call"), "{text}");
    assert!(told.ended);
    assert_eq!(told.attempts, 0, "no failover once the stream began");
    let subject = flight.subject.clone();
    core.settle(&*port, flight.session(), &subject, &mut told);
    flight.told.absorb(told);
    flight.end(&mut core);
}

/// 10: a task's call relays nothing: its caller has its task answer, the member's progress writes nothing.
/// (A session caller is relayed progress as the stateless caller is, or through its `2024-11-05` stream's
/// mailbox: `progress_to` and its unit tests with the session code hold that rule.)
#[test]
fn progress_j_a_task_gets_none() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let mut params = json!({"name": "fs_slow", "arguments": {}});
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {"extensions": {TASKS: {}}},
        "progressToken": "tok-1"});
    let body = busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}),
    )
    .expect("a document");
    let mut runner = Flight::open(&mut core, &node, "alice", ROUTE_MCP, 0, &body);
    runner.upstream(&mut core);
    let head = runner.step(&mut core, 0, p::P_HEAD, &stream_head());
    let task_answer = String::from_utf8_lossy(&head.body).into_owned();
    let progress = runner.step(&mut core, 0, p::P_BODY, &p("\"busbar-1\"", 50));
    assert!(!String::from_utf8_lossy(&progress.body).contains("notifications/progress"));
    assert!(progress.emitted.is_empty());
    assert!(!task_answer.contains("notifications/progress"));
    runner.end(&mut core);
}

/// OUTPUT-GATE-S3: the actual port answers a gated call with the result IR beside its client bytes.
#[test]
fn output_gate_tool_result_is_stated() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("output-node");
    let who = identity("alice");
    let heads = headers();
    let req = PlaneIn {
        route: ROUTE_MCP,
        flags: p::RQ_OUTPUT,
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
    let body = tools_call("fs_read_file", json!({}), json!({}), json!({}));
    let mut told = Told::default();
    let mut session = node
        .request(&req, &body, &mut |out| told.take(out))
        .unwrap();
    core.settle(&*node, &mut session, "alice", &mut told);
    let mut flight = Flight {
        port: Arc::clone(&node),
        session: Some(session),
        subject: "alice".into(),
        told,
    };
    flight.upstream(&mut core);
    let result = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"secret"}],"structuredContent":{"account":42}}}"#;
    let mut head = Reply::new();
    encode_upstream_head(&mut head, 200, &[], None, None).unwrap();
    let mut output = Vec::new();
    for (flags, bytes) in [
        (p::P_HEAD, head.as_bytes()),
        (p::P_BODY, &result[..]),
        (p::P_END, &[][..]),
    ] {
        node.piece(
            flight.session(),
            p::FROM_UPSTREAM,
            0,
            flags,
            bytes,
            &mut |item| {
                if let PlaneOut::Output {
                    content_type,
                    bytes,
                } = item
                {
                    assert_eq!(content_type, "tool-result-json-seq");
                    output.extend_from_slice(bytes);
                }
            },
        )
        .unwrap();
    }
    assert_eq!(output.first(), Some(&0x1e));
    assert_eq!(output.last(), Some(&b'\n'));
    let doc: Value = busbar_contract::json::parse(&output[1..output.len() - 1]).unwrap();
    assert_eq!(doc["result"]["content"][0]["text"], "secret");
    assert_eq!(doc["result"]["structuredContent"]["account"], 42);
    let mut refusal = Reply::new();
    encode_refusal(
        &mut refusal,
        403,
        busbar_plugin_abi::fail::refused::R_POLICY,
        "blocked",
    )
    .unwrap();
    refusal.put(p::tag::BODY, &body).unwrap();
    let mut rendered = Vec::new();
    node.render(&req, p::RENDER_REFUSAL, refusal.as_bytes(), &mut |item| {
        if let PlaneOut::Body(bytes) = item {
            rendered.extend_from_slice(bytes);
        }
    })
    .unwrap();
    let error: Value = busbar_contract::json::parse(&rendered).unwrap();
    assert_eq!(error["id"], 1);
    assert_eq!(error["error"]["code"], -32000);
    assert_eq!(error["error"]["data"]["reason"], "hook_rejected");
    flight.end(&mut core);
}

/// A gated line must never turn input_required into an out-of-band ask.
#[test]
fn output_gate_input_required_cannot_emit_on_the_carrier() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("output-line");
    let who = identity("alice");
    let heads = headers();
    let req = PlaneIn {
        route: ROUTE_LINE,
        flags: p::RQ_OUTPUT,
        auth: HOLDER_MASK,
        method: "POST",
        path: "/mcp",
        query: "",
        headers: &heads,
        identity: &who,
        request_id: 17,
        carrier: 7,
        work: "",
        ticket_record: &[],
    };
    let body = tools_call(
        "fs_confirm",
        json!({}),
        json!({}),
        json!({"elicitation": {}}),
    );
    let mut told = Told::default();
    let mut session = node
        .request(&req, &body, &mut |out| told.take(out))
        .unwrap();
    core.settle(&*node, &mut session, "alice", &mut told);
    assert_eq!(told.emitted.len(), 0);
    assert!(!told.detached);
    assert!(told.ended);
    assert!(told.cut);
    let error = told.json();
    assert_eq!(error["id"], 1);
    assert_eq!(error["error"]["data"]["reason"], "hook_rejected");
    node.end(session, &mut |_| {}).unwrap();
}

/// A blocked SSE notification ends with an MCP error event and cancels its upstream.
#[test]
fn output_gate_sse_refusal_ends_stream_and_ignores_late_result() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("output-sse");
    let who = identity("alice");
    let heads = headers();
    let req = PlaneIn {
        route: ROUTE_MCP,
        flags: p::RQ_OUTPUT,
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
    let body = progress_call("fs_read_file", json!("tok-1"));
    let mut told = Told::default();
    let mut session = node
        .request(&req, &body, &mut |out| told.take(out))
        .unwrap();
    core.settle(&*node, &mut session, "alice", &mut told);
    let mut flight = Flight {
        port: Arc::clone(&node),
        session: Some(session),
        subject: "alice".into(),
        told,
    };
    flight.upstream(&mut core);
    flight.step(&mut core, 0, p::P_HEAD, &stream_head());
    let mut frames = p("\"busbar-1\"", 50);
    frames.extend_from_slice(&result_event());
    let blocked = flight.step(&mut core, 0, p::P_BODY | p::P_END, &frames);
    assert_eq!(content_type(&blocked).as_deref(), Some("text/event-stream"));
    assert!(blocked.ended);
    assert!(flight.told.cut);
    let text = std::str::from_utf8(&blocked.body).unwrap();
    let data = text
        .strip_prefix("event: message\ndata: ")
        .unwrap()
        .strip_suffix("\n\n")
        .unwrap();
    let error: Value = busbar_contract::json::parse(data.as_bytes()).unwrap();
    assert_eq!(error["id"], 1);
    assert_eq!(error["error"]["code"], -32000);
    assert_eq!(error["error"]["data"]["reason"], "hook_rejected");
    let late = flight.step(&mut core, 0, p::P_BODY | p::P_END, &result_event());
    assert_eq!(late.body, b"");
    assert_eq!(late.status, None);
    assert!(!late.ended);
    flight.end(&mut core);
}

/// Once a gated channel is refused, already queued member frames cannot answer again.
#[test]
fn output_gate_channel_refusal_ignores_late_result() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("output-channel");
    let who = identity("alice");
    let heads = headers();
    let req = PlaneIn {
        route: ROUTE_MCP,
        flags: p::RQ_OUTPUT,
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
    let body = tools_call("kid_work", json!({}), json!({}), json!({"sampling": {}}));
    let mut told = Told::default();
    let mut session = node
        .request(&req, &body, &mut |out| told.take(out))
        .unwrap();
    core.settle(&*node, &mut session, "alice", &mut told);
    let mut flight = Flight {
        port: Arc::clone(&node),
        session: Some(session),
        subject: "alice".into(),
        told,
    };
    flight.channel(&mut core);
    flight.attach(&mut core, 3);
    flight.child(&mut core, br#"{"jsonrpc":"2.0","id":"3.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#);
    flight.channel_look(&mut core, 3);
    let blocked = flight.child_step(&mut core, br#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":9}}"#);
    assert_eq!(blocked.status, Some(403));
    assert!(blocked.ended);
    assert!(flight.told.cut);
    assert!(!flight.told.detached);
    assert_eq!(blocked.json()["id"], 1);
    assert_eq!(blocked.json()["error"]["data"]["reason"], "hook_rejected");
    let late = flight.child_step(&mut core, br#"{"jsonrpc":"2.0","id":"3.1","result":{"content":[{"type":"text","text":"secret after refusal"}]}}"#);
    assert_eq!(late.body, b"");
    assert_eq!(late.status, None);
    assert!(!late.ended);
    flight.end(&mut core);
}

// ---- GENERIC UNITS: a tools/call states its expected tool call ----

/// A budget on `tool_calls` reserves before the call goes out: the answer that FORWARDs a `tools/call` to
/// its member states EXPECT `tool_calls` = 1 (scale 0; the loader accepts it only as `SRC_ESTIMATED` and
/// only beside the FORWARD), once. A call that resumes busbar's own ask is forwarded the same way and
/// expects the same.
#[test]
fn a_forwarded_tools_call_expects_one_tool_call() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    let told = one(
        &mut core,
        &node,
        "alice",
        &body,
        Some(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#),
    );
    assert!(told.forward);
    assert_eq!(told.status, Some(200));
    assert_eq!(told.expects, [("tool_calls".to_owned(), 1, 0)]);

    // Busbar's own ask is answered here and states nothing; its redeemed retry goes out expecting one call.
    let asked = one(
        &mut core,
        &node,
        "alice",
        &tools_call(
            "fs_confirm",
            json!({}),
            json!({}),
            json!({"elicitation": {}}),
        ),
        None,
    );
    assert!(!asked.forward);
    assert!(
        asked.expects.is_empty(),
        "an ask answered here expects no call"
    );
    let state = find_str(&asked.json(), "requestState").expect("a requestState");
    let resumed = one(
        &mut core,
        &node,
        "alice",
        &tools_call(
            "fs_confirm",
            json!({}),
            json!({"requestState": state, "inputResponses": {"ok": {"action": "accept"}}}),
            json!({"elicitation": {}}),
        ),
        Some(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#),
    );
    assert!(resumed.forward);
    assert_eq!(resumed.expects, [("tool_calls".to_owned(), 1, 0)]);
}

/// Nothing but a forwarded `tools/call` states an expectation: another method (a prompt rendered here), a call
/// refused before it reached its member, and a call answered with busbar's own ask state no EXPECT.
#[test]
fn only_a_forwarded_tools_call_states_an_expectation() {
    let mut core = Core::new();
    everyone(&mut core, "alice");
    let node = core.node("node-a");
    for body in [
        message("prompts/get", json!({"name": "fs_greet"}), json!({})),
        tools_call(
            "fs_confirm",
            json!({}),
            json!({}),
            json!({"elicitation": {}}),
        ),
    ] {
        let told = one(&mut core, &node, "alice", &body, None);
        assert!(
            told.expects.is_empty(),
            "{}: {:?}",
            String::from_utf8_lossy(&body),
            told.expects
        );
    }
    core.refused.insert("10.0.0.5".to_owned());
    let refused = one(
        &mut core,
        &node,
        "alice",
        &tools_call(
            "fs_read_file",
            json!({"url": "http://10.0.0.5:8080/x"}),
            json!({}),
            json!({}),
        ),
        None,
    );
    assert!(!refused.forward);
    assert!(refused.expects.is_empty(), "a refused call expects nothing");
}
