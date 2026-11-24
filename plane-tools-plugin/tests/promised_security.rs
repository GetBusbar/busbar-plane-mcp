// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WEBSITE'S MCP SECURITY PROMISES, PROVEN ON THE PLANE (PRODUCT.md section 2, claims C10, C11, C12, C13 and
//! C42; marketing `website/` at 6faa57f). The website is the specification. Each claim is quoted from the page
//! source, the native tests that already prove a part of it are named, and the part no native test proved is
//! proven here through the SDK's safe test host (`busbar_plugin_test::suites::harness::Harness`), with this file
//! playing core exactly as the kernel's session task drives the port. Every check is the plane asking core
//! (ENTITLE, JUDGE, LOOKUP, CHANNEL) or refusing by itself; the plane never judges a key. No `unsafe`.
//!
//! C10 `docs/mcp.mdx:504-510`: "**`token_exchange:` is down-scoped.** Busbar exchanges its own subject token (RFC
//! 8693) for an access token bound to the registration's `aud:`, asking for a scope computed from the inbound
//! caller's own `mcp_tool` grants on that server. A caller whose grant is a wildcard is down-scoped to the one
//! tool it called, so a wildcard on the way in never becomes a grant of everything on the way out."
//! Native: `plane-tools/src/tests/tool_scope.rs`
//! `the_down_scope_is_the_callers_grants_on_the_server_and_a_wildcard_is_the_one_tool` proves the pure function
//! only. Here: [`c10_a_caller_granted_one_tool_never_yields_a_scope_for_two`] (the scope the plane states to
//! core, `UP_SCOPE`) and [`c10_a_wildcard_caller_is_down_scoped_to_the_one_tool_it_called`] (RED at the head:
//! core's ENTITLE answer is one bit, so the plane cannot tell a wildcard from a full list and states every tool;
//! NEEDS row for ARCH-X02).
//!
//! C11 `pages/planes/mcp.astro:548-549`: "Connections require an authorized HTTPS registration and host connection
//! services. They exclude stdio and cannot be combined with token exchange on the same registration."
//! (`docs/mcp.mdx:511`: "An HTTPS registration selects the authenticated caller's stored upstream connection,
//! with state and PKCE binding.") The connection, its state and its PKCE binding are core's (CONNECT-URL, ARCH-X02:
//! core mints the consent address, serves it at its own `/auth/connect` to the verified subject it was minted for,
//! and keeps the grant); the plane serves no `connections/*` verb and renders core's address. Native:
//! `plane-tools-plugin/tests/flows.rs` `x02_a_connect_required_refusal_is_answered_minus_32042_carrying_core_s_url_as_is`
//! and `x02_no_connections_verb_is_served_core_owns_the_connection`, `plane-tools/src/tests/core_connections.rs`, and
//! `plane-tools/src/tests/tools_grammar.rs` `per_user_connection_settings_never_degrade_to_shared_authorization`.
//! The consent registration (issuer, endpoints, the token-exchange exclusion) is core's since the auth switchover
//! and opaque to the plane: its HTTPS rule is proven through core's conversion at `tools_grammar.rs`
//! `c11_a_connection_consent_registration_that_is_not_https_is_refused_by_core`.
//! Here: [`c11_a_connection_registration_that_is_not_https_never_opens`],
//! [`c11_b_no_connection_is_begun_through_the_plane`] and
//! [`c11_c_the_caller_is_handed_core_s_connect_address_and_no_pkce_material`].
//!
//! C12 `docs/mcp.mdx:161-164`: "**The arguments.** The caller's arguments are walked for URLs and hosts, guided
//! by the tool's `input_schema`, and every destination they name is judged by the same egress rules Busbar
//! applies to its own connections. An argument pointing at a cloud-metadata address is refused before the call
//! is sent." Native: `flows.rs` `c_mcp_argguard_a_refused_destination_never_reaches_the_member` and
//! `c_mcp_argguard_b_a_public_destination_reaches_the_member` (flat arguments), and
//! `plane-tools/src/tests/argguard_tests.rs` `a_metadata_endpoint_in_a_nested_uri_argument_is_refused`,
//! `a_url_field_several_levels_deep_is_still_reached`,
//! `the_encodings_the_transport_guard_handles_are_refused_in_arguments_too`,
//! `a_judge_admitting_internal_hosts_never_admits_metadata` (the walk against a stand-in judge). Here, through
//! the port: [`c12_a_nested_metadata_or_private_destination_is_refused_before_any_forward`],
//! [`c12_b_an_encoded_metadata_host_is_judged_as_the_address_it_names`] and
//! [`c12_c_a_public_host_is_judged_by_core_not_by_a_plane_list`].
//!
//! C13 `docs/mcp.mdx:538-545`: "**Deny-by-default.** An ask reaches your caller only if the operator granted that
//! exact kind (`tools.<server>.grants.sampling`, `.elicitation` or `.roots`) to that exact server. Ungranted, the
//! call is refused with a Busbar-attributed reason (`ask_ungranted`) and the ask goes nowhere." and "A granted ask
//! reaches the caller with the upstream's `inputRequests` unchanged, under a `requestState` Busbar seals and binds
//! to that caller, that call and the server that asked. [...] Sealing needs `auth.signing_key`; without one the
//! ask is refused rather than relayed unsealed." Native: `plane-tools/src/tests/call.rs`
//! `an_ungranted_ask_is_refused_and_never_forwarded`, `a_granted_roots_ask_is_relayed_to_the_caller_as_it_came`,
//! `a_granted_sampling_ask_is_relayed_to_the_caller_unchanged`, `an_ask_mixing_an_ungranted_kind_is_refused`;
//! `flows.rs` `c_mcp_channel_c_an_ungranted_ask_is_refused_on_the_childs_input`,
//! `c_mcp_ask_a_b_c_d_an_ask_is_a_record_redeemed_once_by_its_own_caller` and
//! `c_mcp_ask_f_an_unknown_state_is_refused_without_a_write`. Here:
//! [`c13_a_each_upstream_ask_kind_reaches_the_caller_only_where_the_registration_grants_it`] and
//! [`c13_b_a_relayed_request_state_with_one_byte_changed_is_refused`]. The state is a 128-bit random id of a
//! record core keeps in the caller's scope (the plane knows no `auth.signing_key`: a plane knows no auth); the
//! page's mechanism sentence is a NEEDS row for ARCH-X02, the integrity it promises is proven here.
//!
//! C42 `docs/mcp.mdx:403-413`: "**No shell.** `command:` is executed directly with `args:` as its argument
//! vector, never split on spaces, so no character in either has shell meaning. A tool call's arguments reach the
//! child as JSON on its stdin, never as argv. **An absolute path.** A bare program name is refused at startup
//! [...] **A cleared environment.** The child gets exactly the `env:` entries you name and nothing from Busbar's
//! own environment [...] **A crash loop is quarantined, not restarted forever.** [...] a child that crashes 5
//! times within 60 s is held down rather than restarted". The spawn is core's custody (`upstreams.<name>.command`;
//! the plane holds no program), proven at the pinned core rev by `busbar-kernel`
//! `upstreams::tests::paths_env_names_and_idle_are_held_to_the_launch_rules` (bare program, `shell` key refused),
//! `channels::stdio_tests::a_child_starts_with_exactly_its_argv_and_its_resolved_env_and_nothing_inherited`,
//! `channels::tests::a_child_that_exits_at_once_backs_off_then_trips_on_the_fifth_end` (`TRIP_AT` 5, `WINDOW`
//! 60 s; a tripped attach spawns nothing), `channels::tests::ends_older_than_the_window_are_not_counted`, and
//! `busbar-plugin-test/tests/c_stdio_respawn.rs` `a_stdio_child_backs_off_then_trips`. The plane's half is here:
//! [`c42_the_channel_the_plane_states_carries_no_program_and_the_arguments_go_as_json_on_stdin`].

#[path = "support/live_catalogue.rs"]
mod live_catalogue;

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

/// `describe::id`: the endpoint.
const ROUTE_MCP: u32 = 2;

/// The members the claims are proven on (core's upstream holds every url, credential and program):
/// * `ex`: bound to the token exchange (`exchanges_token`, set by `open`'s conversion of a `token_exchange:`),
///   with two approved tools;
/// * `fs`: a tool whose schema declares a nested `uri` and an array of them;
/// * `smp`, `eli`, `rts`: each granted exactly one upstream ask kind; `none`: granted none;
/// * `kid`: a stdio member.
const CONFIG: &[u8] = br#"{"format": 2, "servers": {
  "ex": {"core_upstream": true, "exchanges_token": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {"one": {"schema_hash": "sha256:01"}, "two": {"schema_hash": "sha256:02"}}},
  "fs": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {"fetch": {"schema_hash": "sha256:aa", "input_schema": {"type": "object", "properties": {
      "delivery": {"type": "object", "properties": {"callback": {"type": "string", "format": "uri"}}},
      "targets": {"type": "array", "items": {"type": "string", "format": "uri"}}}}}}},
  "smp": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "grants": {"sampling": true},
    "tools_allow": {"work": {"schema_hash": "sha256:b1"}}},
  "eli": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "grants": {"elicitation": true},
    "tools_allow": {"work": {"schema_hash": "sha256:b2"}}},
  "rts": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "grants": {"roots": true},
    "tools_allow": {"work": {"schema_hash": "sha256:b3"}}},
  "none": {"core_upstream": true, "pin": {"mechanism": "unpinned"},
    "tools_allow": {"work": {"schema_hash": "sha256:b4"}}},
  "kid": {"core_upstream": true, "transport": "stdio", "pin": {"mechanism": "unpinned"},
    "tools_allow": {"work": {"schema_hash": "sha256:ff"}}}}}"#;

/// A registration bound to each caller's own upstream connection, as core hands it to the plane since the auth
/// switchover: `{scheme}` is the MCP endpoint's scheme. The consent registration is core's `auth.connection`,
/// opaque to the plane (it neither reads nor judges the issuer); its HTTPS rule is core's, proven through core's
/// conversion at `plane-tools/src/tests/tools_grammar.rs`
/// `c11_a_connection_consent_registration_that_is_not_https_is_refused_by_core`.
fn connection_config(scheme: &str) -> Vec<u8> {
    let config = json!({"format": 2, "servers": {"web": {
        "core_upstream": true,
        "pin": {"mechanism": "unpinned"},
        "url": format!("{scheme}://mcp.example.com/mcp"),
        "upstream_credentials": "connection",
        "auth": {"connection": {
            "issuer": "https://auth.example.com",
            "resource": "https://mcp.example.com/mcp",
            "client_id": "busbar-public",
            "redirect_uri": "https://gateway.example.com/connections/callback",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
            "scopes": ["mcp.read"]
        }},
        "tools_allow": {"search": {"schema_hash": "sha256:c1"}}}}});
    busbar_contract::json::to_vec(&config).expect("a document")
}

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
            other => panic!("promised_security: a COMMIT carried record {other:#x}"),
        }
    }
    owned
}

/// The CHANNEL a call stated: (carrier, framing, key, how many head records).
type Chan = (u32, u32, String, usize);

/// What the plane told core in one answer, owned. The `*_log` members keep every intent of their kind, answered
/// or not; the others are core's queue and are emptied as core answers them.
#[derive(Default)]
struct Told {
    status: Option<u16>,
    body: Vec<u8>,
    forward: bool,
    member: Option<String>,
    lookups: Vec<(u32, Vec<u8>)>,
    stores: Vec<(u32, Vec<u8>, Vec<u8>)>,
    deletes: Vec<(u32, Vec<u8>)>,
    entitles: Vec<(u32, String)>,
    judges: Vec<(u32, String)>,
    /// Every JUDGE: (dest, flags).
    judge_log: Vec<(String, u32)>,
    trusts: Vec<(u32, String, Option<String>)>,
    commits: Vec<(u32, Vec<Op>)>,
    /// Every UP_SCOPE the plane stated on a member request.
    scopes: Vec<String>,
    channel: Option<u32>,
    channels: Vec<Chan>,
    sent: Vec<(u32, Vec<u8>)>,
    headers: Vec<(String, Vec<u8>)>,
    up_bodies: Vec<Vec<u8>>,
    http_exchange: Option<u32>,
    unserved: Vec<&'static str>,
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
            PlaneOut::Lookup { flags, key, .. } => self.lookups.push((flags, key.to_vec())),
            PlaneOut::Store {
                flags, key, value, ..
            } => self.stores.push((flags, key.to_vec(), value.to_vec())),
            PlaneOut::Delete { flags, key } => self.deletes.push((flags, key.to_vec())),
            PlaneOut::Entitle { check, grant } => self.entitles.push((check, grant.to_owned())),
            PlaneOut::Judge {
                check, flags, dest, ..
            } => {
                self.judges.push((check, dest.to_owned()));
                self.judge_log.push((dest.to_owned(), flags));
            }
            PlaneOut::Trust {
                check, party, item, ..
            } => self.trusts.push((
                check,
                party.to_owned(),
                item.map(|(name, _)| name.to_owned()),
            )),
            PlaneOut::Commit { check, ops } => self.commits.push((check, ops_of(ops))),
            // A caller's upstream connection is core's: a plane that states CONNECT fails every case.
            PlaneOut::Connect { .. } => self.unserved.push("CONNECT"),
            PlaneOut::UpNew { exchange, .. } => self.http_exchange = Some(exchange),
            PlaneOut::UpScope(scope) => self.scopes.push(scope.to_owned()),
            PlaneOut::UpBody(bytes) => self.up_bodies.push(bytes.to_vec()),
            PlaneOut::Channel {
                exchange,
                carrier,
                framing,
                key,
                head,
                ..
            } => {
                self.channel = Some(exchange);
                self.channels
                    .push((carrier, framing, key.to_owned(), head.flatten().count()));
            }
            PlaneOut::ExMsg { flags, bytes, .. } => self.sent.push((flags, bytes.to_vec())),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            // Nor does it ask core for a credential, in the retired form (MINT) or its 1.6 successor
            // (I_ISSUE_FOR_RESOURCE): the MCP plane issues nothing, so either fails every case.
            PlaneOut::Mint { .. } => self.unserved.push("MINT"),
            PlaneOut::IssueForResource { .. } => self.unserved.push("I_ISSUE_FOR_RESOURCE"),
            PlaneOut::Sign { .. } => self.unserved.push("SIGN"),
            PlaneOut::Work { .. } => self.unserved.push("WORK"),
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
        self.judge_log.extend(next.judge_log);
        self.trusts.extend(next.trusts);
        self.commits.extend(next.commits);
        self.scopes.extend(next.scopes);
        self.channel = next.channel.or(self.channel);
        self.channels.extend(next.channels);
        self.sent.extend(next.sent);
        self.headers.extend(next.headers);
        self.up_bodies.extend(next.up_bodies);
        self.http_exchange = next.http_exchange.or(self.http_exchange);
        self.unserved.extend(next.unserved);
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

/// Whether `needle` occurs in `hay`.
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

/// The host a JUDGE names (`host[:port]`, an IPv6 literal bracketed), without its port or brackets.
fn host_of(dest: &str) -> &str {
    if let Some(inner) = dest.strip_prefix('[') {
        return inner.split(']').next().unwrap_or(inner);
    }
    match dest.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            host
        }
        _ => dest,
    }
}

/// The rest of core: one store, the grants (a subject in `wildcard` holds `mcp_tool: ["*"]`), the egress
/// guard's verdict per host.
struct Core {
    harness: Harness,
    records: BTreeMap<(String, Vec<u8>), Vec<u8>>,
    grants: BTreeSet<(String, String)>,
    wildcard: BTreeSet<String>,
    verdicts: BTreeMap<String, u32>,
}

impl Core {
    fn new() -> Core {
        let harness = Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).unwrap_or_else(
            |refusal| panic!("promised_security: the image was refused: {refusal:?}"),
        );
        Core {
            harness,
            records: BTreeMap::new(),
            grants: BTreeSet::new(),
            wildcard: BTreeSet::new(),
            verdicts: BTreeMap::new(),
        }
    }

    /// Open one plane instance over `config`, with `callers` the members core binds to callers' connections.
    fn open(&self, config: &[u8], callers: &[&str]) -> Result<Arc<dyn PlanePort>, String> {
        let callers: Vec<Box<str>> = callers.iter().map(|c| Box::<str>::from(*c)).collect();
        let mut spec = self.harness.spec("node-a", config);
        spec.caller_upstreams = &callers;
        self.harness
            .block_on(self.harness.registry().open_plane(
                &spec,
                &self.harness.needs_arc(),
                &self.harness.refs_arc(),
            ))
            .map_err(|error| format!("{error:?}"))
    }

    fn node(&self) -> Arc<dyn PlanePort> {
        self.open(CONFIG, &[])
            .unwrap_or_else(|error| panic!("promised_security: open: {error}"))
    }

    fn grant(&mut self, subject: &str, grants: &[&str]) {
        for grant in grants {
            self.grants
                .insert((subject.to_owned(), (*grant).to_owned()));
        }
    }

    fn entitled(&self, subject: &str, grant: &str) -> bool {
        self.grants
            .contains(&(subject.to_owned(), grant.to_owned()))
            || (self.wildcard.contains(subject) && grant.starts_with("mcp_tool:"))
    }

    fn apply_writes(&mut self, subject: &str, told: &mut Told) {
        for (flags, key, value) in told.stores.drain(..) {
            // An LK_CHAIN append is the audit chain's, not a record: no claim here reads it back.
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
                let stands = match flags & commit::PRED_MASK {
                    commit::PRED_ABSENT => held.is_none(),
                    commit::PRED_PRESENT => held.is_some(),
                    commit::PRED_EQUALS => held.is_some_and(|v| v == expected),
                    other => panic!("promised_security: predicate {other}"),
                };
                if !stands {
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
                .map(|(check, grant)| (*check, self.entitled(subject, grant)))
                .collect();
            encode_entitle_answers(&mut reply, &answers).expect("answers fit");
        }
        if !told.judges.is_empty() {
            flags |= p::P_JUDGED;
            let answers: Vec<(u32, u32)> = told
                .judges
                .iter()
                .map(|(check, dest)| {
                    let verdict = self
                        .verdicts
                        .get(host_of(dest))
                        .copied()
                        .unwrap_or(p::DEST_ALLOWED);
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
                .map(|(check, _, _)| TrustAnswer {
                    check: *check,
                    verdict: p::DISTRUST_NONE,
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
        .unwrap_or_else(|error| panic!("promised_security: piece(FROM_CORE): {}", why(&error)));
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
        panic!("promised_security: the plane kept asking core after 64 rounds");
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

/// The caller declares every capability an ask needs, so only the registration's grant decides.
fn capable() -> Value {
    json!({"sampling": {}, "elicitation": {}, "roots": {}})
}

/// One JSON-RPC request with `params` (its `_meta` added).
fn message(method: &str, mut params: Value) -> Vec<u8> {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capable(),
    });
    busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
    )
    .expect("a document")
}

fn tools_call(name: &str, arguments: Value, extra: Value) -> Vec<u8> {
    let mut params = json!({"name": name, "arguments": arguments});
    if let (Some(into), Some(from)) = (params.as_object_mut(), extra.as_object()) {
        for (key, value) in from {
            into.insert(key, value.clone());
        }
    }
    message("tools/call", params)
}

/// One session in flight.
struct Flight {
    port: Arc<dyn PlanePort>,
    session: Option<PlaneSession>,
    subject: String,
    told: Told,
}

impl Flight {
    fn open(core: &mut Core, port: &Arc<dyn PlanePort>, subject: &str, body: &[u8]) -> Flight {
        let who = identity(subject);
        let heads = headers();
        let req = PlaneIn {
            route: ROUTE_MCP,
            flags: 0,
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
        let mut session = opened.unwrap_or_else(|error| {
            panic!(
                "promised_security: request refused with no session: {}",
                why(&error)
            )
        });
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

    /// The first action core receives when its walk reaches this member.
    fn begin_attempt(&mut self, core: &mut Core, channel: bool) -> Told {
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
        let reached = if channel {
            port.channel(self.session(), &target, &mut |out| told.take(out))
        } else {
            port.upstream(self.session(), &target, &mut |out| told.take(out))
        };
        reached.unwrap_or_else(|error| panic!("promised_security: reach: {}", why(&error)));
        let subject = self.subject.clone();
        core.settle(&*port, self.session(), &subject, &mut told);
        told
    }

    fn reach(&mut self, core: &mut Core, channel: bool) {
        let told = self.begin_attempt(core, channel);
        if !channel && sends_method(&told, "tools/list") {
            let member = self.told.member.as_deref().expect("FORWARD named a member");
            let web = connection_config("https");
            let config = if member == "web" {
                web.as_slice()
            } else {
                CONFIG
            };
            let listed = live_catalogue::listed(config, member, &told.up_bodies[0]);
            let exchange = told.http_exchange.unwrap_or(0);
            if member == "ex" {
                assert_eq!(
                    told.scopes.len(),
                    1,
                    "the verification request states its scope"
                );
            }
            self.told.absorb(told);
            let call = self.answered(core, exchange, &listed);
            assert!(
                sends_method(&call, "tools/call"),
                "the verified tool is called"
            );
            assert!(
                call.http_exchange.is_some_and(|next| next != exchange),
                "the tool has its own exchange"
            );
            self.told.absorb(call);
            return;
        }
        self.told.absorb(told);
    }

    /// Drive the reply on the exchange that issued the member request.
    fn feed(&mut self, core: &mut Core, body: &[u8]) {
        let told = self.answered(core, self.told.http_exchange.unwrap_or(0), body);
        self.told.absorb(told);
    }

    fn answered(&mut self, core: &mut Core, exchange: u32, body: &[u8]) -> Told {
        let mut all = Told::default();
        let mut head = Reply::new();
        encode_upstream_head(&mut head, 200, &[], None, None).expect("a head fits");
        let steps: [(u32, Vec<u8>); 3] = [
            (p::P_HEAD, head.as_bytes().to_vec()),
            (p::P_BODY, body.to_vec()),
            (p::P_END, Vec::new()),
        ];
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
            .unwrap_or_else(|error| {
                panic!("promised_security: piece(FROM_UPSTREAM): {}", why(&error))
            });
            core.settle(&*port, self.session(), &subject, &mut told);
            all.absorb(told);
        }
        all
    }

    /// Core attached the CHANNEL the plane asked for: the member's child (generation 1) at `slot`, fresh.
    fn attach(&mut self, core: &mut Core, slot: u64) {
        let exchange = self.told.channel.expect("the plane asked for a channel");
        let mut attach = Reply::new();
        encode_chan_attach(&mut attach, 1, slot, true, &[]).expect("an attachment fits");
        self.step(
            core,
            p::FROM_CORE,
            exchange,
            p::P_CHANNEL,
            attach.as_bytes(),
        );
    }

    /// One message from the member's child on the attached exchange.
    fn child(&mut self, core: &mut Core, message: &[u8]) {
        let exchange = self.told.channel.expect("a channel is attached");
        self.step(
            core,
            p::FROM_UPSTREAM,
            exchange,
            p::P_TEXT | p::P_FIN,
            message,
        );
    }

    fn step(&mut self, core: &mut Core, from: u32, exchange: u32, flags: u32, bytes: &[u8]) {
        let port = Arc::clone(&self.port);
        let subject = self.subject.clone();
        let mut told = Told::default();
        port.piece(self.session(), from, exchange, flags, bytes, &mut |out| {
            told.take(out)
        })
        .unwrap_or_else(|error| panic!("promised_security: piece: {}", why(&error)));
        core.settle(&*port, self.session(), &subject, &mut told);
        self.told.absorb(told);
    }

    /// The request is over: `end`, and everything the plane told core in it.
    fn end(mut self, core: &mut Core) -> Told {
        let session = self.session.take().expect("the session is open");
        let mut last = Told::default();
        self.port
            .end(session, &mut |out| last.take(out))
            .unwrap_or_else(|error| panic!("promised_security: end: {}", why(&error)));
        core.apply_writes(&self.subject, &mut last);
        self.told.absorb(last);
        assert!(
            self.told.unserved.is_empty(),
            "promised_security: the plane asked core for {:?}",
            self.told.unserved
        );
        self.told
    }
}

/// One whole stateless request: if FORWARDed, its member answers exchange 0 with `answer`.
fn one(
    core: &mut Core,
    port: &Arc<dyn PlanePort>,
    subject: &str,
    body: &[u8],
    answer: Option<&[u8]>,
) -> Told {
    let mut flight = Flight::open(core, port, subject, body);
    if flight.told.forward && flight.told.status.is_none() {
        flight.reach(core, false);
        if let Some(answer) = answer {
            flight.feed(core, answer);
        }
    }
    flight.end(core)
}

const EMPTY_RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;

fn sends_method(told: &Told, method: &str) -> bool {
    matches!(told.up_bodies.as_slice(), [body] if
        busbar_contract::json::parse::<Value>(body).is_ok_and(|request| request["method"].as_str() == Some(method))
    )
}

// ---- C10: the token exchange is down-scoped to the caller's own grants ----

/// The scope the plane states to core for a call of `tool` by `subject` (one UP_SCOPE, on the member request).
fn stated_scope(core: &mut Core, node: &Arc<dyn PlanePort>, subject: &str, tool: &str) -> String {
    let told = one(
        core,
        node,
        subject,
        &tools_call(tool, json!({}), json!({})),
        Some(EMPTY_RESULT),
    );
    assert!(told.forward, "{tool} reaches `ex`");
    assert_eq!(told.member.as_deref(), Some("ex"));
    assert_eq!(
        told.scopes.len(),
        told.up_bodies.len(),
        "one scope for each request"
    );
    let first = told.scopes.first().expect("the tool request has a scope");
    assert!(
        told.scopes.iter().all(|scope| scope == first),
        "scopes diverged: {:?}",
        told.scopes
    );
    first.clone()
}

/// A caller granted `ex_one` alone is down-scoped to `ex_one`: the exchange core performs can never yield a
/// credential for `ex_two`. A caller granted both is asked both, sorted, one space apart.
#[test]
fn c10_a_caller_granted_one_tool_never_yields_a_scope_for_two() {
    let mut core = Core::new();
    core.grant("alice", &["mcp_server:ex", "mcp_tool:ex_one"]);
    core.grant(
        "bob",
        &["mcp_server:ex", "mcp_tool:ex_one", "mcp_tool:ex_two"],
    );
    let node = core.node();
    let alice = stated_scope(&mut core, &node, "alice", "ex_one");
    assert_eq!(alice, "ex_one", "alice's grants name one tool");
    assert!(!alice.split(' ').any(|scope| scope == "ex_two"));
    let bob = stated_scope(&mut core, &node, "bob", "ex_one");
    assert_eq!(bob, "ex_one ex_two", "bob's grants name both");

    // A caller not granted the tool never reaches the exchange at all.
    let refused = one(
        &mut core,
        &node,
        "alice",
        &tools_call("ex_two", json!({}), json!({})),
        None,
    );
    assert!(!refused.forward, "an ungranted tool is never sent");
    assert!(refused.scopes.is_empty(), "and no scope is stated for it");
}

/// The page: "A caller whose grant is a wildcard is down-scoped to the one tool it called". Core answers a
/// wildcard (`allowed_mcp_tool: ["*"]`, ARCH-DECISIONS section 7) the only way ENTITLE_ANS lets it at the head:
/// granted, per name. RED at the head: the plane passes `wildcard = false` to `caller_downscope` and states every
/// tool of the server (NEEDS row for ARCH-X02: ENTITLE_ANS must say a grant is a wildcard, and the plane must
/// pass it on; this core then answers with that marker).
#[test]
fn c10_a_wildcard_caller_is_down_scoped_to_the_one_tool_it_called() {
    let mut core = Core::new();
    core.grant("carol", &["mcp_server:ex"]);
    core.wildcard.insert("carol".to_owned());
    let node = core.node();
    let carol = stated_scope(&mut core, &node, "carol", "ex_one");
    assert_eq!(
        carol, "ex_one",
        "a wildcard on the way in never becomes a grant of everything on the way out"
    );
}

// ---- C11: per-user connections need an authorized HTTPS registration ----

/// A connection-bound registration whose MCP endpoint is plain HTTP never opens; the same registration over
/// HTTPS does. The issuer's half of the rule is core's since the auth switchover (the plane holds core's consent
/// registration opaque and never reads its issuer): proven through core's conversion at
/// `plane-tools/src/tests/tools_grammar.rs` `c11_a_connection_consent_registration_that_is_not_https_is_refused_by_core`.
#[test]
fn c11_a_connection_registration_that_is_not_https_never_opens() {
    let core = Core::new();
    if let Err(error) = core.open(&connection_config("https"), &["web"]) {
        panic!("the HTTPS registration opens: {error}");
    }
    assert!(
        core.open(&connection_config("http"), &["web"]).is_err(),
        "an http endpoint is refused at open"
    );
}

/// A caller's connection is begun only at core (its own `/auth/connect`, bound to the verified subject that
/// visits it): none of the 1.5.5 `connections/*` verbs is a method of the plane any more, so no caller can begin,
/// complete or refresh a connection through the plane, and nothing is asked of core (a CONNECT the plane stated
/// is an unserved intent and fails the flow).
#[test]
fn c11_b_no_connection_is_begun_through_the_plane() {
    let mut core = Core::new();
    core.grant("alice", &["mcp_server:web"]);
    let node = core
        .open(&connection_config("https"), &["web"])
        .expect("opens");
    for verb in [
        "connections/authorize",
        "connections/callback",
        "connections/refresh",
    ] {
        let told = one(
            &mut core,
            &node,
            "alice",
            &message(verb, json!({"server": "web", "consent": true})),
            None,
        );
        assert_eq!(
            told.json()["error"]["code"],
            json!(-32601),
            "{verb} is no method of the plane: {}",
            told.json()
        );
        assert!(!told.forward, "{verb}: nothing is forwarded");
    }
}

/// A call to a connection-bound registration whose caller holds no connection: core refuses the exchange
/// `R_CONNECT_REQUIRED` with its consent address, and the caller is handed that address as core wrote it, once
/// (MCP `-32042`). No authorization URL, PKCE challenge or verifier is in anything the plane states: the PKCE
/// binding is core's, begun at the address only when the verified caller visits it.
#[test]
fn c11_c_the_caller_is_handed_core_s_connect_address_and_no_pkce_material() {
    const CONNECT_URL: &str =
        "https://gateway.example.com/auth/connect?id=Zq3Lw-8kPmN_2vRtYx0aBc4dEf6gHi7j";
    let mut core = Core::new();
    core.grant("alice", &["mcp_server:web", "mcp_tool:web_search"]);
    let node = core
        .open(&connection_config("https"), &["web"])
        .expect("opens");
    let mut flight = Flight::open(
        &mut core,
        &node,
        "alice",
        &tools_call("web_search", json!({}), json!({})),
    );
    assert!(flight.told.forward, "the call is forwarded to core's walk");
    let attempt = flight.begin_attempt(&mut core, false);
    assert!(
        sends_method(&attempt, "tools/list"),
        "the connection is required for the first verification listing"
    );
    let exchange = attempt.http_exchange.unwrap_or(0);
    flight.told.absorb(attempt);
    let mut error = Reply::new();
    encode_refusal(
        &mut error,
        403,
        busbar_plugin_abi::fail::refused::R_CONNECT_REQUIRED,
        "a connection to the upstream is required",
    )
    .expect("a refusal fits");
    error
        .put_text(p::tag::RF_CONNECT_URL, CONNECT_URL)
        .expect("the URL fits");
    flight.step(
        &mut core,
        p::FROM_UPSTREAM,
        exchange,
        p::P_ERROR,
        error.as_bytes(),
    );
    let told = flight.end(&mut core);
    let answer = told.json();
    assert_eq!(answer["error"]["code"], json!(-32042), "{answer}");
    assert_eq!(
        find_str(&answer, "url").as_deref(),
        Some(CONNECT_URL),
        "core's address, as core wrote it: {answer}"
    );
    assert_eq!(
        String::from_utf8_lossy(&told.body)
            .matches(CONNECT_URL)
            .count(),
        1,
        "the address is shown once"
    );
    for word in ["code_challenge", "code_verifier", "authorization_url"] {
        assert!(!holds(&told.body, word), "the answer carries {word}");
        assert!(
            told.up_bodies.iter().all(|body| !holds(body, word)),
            "a member request carries {word}"
        );
        for (name, value) in &told.headers {
            assert!(!holds(value, word), "header {name} carries {word}");
        }
        for ((_, key), value) in &core.records {
            assert!(
                !holds(key, word) && !holds(value, word),
                "a record holds {word}"
            );
        }
    }
}

// ---- C12: tool-call arguments are judged by core's egress rules before the call is sent ----

fn fetch(arguments: Value) -> Vec<u8> {
    tools_call("fs_fetch", arguments, json!({}))
}

fn guarded_core() -> Core {
    let mut core = Core::new();
    core.grant("alice", &["mcp_server:fs", "mcp_tool:fs_fetch"]);
    core.verdicts
        .insert("169.254.169.254".to_owned(), p::DEST_METADATA);
    core.verdicts
        .insert("10.0.0.5".to_owned(), p::DEST_INTERNAL);
    core
}

/// A metadata address or a private host named in a nested argument (an object member, an array element) is
/// judged by core and refused before any FORWARD: nothing is sent to the member.
#[test]
fn c12_a_nested_metadata_or_private_destination_is_refused_before_any_forward() {
    let mut core = guarded_core();
    let node = core.node();
    for (arguments, host) in [
        (
            json!({"delivery": {"callback": "http://169.254.169.254/latest/meta-data/iam/"}}),
            "169.254.169.254",
        ),
        (
            json!({"targets": ["https://example.com/ok", "http://10.0.0.5:8080/admin"]}),
            "10.0.0.5",
        ),
    ] {
        let told = one(&mut core, &node, "alice", &fetch(arguments.clone()), None);
        assert!(
            told.judge_log.iter().any(|(dest, _)| host_of(dest) == host),
            "{host} is judged by core: {:?}",
            told.judge_log
        );
        assert!(!told.forward, "{arguments}: never FORWARDed");
        assert!(told.up_bodies.is_empty(), "{arguments}: nothing is sent");
        assert_eq!(told.status, Some(403), "{arguments}: {}", told.json());
    }
}

/// The metadata address written percent-encoded inside an array is judged as the address it names (the plane
/// decodes before it asks), and refused before any FORWARD.
#[test]
fn c12_b_an_encoded_metadata_host_is_judged_as_the_address_it_names() {
    let mut core = guarded_core();
    let node = core.node();
    let told = one(
        &mut core,
        &node,
        "alice",
        &fetch(json!({"targets": ["http://169%2E254%2E169%2E254/latest/meta-data/"]})),
        None,
    );
    assert!(
        told.judge_log
            .iter()
            .any(|(dest, _)| host_of(dest) == "169.254.169.254"),
        "the encoded host is judged decoded: {:?}",
        told.judge_log
    );
    assert!(!told.forward, "never FORWARDed");
    assert!(told.up_bodies.is_empty());
    assert_eq!(told.status, Some(403));
}

/// A public host is judged by core's egress rules, never waved through by a list of the plane's own: when core
/// refuses it (an operator's egress rule), the call is refused; when core admits it, the call is sent. Every
/// argument destination is asked with private reach refused.
#[test]
fn c12_c_a_public_host_is_judged_by_core_not_by_a_plane_list() {
    let mut core = guarded_core();
    let node = core.node();
    let body = fetch(json!({"delivery": {"callback": "https://example.com/readme"}}));
    let sent = one(&mut core, &node, "alice", &body, Some(EMPTY_RESULT));
    assert!(
        sent.judge_log
            .iter()
            .any(|(dest, flags)| host_of(dest) == "example.com"
                && flags & p::JUDGE_REFUSE_PRIVATE != 0),
        "the public host is asked of core, private reach refused: {:?}",
        sent.judge_log
    );
    assert!(sent.forward, "core admitted it: it is sent");
    assert_eq!(sent.status, Some(200));

    core.verdicts
        .insert("example.com".to_owned(), p::DEST_INTERNAL);
    let refused = one(&mut core, &node, "alice", &body, None);
    assert!(!refused.forward, "core refused it: it is not sent");
    assert_eq!(refused.status, Some(403));
}

// ---- C13: upstream asks are deny-by-default, and a relayed state cannot be altered ----

/// The member's `input_required` result asking for `kind`.
fn upstream_ask(kind: &str) -> Vec<u8> {
    let request = match kind {
        "sampling" => json!({"s": {"method": "sampling/createMessage", "params": {
            "messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}], "maxTokens": 5}}}),
        "elicitation" => json!({"e": {"method": "elicitation/create", "params": {
            "message": "sure?", "requestedSchema": {"type": "object", "properties": {}}}}}),
        _ => json!({"r": {"method": "roots/list"}}),
    };
    busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": {
        "resultType": "input_required", "inputRequests": request, "requestState": "upstream-own"}}))
    .expect("a document")
}

fn asking_core() -> Core {
    let mut core = Core::new();
    for server in ["smp", "eli", "rts", "none"] {
        let (member, tool) = (
            format!("mcp_server:{server}"),
            format!("mcp_tool:{server}_work"),
        );
        core.grant("alice", &[member.as_str(), tool.as_str()]);
    }
    core
}

/// For each registration and each ask kind, the ask reaches the caller (relayed, `input_required`, its
/// `inputRequests` as sent, under a requestState) exactly where the registration grants that kind; everywhere
/// else the call is refused `ask_ungranted` and the ask goes nowhere.
#[test]
fn c13_a_each_upstream_ask_kind_reaches_the_caller_only_where_the_registration_grants_it() {
    let mut core = asking_core();
    let node = core.node();
    for (server, granted) in [
        ("smp", Some("sampling")),
        ("eli", Some("elicitation")),
        ("rts", Some("roots")),
        ("none", None),
    ] {
        for kind in ["sampling", "elicitation", "roots"] {
            let asked = upstream_ask(kind);
            let told = one(
                &mut core,
                &node,
                "alice",
                &tools_call(&format!("{server}_work"), json!({}), json!({})),
                Some(asked.as_slice()),
            );
            assert!(told.forward, "{server}: the call itself is sent");
            let answer = told.json();
            if granted == Some(kind) {
                assert_eq!(told.status, Some(200), "{server}/{kind}: {answer}");
                assert_eq!(answer["result"]["resultType"], "input_required");
                let sent: Value = busbar_contract::json::parse(&asked).expect("json");
                assert_eq!(
                    answer["result"]["inputRequests"], sent["result"]["inputRequests"],
                    "{server}/{kind}: relayed as sent"
                );
                assert!(find_str(&answer, "requestState").is_some());
            } else {
                assert_eq!(told.status, Some(403), "{server}/{kind}: {answer}");
                assert_eq!(answer["error"]["data"]["reason"], "ask_ungranted");
                assert!(
                    !holds(&told.body, "inputRequests"),
                    "{server}/{kind}: the ask goes nowhere"
                );
            }
        }
    }
}

/// A relayed ask's requestState with one byte changed is refused and the retry is never sent; the state as it
/// was issued is redeemed by its own caller and the retry goes back to the server that asked.
#[test]
fn c13_b_a_relayed_request_state_with_one_byte_changed_is_refused() {
    let mut core = asking_core();
    let node = core.node();
    let asked = upstream_ask("sampling");
    let relayed = one(
        &mut core,
        &node,
        "alice",
        &tools_call("smp_work", json!({}), json!({})),
        Some(asked.as_slice()),
    );
    assert_eq!(relayed.status, Some(200), "{}", relayed.json());
    let state = find_str(&relayed.json(), "requestState").expect("a requestState");

    let mut altered = state.clone().into_bytes();
    let last = altered.last_mut().expect("a state is not empty");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let altered = String::from_utf8(altered).expect("still text");
    assert_ne!(altered, state);

    let retry = |state: &str| {
        tools_call(
            "smp_work",
            json!({}),
            json!({"requestState": state, "inputResponses": {"s": {
                "role": "assistant", "content": {"type": "text", "text": "ok"}, "model": "m"}}}),
        )
    };
    let tampered = one(&mut core, &node, "alice", &retry(&altered), None);
    // A state the plane holds no record of is one it did not mint: refused, Busbar-attributed.
    assert_eq!(tampered.status, Some(403), "{}", tampered.json());
    assert!(tampered.json()["error"]["data"]["reason"].is_str());
    assert!(!tampered.forward, "an altered state is never sent on");
    assert!(tampered.up_bodies.is_empty(), "nothing is sent");

    let redeemed = one(
        &mut core,
        &node,
        "alice",
        &retry(&state),
        Some(EMPTY_RESULT),
    );
    assert!(
        redeemed.forward,
        "the state as issued is redeemed: {}",
        redeemed.json()
    );
    assert_eq!(redeemed.member.as_deref(), Some("smp"));
}

// ---- C42: a stdio member is reached on core's channel; the plane names no program ----

/// The CHANNEL the plane states for a stdio member names the configured member and nothing else (no program,
/// no argv, no environment, no head records): the program, its absolute path, its cleared environment and its
/// crash-loop trip are core's custody. The call's arguments, shell metacharacters and all, reach the child as
/// JSON on the channel (its stdin), never as argv.
#[test]
fn c42_the_channel_the_plane_states_carries_no_program_and_the_arguments_go_as_json_on_stdin() {
    let mut core = Core::new();
    core.grant("alice", &["mcp_server:kid", "mcp_tool:kid_work"]);
    let node = core.node();
    let arguments = json!({"path": "; rm -rf / $(id) `uname` | tee x && echo $HOME"});
    let body = tools_call("kid_work", arguments.clone(), json!({}));
    let mut flight = Flight::open(&mut core, &node, "alice", &body);
    assert_eq!(flight.told.member.as_deref(), Some("kid"));
    flight.reach(&mut core, true);
    assert_eq!(
        flight.told.channels,
        [(p::CARRIER_STDIO, p::CH_FRAME_NDJSON, "kid".to_owned(), 0)],
        "one stdio CHANNEL, keyed by the member, carrying nothing else"
    );
    flight.attach(&mut core, 3);
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.0","result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"kid","version":"1"}}}"#,
    );
    let ping: Value = busbar_contract::json::parse(&flight.told.sent.last().unwrap().1).unwrap();
    assert_eq!(ping["method"], "ping");
    let pong = json!({"jsonrpc":"2.0","id":ping["id"].clone(),"result":{}});
    flight.child(&mut core, &busbar_contract::json::to_vec(&pong).unwrap());
    flight.step(&mut core, p::FROM_CORE, 0, p::P_TIMER, &[]);
    // Verify-on-call (docs/mcp.md): the child is asked for its live tool list after the handshake (and its
    // confirmation) and before anything of the call is written; the trust book serves the tool, so the call
    // follows.
    let (_, listing) = flight
        .told
        .sent
        .last()
        .expect("the look at the child's tools");
    let listing: Value = busbar_contract::json::parse(listing).expect("the look is JSON");
    assert_eq!(listing["method"], "tools/list", "{listing}");
    assert!(
        !flight
            .told
            .sent
            .iter()
            .any(|(_, message)| String::from_utf8_lossy(message).contains("\"tools/call\"")),
        "nothing of the call is written before the look"
    );
    let listed = json!({"jsonrpc":"2.0", "id":listing["id"].clone(),
        "result":{"tools":[{"name":"work", "inputSchema":{"type":"object"}}]}});
    flight.child(
        &mut core,
        &busbar_contract::json::to_vec(&listed).expect("a catalogue"),
    );
    let (_, call) = flight.told.sent.last().expect("the call is written");
    let call: Value = busbar_contract::json::parse(call).expect("the call is JSON");
    assert_eq!(call["method"], "tools/call", "{call}");
    assert_eq!(
        call["params"]["arguments"], arguments,
        "the arguments as JSON, verbatim"
    );
    flight.child(
        &mut core,
        br#"{"jsonrpc":"2.0","id":"3.2","result":{"content":[]}}"#,
    );
    let told = flight.end(&mut core);
    assert_eq!(told.status, Some(200));
}
