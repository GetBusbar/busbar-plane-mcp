// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A sealed state's window requires a successful reading from the host's clock.

use serde_json::json;

use crate::ask::{self as ask, AskDecision, AskRefusal, AskState, Rejected, UpstreamLeg};
use crate::plane_door::{decide_ask, Held, SealHost, Site};
use crate::{codec, statement, tools_config};
use busbar_contract::abi::sdk::publish::Keyed;
use serde_json::Value;

/// A HOST'S CLOCK, as the seal reads it: the Unix second it answers, or `None` when its
/// read fails or it serves no clock.
struct HostClock {
    secs: Option<u64>,
}

/// A clock at second 1000, where a state is minted.
static MINTS: HostClock = HostClock { secs: Some(1000) };
/// A clock past every window minted at [`MINTS`].
static LAPSED: HostClock = HostClock { secs: Some(9000) };
/// A host whose clock read fails.
static FAILS: HostClock = HostClock { secs: None };

/// A seal host with a controllable clock and deterministic digest signature.
struct HostDouble<'a> {
    clock: &'static HostClock,
    spent: &'a Keyed<String, u64>,
}

impl SealHost for HostDouble<'_> {
    fn sign(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let digest = busbar_contract::redacted::sha256_hex(data);
        Some(digest.as_bytes()[..64].to_vec())
    }

    fn now(&mut self) -> Option<u64> {
        self.clock.secs
    }
}

impl ask::Seal for HostDouble<'_> {
    fn mint(&mut self, state: &AskState) -> Option<String> {
        crate::seal::seal_state(state, &mut |data| SealHost::sign(self, data))
    }

    fn open(&mut self, blob: &str) -> Result<AskState, Rejected> {
        crate::seal::unseal_state(blob, &mut |data| SealHost::sign(self, data))
    }

    fn nonce(&mut self) -> Option<String> {
        Some([7u8; 16].iter().map(|b| format!("{b:02x}")).collect())
    }

    fn redeem(&mut self, nonce: &str, expires_at: u64, now: u64) -> bool {
        self.spent.with_all(|seen| {
            seen.retain(|_, expiry| *expiry >= now);
            seen.insert(nonce.to_string(), expires_at).is_none()
        })
    }
}

fn with_seal<R>(
    table: &'static HostClock,
    spent: &Keyed<String, u64>,
    f: impl FnOnce(&mut HostDouble<'_>) -> R,
) -> R {
    let mut seal = HostDouble {
        clock: table,
        spent,
    };
    f(&mut seal)
}

fn held() -> Held {
    let section = statement::test_support::read_tools_section(
        br#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"}}}"#,
    )
    .expect("the section reads");
    Held::of(1, section)
}

fn confirm() -> Vec<tools_config::AskRoundCfg> {
    serde_json::from_value(json!([{
        "ok": { "method": "elicitation/create", "params": { "message": "sure?" } }
    }]))
    .expect("the operator's rounds read")
}

fn site(rounds: &[tools_config::AskRoundCfg]) -> Site<'_> {
    Site {
        principal: "k",
        roots_epoch: 0,
        method: codec::METHOD_TOOLS_CALL,
        server: "fs",
        capability: "fs_confirm",
        rounds,
    }
}

fn caps() -> Value {
    let mut params = json!({ "_meta": {} });
    params["_meta"][codec::META_CLIENT_CAPABILITIES] = json!({ "elicitation": {} });
    params
}

fn decide_on(
    table: &'static HostClock,
    spent: &Keyed<String, u64>,
    rounds: &[tools_config::AskRoundCfg],
    params: &Value,
) -> AskDecision {
    with_seal(table, spent, |seal| {
        let digest = ask::digest_arguments(&json!({}));
        decide_ask(&held(), site(rounds), Some(params), &digest, Some(seal))
    })
}

#[test]
fn busbars_own_state_is_refused_when_the_clock_fails() {
    let (spent, rounds) = (Keyed::new(), confirm());
    let AskDecision::Ask { request_state, .. } = decide_on(&MINTS, &spent, &rounds, &caps()) else {
        panic!("the first round asks");
    };
    let mut retry = caps();
    retry["requestState"] = json!(request_state);
    retry["inputResponses"] = json!({ "ok": true });

    assert!(
        matches!(
            decide_on(&LAPSED, &spent, &rounds, &retry),
            AskDecision::Refuse(AskRefusal::StateRejected(Rejected::Expired))
        ),
        "a lapsed state is expired"
    );

    {
        let table = &FAILS;
        let d = decide_on(table, &spent, &rounds, &retry);
        assert!(
            matches!(d, AskDecision::Refuse(AskRefusal::ClockUnavailable { .. })),
            "refused for the clock, got {d:?}"
        );

        let d = decide_on(table, &spent, &rounds, &caps());
        assert!(
            matches!(d, AskDecision::Refuse(AskRefusal::ClockUnavailable { .. })),
            "no mint, got {d:?}"
        );
    }
}

#[test]
fn a_relayed_state_is_refused_when_the_clock_fails() {
    let (spent, none) = (Keyed::new(), Vec::new());
    let held = held();
    let leg = UpstreamLeg {
        member: "fs".into(),
        state: None,
        round: 1,
        child: None,
        answers: None,
    };
    let state = with_seal(&MINTS, &spent, |seal| {
        let bind = ask::Bind {
            principal: "k",
            method: codec::METHOD_TOOLS_CALL,
            capability: "fs_confirm",
            generation: held.catalogue.generation(),
            now: 1000,
            roots_epoch: 0,
        };
        ask::relay_state_for(
            bind,
            &ask::digest_arguments(&json!({})),
            leg,
            ask::DEFAULT_TTL_SECS,
            seal,
        )
    })
    .expect("a relayed state is sealed");
    let mut retry = caps();
    retry["requestState"] = json!(state);
    assert!(
        matches!(
            decide_on(&LAPSED, &spent, &none, &retry),
            AskDecision::Refuse(AskRefusal::StateRejected(Rejected::Expired))
        ),
        "a lapsed relayed state is expired"
    );
    {
        let table = &FAILS;
        let d = decide_on(table, &spent, &none, &retry);
        assert!(
            matches!(d, AskDecision::Refuse(AskRefusal::ClockUnavailable { .. })),
            "refused for the clock, got {d:?}"
        );
    }
}

/// A relayed state's seal under the failing clock: the refusal and the words the caller reads.
fn relayed_under_failed_clock(ttl_secs: u64) -> crate::call::AskRefusal {
    let spent = Keyed::new();
    let leg = UpstreamLeg {
        member: "fs".into(),
        state: None,
        round: 1,
        child: None,
        answers: None,
    };
    let bind = |now| ask::Bind {
        principal: "k",
        method: codec::METHOD_TOOLS_CALL,
        capability: "fs_read_file",
        generation: 1,
        now,
        roots_epoch: 0,
    };
    with_seal(&FAILS, &spent, |seal| {
        crate::plane_door::seal_relayed(seal, "fs", bind, "d", leg, ttl_secs)
    })
    .expect_err("a state is never sealed at a time that was not read")
}

/// A failed host clock refuses a relayed ask as `ask_unavailable` and names the clock.
#[test]
fn a_relayed_ask_under_a_failed_clock_is_refused_naming_the_clock() {
    let refusal = relayed_under_failed_clock(ask::DEFAULT_TTL_SECS);
    assert_eq!(refusal.audit_reason(), "ask_unavailable");
    assert!(
        refusal
            .to_string()
            .contains(crate::plane_door::CLOCK_UNAVAILABLE),
        "{refusal}"
    );
}

/// A task parked on its caller's answer (the task relay's window) refuses the same way.
#[test]
fn a_task_relay_under_a_failed_clock_is_refused_naming_the_clock() {
    let refusal = relayed_under_failed_clock(crate::tool_tasks::TASK_RELAY_TTL_SECS);
    assert_eq!(refusal.audit_reason(), "ask_unavailable");
    assert!(
        refusal
            .to_string()
            .contains(crate::plane_door::CLOCK_UNAVAILABLE),
        "{refusal}"
    );
}

#[test]
fn initial_upstream_answers_do_not_bypass_local_asks_or_presented_state() {
    let spent = Keyed::new();
    let mut supplied = caps();
    supplied["inputResponses"] = json!({"ok":true,"unknown":{"x":1}});
    assert_eq!(
        decide_on(&MINTS, &spent, &[], &supplied),
        AskDecision::Proceed
    );
    assert!(
        matches!(
            decide_on(&MINTS, &spent, &confirm(), &supplied),
            AskDecision::Ask { .. }
        ),
        "an operator-owned gate still issues its signed challenge"
    );
    supplied["requestState"] = json!("tampered");
    assert!(
        matches!(
            decide_on(&MINTS, &spent, &[], &supplied),
            AskDecision::Refuse(_)
        ),
        "initial upstream data cannot excuse presented state"
    );
}

/// One server whose tool asks nothing of its caller.
fn tooled() -> Held {
    let section = statement::test_support::read_tools_section(
        br#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
            "tools_allow": {"draft": {}}}}"#,
    )
    .expect("the section reads");
    Held::of(1, section)
}

/// SP-P2: a `tools/call` digests the arguments its caller sent once, at admission; the door's own
/// ask reads that digest and never serializes the arguments again.
#[test]
fn a_tools_call_digests_its_arguments_once() {
    let held = tooled();
    let spent = Keyed::new();
    let params =
        json!({ "name": "fs_draft", "arguments": { "path": "/a", "n": 1.50 }, "_meta": {} });
    let probe = crate::probe::Scope::open();
    let admission = with_seal(&MINTS, &spent, |seal| {
        crate::call::admit_trusted(
            &held.catalogue,
            &json!(1),
            Some(&params),
            &|_| None,
            &crate::tests::everyone,
            &mut |_| {
                crate::call::Trust::Verdict(busbar_contract::abi::host::service::DISTRUST_NONE)
            },
            &mut |entry, sent_digest| {
                decide_ask(
                    &held,
                    Site {
                        principal: "k",
                        roots_epoch: 0,
                        method: codec::METHOD_TOOLS_CALL,
                        server: &entry.server,
                        capability: &entry.namespaced,
                        rounds: &entry.ask_caller,
                    },
                    Some(&params),
                    sent_digest,
                    Some(&mut *seal),
                )
            },
        )
    });
    assert_eq!(
        probe.count(crate::probe::Derive::ArgumentsDigest),
        1,
        "SP-P2: the arguments are digested once per tools/call"
    );
    let crate::call::Admission::Go(admitted) = admission else {
        panic!("the call is admitted: {admission:?}");
    };
    assert_eq!(
        admitted.sent_digest,
        ask::digest_arguments(&params["arguments"]),
        "the digest is the arguments as the caller sent them"
    );
}

/// A host clock that moves a second on every reading, and counts them.
fn moving(
    at: &mut u64,
) -> impl FnMut() -> Option<busbar_contract::abi::host::service::ClockReading> + '_ {
    move || {
        *at += 1_000_000_000;
        Some(busbar_contract::abi::host::service::ClockReading {
            size: std::mem::size_of::<busbar_contract::abi::host::service::ClockReading>() as u32,
            _reserved: 0,
            wall_ns: *at,
            mono_ns: *at,
        })
    }
}

/// SP-P10 (interim): a piece crosses to the host's clock once per ticket; every later reading in it
/// is that one. Outside a piece, and after a failed read, every reading crosses.
#[test]
fn a_piece_reads_the_host_clock_once() {
    use crate::plane_door::{clock_with, Piece};
    use busbar_contract::abi::mechanism::ticket::Ticket;
    let unit = Ticket {
        slot: 7,
        generation: 1,
    };
    let other = Ticket {
        slot: 8,
        generation: 1,
    };
    let mut at = 0;
    let probe = crate::probe::Scope::open();
    let crossings = |probe: &crate::probe::Scope| probe.count(crate::probe::Derive::HostClock);
    {
        let _piece = Piece::open();
        let first = clock_with(unit, moving(&mut at)).map(|r| (r.wall_ns, r.mono_ns));
        let wall = clock_with(unit, moving(&mut at)).map(|r| r.wall_ns);
        let mono = clock_with(unit, moving(&mut at)).map(|r| r.mono_ns);
        assert_eq!(
            crossings(&probe),
            1,
            "SP-P10: one host clock reading per piece"
        );
        assert_eq!(first, Some((1_000_000_000, 1_000_000_000)));
        assert_eq!(
            wall,
            first.map(|(w, _)| w),
            "the piece's wall clock is its one reading"
        );
        assert_eq!(
            mono,
            first.map(|(_, m)| m),
            "the piece's monotonic clock is its one reading"
        );
        assert!(clock_with(other, moving(&mut at)).is_some());
        assert_eq!(crossings(&probe), 2, "another ticket's reading is its own");
    }
    assert!(clock_with(unit, moving(&mut at)).is_some());
    assert!(clock_with(unit, moving(&mut at)).is_some());
    assert_eq!(
        crossings(&probe),
        4,
        "outside a piece every reading crosses"
    );
    {
        let _piece = Piece::open();
        assert!(
            clock_with(unit, || None).is_none(),
            "a failed read is never a time"
        );
        assert!(
            clock_with(unit, moving(&mut at)).is_some(),
            "and is not kept"
        );
        assert_eq!(crossings(&probe), 6);
    }
}
