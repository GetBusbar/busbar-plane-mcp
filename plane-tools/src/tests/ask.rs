// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar's own ask: the decision in the engine's order, over a seal the test holds.

use std::collections::BTreeSet;

use crate::raw::Raw;
use busbar_plugin_sdk::json::{json, Value};

use super::*;
use crate::tools_config::AskRoundCfg;

fn relay_state(
    bind: Bind<'_>,
    args_digest: &str,
    leg: UpstreamLeg,
    seal: &mut dyn Seal,
) -> Option<String> {
    relay_state_for(bind, args_digest, &leg, None, DEFAULT_TTL_SECS, seal)
}

/// A seal that writes the state as JSON behind a marker and spends each nonce once (the ask
/// tests' own stand-in for the host's, shared with the call tests).
#[derive(Default)]
pub(crate) struct Plain {
    spent: BTreeSet<String>,
    next: u32,
}

const MARK: &str = "sealed:";

impl Seal for Plain {
    fn mint(&mut self, state: &AskStateRef<'_>) -> Option<String> {
        Some(format!(
            "{MARK}{}",
            busbar_plugin_sdk::json::to_string(state).ok()?
        ))
    }
    fn open(&mut self, blob: &str) -> Result<AskState, Rejected> {
        // As the record seal: a state it does not hold is one refusal (unknown, spent or expired).
        let body = blob.strip_prefix(MARK).ok_or(Rejected::AlreadySpent)?;
        busbar_plugin_sdk::json::parse_str(body).map_err(|_| Rejected::AlreadySpent)
    }
    fn nonce(&mut self) -> Option<String> {
        self.next += 1;
        Some(format!("n{}", self.next))
    }
    fn redeem(&mut self, nonce: &str, _: u64, _: u64) -> bool {
        self.spent.insert(nonce.to_string())
    }
}

fn round(entries: &[(&str, &str)]) -> AskRoundCfg {
    let mut map = busbar_plugin_sdk::json::Map::new();
    for (k, m) in entries {
        map.insert(
            String::from(*k),
            json!({ "method": m, "params": { "message": "sure?" } }),
        );
    }
    busbar_plugin_sdk::json::from_value(&Value::from(map)).expect("the operator's round reads")
}

fn confirm() -> Vec<AskRoundCfg> {
    vec![round(&[("ok", crate::tools_config::ASK_ELICITATION)])]
}

fn bind(principal: &str) -> Bind<'_> {
    Bind {
        principal,
        method: "tools/call",
        capability: "fs_confirm",
        generation: 1,
        now: 100,
        roots_epoch: 0,
    }
}

fn caps() -> Raw {
    Raw::of(&json!({ "elicitation": {} }))
}

#[test]
fn no_rounds_proceed_and_unasked_state_is_refused() {
    let d = decide(&[], 3, &caps(), Retry::default(), bind("k"), "d", None);
    assert_eq!(d, AskDecision::Proceed);
    let answers = Raw::of(&json!({ "ok": true, "unasked": "must not be carried" }));
    let retry = Retry {
        responses: Some(&answers),
        state: None,
    };
    let AskDecision::Refuse(r) = decide(&[], 3, &caps(), retry, bind("k"), "d", None) else {
        panic!("refused");
    };
    assert_eq!(r.audit_reason(), "ask_unsolicited_state");
    assert_eq!(r.refusal("fs_confirm", &json!(1)).status, 403);
}

#[test]
fn an_undeclared_capability_is_refused_before_the_seal_is_asked() {
    let AskDecision::Refuse(r) = decide(
        &confirm(),
        3,
        &Raw::of(&json!({})),
        Retry::default(),
        bind("k"),
        "d",
        None,
    ) else {
        panic!("refused");
    };
    let refusal = r.refusal("fs_confirm", &json!(1));
    assert_eq!(
        (refusal.status, refusal.code),
        (400, crate::codec::CODE_MISSING_CLIENT_CAPABILITY)
    );
    assert_eq!(
        refusal.data.expect("data").to_value()["requiredCapabilities"],
        json!({ "elicitation": {} })
    );
}

#[test]
fn with_no_seal_a_declared_ask_is_refused_unprotected() {
    let AskDecision::Refuse(r) = decide(
        &confirm(),
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        None,
    ) else {
        panic!("refused");
    };
    assert_eq!(r.audit_reason(), "ask_no_sealer");
}

#[test]
fn the_exchange_asks_then_proceeds_once() {
    let mut seal = Plain::default();
    let AskDecision::Ask {
        round,
        request_state,
    } = decide(
        &confirm(),
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    )
    else {
        panic!("asks");
    };
    let sealed = seal.open(&request_state).expect("the minted state opens");
    assert_eq!((round, sealed.round), (0, 0));
    let body: Value = busbar_plugin_sdk::json::parse(&input_required_result(
        &json!(4),
        &confirm()[0],
        &caps(),
        &request_state,
    ))
    .expect("json");
    assert_eq!(body["result"]["resultType"], json!("input_required"));
    assert_eq!(
        body["result"]["inputRequests"]["ok"]["method"],
        json!("elicitation/create")
    );
    let answers = Raw::of(&json!({ "ok": { "action": "accept" } }));
    let retry = Retry {
        responses: Some(&answers),
        state: Some(&request_state),
    };
    let d = decide(
        &confirm(),
        3,
        &caps(),
        retry,
        bind("k"),
        "d",
        Some(&mut seal),
    );
    assert_eq!(
        d,
        AskDecision::Answered(Raw::of(&json!({"ok": {"action": "accept"}})), None)
    );
    let AskDecision::Refuse(r) = decide(
        &confirm(),
        3,
        &caps(),
        retry,
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("a replay is refused");
    };
    assert_eq!(r.audit_reason(), "state_already_spent");
}

#[test]
fn state_for_another_caller_or_request_is_refused_as_tampered() {
    let mut seal = Plain::default();
    let AskDecision::Ask { request_state, .. } = decide(
        &confirm(),
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("asks");
    };
    let answers = Raw::of(&json!({ "ok": true }));
    let retry = Retry {
        responses: Some(&answers),
        state: Some(&request_state),
    };
    for (who, digest, reason) in [
        ("other", "d", "state_wrong_principal"),
        ("k", "other", "state_wrong_request"),
    ] {
        let AskDecision::Refuse(r) = decide(
            &confirm(),
            3,
            &caps(),
            retry,
            bind(who),
            digest,
            Some(&mut seal),
        ) else {
            panic!("refused");
        };
        assert_eq!(r.audit_reason(), reason);
        let refusal = r.refusal("fs_confirm", &json!(1));
        assert_eq!(
            (refusal.status, refusal.code),
            (400, crate::codec::CODE_INVALID_PARAMS)
        );
    }
    let forged = Retry {
        responses: Some(&answers),
        state: Some("forged"),
    };
    let AskDecision::Refuse(r) = decide(
        &confirm(),
        3,
        &caps(),
        forged,
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("refused");
    };
    assert_eq!(r.audit_reason(), "state_already_spent");
}

#[test]
fn a_retry_that_answers_nothing_is_refused() {
    let mut seal = Plain::default();
    let two = vec![
        round(&[("ok", crate::tools_config::ASK_ELICITATION)]),
        round(&[("why", crate::tools_config::ASK_ELICITATION)]),
    ];
    let AskDecision::Ask { request_state, .. } = decide(
        &two,
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("asks");
    };
    let retry = Retry {
        responses: None,
        state: Some(&request_state),
    };
    let AskDecision::Refuse(r) = decide(&two, 3, &caps(), retry, bind("k"), "d", Some(&mut seal))
    else {
        panic!("refused");
    };
    assert_eq!(r.audit_reason(), "ask_unanswered");
    let AskDecision::Refuse(r) = decide(
        &two,
        1,
        &caps(),
        Retry {
            responses: Some(&Raw::of(&json!({ "ok": true }))),
            state: Some(&request_state),
        },
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("capped");
    };
    assert_eq!(r.audit_reason(), "ask_round_cap");
}

#[test]
fn a_roots_answer_goes_stale_when_the_caller_moves_its_roots() {
    let mut seal = Plain::default();
    let roots = vec![round(&[("r", crate::tools_config::ASK_ROOTS)])];
    let caps = Raw::of(&json!({ "roots": {} }));
    let AskDecision::Ask { request_state, .. } = decide(
        &roots,
        3,
        &caps,
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("asks");
    };
    let answers = Raw::of(&json!({ "r": {} }));
    let retry = Retry {
        responses: Some(&answers),
        state: Some(&request_state),
    };
    let mut moved = bind("k");
    moved.roots_epoch = 1;
    let AskDecision::Refuse(r) = decide(&roots, 3, &caps, retry, moved, "d", Some(&mut seal))
    else {
        panic!("refused");
    };
    assert_eq!(r.audit_reason(), "state_stale_roots");
}

#[test]
fn the_digest_is_the_serialisations() {
    assert_eq!(
        digest_arguments(&json!({ "b": 1, "a": 2 })),
        crate::digest::sha256_hex(br#"{"a":2,"b":1}"#)
    );
}

/// THE OPERATOR-AUTHORED ASK (choke point H): the `params` a caller is shown are exactly the bytes
/// the operator wrote, deserialised from configuration and carried verbatim into the
/// `input_required` result; nothing else can make a [`CallerAsk`].
#[test]
fn the_asks_params_are_the_operators_bytes_and_nothing_else() {
    let params = json!({
        "mode": "form",
        "message": "Confirm the transfer",
        "requestedSchema": { "type": "object", "properties": { "ok": { "type": "boolean" } } },
    });
    let rounds: Vec<AskRoundCfg> = busbar_plugin_sdk::json::from_value(&json!([
        { "confirm": { "method": crate::tools_config::ASK_ELICITATION, "params": params.clone() } }
    ]))
    .expect("the operator's rounds read");
    let mut seal = Plain::default();
    let AskDecision::Ask { request_state, .. } = decide(
        &rounds,
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("asks");
    };
    let body: Value = busbar_plugin_sdk::json::parse(&input_required_result(
        &json!(1),
        &rounds[0],
        &caps(),
        &request_state,
    ))
    .expect("json");
    assert_eq!(body["result"]["inputRequests"]["confirm"]["params"], params);
}

/// LAW 11 (U16): AN UPSTREAM'S ASK IS RELAYED under busbar's one sealed state, which pins the member
/// and nests the upstream's own. Its retry, on a tool with or without rounds of busbar's own, is
/// the relayed retry, spent once; the state presented by another principal, on another call, or
/// forged is refused.
#[test]
fn a_relayed_asks_retry_is_pinned_spent_once_and_bound_to_its_caller() {
    let mut seal = Plain::default();
    let leg = UpstreamLeg {
        member: "fs".into(),
        state: Some(crate::raw::Raw::of(&json!("upstream-state"))),
        round: 1,
        child: None,
        answers: None,
    };
    let state = relay_state(bind("k"), "d", leg.clone(), &mut seal).expect("sealed");
    let answers = Raw::of(&json!({ "r": { "roots": [] } }));
    let retry = Retry {
        responses: Some(&answers),
        state: Some(&state),
    };

    for rounds in [Vec::new(), confirm()] {
        let mut fresh = Plain::default();
        assert_eq!(
            decide(&rounds, 3, &caps(), retry, bind("k"), "d", Some(&mut fresh)),
            AskDecision::Relayed(leg.clone(), None)
        );
    }

    assert_eq!(
        decide(&[], 3, &caps(), retry, bind("k"), "d", Some(&mut seal)),
        AskDecision::Relayed(leg.clone(), None)
    );
    assert_eq!(
        decide(&[], 3, &caps(), retry, bind("k"), "d", Some(&mut seal)),
        AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent))
    );

    let mut other = Plain::default();
    assert_eq!(
        decide(&[], 3, &caps(), retry, bind("other"), "d", Some(&mut other)),
        AskDecision::Refuse(AskRefusal::StateRejected(Rejected::WrongPrincipal))
    );
    assert_eq!(
        decide(&[], 3, &caps(), retry, bind("k"), "e", Some(&mut other)),
        AskDecision::Refuse(AskRefusal::StateRejected(Rejected::WrongRequest))
    );

    let forged = Retry {
        responses: Some(&answers),
        state: Some("forged"),
    };
    assert!(matches!(
        decide(
            &confirm(),
            3,
            &caps(),
            forged,
            bind("k"),
            "d",
            Some(&mut other)
        ),
        AskDecision::Refuse(AskRefusal::StateRejected(_))
    ));
}

/// The relayed result is the upstream's, `inputRequests` verbatim; only its state is busbar's.
#[test]
fn the_relayed_result_keeps_the_upstreams_requests_verbatim() {
    let upstream = json!({
        "resultType": "input_required",
        "inputRequests": { "s": { "method": "sampling/createMessage", "params": { "x": [1, 2] } } },
        "requestState": "theirs",
    });
    let body: Value =
        busbar_plugin_sdk::json::parse(&relayed_result(&json!(7), &Raw::of(&upstream), "ours"))
            .expect("json");
    assert_eq!(body["id"], json!(7));
    assert_eq!(body["result"]["inputRequests"], upstream["inputRequests"]);
    assert_eq!(body["result"]["requestState"], json!("ours"));
}

/// A stdio child's two requests, relayed: the keys the caller was handed, the child's own ids.
fn child_leg() -> UpstreamLeg {
    UpstreamLeg {
        member: "fs".into(),
        state: None,
        round: 1,
        child: Some(ChildLeg {
            launch: None,
            generation: 3,
            wait: crate::raw::Raw::of(&busbar_plugin_sdk::json::json!(77)),
            asks: vec![
                ("srv-1".into(), crate::raw::Raw::of(&json!("srv-1"))),
                ("9".into(), crate::raw::Raw::of(&json!(9))),
            ],
            work: Some("ab".repeat(16)),
        }),
        answers: None,
    }
}

#[test]
fn historical_native_child_state_requires_its_original_owner_and_stays_unspent() {
    for launch in [None, Some((11, 3))] {
        let mut seal = Plain::default();
        let mut leg = child_leg();
        leg.child.as_mut().unwrap().launch = launch;
        assert!(relay_state_for(bind("k"), "d", &leg, None, DEFAULT_TTL_SECS, &mut seal).is_none());
        assert_eq!(seal.next, 0);
        let state = seal
            .mint(&AskStateRef {
                upstream: Some(&leg),
                ..AskStateRef::minted(bind("k"), "d", 0, "old", DEFAULT_TTL_SECS)
            })
            .unwrap();
        let answers = Raw::of(&json!({"srv-1":{"action":"accept"}, "9":{"roots":[]}}));
        let retry = Retry {
            responses: Some(&answers),
            state: Some(&state),
        };
        for (subject, why) in [
            ("other", Rejected::WrongPrincipal),
            ("k", Rejected::ChildContinuationUnavailable),
        ] {
            assert_eq!(
                decide(&[], 3, &caps(), retry, bind(subject), "d", Some(&mut seal)),
                AskDecision::Refuse(AskRefusal::StateRejected(why))
            );
        }
        assert!(seal.spent.is_empty());
    }
}

/// THE LAST ROUND'S ANSWER (BUSBAR-1.6.0 spec lines 379-390, the ask's gate; ask.rs's promise that a
/// caller cannot strip the operator's confirmation gate): the state minted for the final round,
/// re-sent with no `inputResponses` (or an empty map), is refused as unanswered and does not
/// proceed; the same state with its answer proceeds once.
#[test]
fn the_final_rounds_state_re_sent_without_answers_does_not_proceed() {
    for answers in [None, Some(Raw::of(&json!({})))] {
        let mut seal = Plain::default();
        let AskDecision::Ask { request_state, .. } = decide(
            &confirm(),
            3,
            &caps(),
            Retry::default(),
            bind("k"),
            "d",
            Some(&mut seal),
        ) else {
            panic!("asks");
        };
        let retry = Retry {
            responses: answers.as_ref(),
            state: Some(&request_state),
        };
        let d = decide(
            &confirm(),
            3,
            &caps(),
            retry,
            bind("k"),
            "d",
            Some(&mut seal),
        );
        let AskDecision::Refuse(r) = d else {
            panic!("the unanswered final round must refuse, got {d:?}");
        };
        assert_eq!(r.audit_reason(), "ask_unanswered");

        let answered = Raw::of(&json!({ "ok": { "action": "accept" } }));
        let retry = Retry {
            responses: Some(&answered),
            state: Some(&request_state),
        };
        let d = decide(
            &confirm(),
            3,
            &caps(),
            retry,
            bind("k"),
            "d",
            Some(&mut seal),
        );
        assert_eq!(d, AskDecision::Answered(answered, None));
    }
}

#[path = "reported_asks.rs"]
mod reported;

/// The streamed, chunked digest hashes exactly the serialisation `to_vec` builds, at every size
/// around the chunk boundaries and with escapes, nesting and exact numbers.
#[test]
fn the_streamed_digest_is_the_digest_of_the_whole_serialisation() {
    let mut values = vec![
        json!({}),
        json!(null),
        json!({"a": [1, 2.5, -0.0, null, true], "b": {"c": "\u{1}\"\\\n\u{7f}é😀"}}),
        crate::codec::wire_json::parse(br#"{"n":18446744073709551617,"e":1e+400,"f":0.1000}"#)
            .unwrap(),
    ];
    for n in (0..1100).chain([2047, 2048, 2049, 70_000]) {
        values.push(json!({ "path": "x".repeat(n) }));
        values.push(json!({ "q": "\"".repeat(n % 300), "list": vec![n; n % 40] }));
    }
    for v in &values {
        assert_eq!(
            digest_arguments(v),
            crate::digest::sha256_hex(&busbar_plugin_sdk::json::to_vec(v).unwrap_or_default()),
            "{v}"
        );
    }
}

/// The state as minted (borrowed members) is written as the stored record is: read back as an
/// `AskState` and written again, it is the same bytes, with the upstream's leg and the answers in.
#[test]
fn a_minted_state_is_the_stored_records_bytes() {
    let mut seal = Plain::default();
    // An HTTP member's leg: a native child leg is never minted (7ad5c472).
    let leg = UpstreamLeg {
        member: "fs".into(),
        state: Some(Raw::of(&json!("upstream-state"))),
        round: 1,
        child: None,
        answers: Some(Raw::of(&json!({"workspace": []}))),
    };
    let blob = relay_state(bind("k"), "d", leg, &mut seal).expect("sealed");
    let written = blob.strip_prefix(MARK).expect("marked");
    let state: AskState = busbar_plugin_sdk::json::parse_str(written).expect("a record");
    assert_eq!(busbar_plugin_sdk::json::to_string(&state).unwrap(), written);
    assert_eq!((state.principal.as_str(), state.round), ("k", 0));

    let mut seal = Plain::default();
    let AskDecision::Ask { request_state, .. } = decide(
        &[
            round(&[("a", crate::tools_config::ASK_ELICITATION)]),
            round(&[("b", crate::tools_config::ASK_ROOTS)]),
        ],
        3,
        &Raw::of(&json!({"elicitation": {}, "roots": {}})),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("asks");
    };
    let written = request_state.strip_prefix(MARK).expect("marked");
    let state: AskState = busbar_plugin_sdk::json::parse_str(written).expect("a record");
    assert_eq!(state.roots_epoch, None);
    assert_eq!(state.issued, Some(vec!["a".to_owned()]));
    assert_eq!(busbar_plugin_sdk::json::to_string(&state).unwrap(), written);
}

#[test]
fn each_successor_requires_its_issued_keys_and_retains_the_accepted_epoch() {
    let rounds = [
        round(&[("approval", crate::tools_config::ASK_ELICITATION)]),
        round(&[("workspace", crate::tools_config::ASK_ROOTS)]),
        round(&[("confirmation", crate::tools_config::ASK_ELICITATION)]),
    ];
    let all = Raw::of(&json!({"elicitation": {}, "roots": {}}));
    let mut seal = Plain::default();
    let binding = Bind {
        roots_epoch: 13,
        ..bind("k")
    };
    let AskDecision::Ask {
        request_state: first,
        ..
    } = decide(
        &rounds,
        3,
        &caps(),
        Retry::default(),
        binding,
        "d",
        Some(&mut seal),
    )
    else {
        panic!("first round")
    };
    let initial = seal.open(&first).unwrap();
    assert_eq!(
        initial.issued.as_deref(),
        Some(&["approval".to_owned()][..])
    );
    assert_eq!(initial.roots_epoch, None);

    // `locations` was never asked for, so it is not carried on.
    let submitted = Raw::of(&json!({"approval": {"action": "accept"}, "locations": []}));
    let retry = Retry {
        state: Some(&first),
        responses: Some(&submitted),
    };
    let AskDecision::Ask {
        request_state: second,
        ..
    } = decide(&rounds, 3, &all, retry, binding, "d", Some(&mut seal))
    else {
        panic!("roots round")
    };
    assert_eq!(
        seal.open(&second).unwrap().answers.unwrap().to_value(),
        json!({"approval":{"action":"accept"}})
    );
    assert_eq!(seal.open(&second).unwrap().roots_epoch, Some(13));
    assert_eq!(
        decide(&rounds, 3, &all, retry, binding, "d", Some(&mut seal)),
        AskDecision::Refuse(AskRefusal::StateRejected(Rejected::AlreadySpent))
    );

    let missing = Raw::of(&json!({}));
    let retry = Retry {
        state: Some(&second),
        responses: Some(&missing),
    };
    assert!(matches!(
        decide(&rounds, 3, &caps(), retry, binding, "d", Some(&mut seal)),
        AskDecision::Refuse(AskRefusal::Unanswered { .. })
    ));

    let locations = Raw::of(&json!({"workspace":[]}));
    let retry = Retry {
        state: Some(&second),
        responses: Some(&locations),
    };
    let AskDecision::Ask {
        request_state: third,
        ..
    } = decide(&rounds, 3, &caps(), retry, binding, "d", Some(&mut seal))
    else {
        panic!("confirmation")
    };
    let retained = seal.open(&third).unwrap();
    assert!(retained.retained_roots);
    assert_eq!(retained.roots_epoch, Some(13));

    let confirmation = Raw::of(&json!({"confirmation": {"action": "accept"}}));
    let retry = Retry {
        state: Some(&third),
        responses: Some(&confirmation),
    };
    assert!(matches!(
        decide(&rounds, 3, &caps(), retry, binding, "d", Some(&mut seal)),
        AskDecision::Answered(_, Some(13))
    ));
}

#[test]
fn relays_keep_the_epoch_of_the_accepted_operator_roots() {
    let mut seal = Plain::default();
    let binding = Bind {
        roots_epoch: 17,
        ..bind("k")
    };
    let leg = UpstreamLeg {
        member: "fs".into(),
        state: None,
        round: 1,
        child: None,
        answers: Some(Raw::of(&json!({"workspace":[]}))),
    };
    let state = relay_state_for(binding, "d", &leg, Some(17), DEFAULT_TTL_SECS, &mut seal).unwrap();
    let retry = Retry {
        state: Some(&state),
        responses: None,
    };
    let moved = Bind {
        roots_epoch: 21,
        ..binding
    };
    assert_eq!(
        decide(&[], 3, &caps(), retry, moved, "d", Some(&mut seal)),
        AskDecision::Refuse(AskRefusal::StateRejected(Rejected::StaleRoots))
    );
    assert_eq!(
        decide(&[], 3, &caps(), retry, binding, "d", Some(&mut seal)),
        AskDecision::Relayed(leg, Some(17))
    );
}

/// P1-7: leaving one of a round's capabilities undeclared does not skip the ask that needs it.
#[test]
fn a_round_with_any_undeclared_capability_is_refused_naming_what_is_missing() {
    let rounds = vec![round(&[
        ("ok", crate::tools_config::ASK_ELICITATION),
        ("root", crate::tools_config::ASK_ROOTS),
    ])];
    let ask = |caps: Value| {
        decide(
            &rounds,
            3,
            &Raw::of(&caps),
            Retry::default(),
            bind("k"),
            "d",
            None,
        )
    };
    let AskDecision::Refuse(r) = ask(json!({"elicitation": {}})) else {
        panic!("an ask was left out");
    };
    let refusal = r.refusal("fs_confirm", &json!(1));
    assert_eq!(refusal.code, crate::codec::CODE_MISSING_CLIENT_CAPABILITY);
    assert_eq!(
        refusal.data.expect("data").to_value()["requiredCapabilities"],
        json!({ "roots": {} })
    );
    let AskDecision::Refuse(r) = ask(json!({"elicitation": {}, "roots": {}})) else {
        panic!("without a seal nothing is asked");
    };
    assert_ne!(
        r.refusal("fs_confirm", &json!(1)).code,
        crate::codec::CODE_MISSING_CLIENT_CAPABILITY
    );
}

#[test]
fn declined_or_cancelled_elicitation_refuses_and_spends_state() {
    for action in ["decline", "cancel"] {
        let mut seal = Plain::default();
        let AskDecision::Ask { request_state, .. } = decide(
            &confirm(),
            3,
            &caps(),
            Retry::default(),
            bind("k"),
            "d",
            Some(&mut seal),
        ) else {
            panic!("asks");
        };
        let answers = Raw::of(&json!({ "ok": { "action": action } }));
        let retry = Retry {
            responses: Some(&answers),
            state: Some(&request_state),
        };
        let AskDecision::Refuse(r) = decide(
            &confirm(),
            3,
            &caps(),
            retry,
            bind("k"),
            "d",
            Some(&mut seal),
        ) else {
            panic!("{action} must refuse");
        };
        assert_eq!(r.audit_reason(), "ask_declined");
        let refusal = r.refusal("fs_confirm", &json!(1));
        assert_eq!(
            (refusal.status, refusal.code),
            (403, crate::codec::CODE_REFUSED)
        );
        let AskDecision::Refuse(replay) = decide(
            &confirm(),
            3,
            &caps(),
            retry,
            bind("k"),
            "d",
            Some(&mut seal),
        ) else {
            panic!("spent state must not replay");
        };
        assert_eq!(replay.audit_reason(), "state_already_spent");
    }
}
