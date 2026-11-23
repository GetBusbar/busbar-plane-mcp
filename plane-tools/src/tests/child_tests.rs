// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A stdio member's own requests while a call is outstanding (IF 8.6 DemuxRec/MSG_ASK, C-MCP-CHANNEL): what the
//! plane relays to the caller, what it answers on the child's input at once, what it writes when no call is
//! outstanding, and the record a relayed exchange hands from the call that asked to the call that continues.
//! The assertions are `tool_program.rs`'s (1.5), over the same functions in their new home.

use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::json::{json, Value};

use crate::ask::ChildLeg;
use crate::child::{
    child_replies, judge_replies, out_key, out_pack, out_unpack, relayed_asks, unowned, waiter_key,
    ChildAsk, Reaction,
};
use crate::tools_config::McpServerDefCfg;

fn react(message: &Value, member: &str, def: Option<&McpServerDefCfg>) -> Reaction {
    crate::child::react(message, member, def, crate::registry::Revision::R2025_11_25)
}

fn def(grants: &str) -> McpServerDefCfg {
    let section = format!(
        r#"{{"kid": {{"url": "https://mcp.example/kid", "pin": {{"mechanism": "unpinned"}}, "grants": {grants}}}}}"#
    );
    crate::statement::test_support::read_tools_section(section.as_bytes())
        .expect("reads")
        .servers
        .get("kid")
        .expect("kid")
        .clone()
}

fn sampling(id: Value, messages: usize) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "sampling/createMessage",
           "params": {"messages": vec![json!({"role": "user", "content": {"type": "text", "text": "hi"}}); messages],
                      "maxTokens": 9}})
}

fn reply(bytes: &[u8]) -> Value {
    busbar_contract::json::parse(bytes).expect("a JSON-RPC message")
}

/// LAW 11: a GRANTED authority ask is taken for the caller, verbatim, and busbar writes the child nothing in its
/// place; an UNGRANTED one is refused on the child's input (`ask_ungranted`); `ping` is answered by busbar.
#[test]
fn a_granted_ask_is_taken_for_the_caller_and_never_answered_here() {
    let def = def(r#"{"sampling": true}"#);
    let ask = sampling(json!("srv-1"), 1);
    assert_eq!(
        react(&ask, "kid", Some(&def)),
        Reaction::Relay(ChildAsk {
            id: json!("srv-1"),
            request: json!({"method": "sampling/createMessage", "params": ask["params"]}),
        }),
        "the request as the child sent it, less its envelope"
    );
    let Reaction::Reply(refusal) = react(
        &json!({"jsonrpc": "2.0", "id": 4, "method": "roots/list"}),
        "kid",
        Some(&def),
    ) else {
        panic!("an ungranted ask is answered on the child's input");
    };
    let refusal = reply(&refusal);
    assert_eq!(refusal["id"], json!(4));
    assert_eq!(refusal["error"]["data"]["reason"], json!("ask_ungranted"));
    let Reaction::Reply(pong) = react(
        &json!({"jsonrpc": "2.0", "id": "p", "method": "ping"}),
        "kid",
        Some(&def),
    ) else {
        panic!("ping is answered");
    };
    assert_eq!(
        reply(&pong),
        json!({"jsonrpc": "2.0", "id": "p", "result": {}})
    );
}

#[test]
fn an_unknown_request_is_answered_and_a_notification_or_response_is_passed_over() {
    let def = def("{}");
    let Reaction::Reply(missing) = react(
        &json!({"jsonrpc": "2.0", "id": 8, "method": "completion/complete"}),
        "kid",
        Some(&def),
    ) else {
        panic!("a request busbar does not know is still answered");
    };
    assert_eq!(reply(&missing)["error"]["code"], json!(-32601));
    for message in [
        json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}),
        json!({"jsonrpc": "2.0", "id": "1.1", "result": {}}),
        json!("not a message"),
    ] {
        assert_eq!(react(&message, "kid", Some(&def)), Reaction::Pass);
    }
}

/// A STDIO CHILD'S granted `sampling/createMessage` ask is judged against the same `sampling_bounds` as the http
/// path: over the cap is a named refusal written back as `-32001`; exactly at the cap it goes to the caller.
#[test]
fn a_stdio_childs_sampling_ask_over_the_cap_is_refused_by_name() {
    let mut def = def(r#"{"sampling": true}"#);
    def.sampling_bounds.max_messages = 2;
    assert!(matches!(
        react(&sampling(json!(9), 2), "kid", Some(&def)),
        Reaction::Relay(_)
    ));
    let Reaction::Reply(refusal) = react(&sampling(json!(9), 3), "kid", Some(&def)) else {
        panic!("one over the cap is refused on the child's input");
    };
    let refusal = reply(&refusal);
    assert_eq!(refusal["id"], json!(9));
    assert_eq!(
        refusal["error"]["data"]["reason"],
        json!("sampling_bound_exceeded")
    );
    assert!(refusal["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("tools.kid.sampling_bounds.max_messages")));
}

/// The caller is handed the child's requests verbatim, keyed by the child's own ids; its answers go back to the
/// child under those ids, each the caller's answer verbatim.
#[test]
fn the_childs_asks_go_out_verbatim_and_the_answers_come_back_under_its_ids() {
    let asks = vec![
        ChildAsk {
            id: json!("srv-1"),
            request: json!({"method": "elicitation/create", "params": {"message": "ok?"}}),
        },
        ChildAsk {
            id: json!(7),
            request: json!({"method": "roots/list"}),
        },
    ];
    let (result, keys) = relayed_asks(&asks);
    assert_eq!(result["resultType"], json!("input_required"));
    assert_eq!(result["inputRequests"]["srv-1"], asks[0].request);
    assert_eq!(result["inputRequests"]["7"], asks[1].request);
    assert_eq!(
        keys,
        vec![
            ("srv-1".to_string(), crate::raw::Raw::of(&json!("srv-1"))),
            ("7".to_string(), crate::raw::Raw::of(&json!(7)))
        ]
    );
    let leg = ChildLeg {
        launch: None,
        generation: 1,
        wait: crate::raw::Raw::of(&json!("3.1")),
        asks: keys,
        work: Some("x".to_owned()),
    };
    let answers =
        json!({"srv-1": {"action": "accept", "content": {"ok": true}}, "7": {"roots": []}});
    let replies: Vec<Value> = child_replies(&leg, Some(&answers))
        .iter()
        .map(|r| reply(r))
        .collect();
    assert_eq!(
        replies,
        vec![
            json!({"jsonrpc": "2.0", "id": "srv-1", "result": answers["srv-1"]}),
            json!({"jsonrpc": "2.0", "id": 7, "result": {"roots": []}}),
        ]
    );
}

#[test]
fn two_asks_with_one_id_get_two_keys() {
    let ask = |n: u32| ChildAsk {
        id: json!("same"),
        request: json!({"method": "roots/list", "params": {"n": n}}),
    };
    let (result, keys) = relayed_asks(&[ask(1), ask(2)]);
    assert_eq!(result["inputRequests"]["same"]["params"]["n"], json!(1));
    assert_eq!(result["inputRequests"]["same#2"]["params"]["n"], json!(2));
    assert_eq!(
        keys[1],
        ("same#2".to_string(), crate::raw::Raw::of(&json!("same")))
    );
}

/// THE CALLER'S ANSWER TO A STDIO CHILD'S ASK is bounded by `sampling_bounds.max_input_response_bytes`: the bytes
/// that would be written to the child are measured, over the cap is the named refusal (nothing is written),
/// exactly at the cap it is written.
#[test]
fn a_callers_answer_to_a_stdio_childs_ask_over_the_cap_is_refused() {
    let mut def = def(r#"{"sampling": true}"#);
    let child = ChildLeg {
        launch: None,
        generation: 1,
        wait: crate::raw::Raw::of(&json!("1.1")),
        asks: vec![("s".to_string(), crate::raw::Raw::of(&json!(9)))],
        work: None,
    };
    let responses = json!({ "s": { "text": "z".repeat(100) } });
    let replies = child_replies(&child, Some(&responses));
    let written: usize = replies.iter().map(Vec::len).sum();
    def.sampling_bounds.max_input_response_bytes = u32::try_from(written).expect("small");
    judge_replies("kid", Some(&def), &replies).expect("exactly at the cap is written");
    def.sampling_bounds.max_input_response_bytes -= 1;
    let refusal = judge_replies("kid", Some(&def), &replies).expect_err("one over is refused");
    assert_eq!(refusal.audit_reason(), "sampling_bound_exceeded");
    assert!(refusal
        .to_string()
        .contains("tools.kid.sampling_bounds.max_input_response_bytes"));
}

/// With no call outstanding the plane's fallback is what core writes to the child (C-MCP-CHANNEL (c)): a granted
/// ask has no caller to go to (`ask_unattributed`, never put to another caller), `ping` is still answered, an
/// ungranted ask and an unknown request are answered as when a call is outstanding, and what is not a request
/// has no fallback (core drops it and counts).
#[test]
fn the_fallback_for_a_child_with_no_call_outstanding() {
    let def = def(r#"{"sampling": true}"#);
    let refused = reply(&unowned(
        &crate::raw::Raw::of(&sampling(json!("c-1"), 1)),
        "kid",
        Some(&def),
    ));
    assert_eq!(refused["id"], json!("c-1"));
    assert_eq!(
        refused["error"]["data"]["reason"],
        json!("ask_unattributed")
    );
    let pong = reply(&unowned(
        &crate::raw::Raw::of(&json!({"jsonrpc": "2.0", "id": "p", "method": "ping"})),
        "kid",
        Some(&def),
    ));
    assert_eq!(pong, json!({"jsonrpc": "2.0", "id": "p", "result": {}}));
    let ungranted = reply(&unowned(
        &crate::raw::Raw::of(&json!({"jsonrpc": "2.0", "id": 4, "method": "elicitation/create"})),
        "kid",
        Some(&def),
    ));
    assert_eq!(ungranted["error"]["data"]["reason"], json!("ask_ungranted"));
    let unknown = reply(&unowned(
        &crate::raw::Raw::of(&json!({"jsonrpc": "2.0", "id": 5, "method": "x/y"})),
        "kid",
        Some(&def),
    ));
    assert_eq!(unknown["error"]["code"], json!(-32601));
    assert!(unowned(
        &crate::raw::Raw::of(&json!({"jsonrpc": "2.0", "id": "1.1", "result": {}})),
        "kid",
        Some(&def)
    )
    .is_empty());
    assert!(unowned(
        &crate::raw::Raw::of(&json!({"jsonrpc": "2.0", "method": "notifications/x"})),
        "kid",
        None
    )
    .is_empty());
    // A member the plane has no registration for grants nothing.
    let none = reply(&unowned(
        &crate::raw::Raw::of(&sampling(json!(1), 1)),
        "gone",
        None,
    ));
    assert_eq!(none["error"]["data"]["reason"], json!("ask_ungranted"));
}

/// The fallback is at most 4,096 bytes (IF 8.6 DemuxRec); a larger one is no fallback.
#[test]
fn a_fallback_over_the_bound_is_no_fallback() {
    let def = def("{}");
    let id = Value::from("i".repeat(5_000).as_str());
    let big = json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
    assert!(unowned(&crate::raw::Raw::of(&big), "kid", Some(&def)).is_empty());
}

/// What a call that asked leaves for the call that continues it: a status and a body in one record under the
/// exchange's key, read back whole or not at all.
#[test]
fn the_hand_over_record_is_status_then_body_and_nothing_else() {
    let packed = out_pack(200, br#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
    assert_eq!(
        out_unpack(&packed),
        Some((200, &br#"{"jsonrpc":"2.0","id":1,"result":{}}"#[..]))
    );
    assert_eq!(out_unpack(&out_pack(403, b"")), Some((403, &b""[..])));
    assert_eq!(out_unpack(&packed[..3]), None, "a cut record is no record");
    assert_eq!(out_unpack(&[]), None);
    assert_eq!(out_key("x1", "s9"), "ask/x1/out/s9");
    assert_eq!(waiter_key("x1"), "x1.w");
    assert_ne!(
        waiter_key("x1"),
        "x1",
        "the waiter and the asker are told apart"
    );
}

#[test]
fn malformed_sampling_is_judged_by_method_before_its_payload() {
    let request = json!({"jsonrpc":"2.0","id":"s","method":"sampling/createMessage",
        "params":{"messages":[{"role":"system","content":{"type":"text","text":"hi"}}],"maxTokens":9}});
    for (grants, reason) in [
        (r#"{"sampling":true}"#, "ask_malformed"),
        ("{}", "ask_ungranted"),
    ] {
        let Reaction::Reply(bytes) = react(&request, "kid", Some(&def(grants))) else {
            panic!("invalid sampling request was relayed");
        };
        assert_eq!(reply(&bytes)["error"]["data"]["reason"], reason);
    }
}
