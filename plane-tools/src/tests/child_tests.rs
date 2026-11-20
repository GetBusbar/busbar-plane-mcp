// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

crate::use_json_traits!(JsonValueTrait);
use busbar_plugin_sdk::json::{json, Value};

use crate::child::{unowned, Reaction};
use crate::tools_config::McpServerDefCfg;

fn react(message: &Value, member: &str, def: Option<&McpServerDefCfg>) -> Reaction {
    let bytes = crate::codec::json(message);
    crate::client::peer::classify(&bytes).map_or(Reaction::Pass, |message| {
        crate::child::react(
            message,
            &bytes,
            member,
            def,
            crate::registry::Revision::R2025_11_25,
        )
    })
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
    busbar_plugin_sdk::json::parse(bytes).expect("a JSON-RPC message")
}

#[test]
fn a_granted_native_ask_requires_the_original_owner() {
    let def = def(r#"{"sampling": true}"#);
    let ask = sampling(json!("srv-1"), 1);
    assert_eq!(
        react(&ask, "kid", Some(&def)),
        Reaction::NeedsOwner(crate::raw::Raw::of(&"srv-1"))
    );
    let all = self::def(r#"{"roots":true,"elicitation":true}"#);
    for method in ["roots/list", "elicitation/create"] {
        let ask = json!({"jsonrpc":"2.0","id":"s","method":method,"params":{}});
        assert_eq!(
            react(&ask, "kid", Some(&all)),
            Reaction::NeedsOwner(crate::raw::Raw::of(&"s"))
        );
    }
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

#[test]
fn a_stdio_childs_sampling_ask_over_the_cap_is_refused_by_name() {
    let mut def = def(r#"{"sampling": true}"#);
    def.sampling_bounds.max_messages = 2;
    assert!(matches!(
        react(&sampling(json!(9), 2), "kid", Some(&def)),
        Reaction::NeedsOwner(_)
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
    let none = reply(&unowned(
        &crate::raw::Raw::of(&sampling(json!(1), 1)),
        "gone",
        None,
    ));
    assert_eq!(none["error"]["data"]["reason"], json!("ask_ungranted"));
}

#[test]
fn a_fallback_over_the_bound_is_no_fallback() {
    let def = def("{}");
    let id = Value::from("i".repeat(5_000).as_str());
    let big = json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
    assert!(unowned(&crate::raw::Raw::of(&big), "kid", Some(&def)).is_empty());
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

/// P1-12: a 2024-11-05 member is answered on its stream: `ping` always, an ask by name whether or
/// not the server is granted it, and nothing is said to a notification or a response.
#[test]
fn a_request_on_a_2024_stream_is_answered_and_never_left_waiting() {
    let granted = def(r#"{"sampling": true}"#);
    let reply_to = |message: Value| {
        crate::child::link_reply(&crate::codec::json(&message), "kid", Some(&granted))
            .map(|bytes| reply(&bytes))
    };
    let pong = reply_to(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).expect("a pong");
    assert_eq!(
        (&pong["id"], &pong["result"]),
        (&json!(1), &json!({})),
        "{pong}"
    );
    let refused = reply_to(sampling(json!("s"), 1)).expect("a refusal");
    assert_eq!(refused["id"], "s");
    assert_eq!(refused["error"]["data"]["reason"], crate::child::NO_OWNER);
    let ungranted = reply_to(json!({"jsonrpc": "2.0", "id": 2, "method": "roots/list"}));
    assert!(ungranted.expect("a refusal").get("error").is_some());
    let unknown = reply_to(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}));
    assert_eq!(unknown.expect("a refusal")["error"]["code"], json!(-32601));
    for silent in [
        json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 4, "result": {}}),
    ] {
        assert_eq!(reply_to(silent), None);
    }
}
