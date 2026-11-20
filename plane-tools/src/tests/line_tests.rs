// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::json;

use super::*;

#[test]
fn the_stdio_era_verbs_are_answered_here_and_others_go_to_the_dispatch() {
    let init = Raw::of(&json!({ "jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {} }));
    let Era::Answer(answer) = era(&init) else {
        panic!("initialize is answered here");
    };
    let answer = answer.to_value();
    assert_eq!(answer["id"], 7);
    assert_eq!(answer["result"]["protocolVersion"], PROTOCOL_VERSION);
    let ping = Raw::of(&json!({ "jsonrpc": "2.0", "id": "p", "method": "ping" }));
    assert_eq!(
        era(&ping),
        Era::Answer(result(&Raw::of(&json!("p")), &Raw::empty_object()))
    );
    for (method, params) in [
        ("logging/setLevel", json!({ "level": "info" })),
        ("logging/setLevel", json!({})),
        ("resources/subscribe", json!({ "uri": "file:///a" })),
        ("resources/unsubscribe", json!({ "uri": "file:///a" })),
    ] {
        let req =
            Raw::of(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
        let Era::Answer(refusal) = era(&req) else {
            panic!("{method} is refused here, never dispatched or acknowledged");
        };
        let refusal = refusal.to_value();
        assert_eq!(refusal["error"]["code"], -32601, "{method}");
        assert!(
            refusal.get("result").is_none(),
            "{method} is not acknowledged"
        );
    }
    let list = Raw::of(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }));
    assert_eq!(era(&list), Era::Dispatch);

    let note = Raw::of(&json!({ "jsonrpc": "2.0", "method": "ping" }));
    assert_eq!(era(&note), Era::Dispatch);
}

#[test]
fn a_line_answers_busbar_only_under_an_id_busbar_minted() {
    let answer =
        Raw::of(&json!({ "jsonrpc": "2.0", "id": "busbar:4", "result": { "action": "accept" } }));
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &answer),
        Some(Reply::Answered(4, Raw::of(&json!({ "action": "accept" }))))
    );
    let error = Raw::of(
        &json!({ "jsonrpc": "2.0", "id": "busbar:5", "error": { "code": -1, "message": "no" } }),
    );
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &error),
        Some(Reply::Failed(5))
    );
    let theirs = Raw::of(&json!({ "jsonrpc": "2.0", "id": 4, "result": {} }));
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &theirs),
        None,
        "an id busbar did not mint answers nothing of busbar's"
    );
    let request = Raw::of(&json!({ "jsonrpc": "2.0", "id": "busbar:4", "method": "ping" }));
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &request),
        None,
        "a request is not an answer"
    );
    let oob = Raw::of(&json!({
        "jsonrpc": "2.0", "method": "notifications/elicitation/response",
        "params": { "requestId": "busbar:9", "response": { "action": "decline" } }
    }));
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &oob),
        Some(Reply::Answered(9, Raw::of(&json!({ "action": "decline" }))))
    );
    let cancel = Raw::of(
        &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 3 } }),
    );
    assert_eq!(
        cancelled(crate::registry::Revision::R2026_07_28, &cancel),
        Some(Raw::of(&json!(3)))
    );
    assert!(id_is(b"1", &Raw::of(&json!(1))) && id_is(b"\"1\"", &Raw::of(&json!("1"))));
    assert!(!id_is(b"\"1\"", &Raw::of(&json!(1))) && !id_is(b"1", &Raw::of(&json!("1"))));
    assert!(!id_is(b"12", &Raw::of(&json!(1))) && !id_is(b"1", &Raw::of(&json!(12))));
}

#[test]
fn an_ask_id_requires_the_minted_decimal_spelling() {
    assert_eq!(ask_of(&Raw::of(&json!("busbar:42"))), Some(42));
    assert_eq!(ask_of(&Raw::of(&json!("busbar:0"))), Some(0));
    assert_eq!(ask_of(&Raw::of(&json!("busbar:042"))), None);
    assert_eq!(ask_of(&Raw::of(&json!("busbar:00"))), None);
    assert_eq!(ask_of(&Raw::of(&json!("busbar:+42"))), None);
}

#[test]
fn cancellation_requires_a_notification_with_a_request_id() {
    let notification = json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": "call-1" }
    });
    assert_eq!(
        cancelled(
            crate::registry::Revision::R2026_07_28,
            &Raw::of(&notification)
        ),
        Some(Raw::of(&json!("call-1")))
    );

    for (key, invalid) in [
        ("jsonrpc", json!("1.0")),
        ("id", json!(7)),
        ("id", json!(null)),
        ("params", json!([])),
        ("params", json!({})),
        ("params", json!({ "requestId": null })),
    ] {
        let mut message = notification.clone();
        message[key] = invalid;
        assert_eq!(
            cancelled(crate::registry::Revision::R2026_07_28, &Raw::of(&message)),
            None,
            "{message}"
        );
    }
}

#[test]
fn a_live_round_issues_its_asks_in_order_and_its_retry_carries_the_answers_and_the_state() {
    let original = json!({
        "jsonrpc": "2.0", "id": "call-0", "method": "prompts/get",
        "params": { "name": "ws_greet", "_meta": {} }
    });
    let result = json!({
        "resultType": "input_required",
        "inputRequests": {
            "a": { "method": "elicitation/create", "params": { "message": "first" } },
            "b": { "method": "roots/list", "params": {} }
        },
        "requestState": "sealed"
    });
    let mut ask =
        LiveAsk::of(crate::raw::Raw::of(&original), answer_of(&result), 0).expect("a round");
    let first: Value =
        busbar_plugin_sdk::json::parse(&ask.issue(10).expect("the first ask")).unwrap();
    assert_eq!(first["id"], "busbar:10");
    assert_eq!(first["method"], "elicitation/create");
    ask.answered(Raw::of(&json!({ "action": "accept" })));
    let second: Value =
        busbar_plugin_sdk::json::parse(&ask.issue(11).expect("the second ask")).unwrap();
    assert_eq!(second["method"], "roots/list");
    ask.answered(Raw::of(&json!({ "roots": [] })));
    assert!(ask.issue(12).is_none(), "the round is spent");
    let retry = ask.retry().expect("the retry").to_value();
    assert_eq!(
        retry["id"], "call-0",
        "the retry's answer is the caller's answer"
    );
    assert_eq!(retry["params"]["requestState"], "sealed");
    assert_eq!(retry["params"]["inputResponses"]["a"]["action"], "accept");
    assert_eq!(retry["params"]["inputResponses"]["b"]["roots"], json!([]));

    let no_state =
        json!({ "resultType": "input_required", "inputRequests": { "a": { "method": "m" } } });
    assert!(LiveAsk::of(crate::raw::Raw::of(&json!({})), answer_of(&no_state), 0).is_none());
}

#[test]
fn initialize_advertises_neither_subscribe_nor_logging() {
    let answer = initialize_result(&Raw::of(&json!(1))).to_value();
    let caps = &answer["result"]["capabilities"];
    assert!(caps["resources"].get("subscribe").is_none());
    assert!(caps.get("logging").is_none());
}

#[test]
fn a_live_ask_lapses_at_its_timeout() {
    let result = json!({
        "resultType": "input_required",
        "inputRequests": { "a": { "method": "roots/list", "params": {} } },
        "requestState": "sealed"
    });
    let mut ask =
        LiveAsk::of(crate::raw::Raw::of(&json!({})), answer_of(&result), 0).expect("a round");
    ask.issue(1).expect("the ask");
    assert!(!ask.lapsed(u64::MAX), "an ask never armed has no deadline");
    ask.arm(1_000);
    assert!(!ask.lapsed(1_000 + ASK_TIMEOUT_NS - 1));
    assert!(ask.lapsed(1_000 + ASK_TIMEOUT_NS));
}

#[test]
fn initialize_negotiates_a_session_revision() {
    let init = Raw::of(
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
    );
    let Era::Opened(revision, answer) = era(&init) else {
        panic!("a session revision is opened");
    };
    let answer = answer.to_value();
    assert_eq!(revision, crate::revision::Revision::R2025_06_18);
    assert_eq!(answer["result"]["protocolVersion"], "2025-06-18");
    let caps = &answer["result"]["capabilities"];
    assert!(caps["resources"].get("subscribe").is_none());
    assert!(caps.get("logging").is_none());
    let stateless = Raw::of(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": "2026-07-28" } }),
    );
    assert_eq!(
        era(&stateless),
        Era::Answer(initialize_result(&Raw::of(&json!(2))))
    );
}

#[test]
fn an_upstream_ask_without_params_remains_without_params() {
    let result = json!({"inputRequests":{"a":{"method":"roots/list"}},"requestState":"sealed"});
    let mut live = LiveAsk::of(
        crate::raw::Raw::of(&json!({"params":{}})),
        answer_of(&result),
        0,
    )
    .unwrap();
    let request: Value = busbar_plugin_sdk::json::parse(&live.issue(1).unwrap()).unwrap();
    assert_eq!(request["method"], "roots/list");
    assert!(
        request.get("params").is_none(),
        "absent params is not params:null: {request}"
    );
    let explicit = json!({"inputRequests":{"a":{"method":"roots/list","params":null}},"requestState":"sealed"});
    let mut live = LiveAsk::of(
        crate::raw::Raw::of(&json!({"params":{}})),
        answer_of(&explicit),
        0,
    )
    .unwrap();
    let request: Value = busbar_plugin_sdk::json::parse(&live.issue(2).unwrap()).unwrap();
    assert_eq!(request.get("params"), Some(&Value::default()));
}

#[test]
fn a_session_line_advertises_no_list_change_channel_it_cannot_serve() {
    for revision in crate::revision::SESSION_REVISIONS {
        let answer = session_initialize_result(&Raw::of(&json!(1)), *revision).to_value();
        for kind in ["tools", "prompts", "resources"] {
            assert_eq!(answer["result"]["capabilities"][kind]["listChanged"], false);
        }
    }
}

#[test]
fn an_unknown_requested_line_revision_uses_the_shared_session_negotiation() {
    let request = Raw::of(
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
    );
    let Era::Opened(revision, answer) = era(&request) else {
        panic!("a requested session revision is negotiated")
    };
    let answer = answer.to_value();
    assert_eq!(revision, crate::revision::negotiate(Some("2025-03-26")));
    assert_eq!(answer["result"]["protocolVersion"], revision.wire());
}

fn answer_of(result: &Value) -> crate::raw::Raw {
    crate::raw::Raw::of(&json!({ "jsonrpc": "2.0", "id": "call-0", "result": result }))
}
