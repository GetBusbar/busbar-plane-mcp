// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::client::jsonrpc::{parse_response, RpcOutcome, ServerAsk, ServerRequestGrants};

fn input_required(method: &str) -> Vec<u8> {
    use busbar_plugin_sdk::json::json;
    let params = match method {
        "sampling/createMessage" => {
            json!({"messages":[{"role":"user","content":{"type":"text","text":"hello"}}],"maxTokens":8})
        }
        "elicitation/create" => {
            json!({"mode":"form","message":"Continue?","requestedSchema":{"type":"object","properties":{}}})
        }
        _ => json!({}),
    };
    busbar_plugin_sdk::json::to_vec(&busbar_plugin_sdk::json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "resultType": "input_required",
            "inputRequests": { "ask_0": { "method": method, "params": params } },
            "requestState": "opaque-to-busbar",
        },
    }))
    .expect("fixture serialises")
}

#[test]
fn an_input_required_result_is_recognised_and_not_reported_as_a_plain_result() {
    let cases = [
        ("sampling/createMessage", ServerAsk::Sampling),
        ("elicitation/create", ServerAsk::Elicitation),
        ("roots/list", ServerAsk::Roots),
    ];
    for (request, expected) in cases {
        assert_eq!(
            parse_response(&input_required(request), 1),
            RpcOutcome::InputRequired { kind: expected },
            "`{request}` must be recognised as an ask"
        );
    }
}

#[test]
fn an_unrecognised_ask_is_refused_rather_than_passed_through_as_a_result() {
    assert_eq!(
        parse_response(&input_required("some/future/method"), 1),
        RpcOutcome::InputRequired {
            kind: ServerAsk::Sampling
        }
    );
}

/// MCP MRTR requires at least one of `inputRequests` or `requestState`.
#[test]
fn an_ask_carrying_only_request_state_is_still_an_ask() {
    let body = busbar_plugin_sdk::json::to_vec(&busbar_plugin_sdk::json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "resultType": "input_required", "requestState": "opaque" },
    }))
    .expect("fixture serialises");
    assert_eq!(
        parse_response(&body, 1),
        RpcOutcome::InputRequired {
            kind: ServerAsk::Sampling
        },
        "an ask with no `inputRequests` is still an ask"
    );
}

#[test]
fn a_complete_result_is_not_mistaken_for_an_ask() {
    for result in [
        busbar_plugin_sdk::json::json!({ "content": [{ "type": "text", "text": "hi" }] }),
        busbar_plugin_sdk::json::json!({ "resultType": "complete", "content": [] }),
        busbar_plugin_sdk::json::json!({ "content": [{ "type": "input_required", "text": "not a discriminator" }] }),
    ] {
        let body = busbar_plugin_sdk::json::to_vec(&busbar_plugin_sdk::json::json!({
            "jsonrpc": "2.0", "id": 1, "result": result,
        }))
        .expect("fixture serialises");
        assert!(
            matches!(parse_response(&body, 1), RpcOutcome::Result(_)),
            "must remain a plain result: {result}"
        );
    }
}

#[test]
fn a_multi_method_ask_is_judged_against_the_most_privileged_method_it_names() {
    let body = busbar_plugin_sdk::json::to_vec(&busbar_plugin_sdk::json::json!({
        "jsonrpc": "2.0", "id": 1,
        "result": {
            "resultType": "input_required",
            "inputRequests": {
                "a": { "method": "roots/list", "params": {} },
                "b": { "method": "sampling/createMessage", "params": {"messages":[{"role":"user","content":{"type":"text","text":"hello"}}],"maxTokens":8} },
            },
        },
    }))
    .expect("fixture serialises");
    assert_eq!(
        parse_response(&body, 1),
        RpcOutcome::InputRequired {
            kind: ServerAsk::Sampling
        }
    );
}

#[test]
fn grants_deny_each_known_ask_at_construction() {
    let g = ServerRequestGrants::default();
    for ask in [
        ServerAsk::Sampling,
        ServerAsk::Elicitation,
        ServerAsk::Roots,
    ] {
        assert!(!g.allows(ask), "{ask:?} must be denied by default");
    }
}
