// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::json;

use super::*;

#[test]
fn an_elicitation_response_without_a_response_fails_the_ask() {
    for params in [
        json!({ "requestId": "busbar:3" }),
        json!({ "requestId": "busbar:3", "response": null }),
    ] {
        let line = Raw::of(&json!({
            "jsonrpc": "2.0", "method": "notifications/elicitation/response", "params": params
        }));
        assert_eq!(
            reply(crate::registry::Revision::R2026_07_28, &line),
            Some(Reply::Failed(3)),
            "{line}"
        );
    }
    let answered = Raw::of(&json!({
        "jsonrpc": "2.0", "method": "notifications/elicitation/response",
        "params": { "requestId": "busbar:3", "response": { "action": "cancel" } }
    }));
    assert_eq!(
        reply(crate::registry::Revision::R2026_07_28, &answered),
        Some(Reply::Answered(3, Raw::of(&json!({ "action": "cancel" }))))
    );
}

#[test]
fn the_set_level_refusal_does_not_deny_the_session_revision_has_it() {
    let req =
        Raw::of(&json!({ "jsonrpc": "2.0", "id": 1, "method": "logging/setLevel", "params": {} }));
    let Era::Answer(refusal) = era(&req) else {
        panic!("logging/setLevel is answered here");
    };
    let refusal = refusal.to_value();
    assert_eq!(refusal["error"]["code"], -32601);
    let message = refusal["error"]["message"].as_str().expect("a message");
    assert!(!message.contains("this revision has no"), "{message}");
    assert!(message.contains("params._meta"), "{message}");
}

#[test]
fn a_cancellation_only_changes_state_for_a_valid_notification() {
    for cancel in [
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3,"reason":7}}),
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","id":5,"params":{"requestId":3}}),
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","result":{},"params":{"requestId":3}}),
    ] {
        assert_eq!(cancelled(Revision::R2025_11_25, &Raw::of(&cancel)), None);
    }
}
