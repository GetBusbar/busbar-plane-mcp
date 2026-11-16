// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::client::jsonrpc::envelope;
use serde_json::json;

#[test]
fn application_errors_mentioning_sessions_are_not_revision_refusals() {
    for (code, message) in [
        (-32050, "session not initialized"),
        (-32000, "failed to save session notes"),
        (-32602, "invalid session export argument"),
    ] {
        let body =
            json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":message}}).to_string();
        assert_eq!(
            stateless_outcome(200, body.as_bytes()),
            StepOutcome::Answered,
            "{message}"
        );
    }
    for message in [
        "Server not initialized",
        "Bad Request: No valid session ID provided",
    ] {
        let body =
            json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":message}}).to_string();
        assert_eq!(
            stateless_outcome(200, body.as_bytes()),
            StepOutcome::Refused4xx
        );
    }
}

fn stateless_call() -> OutboundRequest {
    envelope(
        "https://up.example/rpc",
        "tools/call",
        Some("echo"),
        crate::codec::json(
            &json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{
            "name":"echo","arguments":{"x":"y"},
            "_meta":{META_PROTOCOL_VERSION:"2026-07-28",META_CLIENT_CAPABILITIES:{},"progressToken":3}}}),
        ),
        Some("tok"),
    )
}

fn header<'a>(r: &'a OutboundRequest, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn only_unrecognized_transport_refusals_move_the_stateless_ladder() {
    for status in [400u16, 404, 405] {
        assert_eq!(stateless_outcome(status, b""), StepOutcome::Refused4xx);
        let body = json!({"jsonrpc":"2.0","id":null,
            "error":{"code":-32600,"message":"Bad Request: Unsupported protocol version"}});
        assert_eq!(
            stateless_outcome(status, &crate::codec::json(&body)),
            StepOutcome::Refused4xx
        );
    }
    for status in [401u16, 403, 407, 409, 422, 429] {
        assert_eq!(stateless_outcome(status, b""), StepOutcome::Answered);
    }
    assert_eq!(stateless_outcome(503, b""), StepOutcome::Unreachable);
}

#[test]
fn recognized_modern_errors_never_select_a_session_revision() {
    for status in [200u16, 400, 404, 405] {
        for code in [
            CODE_HEADER_MISMATCH,
            CODE_MISSING_CLIENT_CAPABILITY,
            CODE_UNSUPPORTED_PROTOCOL_VERSION,
        ] {
            let body = crate::codec::json(&json!({"jsonrpc":"2.0","id":1,
                "error":{"code":code,"message":"correct the request"}}));
            assert_eq!(
                stateless_outcome(status, &body),
                StepOutcome::Answered,
                "{status}/{code}"
            );
        }
    }
    let missing = crate::codec::json(&json!({"jsonrpc":"2.0","id":1,
        "error":{"code":-32601,"message":"Method not found"}}));
    assert_eq!(stateless_outcome(404, &missing), StepOutcome::Answered);
    // The same generic JSON-RPC code is not enough to identify a stdio discovery refusal's era.
    assert_eq!(modern_error(&missing), None);
}

#[test]
fn an_error_code_without_a_response_envelope_does_not_establish_a_modern_peer() {
    for body in [
        json!({"error":{"code":-32022,"message":"unsupported"}}),
        json!({"jsonrpc":"1.0","id":1,"error":{"code":-32022,"message":"unsupported"}}),
        json!({"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32022,"message":"unsupported"}}),
    ] {
        assert_eq!(
            stateless_outcome(400, &crate::codec::json(&body)),
            StepOutcome::Refused4xx
        );
    }
}

#[test]
fn lowering_drops_the_stateless_meta_and_mirror_and_keeps_the_credential() {
    let lowered = lower_request(
        &stateless_call(),
        "https://up.example/rpc",
        Revision::R2025_06_18,
        Some("sid1"),
        None,
    );
    let body: Value = serde_json::from_slice(&lowered.body).unwrap();
    assert_eq!(
        body["params"]["_meta"],
        json!({"progressToken":3}),
        "only the client's own _meta survives"
    );
    assert_eq!(body["params"]["arguments"], json!({"x":"y"}));
    assert_eq!(header(&lowered, H_PROTOCOL_VERSION), Some("2025-06-18"));
    assert_eq!(header(&lowered, crate::adapt::H_SESSION_ID), Some("sid1"));
    assert_eq!(header(&lowered, H_MCP_METHOD), None);
    assert_eq!(header(&lowered, H_MCP_NAME), None);
    assert_eq!(header(&lowered, "authorization"), Some("Bearer tok"));
}

#[test]
fn the_event_stream_revision_carries_no_version_header_and_an_empty_meta_goes() {
    let mut req = stateless_call();
    let mut body: Value = serde_json::from_slice(&req.body).unwrap();
    body["params"]["_meta"] =
        json!({META_PROTOCOL_VERSION:"2026-07-28",META_CLIENT_CAPABILITIES:{}});
    req.body = serde_json::to_vec(&body).unwrap();
    let lowered = lower_request(
        &req,
        "https://up.example/messages?sessionId=a",
        Revision::R2024_11_05,
        None,
        None,
    );
    assert_eq!(lowered.url, "https://up.example/messages?sessionId=a");
    assert_eq!(header(&lowered, H_PROTOCOL_VERSION), None);
    let body: Value = serde_json::from_slice(&lowered.body).unwrap();
    assert!(body["params"].get("_meta").is_none());
}

#[test]
fn initialize_asks_for_a_revision_and_names_busbar() {
    let init = initialize_request(
        &stateless_call(),
        "https://up.example/rpc",
        Revision::R2025_11_25,
        "1.6.0",
    );
    let body: Value = serde_json::from_slice(&init.body).unwrap();
    assert_eq!(body["method"], "initialize");
    assert_eq!(body["params"]["protocolVersion"], "2025-11-25");
    assert_eq!(body["params"]["clientInfo"]["version"], "1.6.0");
    assert_eq!(
        header(&init, H_PROTOCOL_VERSION),
        None,
        "initialize precedes the header"
    );
    assert_eq!(header(&init, "authorization"), Some("Bearer tok"));
    let done = initialized_notification(
        &init,
        "https://up.example/rpc",
        Revision::R2025_11_25,
        Some("s"),
    );
    let body: Value = serde_json::from_slice(&done.body).unwrap();
    assert!(body.get("id").is_none());
    assert_eq!(header(&done, crate::adapt::H_SESSION_ID), Some("s"));
}

#[test]
fn only_a_revision_this_plane_carries_is_accepted_from_initialize() {
    let ok = json!({"jsonrpc":"2.0","id":INITIALIZE_ID,"result":{"protocolVersion":"2025-06-18"}})
        .to_string();
    assert_eq!(offered_revision(ok.as_bytes()), Some(Revision::R2025_06_18));
    let old = json!({"jsonrpc":"2.0","id":INITIALIZE_ID,"result":{"protocolVersion":"2025-03-26"}})
        .to_string();
    assert_eq!(offered_revision(old.as_bytes()), None);
    assert_eq!(offered_revision(b"not json"), None);
    for invalid in [
        json!({"jsonrpc":"2.0","id":INITIALIZE_ID.to_string(),"result":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"1.0","id":INITIALIZE_ID,"result":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","id":INITIALIZE_ID,"result":{"protocolVersion":"2025-06-18"},"error":{"code":-1,"message":"no"}}),
    ] {
        assert_eq!(offered_revision(&crate::codec::json(&invalid)), None);
    }
}

#[test]
fn a_modern_http_error_without_an_id_still_identifies_the_protocol() {
    let body = br#"{"jsonrpc":"2.0","error":{"code":-32020,"message":"header mismatch"}}"#;
    assert_eq!(stateless_outcome(400, body), StepOutcome::Answered);
}
