// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::json::json;

fn envelope(
    url: &str,
    method: &str,
    name: Option<&str>,
    body: Vec<u8>,
    authorization: Option<&str>,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    crate::client::jsonrpc::envelope(&mut out, url, method, name, body, authorization);
    out
}

fn initialize_request(
    template: &OutboundRequest,
    url: &str,
    asked: Revision,
    client_version: &str,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    super::initialize_request(&mut out, template, url, asked, client_version).unwrap();
    out
}

fn initialized_notification(
    template: &OutboundRequest,
    url: &str,
    revision: Revision,
    session: Option<&str>,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    super::initialized_notification(&mut out, template, url, revision, session).unwrap();
    out
}

fn lower_request(
    req: &OutboundRequest,
    url: &str,
    revision: Revision,
    session: Option<&str>,
    id: Option<u64>,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    super::lower_request(&mut out, req, url, revision, session, id).unwrap();
    out
}
use busbar_plugin_sdk::json::{JsonValueTrait as _, Value};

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
fn a_refusal_moves_the_ladder_and_an_outage_does_not() {
    assert_eq!(probe_outcome(400, b""), StepOutcome::Refused4xx);
    assert_eq!(probe_outcome(404, b"{}"), StepOutcome::Refused4xx);
    assert_eq!(probe_outcome(502, b""), StepOutcome::Unreachable);
    for code in [-32601, -32600, -32602] {
        let body = json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":"m"}}).to_string();
        assert_eq!(
            probe_outcome(200, body.as_bytes()),
            StepOutcome::Refused4xx,
            "{code}"
        );
    }
    let other = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"m"}}).to_string();
    assert_eq!(probe_outcome(200, other.as_bytes()), StepOutcome::Answered);
    assert_eq!(
        probe_outcome(200, br#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
        StepOutcome::Answered
    );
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
        assert_eq!(probe_outcome(status, b""), StepOutcome::Answered);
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
            assert_eq!(
                probe_outcome(status, &body),
                StepOutcome::Answered,
                "{status}/{code}"
            );
        }
    }
    let missing = crate::codec::json(&json!({"jsonrpc":"2.0","id":1,
        "error":{"code":-32601,"message":"Method not found"}}));
    assert_eq!(stateless_outcome(404, &missing), StepOutcome::Answered);
    assert_eq!(probe_outcome(404, &missing), StepOutcome::Answered);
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
    let body: Value = busbar_plugin_sdk::json::parse(&lowered.body).unwrap();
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
    let mut body: Value = busbar_plugin_sdk::json::parse(&req.body).unwrap();
    body["params"]["_meta"] =
        json!({META_PROTOCOL_VERSION:"2026-07-28",META_CLIENT_CAPABILITIES:{}});
    req.body = busbar_plugin_sdk::json::to_vec(&body).unwrap();
    let lowered = lower_request(
        &req,
        "https://up.example/messages?sessionId=a",
        Revision::R2024_11_05,
        None,
        None,
    );
    assert_eq!(lowered.url, "https://up.example/messages?sessionId=a");
    assert_eq!(header(&lowered, H_PROTOCOL_VERSION), None);
    let body: Value = busbar_plugin_sdk::json::parse(&lowered.body).unwrap();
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
    let body: Value = busbar_plugin_sdk::json::parse(&init.body).unwrap();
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
    let body: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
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

/// the message address a `2024-11-05` stream names can never move busbar's POSTs (and
/// the credential on them) to another origin.
#[test]
fn red_a_message_address_on_another_origin_is_refused() {
    let base = "https://up.example:8443/events";
    assert_eq!(
        message_address(base, "/messages?sessionId=1").as_deref(),
        Ok("https://up.example:8443/messages?sessionId=1")
    );
    assert_eq!(
        message_address(base, "https://UP.example:8443/m").as_deref(),
        Ok("https://up.example:8443/m")
    );
    for hostile in [
        "https://evil.example/m",
        "https://up.example/m",
        "//evil.example/m",
    ] {
        assert!(message_address(base, hostile).is_err(), "{hostile}");
    }
    assert_eq!(
        message_address(base, "https://evil.example/m"),
        Err(AddressRefused::CrossOrigin)
    );
    assert_eq!(
        message_address(base, "messages").as_deref(),
        Ok("https://up.example:8443/messages")
    );
    assert_eq!(
        message_address(base, "/a b"),
        Err(AddressRefused::Malformed)
    );
}

#[test]
fn the_event_reader_joins_split_chunks_and_is_bounded() {
    let mut r = EventReader::new(64);
    assert!(r.feed(b"event: endpoint\r\ndata: /m?s").is_empty());
    let got = r.feed(b"=1\r\n\r\n: keepalive\n\nid: 0-1\ndata: {\"a\":\ndata: 1}\n\n");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].event.as_deref(), Some("endpoint"));
    assert_eq!(got[0].data, "/m?s=1");
    assert_eq!(got[1].data, "{\"a\":\n1}");
    assert!(r.feed(&[b'x'; 100]).is_empty());
    assert!(
        r.overflowed(),
        "an event that never ends is dropped, not buffered forever"
    );
}

/// B5: THE EVENT-STREAM LINE RULE. CRLF, a lone LF and a lone CR each end a line, so a
/// stream framed with bare CRs reads as the same events as one framed with LFs: a CR is
/// never dropped into the line beside it.
#[test]
fn the_event_reader_ends_a_line_on_a_lone_cr() {
    let mut r = EventReader::new(1024);
    let got = r.feed(b"event: endpoint\rdata: /m?s=1\r\rdata: a\rdata: b\r\r");
    assert_eq!(
        got,
        vec![
            StreamEvent {
                event: Some("endpoint".to_string()),
                data: "/m?s=1".to_string(),
            },
            StreamEvent {
                event: None,
                data: "a\nb".to_string(),
            },
        ],
        "a bare-CR stream is two events, each line its own"
    );
    let mut r = EventReader::new(1024);
    assert!(r.feed(b"data: x\r").is_empty());
    let got = r.feed(b"\ndata: y\r\n\r\n");
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].data, "x\ny",
        "a CRLF split across chunks is one line end"
    );
}

/// An unfinished line cannot grow beyond the retained-byte budget.
#[test]
fn the_event_reader_bound_counts_the_unfinished_line() {
    let mut r = EventReader::new(64);
    let mut held = b"data: ".to_vec();
    held.extend(b"x".repeat(80));
    let _ = r.feed(&held);
    assert!(r.overflowed(), "a tail of 86 bytes held past a bound of 64");
}

#[path = "reported_events.rs"]
mod reported;

#[test]
fn audit_sse_dispatch_and_retained_budget() {
    let mut reader = EventReader::new(64);
    assert!(reader.feed(b"event: endpoint\n\n").is_empty());
    for _ in 0..1000 {
        assert!(reader
            .feed(b": keepalive\nretry: 1\nid: ignored\n")
            .is_empty());
    }
    assert!(!reader.overflowed());
    assert_eq!(
        reader.feed(b"event:\ndata: x\n\n"),
        vec![StreamEvent {
            event: None,
            data: "x".into()
        }]
    );
    let mut reader = EventReader::new(64);
    reader.feed(b"data: x\n".repeat(100).as_slice());
    assert!(reader.overflowed());
}

#[test]
fn audit_endpoint_relative_references_and_default_ports() {
    for (reference, expected) in [
        ("messages?s=1", "https://host.test/a/messages?s=1"),
        ("?s=1", "https://host.test/a/events?s=1"),
        ("https://host.test:443/m", "https://host.test/m"),
    ] {
        assert_eq!(
            message_address("https://host.test/a/events", reference).as_deref(),
            Ok(expected)
        );
    }
}

#[test]
fn a_modern_http_error_without_an_id_still_identifies_the_protocol() {
    let body = br#"{"jsonrpc":"2.0","error":{"code":-32020,"message":"header mismatch"}}"#;
    assert_eq!(stateless_outcome(400, body), StepOutcome::Answered);
}

/// The handshake busbar issues (an HTTP member's ladder, `initialize_request` then
/// `initialized_notification`): the request carries its own id, the notification none, both
/// JSON-RPC 2.0 under the method constants the method inventory counts.
#[test]
fn the_handshake_request_carries_its_id_and_the_notification_none() {
    let init = initialize_request(
        &stateless_call(),
        "https://up.example/rpc",
        Revision::R2025_11_25,
        "1.6.0",
    );
    let body: Value = busbar_plugin_sdk::json::parse(&init.body).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["method"], crate::adapt::METHOD_INITIALIZE);
    assert_eq!(body["id"], INITIALIZE_ID);
    let done =
        initialized_notification(&init, "https://up.example/rpc", Revision::R2025_11_25, None);
    let body: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["method"], crate::adapt::METHOD_INITIALIZED);
    assert!(
        body.get("id").is_none(),
        "a notification carries no `id`: {body}"
    );
}

/// The handshake mirrors none of the call's head fields: its template's `Mcp-Method`, `Mcp-Name` and
/// `Mcp-Param-*` name the call, not the handshake.
#[test]
fn the_handshake_mirrors_none_of_the_calls_head_fields() {
    let mut template = stateless_call();
    template.headers.push("mcp-param-region", "eu");
    assert!(header(&template, H_MCP_METHOD).is_some() && header(&template, H_MCP_NAME).is_some());
    let init = initialize_request(
        &template,
        "https://up.example/rpc",
        Revision::R2025_11_25,
        "1.6.0",
    );
    let done =
        initialized_notification(&init, "https://up.example/rpc", Revision::R2025_11_25, None);
    for sent in [&init, &done] {
        assert_eq!(header(sent, H_MCP_METHOD), None);
        assert_eq!(header(sent, H_MCP_NAME), None);
        assert!(!sent
            .headers
            .iter()
            .any(|(k, _)| k.starts_with("mcp-param-")));
    }
}

/// The handshake carries the credential the call was planned with, and none when it was planned none.
#[test]
fn the_handshake_carries_a_credential_only_when_one_was_planned() {
    let bare = envelope(
        "https://up.example/rpc",
        "tools/call",
        Some("echo"),
        crate::codec::json(&json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}})),
        None,
    );
    for template in [&bare, &stateless_call()] {
        let planned = header(template, "authorization").map(str::to_string);
        let init = initialize_request(
            template,
            "https://up.example/rpc",
            Revision::R2025_11_25,
            "1.6.0",
        );
        let done =
            initialized_notification(&init, "https://up.example/rpc", Revision::R2025_11_25, None);
        assert_eq!(header(&init, "authorization").map(str::to_string), planned);
        assert_eq!(header(&done, "authorization").map(str::to_string), planned);
    }
}

#[test]
fn initialize_request_preserves_granted_interactive_capabilities_with_apps() {
    let template = envelope(
        "https://up.example/rpc",
        "tools/call",
        Some("echo"),
        crate::codec::json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "echo",
                "arguments": {},
                "_meta": {
                    META_PROTOCOL_VERSION: "2026-07-28",
                    META_CLIENT_CAPABILITIES: {
                        "elicitation": {},
                        "sampling": {},
                        "roots": {"listChanged": true},
                        "experimental": {"ignored": true},
                        "extensions": {
                            "io.modelcontextprotocol/ui": {
                                "mimeTypes": ["text/html;profile=mcp-app"]
                            }
                        }
                    }
                }
            }
        })),
        None,
    );
    let mut init = super::OutboundRequest::default();
    super::initialize_session_request(
        &mut init,
        &template,
        "https://up.example/rpc",
        Revision::R2025_11_25,
        "1.6.0",
    )
    .unwrap();
    let body: Value = busbar_plugin_sdk::json::parse(&init.body).unwrap();
    let caps = &body["params"]["capabilities"];
    assert_eq!(caps["elicitation"], json!({}));
    assert_eq!(caps["sampling"], json!({}));
    assert_eq!(caps["roots"], json!({"listChanged": true}));
    assert!(caps.get("experimental").is_none());
    assert!(caps["extensions"]["io.modelcontextprotocol/ui"].is_object());
}

#[test]
fn lower_request_strips_log_level_meta_for_session_revisions() {
    let template = envelope(
        "https://up.example/mcp",
        "tools/call",
        Some("test_tool_with_logging"),
        crate::codec::json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "test_tool_with_logging",
                "arguments": {},
                "_meta": {
                    META_PROTOCOL_VERSION: "2026-07-28",
                    META_CLIENT_CAPABILITIES: {},
                    crate::codec::META_LOG_LEVEL: "debug"
                }
            }
        })),
        None,
    );
    for revision in [Revision::R2025_06_18, Revision::R2025_11_25] {
        let mut lowered = super::OutboundRequest::default();
        super::lower_request(
            &mut lowered,
            &template,
            "https://up.example/mcp",
            revision,
            Some("sid-1"),
            None,
        )
        .expect("lowering session call strips modern logLevel meta");
        let body: Value = busbar_plugin_sdk::json::parse(&lowered.body).unwrap();
        assert_eq!(body["method"], json!("tools/call"));
        assert!(body["params"]
            .get("_meta")
            .and_then(|m| m.get(crate::codec::META_LOG_LEVEL))
            .is_none());
    }
}
