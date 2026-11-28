// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `2026-07-28` outbound wire: the mirrored headers, `params._meta`, and the un-namespacing.

use crate::client::jsonrpc::{parse_response, RpcOutcome};
use crate::codec::{META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION};
use busbar_plugin_sdk::json::{JsonValueMutTrait as _, JsonValueTrait as _};

fn tools_list(
    url: &str,
    request_id: u64,
    authorization: Option<&str>,
) -> crate::client::jsonrpc::OutboundRequest {
    let mut out = crate::client::jsonrpc::OutboundRequest::default();
    crate::client::jsonrpc::tools_list(&mut out, url, request_id, authorization).unwrap();
    out
}

fn tools_call_id(
    call: &crate::client::jsonrpc::ToolsCall<'_>,
) -> crate::client::jsonrpc::OutboundRequest {
    let mut out = crate::client::jsonrpc::OutboundRequest::default();
    crate::client::jsonrpc::tools_call_id(&mut out, call).unwrap();
    out
}

fn tools_call(
    url: &str,
    key: &crate::identity::ToolKey,
    arguments: &busbar_plugin_sdk::json::Value,
    request_id: u64,
    authorization: Option<&str>,
    advertise: crate::client::jsonrpc::AdvertisedCaps,
    continuation: Option<&busbar_plugin_sdk::json::Value>,
) -> crate::client::jsonrpc::OutboundRequest {
    tools_call_id(&crate::client::jsonrpc::ToolsCall {
        url,
        key,
        arguments: &crate::raw::Raw::of(arguments),
        request_id: &crate::raw::Raw::of(&busbar_plugin_sdk::json::Value::from(request_id)),
        authorization,
        advertise,
        continuation: continuation.map(crate::raw::Raw::of).as_ref(),
    })
}

#[test]
fn an_unrequested_progress_token_is_absent_rather_than_null() {
    let request = tools_call(
        "https://u.example",
        &tkey("fs", "read"),
        &busbar_plugin_sdk::json::json!({}),
        5,
        None,
        Default::default(),
        None,
    );
    let body = body_of(&request);
    assert!(body["params"]["_meta"].get("progressToken").is_none());
    assert_eq!(
        body,
        busbar_plugin_sdk::json::json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "read", "arguments": {},
                "_meta": {
                    META_PROTOCOL_VERSION: "2026-07-28",
                    META_CLIENT_CAPABILITIES: {},
                },
            },
        })
    );
}

/// EVERY byte a request puts on the wire, concatenated: URL, each header name and value, the body.
fn wire_bytes(req: &crate::client::jsonrpc::OutboundRequest) -> Vec<u8> {
    let mut out = req.url.as_bytes().to_vec();
    for (name, value) in &req.headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    out.extend_from_slice(&req.body);
    out
}

/// A routing key for a valid test server and tool.
fn tkey<'a>(server: &'a str, tool: &'a str) -> crate::identity::ToolKey<'a> {
    let server = crate::identity::ServerId::new(server).expect("test server id must be valid");
    crate::identity::ToolKey::new(server, tool).expect("test tool key must be valid")
}

fn body_of(req: &crate::client::jsonrpc::OutboundRequest) -> busbar_plugin_sdk::json::Value {
    busbar_plugin_sdk::json::parse(&req.body).expect("the body we build must be JSON")
}

fn header<'a>(req: &'a crate::client::jsonrpc::OutboundRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn the_outbound_name_is_the_un_namespaced_tool() {
    let req = tools_call(
        "https://u.example/mcp",
        &tkey("filesystem", "read_file"),
        &busbar_plugin_sdk::json::json!({"path": "/tmp/x"}),
        1,
        None,
        Default::default(),
        None,
    );
    let body = body_of(&req);

    assert_eq!(body["params"]["name"], "read_file");
    assert_eq!(header(&req, "mcp-name"), Some("read_file"));

    assert!(!String::from_utf8_lossy(&wire_bytes(&req)).contains("filesystem_read_file"));
}

#[test]
fn meta_lives_at_params_meta_and_not_at_the_top_level() {
    let req = tools_list("https://u.example/mcp", 1, None);
    let body = body_of(&req);
    assert!(body.get("_meta").is_none(), "no top-level `_meta`");
    assert_eq!(
        body["params"]["_meta"][META_PROTOCOL_VERSION],
        crate::codec::PROTOCOL_VERSION
    );

    assert_eq!(
        body["params"]["_meta"][META_CLIENT_CAPABILITIES],
        busbar_plugin_sdk::json::json!({})
    );
}

#[test]
fn the_mirrored_headers_agree_with_the_body_they_mirror() {
    let req = tools_call(
        "https://u.example/mcp",
        &tkey("fs", "read"),
        &busbar_plugin_sdk::json::json!({}),
        9,
        Some("tok"),
        Default::default(),
        None,
    );
    let body = body_of(&req);
    assert_eq!(header(&req, "mcp-method"), body["method"].as_str());
    assert_eq!(header(&req, "mcp-name"), body["params"]["name"].as_str());
    assert_eq!(
        header(&req, "mcp-protocol-version"),
        body["params"]["_meta"][META_PROTOCOL_VERSION].as_str()
    );
}

#[test]
fn tools_list_carries_no_mcp_name_because_it_has_no_target() {
    let req = tools_list("https://u.example/mcp", 1, None);
    assert_eq!(header(&req, "mcp-method"), Some("tools/list"));
    assert!(header(&req, "mcp-name").is_none());
}

#[test]
fn there_is_no_session_header_on_any_request() {
    for req in [
        tools_list("https://u.example/mcp", 1, Some("t")),
        tools_call(
            "https://u.example/mcp",
            &tkey("fs", "read"),
            &busbar_plugin_sdk::json::json!({}),
            2,
            Some("t"),
            Default::default(),
            None,
        ),
    ] {
        assert!(header(&req, "mcp-session-id").is_none());
        assert!(header(&req, "last-event-id").is_none());
    }
}

#[test]
fn the_authorization_header_is_present_exactly_when_a_credential_was_planned() {
    let with = tools_list("https://u.example/mcp", 1, Some("abc"));
    assert_eq!(header(&with, "authorization"), Some("Bearer abc"));
    let without = tools_list("https://u.example/mcp", 1, None);
    assert!(header(&without, "authorization").is_none());
}

#[test]
fn a_jsonrpc_error_is_not_reported_as_a_result() {
    let out = parse_response(
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such method"}}"#,
        1,
    );
    assert_eq!(
        out,
        RpcOutcome::Error {
            code: -32601,
            message: "no such method".into()
        }
    );
}

/// An error object whose `code` is missing or not an integer is not a JSON-RPC error. It
/// reads as malformed, and no caller is ever handed a `0` the upstream never sent.
#[test]
fn an_error_without_an_integer_code_is_malformed_not_code_zero() {
    for body in [
        br#"{"jsonrpc":"2.0","id":1,"error":{"message":"no code"}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":"-32601","message":"string code"}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"fractional code"}}"#.as_slice(),
    ] {
        let out = parse_response(body, 1);
        assert!(
            matches!(out, RpcOutcome::Malformed(_)),
            "{} read as {out:?}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn a_result_is_returned_verbatim() {
    let out = parse_response(br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#, 1);
    assert_eq!(
        out,
        RpcOutcome::Result(crate::raw::Raw::of(
            &busbar_plugin_sdk::json::json!({"content": []})
        ))
    );
}

#[test]
fn every_malformed_shape_is_refused_rather_than_guessed_at() {
    let bad: [&[u8]; 5] = [
        b"not json",
        br#"[{"jsonrpc":"2.0","id":1,"result":{}}]"#,
        br#"{"jsonrpc":"1.0","id":1,"result":{}}"#,
        br#"{"jsonrpc":"2.0","id":1}"#,
        b"",
    ];
    assert_eq!(bad.len(), 5, "the malformed set must not shrink");
    for body in bad {
        assert!(
            matches!(parse_response(body, 1), RpcOutcome::Malformed(_)),
            "{:?} must be malformed",
            String::from_utf8_lossy(body)
        );
    }
}

/// M3-17: `progressToken` is `string | number` and optional in every revision's schema;
/// `null` is not a value it may take.
#[test]
fn a_call_that_asks_no_progress_carries_no_progress_token_member() {
    let call = |progress| {
        body_of(&tools_call(
            "https://u.example/mcp",
            &tkey("fs", "read"),
            &busbar_plugin_sdk::json::json!({}),
            7,
            None,
            crate::client::jsonrpc::AdvertisedCaps {
                progress,
                ..Default::default()
            },
            None,
        ))
    };
    let quiet = call(false);
    assert!(
        quiet["params"]["_meta"].get("progressToken").is_none(),
        "no progress asked, no token member: {quiet}"
    );
    assert_eq!(call(true)["params"]["_meta"]["progressToken"], "busbar-7");
}

#[test]
fn audit_continuation_state_without_responses_is_preserved() {
    let key = crate::identity::ToolKey::new(crate::identity::ServerId::new("s").unwrap(), "echo")
        .unwrap();
    let state = busbar_plugin_sdk::json::json!({"requestState":"opaque"});
    let request = tools_call_id(&super::ToolsCall {
        url: "https://up.test/mcp",
        key: &key,
        arguments: &crate::raw::Raw::of(&busbar_plugin_sdk::json::json!({})),
        request_id: &crate::raw::Raw::of(&busbar_plugin_sdk::json::json!(1)),
        authorization: None,
        advertise: super::AdvertisedCaps::default(),
        continuation: Some(&crate::raw::Raw::of(&state)),
    });
    let body: busbar_plugin_sdk::json::Value =
        busbar_plugin_sdk::json::parse(&request.body).unwrap();
    assert_eq!(body["params"]["requestState"], "opaque");
    assert!(body["params"].get("inputResponses").is_none());
}

/// THE HAND-WRITTEN `params` ARE THE `json!` TREE'S BYTES. `tools_call_id` writes `params`
/// without building a second value tree; its request is the one the earlier code made
/// (`json!({"name", "arguments", "_meta"})`, the continuation's members inserted, `to_vec`), over
/// every advertised capability set, continuations with either, both or neither member, typed
/// ids and arguments with escapes and exact numbers.
#[test]
fn the_written_params_are_the_json_trees_bytes() {
    use crate::client::jsonrpc::{AdvertisedCaps, ProgressToken};
    use crate::codec::{json, PROTOCOL_VERSION};
    use busbar_plugin_sdk::json::{json as tree, Value};
    fn oracle(
        key: &crate::identity::ToolKey,
        arguments: &Value,
        request_id: &Value,
        advertise: AdvertisedCaps,
        continuation: Option<&Value>,
    ) -> Vec<u8> {
        let name = key.tool();
        let progress_token: Option<String> = advertise
            .progress
            .then(|| ProgressToken(&crate::raw::Raw::of(request_id)).to_string());
        let mut capabilities = busbar_plugin_sdk::json::Map::new();
        for (on, cap) in [
            (advertise.roots, "roots"),
            (advertise.sampling, "sampling"),
            (advertise.elicitation, "elicitation"),
        ] {
            if on {
                capabilities.insert(cap, tree!({}));
            }
        }
        let mut meta = tree!({
            META_PROTOCOL_VERSION: PROTOCOL_VERSION,
            META_CLIENT_CAPABILITIES: capabilities,
        });
        if let (Some(meta), Some(token)) = (meta.as_object_mut(), progress_token) {
            meta.insert("progressToken", token.as_str());
        }
        let mut params = tree!({
            "name": name,
            "arguments": arguments,
            "_meta": meta,
        });
        if let (Some(params), Some(continuation)) = (params.as_object_mut(), continuation) {
            for key in ["inputResponses", "requestState"] {
                if let Some(value) = continuation.get(key) {
                    params.insert(key, value.clone());
                }
            }
        }
        busbar_plugin_sdk::jsonrpc::request_bytes(
            &json(request_id),
            "tools/call",
            Some(&json(&params)),
        )
    }
    let key =
        crate::identity::ToolKey::new(crate::identity::ServerId::new("fs").unwrap(), "read_file")
            .unwrap();
    let exact =
        crate::codec::wire_json::parse(br#"{"n":18446744073709551617,"e":1e+400}"#).unwrap();
    let arguments = [
        tree!({}),
        tree!({"path": "/a"}),
        tree!({"z": 1, "a": [true, null, 2.5], "m": {"q": "\"\\\n\u{1}é"}}),
        exact.clone(),
        tree!("not an object"),
    ];
    let continuations = [
        None,
        Some(tree!({})),
        Some(tree!({"inputResponses": {"r": {"roots": []}}})),
        Some(tree!({"requestState": "sealed"})),
        Some(tree!({"requestState": "s", "inputResponses": {"x": exact}, "other": 1})),
    ];
    for arguments in &arguments {
        for continuation in &continuations {
            for bits in 0..16_u8 {
                let advertise = AdvertisedCaps {
                    roots: bits & 1 != 0,
                    sampling: bits & 2 != 0,
                    elicitation: bits & 4 != 0,
                    progress: bits & 8 != 0,
                };
                for id in [Value::from(0), Value::from("t-1"), Value::from(u64::MAX)] {
                    let ours = tools_call_id(&crate::client::jsonrpc::ToolsCall {
                        url: "https://mcp.example/fs",
                        key: &key,
                        arguments: &crate::raw::Raw::of(arguments),
                        request_id: &crate::raw::Raw::of(&id),
                        authorization: None,
                        advertise,
                        continuation: continuation.as_ref().map(crate::raw::Raw::of).as_ref(),
                    });
                    assert_eq!(
                        String::from_utf8_lossy(&ours.body),
                        String::from_utf8_lossy(&oracle(
                            &key,
                            arguments,
                            &id,
                            advertise,
                            continuation.as_ref()
                        )),
                    );
                }
            }
        }
    }
}
