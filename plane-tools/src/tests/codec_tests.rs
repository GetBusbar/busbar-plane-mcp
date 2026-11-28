// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The codec's tests: the fields a body implies.

use super::*;
use busbar_plugin_sdk::json::json;

/// The fields a body implies, as rows.
fn fields_of(body: &busbar_plugin_sdk::json::Value) -> Vec<(String, String)> {
    let mut out = crate::client::jsonrpc::Headers::default();
    mirrored(&crate::codec::json(body), &mut out);
    out.into_rows()
}

#[test]
fn the_mirrored_fields_are_what_the_body_states_and_nothing_else() {
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "fs_read", "_meta": { META_PROTOCOL_VERSION: "2026-07-28" } }
    });
    let fields = fields_of(&call);
    let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    assert_eq!(get(H_MCP_METHOD), Some("tools/call"));
    assert_eq!(get(H_MCP_NAME), Some("fs_read"));
    assert_eq!(get(H_PROTOCOL_VERSION), Some("2026-07-28"));
    assert_eq!(get("accept"), Some("application/json, text/event-stream"));

    let bare = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    let fields = fields_of(&bare);
    assert!(fields.iter().all(|(k, _)| k != H_PROTOCOL_VERSION));
    assert!(fields.iter().all(|(k, _)| k != H_MCP_NAME));

    let logged = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": { "_meta": { "io.busbar/loggingLevel": "debug" } }
    });
    assert!(fields_of(&logged)
        .iter()
        .any(|(k, v)| k == "accept" && v.starts_with("text/event-stream")));
}
