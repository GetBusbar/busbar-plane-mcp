// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, json, JsonValueTrait as _, Value};

/// The fixture member answers the actual live listing request before the test drives its tool call.
/// The fixture trust book remains the authority on whether these definitions are served.
pub fn listing(request: &[u8], config: &[u8], member: &str) -> Option<Vec<u8>> {
    let request: Value = json::parse(request).expect("outbound request JSON");
    if request["method"].as_str() != Some("tools/list") {
        return None;
    }
    let config: Value = json::parse(config).expect("fixture configuration");
    let tools: Vec<Value> = config["servers"][member]["tools_allow"]
        .as_object()
        .expect("fixture member tools")
        .iter()
        .map(|(name, def)| {
            let mut tool = json!({
                "name": name,
                "inputSchema": def.get("input_schema").cloned()
                    .unwrap_or_else(|| json!({"type":"object"}))
            });
            if let Some(meta) = def.get("meta") {
                tool["_meta"] = meta.clone();
            }
            tool
        })
        .collect();
    let answer = json::to_vec(&json!({"jsonrpc":"2.0", "id":null, "result":{"tools":tools}}))
        .expect("listing answer");
    Some(correlate(
        &answer,
        &json::to_vec(&request).expect("request"),
    ))
}

/// Replies echo the emitted ID; request identities are not fixture constants.
pub fn correlate(answer: &[u8], request: &[u8]) -> Vec<u8> {
    let mut answer: Value = json::parse(answer).expect("fixture answer JSON");
    let request: Value = json::parse(request).expect("outbound request JSON");
    answer["id"] = request["id"].clone();
    json::to_vec(&answer).expect("correlated answer")
}
