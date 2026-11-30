// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{self, json, JsonContainerTrait, JsonValueTrait, Value};
const _: () = {
    fn check<T: JsonContainerTrait + JsonValueTrait + ?Sized>() {}
    let _ = check::<Value>;
};

/// Publish the member's own registered tools on its verification exchange.
pub(super) fn listed(config: &[u8], member: &str, request: &[u8]) -> Vec<u8> {
    let config: Value = json::parse(config).expect("the member configuration");
    let request: Value = json::parse(request).expect("the listing request");
    assert_eq!(request["method"], "tools/list");
    let entries = config["servers"][member]["tools_allow"]
        .as_object()
        .expect("registered tools");
    let tools: Vec<Value> = entries
        .iter()
        .map(|(name, def)| {
            let schema = def
                .get("input_schema")
                .cloned()
                .unwrap_or_else(|| json!({"type":"object"}));
            let mut tool = json!({"name": name, "inputSchema": schema});
            if let Some(description) = def.get("description") {
                tool["description"].clone_from(description);
            }
            if let Some(meta) = def.get("meta") {
                tool["_meta"].clone_from(meta);
            }
            tool
        })
        .collect();
    json::to_vec(&json!({"jsonrpc":"2.0","id":request["id"],"result":{"tools":tools}}))
        .expect("the tool listing")
}
