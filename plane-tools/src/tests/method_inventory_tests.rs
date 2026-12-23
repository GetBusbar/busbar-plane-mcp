// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies client-issued and server-originated MCP methods against `tests/data/method-inventory.json`.

use crate::client::peer::{classify, ServerMessage};
crate::use_json_traits!(JsonContainerTrait, JsonValueTrait);

fn inventory() -> String {
    include_str!("../../tests/data/method-inventory.json").to_string()
}

fn line(raw: &str) -> Vec<u8> {
    busbar_plugin_sdk::json::parse_str::<busbar_plugin_sdk::json::Value>(raw)
        .expect("the fixture is JSON");
    raw.as_bytes().to_vec()
}

fn inventory_methods() -> std::collections::BTreeSet<String> {
    let raw = inventory();
    let doc: busbar_plugin_sdk::json::Value =
        busbar_plugin_sdk::json::parse_str(&raw).expect("method-inventory.json parses");
    doc["cells"]
        .as_array()
        .expect("a `cells` array")
        .iter()
        .filter(|c| {
            c["protocol"] == "mcp"
                && c["role"] == "client"
                && c["originator"] == "client"
                && c["na_reason"].is_null()
        })
        .map(|c| c["method"].as_str().expect("a method").to_string())
        .filter(|m| !m.contains(' '))
        .collect()
}

/// Client-originated inventory methods that busbar never sends upstream.
const NOT_ISSUED: &[&str] = &[
    "completion/complete",
    "notifications/elicitation/response",
    "notifications/progress",
    "notifications/roots/list_changed",
    "prompts/get",
    "prompts/list",
    "resources/list",
    "resources/subscribe",
    "resources/templates/list",
    "resources/unsubscribe",
    "subscriptions/listen",
    "tasks/cancel",
    "tasks/get",
    "tasks/update",
];

#[test]
fn the_issued_method_set_accounts_for_the_inventory() {
    let owed = inventory_methods();
    assert!(
        owed.len() >= 20,
        "only {} client-originated methods in the inventory. This test refuses to pass vacuously: \
         a filter that matched nothing would report a complete column of nothing.",
        owed.len()
    );
    let mut issued = std::collections::BTreeSet::new();
    for method in [
        crate::adapt::METHOD_INITIALIZE,
        crate::adapt::METHOD_INITIALIZED,
        "tools/call",
        "tools/list",
    ] {
        issued.insert(method.to_string());
    }
    issued.insert(crate::adapt::METHOD_PING.to_owned());
    let cancelled = crate::session::session_flow_tests::cancelled_child_message();
    let cancelled: busbar_plugin_sdk::json::Value =
        busbar_plugin_sdk::json::parse(&cancelled).expect("the message is JSON");
    issued.insert(cancelled["method"].as_str().expect("method").to_owned());
    let mapping = crate::apps_flow::Mapping {
        server: "fs".into(),
        tool: "fs_view".into(),
        original: "ui://view/index".into(),
        generation: 1,
    };
    let resource =
        crate::apps_flow::read_request("https://fs.example/mcp", &1, &mapping, &Default::default());
    let discover = crate::client::jsonrpc::channel_discover(&crate::raw::Raw::of(&1));
    let mut texts = crate::ladder::Texts::default();
    let session = texts.hold("s1");
    let (_, log_level) = crate::ladder::Ladder::resume_with_log(
        crate::call::OutboundCall {
            verb: "POST",
            target: "/fs".into(),
            fields: Vec::new(),
            body: resource.body.clone(),
        },
        crate::revision::Revision::R2025_06_18,
        session,
        &texts,
        Some((crate::ir::Severity::Debug, crate::raw::Raw::of(&"log-7"))),
    )
    .expect("the log level request lowers");
    for bytes in [resource.body, discover, log_level.body] {
        let message: busbar_plugin_sdk::json::Value =
            busbar_plugin_sdk::json::parse(&bytes).expect("upstream request");
        issued.insert(message["method"].as_str().expect("method").to_owned());
    }
    let invented: Vec<&String> = issued.difference(&owed).collect();
    assert!(
        invented.is_empty(),
        "busbar sends methods the generated matrix does not define: {invented:#?}\n\
         The inventory is the specification's method set; a method it lacks is not owed."
    );
    let not_issued: std::collections::BTreeSet<String> =
        owed.difference(&issued).cloned().collect();
    let named: std::collections::BTreeSet<String> =
        NOT_ISSUED.iter().map(|m| (*m).to_string()).collect();
    assert_eq!(
        not_issued, named,
        "the inventory's client methods busbar does not issue must be exactly the ones named"
    );
}

#[test]
fn a_method_the_session_ladder_sends_is_not_named_as_never_sent() {
    let template = crate::call::OutboundCall {
        verb: "POST",
        target: "/fs".into(),
        fields: Vec::new(),
        body: br#"{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"read_file"}}"#
            .to_vec(),
    };
    let mut texts = crate::ladder::Texts::default();
    let session = texts.hold("s1");
    let (_, call) = crate::ladder::Ladder::resume_with_log(
        template,
        crate::revision::Revision::R2025_06_18,
        session,
        &texts,
        Some((crate::ir::Severity::Debug, crate::raw::Raw::of(&"log-7"))),
    )
    .expect("the log level request lowers");
    let message: busbar_plugin_sdk::json::Value =
        busbar_plugin_sdk::json::parse(&call.body).expect("upstream request");
    let method = message["method"].as_str().expect("method");
    assert_eq!(method, "logging/setLevel");
    assert!(
        !NOT_ISSUED.contains(&method),
        "busbar sends `{method}` upstream, so the inventory cannot name it as never sent"
    );
}

#[test]
fn every_server_originated_method_in_the_inventory_is_classified() {
    let raw = inventory();
    let doc: busbar_plugin_sdk::json::Value =
        busbar_plugin_sdk::json::parse_str(&raw).expect("parses");
    let owed: Vec<String> = doc["cells"]
        .as_array()
        .expect("cells")
        .iter()
        .filter(|c| {
            c["protocol"] == "mcp"
                && c["transport"] == "stdio"
                && c["role"] == "client"
                && c["originator"] == "server"
                && c["na_reason"].is_null()
        })
        .map(|c| c["method"].as_str().expect("method").to_string())
        .collect();
    assert!(
        owed.len() >= 12,
        "only {} server-originated stdio cells found; a filter that matched nothing would report \
         complete handling of nothing",
        owed.len()
    );
    let methods = doc["methods"].as_array().expect("method definitions");
    for method in &owed {
        let expected = methods
            .iter()
            .find(|row| {
                row["protocol"] == "mcp"
                    && row["originator"] == "server"
                    && row["method"].as_str() == Some(method.as_str())
            })
            .expect("server method definition");
        let notification_line = line(&format!(
            r#"{{"jsonrpc":"2.0","method":"{method}","params":{{}}}}"#
        ));
        let request_line = line(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{}}}}"#
        ));
        let as_notification = classify(&notification_line);
        let as_request = classify(&request_line);
        let known_notification = matches!(as_notification, Some(ServerMessage::Notification(_)));
        let known_request = matches!(as_request, Some(ServerMessage::Request { .. }));
        match expected["kind"].as_str().expect("method kind") {
            "notification" => assert!(
                known_notification,
                "{method} must classify as a notification"
            ),
            "request" => assert!(known_request, "{method} must classify as a request"),
            other => panic!("unknown kind {other} for {method}"),
        }
    }
}
