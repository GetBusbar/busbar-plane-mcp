// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};

struct Projected {
    total_chars: u64,
    tools: u64,
    conversation: Vec<u8>,
}

fn project(params: &crate::raw::Raw) -> Option<Projected> {
    crate::projection::project(params, |p, conversation| {
        Ok(Projected {
            total_chars: p.total_chars,
            tools: p.tools,
            conversation: conversation.to_vec(),
        })
    })
    .expect("projection preparation succeeds")
}

fn call(arguments: Value) -> Value {
    json!({ "name": "files_read", "arguments": arguments })
}

#[test]
fn a_tool_call_is_one_user_turn_of_its_arguments() {
    let arguments = json!({ "path": "/tmp/café" });
    let projection = project(&crate::raw::Raw::of(&call(arguments.clone()))).expect("a tools/call");
    let conversation: Value = busbar_plugin_sdk::json::parse(&projection.conversation).unwrap();
    assert_eq!(
        conversation,
        json!({ "messages": [ { "role": "user", "content": arguments.to_string() } ] })
    );
    assert_eq!(projection.tools, 1);
    assert_eq!(
        projection.total_chars,
        arguments.to_string().chars().count() as u64
    );
}

#[test]
fn a_call_with_no_arguments_projects_the_empty_object() {
    let projection =
        project(&crate::raw::Raw::of(&json!({ "name": "files_read" }))).expect("a tools/call");
    let conversation: Value = busbar_plugin_sdk::json::parse(&projection.conversation).unwrap();
    assert_eq!(conversation["messages"][0]["content"], "{}");
}

#[test]
fn projection_retains_the_exact_canonical_arguments() {
    let params = crate::codec::wire_json::raw_of(
        br#"{"name":"files_read","arguments":{"z":1e+02,"a":"quote \" [ ] { }"}}"#,
    )
    .unwrap();
    let expected = r#"{"a":"quote \" [ ] { }","z":1e+02}"#;
    let projected = project(&params).unwrap();
    let conversation: Value = busbar_plugin_sdk::json::parse(&projected.conversation).unwrap();
    assert_eq!(conversation["messages"][0]["content"], expected);
    assert_eq!(projected.total_chars, expected.chars().count() as u64);
}

#[test]
fn anything_that_is_not_a_named_call_has_no_projection() {
    assert!(project(&crate::raw::Raw::of(&json!({ "arguments": {} }))).is_none());
    assert!(project(&crate::raw::Raw::of(&json!({ "name": 3 }))).is_none());
    assert!(project(&crate::raw::Raw::of(&json!(null))).is_none());
}

#[test]
fn the_projection_is_what_a_rewrite_is_read_back_from() {
    let arguments = json!({ "path": "/tmp/a", "n": [1, 2] });
    let projection = project(&crate::raw::Raw::of(&call(arguments.clone()))).unwrap();
    let params = crate::raw::Raw::of(&call(json!({})));
    let rewritten = crate::call::rewritten(&params, &projection.conversation)
        .expect("the projection reads back");
    assert_eq!(rewritten.to_value()["arguments"], arguments);
}

#[test]
fn secret_json_debug_never_exposes_argument_text_and_depth_limit_fails_closed() {
    let secret = br#"{"token":"super-secret-value"}"#;
    let held = crate::sdk::secret_json::SecretJson::from_canonical(secret).expect("valid");
    let rendered = format!("{held:?}");
    assert!(!rendered.contains("super-secret-value"));
    assert!(rendered.contains(&secret.len().to_string()));

    let mut deep = Vec::new();
    let depth = busbar_plugin_sdk::json::MAX_JSON_DEPTH + 1;
    deep.resize(depth, b'[');
    deep.resize(depth * 2, b']');
    assert!(matches!(
        crate::sdk::secret_json::SecretJson::from_canonical(&deep),
        Err(crate::sdk::secret_json::SecretJsonError::TooDeep)
    ));
}

#[test]
fn input_responses_are_projected_before_arguments() {
    let params = crate::raw::Raw::of(&json!({
        "name": "files_read",
        "arguments": { "path": "/tmp/a" },
        "inputResponses": { "confirm": { "action": "accept", "content": { "why": "secret" } } }
    }));
    let projected = project(&params).expect("a tools/call");
    let conversation: Value = busbar_plugin_sdk::json::parse(&projected.conversation).unwrap();
    let messages = conversation["messages"].as_array().expect("messages");
    assert_eq!(messages.len(), 2);
    assert!(messages[0]["content"]
        .as_str()
        .unwrap()
        .contains("\"why\":\"secret\""));
    assert_eq!(messages[1]["content"], r#"{"path":"/tmp/a"}"#);
    let expected_chars = messages[0]["content"].as_str().unwrap().chars().count()
        + messages[1]["content"].as_str().unwrap().chars().count();
    assert_eq!(projected.total_chars, expected_chars as u64);
}
