// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook projection of a `tools/call`: one `user` turn whose text is the arguments as JSON, the size facts
//! beside it, and a hook's REWRITE of that conversation read back as the call's arguments.

use busbar_contract::json::{json, Value};

/// A projection with its conversation, for the assertions.
struct Projected {
    total_chars: u64,
    messages: u64,
    tools: u64,
    system_chars: u64,
    conversation: Vec<u8>,
}

fn project(params: &crate::raw::Raw) -> Option<Projected> {
    crate::projection::project(params, |p, conversation| {
        Ok(Projected {
            total_chars: p.total_chars,
            messages: p.messages,
            tools: p.tools,
            system_chars: p.system_chars,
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
    let conversation: Value = busbar_contract::json::parse(&projection.conversation).unwrap();
    assert_eq!(
        conversation,
        json!({ "messages": [ { "role": "user", "content": arguments.to_string() } ] })
    );
    assert_eq!(projection.messages, 1);
    assert_eq!(projection.tools, 1);
    assert_eq!(projection.system_chars, 0);
    assert_eq!(
        projection.total_chars,
        arguments.to_string().chars().count() as u64
    );
}

#[test]
fn a_call_with_no_arguments_projects_the_empty_object() {
    let projection =
        project(&crate::raw::Raw::of(&json!({ "name": "files_read" }))).expect("a tools/call");
    let conversation: Value = busbar_contract::json::parse(&projection.conversation).unwrap();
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
    let conversation: Value = busbar_contract::json::parse(&projected.conversation).unwrap();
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
