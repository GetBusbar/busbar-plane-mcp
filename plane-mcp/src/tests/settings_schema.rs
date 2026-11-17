// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde_json::{json, Value};

fn schema_at(reference: &str) -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    jsonschema::validator_for(&json!({
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": reference,
    }))
    .unwrap()
}

fn server() -> Value {
    json!({"url": "https://example.test/mcp", "pin": {"mechanism": "unpinned"}})
}

#[test]
fn raw_registration_resource_is_reachable_and_bounded() {
    let document: Value = serde_json::from_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let declaration = &document["x-busbar-user-configuration"];
    let raw = schema_at(declaration["schema_ref"].as_str().unwrap());
    let member = schema_at(declaration["member_schema_refs"]["tools"].as_str().unwrap());
    assert!(member.is_valid(&server()));
    for resource in [Value::Null, json!("team/models"), json!("é".repeat(64))] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(member.is_valid(&registration));
        assert!(raw.is_valid(&json!({"tools": {"example": registration}})));
    }
    for resource in [
        json!(""),
        json!(false),
        json!(17),
        json!({}),
        json!("x".repeat(129)),
        json!("a\nb"),
        json!("a\u{7f}b"),
        json!("a\u{85}b"),
    ] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(!member.is_valid(&registration));
        assert!(!raw.is_valid(&json!({"tools": {"example": registration}})));
    }
    let mut unknown = server();
    unknown["unrecognized"] = json!(true);
    assert!(!member.is_valid(&unknown));
}

#[test]
fn raw_resource_does_not_become_a_plane_lifecycle_field() {
    let lifecycle = schema_at("#/$defs/server");
    let registration = server();
    assert!(lifecycle.is_valid(&registration));
    assert!(crate::migrate::settle(
        &serde_json::to_vec(&json!({"example": registration})).unwrap()
    )
    .is_ok());
    for resource in [Value::Null, json!("team/models")] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(!lifecycle.is_valid(&registration));
        assert!(crate::migrate::settle(
            &serde_json::to_vec(&json!({"example": registration})).unwrap()
        )
        .is_err());
    }
}

#[test]
fn resource_schema_does_not_claim_to_count_utf8_bytes() {
    let document: Value = serde_json::from_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let reference = document["x-busbar-user-configuration"]["member_schema_refs"]["tools"]
        .as_str()
        .unwrap();
    let member = schema_at(reference);
    let mut registration = server();
    let resource = "é".repeat(65);
    assert_eq!(resource.len(), 130);
    registration["resource"] = json!(resource);
    assert!(
        member.is_valid(&registration),
        "the canonical host must enforce the 128-byte bound"
    );
    assert!(document["$defs"]["registration_resource"]["description"]
        .as_str()
        .unwrap()
        .contains("128 UTF-8 bytes"));
}
