// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, json, JsonValueTrait as _, Value};

/// jsonschema reads only its own tree: a document enters it through the facade's foreign door.
fn schema_at(reference: &str) -> jsonschema::Validator {
    let schema: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let document = json!({
        "$schema": schema["$schema"],
        "$defs": schema["$defs"],
        "$ref": reference,
    });
    jsonschema::validator_for(&json::parse_foreign(&json::to_vec(&document).unwrap()).unwrap())
        .unwrap()
}

/// Whether `validator` accepts `document`, handed over through the foreign door.
fn accepts(validator: &jsonschema::Validator, document: &Value) -> bool {
    validator.is_valid(&json::parse_foreign(&json::to_vec(document).unwrap()).unwrap())
}

fn server() -> Value {
    json!({"url": "https://example.test/mcp", "pin": {"mechanism": "unpinned"}})
}

#[test]
fn registration_name_patterns_match_settle() {
    let sections = ["section", "validate_section", "authored_section"]
        .map(|name| (name, schema_at(&format!("#/$defs/{name}"))));
    for (name, valid) in [
        ("-a0.".to_owned(), true),
        (".".to_owned(), true),
        ("a".repeat(64), true),
        ("".to_owned(), false),
        ("A".to_owned(), false),
        ("a".repeat(65), false),
        ("a_b".to_owned(), false),
        ("a/b".to_owned(), false),
    ] {
        let section = json!({(name.as_str()): server()});
        for bag in [
            section.clone(),
            json!({"tools": section}),
            json!({"format": crate::migrate::FORMAT, "servers": section}),
        ] {
            let settled = crate::migrate::settle(&json::to_vec(&bag).unwrap());
            assert_eq!(settled.is_ok(), valid, "settle: {name:?} in {bag:?}");
        }
        for (definition, validator) in &sections {
            assert_eq!(
                accepts(validator, &section),
                valid,
                "{definition}: {name:?}"
            );
        }
    }
}

#[test]
fn raw_registration_resource_is_reachable_and_bounded() {
    let document: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let declaration = &document["x-busbar-user-configuration"];
    let raw = schema_at(declaration["schema_ref"].as_str().unwrap());
    let member = schema_at(declaration["member_schema_refs"]["tools"].as_str().unwrap());
    assert!(accepts(&member, &server()));
    for resource in [json!(null), json!("team/models"), json!("é".repeat(64))] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(accepts(&member, &registration));
        assert!(accepts(&raw, &json!({"tools": {"example": registration}})));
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
        assert!(!accepts(&member, &registration));
        assert!(!accepts(&raw, &json!({"tools": {"example": registration}})));
    }
    let mut unknown = server();
    unknown["unrecognized"] = json!(true);
    assert!(!accepts(&member, &unknown));
}

#[test]
fn raw_resource_does_not_become_a_plane_lifecycle_field() {
    let lifecycle = schema_at("#/$defs/server");
    let registration = server();
    assert!(accepts(&lifecycle, &registration));
    assert!(
        crate::migrate::settle(&json::to_vec(&json!({"example": registration})).unwrap()).is_ok()
    );
    for resource in [json!(null), json!("team/models")] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(!accepts(&lifecycle, &registration));
        assert!(
            crate::migrate::settle(&json::to_vec(&json!({"example": registration})).unwrap())
                .is_err()
        );
    }
}

#[test]
fn resource_schema_does_not_claim_to_count_utf8_bytes() {
    let document: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let reference = document["x-busbar-user-configuration"]["member_schema_refs"]["tools"]
        .as_str()
        .unwrap();
    let member = schema_at(reference);
    let mut registration = server();
    let resource = "é".repeat(65);
    assert_eq!(resource.len(), 130);
    registration["resource"] = json!(resource);
    assert!(
        accepts(&member, &registration),
        "the canonical host must enforce the 128-byte bound"
    );
    assert!(document["$defs"]["registration_resource"]["description"]
        .as_str()
        .unwrap()
        .contains("128 UTF-8 bytes"));
}
