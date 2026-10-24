// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{self, json, Value};
crate::use_json_traits!(JsonValueTrait);

/// `jsonschema` requires `serde_json::Value`, bridged via `json::parse_foreign`.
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

fn accepts(validator: &jsonschema::Validator, document: &Value) -> bool {
    validator.is_valid(&json::parse_foreign(&json::to_vec(document).unwrap()).unwrap())
}

fn server() -> Value {
    json!({"url": "https://example.test/mcp", "pin": {"mechanism": "unpinned"}})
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
        assert!(accepts(
            &raw,
            &json!({"tools": {"format": 2, "servers": {"example": registration}}})
        ));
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
        assert!(!accepts(
            &raw,
            &json!({"tools": {"format": 2, "servers": {"example": registration}}})
        ));
    }
    let mut unknown = server();
    unknown["unrecognized"] = json!(true);
    assert!(!accepts(&member, &unknown));
}

#[test]
fn tools_servers_shape_does_not_require_format_2() {
    let document: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let raw = schema_at(
        document["x-busbar-user-configuration"]["schema_ref"]
            .as_str()
            .unwrap(),
    );
    let authored = schema_at("#/$defs/authored_section");
    let registration = server();
    let without_format = json!({"servers": {"example": registration}});
    let with_format = json!({"format": 2, "servers": {"example": registration}});

    assert!(accepts(&authored, &without_format));
    assert!(accepts(&authored, &with_format));
    assert!(accepts(&raw, &json!({"tools": without_format})));
    assert!(accepts(&raw, &json!({"tools": with_format})));
    assert!(crate::migrate::settle(&json::to_vec(&without_format).unwrap()).is_ok());
    assert!(crate::migrate::settle(&json::to_vec(&with_format).unwrap()).is_ok());
}

#[test]
fn raw_resource_does_not_become_a_plane_lifecycle_field() {
    let lifecycle = schema_at("#/$defs/server");
    let registration = server();
    assert!(accepts(&lifecycle, &registration));
    assert!(crate::migrate::settle(
        &json::to_vec(&json!({"format": 2, "servers": {"example": registration}})).unwrap()
    )
    .is_ok());
    for resource in [json!(null), json!("team/models")] {
        let mut registration = server();
        registration["resource"] = resource;
        assert!(!accepts(&lifecycle, &registration));
        assert!(crate::migrate::settle(
            &json::to_vec(&json!({"format": 2, "servers": {"example": registration}})).unwrap()
        )
        .is_err());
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

#[test]
fn member_schema_states_cores_tls_grammar() {
    let document: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let member = schema_at(
        document["x-busbar-user-configuration"]["member_schema_refs"]["tools"]
            .as_str()
            .unwrap(),
    );
    let hex = "b93f9e171af474b0ef67011fbf85ab5a0ad642c87103802cc326d4dc7c405893";
    let reference = json!({"module": "file", "settings": {"path": "/run/client.pem"}});
    for tls in [
        json!({"pin_spki": [hex], "trust": "CA PEM"}),
        json!({"pin_spki": [format!("sha256:{hex}"), "sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM="]}),
        json!({"pin_spki": [hex], "client_identity": reference}),
    ] {
        let mut registration = server();
        registration["tls"] = tls.clone();
        assert!(accepts(&member, &registration), "{tls:?}");
    }
    for tls in [
        json!({}),
        json!({"ca_cert_pem": "CA PEM"}),
        json!({"trust": "CA PEM", "ca_cert_pem": "CA PEM"}),
        json!({"pin_spki": ["AAAA"]}),
        json!({"trust": "CA PEM", "unknown": true}),
    ] {
        let mut registration = server();
        registration["tls"] = tls.clone();
        assert!(!accepts(&member, &registration), "{tls:?}");
    }
    let mut mtls = server();
    mtls["pin"] = json!({"mechanism": "mtls"});
    assert!(!accepts(&member, &mtls), "mtls with nothing to present");
    mtls["tls"] = json!({"client_identity": reference});
    assert!(
        accepts(&member, &mtls),
        "mtls presenting core's tls.client_identity"
    );
}

#[test]
fn validate_section_accepts_the_pools_its_property_names_allow() {
    let section = json!({"pools": {"p": {"members": ["a"]}}});
    assert!(accepts(&schema_at("#/$defs/validate_section"), &section));
    assert!(!accepts(&schema_at("#/$defs/authored_section"), &section));
}

#[test]
fn a_members_tls_client_identity_is_annotated_as_a_secret() {
    let document: Value = json::parse_str(crate::describe::INSTANCE_SCHEMA).unwrap();
    let tls = &document["$defs"]["server_fields"]["properties"]["tls"]["anyOf"][0];
    let identity = &tls["properties"]["client_identity"];
    assert_eq!(identity["$ref"], json!("#/$defs/secret"));
    assert_eq!(identity["x-busbar-secret"], json!(true));
}

#[test]
fn configured_schema_envelopes_agree_with_the_published_settings_schema() {
    let tool = schema_at("#/$defs/tool");
    for (field, value, accepted) in [
        ("input_schema", json!(null), true),
        ("input_schema", json!({"properties": {"path": true}}), true),
        ("input_schema", json!({"type": "array"}), false),
        ("input_schema", json!({"type": null}), false),
        ("input_schema", json!({"type": ["object"]}), false),
        ("output_schema", json!({"type": ["array", "string"]}), true),
        ("output_schema", json!({"type": 42}), false),
        ("output_schema", json!({"type": "list"}), false),
        ("output_schema", json!({"type": []}), false),
        (
            "output_schema",
            json!({"type": ["number", "number"]}),
            false,
        ),
        (
            "output_schema",
            json!({"$ref":"#/$defs/result","$defs":{"result":{}}}),
            true,
        ),
    ] {
        let allow = json!({field: value});
        assert_eq!(accepts(&tool, &allow), accepted, "{allow}");
        let mut registration = server();
        registration["tools_allow"] = json!({"read": allow});
        let wire = json::to_vec(&json!({"s": registration})).unwrap();
        assert_eq!(
            crate::statement::test_support::read_tools_section(&wire).is_ok(),
            accepted,
            "{allow}"
        );
    }
    for field in ["input_schema", "output_schema"] {
        for value in [
            json!(true),
            json!([]),
            json!("object"),
            json!({"$schema": 4}),
            json!({"properties": []}),
            json!({"properties": {"name": 5}}),
            json!({"required": [17]}),
        ] {
            let allow = json!({field: value});
            assert!(!accepts(&tool, &allow), "{allow}");
            let mut registration = server();
            registration["tools_allow"] = json!({"read": allow});
            let wire = json::to_vec(&json!({"s": registration})).unwrap();
            let error = crate::statement::test_support::read_tools_section(&wire).unwrap_err();
            assert!(
                error.contains(&format!("tools_allow.read.{field}")),
                "{error}"
            );
        }
    }
}
