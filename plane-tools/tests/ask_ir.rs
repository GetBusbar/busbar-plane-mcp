// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plane_tools::{
    ir::{Completion, Error},
    registry::{self, Revision},
};

#[test]
fn completion_distinguishes_absent_and_malformed_discriminators() {
    let revision = Revision::R2026_07_28;
    let legacy = registry::read_result(revision, br#"{}"#).unwrap();
    assert_eq!(legacy.completion, Completion::Complete);
    assert!(!legacy.explicit_completion);
    let typed = registry::read_result(revision, br#"{"resultType":"complete"}"#).unwrap();
    assert_eq!(typed.completion, Completion::Complete);
    assert!(typed.explicit_completion);
    for body in [br#"{"resultType":null}"#.as_slice(), br#"{"resultType":7}"#] {
        assert_eq!(
            registry::read_result(revision, body).unwrap_err(),
            Error("resultType")
        );
    }
    let extended = br#"{"content":[],"type":"report"}"#;
    let result = registry::read_result(revision, extended).unwrap();
    assert_eq!(result.completion, Completion::Complete);
    let mut written = Vec::new();
    registry::write_result(revision, &result, &mut written).unwrap();
    assert_eq!(
        busbar_contract::json::parse::<busbar_contract::json::Value>(&written).unwrap(),
        busbar_contract::json::parse::<busbar_contract::json::Value>(extended).unwrap()
    );
    let ask = registry::read_result(
        revision,
        br#"{"resultType":"complete","type":"input_required"}"#,
    )
    .unwrap();
    assert_eq!(ask.completion, Completion::InputRequired);
}

#[test]
fn malformed_elicitation_is_refused_before_it_can_be_written() {
    for params in [
        r#"{"message":7,"requestedSchema":{"type":"object","properties":{}}}"#,
        r#"{"message":"Consent","mode":"url","url":"https://example.test"}"#,
        r#"{"message":"Consent","requestedSchema":[]}"#,
    ] {
        let body = format!(
            r#"{{"resultType":"input_required","inputRequests":{{"ask":{{"method":"elicitation/create","params":{params}}}}}}}"#
        );
        assert!(registry::read_result(Revision::R2026_07_28, body.as_bytes()).is_err());
    }
}

#[test]
fn an_otherwise_valid_form_refuses_an_unknown_mode() {
    use busbar_contract::json::{json, to_vec};

    let mut input = json!({"resultType":"input_required","inputRequests":{"ask":{
        "method":"elicitation/create",
        "params":{"message":"Consent","mode":"form","requestedSchema":{"type":"object","properties":{}}}
    }}});
    let valid = to_vec(&input).unwrap();
    registry::read_result(Revision::R2026_07_28, &valid).expect("a complete form");
    input["inputRequests"]["ask"]["params"]["mode"] = json!("other");
    let unknown = to_vec(&input).unwrap();
    assert_eq!(
        registry::read_result(Revision::R2026_07_28, &unknown).unwrap_err(),
        Error("params.mode")
    );
}

#[test]
fn revision_refuses_input_requests_even_without_the_result_discriminator() {
    let body = br#"{"inputRequests":{"ask":{"method":"roots/list","params":{}}}}"#;
    let result = registry::read_result(Revision::R2026_07_28, body).unwrap();
    for revision in [
        Revision::R2024_11_05,
        Revision::R2025_06_18,
        Revision::R2025_11_25,
    ] {
        let mut out = b"untouched".to_vec();
        assert!(registry::write_result(revision, &result, &mut out).is_err());
        assert_eq!(out, b"untouched");
    }
}

#[test]
fn elicitation_forms_urls_and_roots_roundtrip_without_losing_extensions() {
    for request in [
        r#"{"method":"roots/list","params":{"_meta":{"trace":"root"}}}"#,
        r#"{"method":"elicitation/create","params":{"message":"Fill form","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}},"_meta":{"trace":"form"}}}"#,
        r#"{"method":"elicitation/create","params":{"mode":"url","message":"Consent","url":"https://example.test","elicitationId":"consent","_meta":{"trace":"url"}}}"#,
    ] {
        let body =
            format!(r#"{{"resultType":"input_required","inputRequests":{{"ask":{request}}}}}"#);
        let result = registry::read_result(Revision::R2026_07_28, body.as_bytes()).unwrap();
        let mut out = Vec::new();
        registry::write_result(Revision::R2026_07_28, &result, &mut out).unwrap();
        let original: busbar_contract::json::Value =
            busbar_contract::json::parse(body.as_bytes()).unwrap();
        let written: busbar_contract::json::Value = busbar_contract::json::parse(&out).unwrap();
        assert_eq!(written, original);
    }
}
