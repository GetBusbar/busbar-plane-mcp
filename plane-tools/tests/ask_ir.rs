// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plane_tools::registry::{self, Revision};

#[test]
fn malformed_elicitation_is_refused_before_it_can_be_written() {
    for params in [
        r#"{"message":7,"requestedSchema":{"type":"object","properties":{}}}"#,
        r#"{"message":"Consent","mode":"other"}"#,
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

#[test]
fn sampling_requires_typed_messages_and_tool_definitions() {
    for params in [
        r#"{}"#,
        r#"{"messages":[],"maxTokens":"80"}"#,
        r#"{"messages":[{"role":"system","content":{"type":"text","text":"x"}}],"maxTokens":80}"#,
        r#"{"messages":[{"role":"assistant","content":{"type":"tool_use","name":"lookup","input":{}}}],"maxTokens":80}"#,
        r#"{"messages":[],"maxTokens":80,"tools":[{"name":"lookup"}]}"#,
    ] {
        let body = format!(
            r#"{{"inputRequests":{{"ask":{{"method":"sampling/createMessage","params":{params}}}}}}}"#
        );
        assert!(
            registry::read_result(Revision::R2026_07_28, body.as_bytes()).is_err(),
            "{params}"
        );
    }
}

#[test]
fn tool_controls_are_refused_before_writing_any_envelope_bytes() {
    for (source, control, unsupported) in [
        (
            Revision::R2026_07_28,
            r#""inputResponses":{}"#,
            &[
                Revision::R2024_11_05,
                Revision::R2025_06_18,
                Revision::R2025_11_25,
            ][..],
        ),
        (
            Revision::R2026_07_28,
            r#""requestState":"s""#,
            &[
                Revision::R2024_11_05,
                Revision::R2025_06_18,
                Revision::R2025_11_25,
            ][..],
        ),
        (
            Revision::R2025_11_25,
            r#""task":{"ttl":1000}"#,
            &[
                Revision::R2024_11_05,
                Revision::R2025_06_18,
                Revision::R2026_07_28,
            ][..],
        ),
    ] {
        let params = format!(r#"{{"name":"lookup",{control},"vendor":true}}"#);
        let call = registry::read_tool_call(source, params.as_bytes()).unwrap();
        let body = format!(r#"{{"method":"tools/call","id":1,"params":{params}}}"#);
        let request = registry::read_request(source, body.as_bytes()).unwrap();
        for &revision in unsupported {
            let mut out = b"prefix".to_vec();
            assert!(registry::write_tool_call(revision, &call, &mut out).is_err());
            assert!(registry::write_request(revision, &request, None, &mut out).is_err());
            assert_eq!(out, b"prefix");
        }
    }
}

#[test]
fn older_sampling_requests_refuse_new_message_shapes() {
    let body = br#"{"id":"ask","method":"sampling/createMessage","params":{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"u","name":"lookup","input":{}}]}],"maxTokens":10}}"#;
    let request = registry::read_request(Revision::R2025_11_25, body).unwrap();
    for revision in [Revision::R2024_11_05, Revision::R2025_06_18] {
        let mut out = Vec::new();
        assert!(registry::write_request(revision, &request, None, &mut out).is_err());
        assert!(out.is_empty());
    }
}

#[test]
fn malformed_known_notification_parameters_are_refused() {
    let body =
        br#"{"method":"notifications/progress","params":{"progressToken":"p","progress":"half"}}"#;
    assert!(registry::read_request(Revision::R2026_07_28, body).is_err());
}

#[test]
fn a_reserved_call_control_cannot_bypass_the_writer_as_an_extension() {
    let mut call =
        registry::read_tool_call(Revision::R2026_07_28, br#"{"name":"lookup"}"#).unwrap();
    call.extensions
        .push(("task".into(), busbar_plane_tools::ir::Json::EMPTY_OBJECT));
    let mut out = Vec::new();
    assert!(registry::write_tool_call(Revision::R2024_11_05, &call, &mut out).is_err());
    assert!(out.is_empty());
}
