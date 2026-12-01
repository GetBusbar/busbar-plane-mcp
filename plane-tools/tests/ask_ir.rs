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
        busbar_plugin_sdk::json::parse::<busbar_plugin_sdk::json::Value>(&written).unwrap(),
        busbar_plugin_sdk::json::parse::<busbar_plugin_sdk::json::Value>(extended).unwrap()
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
        r#"{"message":"Consent","mode":"url","elicitationId":"consent"}"#,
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
    use busbar_plugin_sdk::json::{json, to_vec};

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
        let original: busbar_plugin_sdk::json::Value =
            busbar_plugin_sdk::json::parse(body.as_bytes()).unwrap();
        let written: busbar_plugin_sdk::json::Value = busbar_plugin_sdk::json::parse(&out).unwrap();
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

fn assert_round_trip(revision: Revision, bytes: &[u8]) {
    let request = registry::read_request(revision, bytes).unwrap();
    let mut out = Vec::new();
    registry::write_request(revision, &request, None, &mut out).unwrap();
    let value = |bytes: &[u8]| {
        busbar_plugin_sdk::json::parse::<busbar_plugin_sdk::json::Value>(bytes).unwrap()
    };
    assert_eq!(value(bytes), value(&out));
}

#[test]
fn tool_sampling_retains_message_shapes_schemas_and_nested_extensions() {
    let body = br#"{"jsonrpc":"2.0","id":"ask","method":"sampling/createMessage","params":{
        "messages":[
            {"role":"assistant","content":[{"type":"tool_use","id":"1","name":"lookup","input":{"key":"q"},"vendor":true}]},
            {"role":"user","content":{"type":"tool_result","toolUseId":"1","content":[{"type":"text","text":"ok"}],"structuredContent":{"out":1}}}
        ],"maxTokens":512,"systemPrompt":"Search","stopSequences":["done"],
        "modelPreferences":{"costPriority":0.3,"hints":[{"name":"fast"}]},
        "tools":[{"name":"lookup","inputSchema":{"type":"object"},"outputSchema":{"type":"object"},
          "annotations":{"readOnlyHint":true,"vendor":7},"icons":[{"src":"tool.svg","theme":"light","sizes":["any"]}]}],
        "toolChoice":{"mode":"auto"},"_meta":{"trace":"x"},"vendor":[0]
    }}"#;
    for revision in [Revision::R2025_11_25, Revision::R2026_07_28] {
        assert_round_trip(revision, body);
    }
    for field in [
        r#""annotations":{"readOnlyHint":"yes"}"#,
        r#""icons":[{"theme":"dark"}]"#,
        r#""execution":{"taskSupport":"sometimes"}"#,
    ] {
        let body = format!(
            r#"{{"method":"sampling/createMessage","params":{{"messages":[],"maxTokens":1,"tools":[{{"inputSchema":{{"type":"object"}},"name":"t",{field}}}]}}}}"#
        );
        assert!(registry::read_request(Revision::R2025_11_25, body.as_bytes()).is_err());
    }
}

#[test]
fn destination_revision_controls_output_schema_and_url_elicitation() {
    for bytes in [
        br#"{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"tools":[{"name":"t","inputSchema":{"type":"object"},"outputSchema":{"type":"array"}}]}}"#.as_slice(),
        br#"{"method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"https://example.test"}}"#,
    ] {
        assert_round_trip(Revision::R2026_07_28, bytes);
        let request = registry::read_request(Revision::R2026_07_28, bytes).unwrap();
        let mut out = b"prefix".to_vec();
        assert!(registry::write_request(Revision::R2025_11_25, &request, None, &mut out).is_err());
        assert_eq!(out, b"prefix");
        assert!(registry::read_request(Revision::R2025_11_25, bytes).is_err());
    }
}

#[test]
fn requests_and_notifications_keep_envelope_and_parameter_extensions() {
    for revision in [
        Revision::R2024_11_05,
        Revision::R2025_06_18,
        Revision::R2025_11_25,
        Revision::R2026_07_28,
    ] {
        for bytes in [
            br#"{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"file:///a","vendor":1},"trace":"r"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///a","_meta":{"trace":1}}}"#,
            br#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#,
            br#"{"jsonrpc":"2.0","method":"notifications/prompts/list_changed","params":{}}"#,
        ] {
            assert_round_trip(revision, bytes);
        }
    }
}

#[test]
fn session_writers_refuse_stateless_per_request_client_info_and_logging_controls() {
    for meta in [
        r#""io.modelcontextprotocol/clientInfo":{"name":"up","version":"1"}"#,
        r#""io.modelcontextprotocol/logLevel":"warning""#,
    ] {
        let bytes = format!(r#"{{"method":"tools/list","id":1,"params":{{"_meta":{{{meta}}}}}}}"#);
        assert_round_trip(Revision::R2026_07_28, bytes.as_bytes());
        let request = registry::read_request(Revision::R2026_07_28, bytes.as_bytes()).unwrap();
        for revision in [
            Revision::R2024_11_05,
            Revision::R2025_06_18,
            Revision::R2025_11_25,
        ] {
            let mut out = b"prefix".to_vec();
            assert!(registry::write_request(revision, &request, None, &mut out).is_err());
            assert_eq!(out, b"prefix");
        }
    }
}

#[test]
fn task_status_requires_the_session_retention_field_even_when_unlimited() {
    let missing = br#"{"method":"notifications/tasks/status","params":{"taskId":"t","createdAt":"2025-11-25T00:00:00Z","lastUpdatedAt":"2025-11-25T00:00:00Z","status":"working"}}"#;
    assert!(registry::read_request(Revision::R2025_11_25, missing).is_err());
    assert_round_trip(Revision::R2025_11_25, br#"{"method":"notifications/tasks/status","params":{"taskId":"t","createdAt":"2025-11-25T00:00:00Z","lastUpdatedAt":"2025-11-25T00:00:00Z","status":"working","ttl":null}}"#);
}
