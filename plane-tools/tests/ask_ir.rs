// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plane_tools::{
    ir::Error,
    registry::{self, Revision},
};

const REVISIONS: [Revision; 4] = [
    Revision::R2024_11_05,
    Revision::R2025_06_18,
    Revision::R2025_11_25,
    Revision::R2026_07_28,
];

/// One server request, as it arrives on a stream.
fn ask(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":"ask","method":"{method}","params":{params}}}"#)
}

#[test]
fn malformed_elicitation_is_refused_when_it_is_read() {
    for params in [
        r#"{"message":7,"requestedSchema":{"type":"object","properties":{}}}"#,
        r#"{"message":"Consent","mode":"url","elicitationId":"consent"}"#,
        r#"{"message":"Consent","requestedSchema":[]}"#,
    ] {
        let body = ask("elicitation/create", params);
        assert!(
            registry::read_request(Revision::R2026_07_28, body.as_bytes()).is_err(),
            "{params}"
        );
    }
}

#[test]
fn an_otherwise_valid_form_refuses_an_unknown_mode() {
    let form = |mode: &str| {
        ask(
            "elicitation/create",
            &format!(
                r#"{{"message":"Consent","mode":"{mode}","requestedSchema":{{"type":"object","properties":{{}}}}}}"#
            ),
        )
    };
    registry::read_request(Revision::R2026_07_28, form("form").as_bytes()).expect("a form");
    assert_eq!(
        registry::read_request(Revision::R2026_07_28, form("other").as_bytes()).unwrap_err(),
        Error("params.mode")
    );
}

/// A form that names its mode is a form in the revision that has no other: the word is left out.
#[test]
fn an_explicit_form_reaches_a_revision_that_has_only_forms() {
    let body = ask(
        "elicitation/create",
        r#"{"message":"Consent","mode":"form","requestedSchema":{"type":"object","properties":{}}}"#,
    );
    let request = registry::read_request(Revision::R2026_07_28, body.as_bytes()).unwrap();
    let mut out = Vec::new();
    registry::write_request(Revision::R2025_06_18, &request, None, &mut out).unwrap();
    let written = String::from_utf8(out).unwrap();
    assert!(!written.contains(r#""mode""#), "{written}");
    assert!(written.contains(r#""requestedSchema""#), "{written}");
}

#[test]
fn elicitation_forms_urls_and_roots_roundtrip_without_losing_extensions() {
    for (method, params) in [
        ("roots/list", r#"{"_meta":{"trace":"root"}}"#),
        (
            "elicitation/create",
            r#"{"message":"Fill form","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}},"_meta":{"trace":"form"}}"#,
        ),
        (
            "elicitation/create",
            r#"{"mode":"url","message":"Consent","url":"https://example.test","elicitationId":"consent","_meta":{"trace":"url"}}"#,
        ),
    ] {
        assert_round_trip(Revision::R2026_07_28, ask(method, params).as_bytes());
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
        let body = ask("sampling/createMessage", params);
        assert!(
            registry::read_request(Revision::R2026_07_28, body.as_bytes()).is_err(),
            "{params}"
        );
    }
}

/// 2024-11-05 has no `message` on a progress notification, and reads one that carries it.
#[test]
fn progress_with_a_message_is_read_in_every_revision() {
    let body = br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1,"message":"half"}}"#;
    for revision in REVISIONS {
        registry::read_request(revision, body).unwrap_or_else(|e| panic!("{revision:?}: {e:?}"));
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
        let body = format!(r#"{{"method":"tools/call","id":1,"params":{params}}}"#);
        let request = registry::read_request(source, body.as_bytes()).unwrap();
        for &revision in unsupported {
            let mut out = b"prefix".to_vec();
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

/// P0-1: a request may carry any number of members its schema does not name. They are kept in
/// first-seen order, a repeated one with its last value, at a cost that grows with their number.
#[test]
fn any_number_of_unknown_members_is_read_in_linear_time() {
    use std::fmt::Write as _;

    let mut params = String::from(r#"{"name":"lookup""#);
    for n in 0..200_000 {
        write!(params, r#","v{n}":{n}"#).unwrap();
    }
    params.push_str(r#","v3":"last"}"#);
    let started = std::time::Instant::now();
    let call = registry::read_tool_call(Revision::R2026_07_28, params.as_bytes()).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(call.extensions.len(), 200_000);
    for (at, value) in [(0, "0"), (3, r#""last""#), (199_999, "199999")] {
        let (name, held) = &call.extensions[at];
        assert_eq!(name.as_ref(), format!("v{at}"));
        assert_eq!(held.bytes(), value.as_bytes());
    }
}
