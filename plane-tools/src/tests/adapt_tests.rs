// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

/// The tests keep their trees; these adapters hand the functions their bytes.
fn classify_post(body: &Value, session: Option<&str>, at: Option<&str>) -> PostKind {
    super::classify_post(&crate::codec::json(body), session, at)
}

fn initialize_result(discovery: &Value, revision: Revision) -> Value {
    super::initialize_result(
        &crate::codec::json(discovery),
        revision,
        &Default::default(),
    )
    .to_value()
}

fn validate_param_annotations(schema: Option<&Value>) -> Result<(), &'static str> {
    super::validate_param_annotations(schema.map(Raw::of).as_ref())
}

fn param_mirror(schema: Option<&Value>, arguments: Option<&Raw>) -> Vec<(String, String)> {
    let mut mirror = Vec::new();
    super::param_mirror(schema.map(Raw::of).as_ref(), arguments, |suffix, text| {
        let mut value = String::new();
        crate::client::jsonrpc::write_sentinel(&mut value, text);
        mirror.push((format!("mcp-param-{suffix}").to_ascii_lowercase(), value));
    });
    mirror
}

/// A result lowered as an answer is: whether it can be, and what it becomes.
fn lower_result(result: &mut Value) -> bool {
    let answer = crate::codec::json(&json!({"id": 1, "result": result.clone()}));
    let mut out = Vec::new();
    match super::lower_answer(&answer, None, &mut out) {
        Some(Lowered::Inexpressible) => false,
        Some(Lowered::Spliced) => {
            *result = crate::codec::wire_json::parse(&out).unwrap()["result"].clone();
            true
        }
        _ => true,
    }
}

#[test]
fn event_frames_normalize_each_sse_line_ending() {
    for data in ["one\ntwo", "one\rtwo", "one\r\ntwo"] {
        assert_eq!(
            frame(None, Some("message"), data),
            "event: message\ndata: one\ndata: two\n\n"
        );
    }
    assert_eq!(
        frame(None, None, "one\r\rthree"),
        "data: one\ndata: \ndata: three\n\n"
    );
}

#[test]
fn a_stateless_request_keeps_the_stateless_reading_whatever_else_it_carries() {
    let stateless = json!({"jsonrpc":"2.0","id":1,"method":"tools/list",
        "params":{"_meta":{META_PROTOCOL_VERSION: "2026-07-28"}}});
    assert_eq!(classify_post(&stateless, None, None), PostKind::Stateless);

    assert_eq!(
        classify_post(&stateless, Some("abc"), None),
        PostKind::Stateless
    );

    let bare = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(classify_post(&bare, None, None), PostKind::Stateless);
}

#[test]
fn initialize_session_and_message_address_posts_are_told_apart() {
    let init = json!({"jsonrpc":"2.0","id":0,"method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}});
    assert_eq!(classify_post(&init, None, None), PostKind::Initialize);
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
    assert_eq!(classify_post(&call, Some("s"), None), PostKind::InSession);
    assert_eq!(
        classify_post(&init, None, Some("s")),
        PostKind::EventStreamMessage
    );
}

#[test]
fn the_message_address_session_is_read_from_the_query() {
    assert_eq!(message_session_of(Some("sessionId=abc")), Some("abc"));
    assert_eq!(
        message_session_of(Some("x=1&sessionId=abc&y=2")),
        Some("abc")
    );
    assert_eq!(message_session_of(Some("sessionId=")), None);
    assert_eq!(message_session_of(Some("session=abc")), None);
    assert_eq!(message_session_of(None), None);
}

#[test]
fn red_no_stateless_only_method_reaches_a_session_client() {
    for m in [
        "server/discover",
        "subscriptions/listen",
        "tasks/get",
        "tasks/update",
        "tasks/cancel",
        "initialize",
    ] {
        assert_eq!(
            session_method(Some(m), true),
            SessionMethod::NotFound,
            "{m}"
        );
    }
    assert_eq!(
        session_method(Some("tools/call"), true),
        SessionMethod::Dispatch
    );
    assert_eq!(session_method(Some("ping"), true), SessionMethod::Ping);
    assert_eq!(
        session_method(Some(METHOD_INITIALIZED), false),
        SessionMethod::Accept
    );
    assert_eq!(session_method(None, true), SessionMethod::Accept);
    for m in [
        "resources/subscribe",
        "resources/unsubscribe",
        "logging/setLevel",
    ] {
        assert_eq!(
            session_method(Some(m), true),
            SessionMethod::Session,
            "{m}: subscribe stays for the old revisions"
        );
    }
}

/// The fields a body implies, as rows.
fn fields_of(body: &busbar_plugin_sdk::json::Value) -> Vec<(String, String)> {
    let mut out = crate::client::jsonrpc::Headers::default();
    crate::codec::mirrored(&crate::codec::json(body), &mut out);
    out.into_rows()
}

#[test]
fn raising_adds_the_stateless_meta_and_mirrors_the_name() {
    let m = json!({"jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"echo","arguments":{},"_meta":{"progressToken":7}}});
    let m = raise(&Raw::of(&m), Revision::R2025_11_25)
        .expect("raised")
        .to_value();
    let mirror = fields_of(&m);
    let get = |n: &str| mirror.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    assert_eq!(get("mcp-protocol-version"), Some("2026-07-28"));
    assert_eq!(get("mcp-method"), Some("tools/call"));
    assert_eq!(get("mcp-name"), Some("echo"));
    let meta = &m["params"]["_meta"];
    assert_eq!(meta[META_PROTOCOL_VERSION], "2026-07-28");
    assert_eq!(meta[META_CLIENT_CAPABILITIES], json!({}));
    assert_eq!(meta["progressToken"], 7, "the client's own _meta survives");

    let bare = json!({"jsonrpc":"2.0","id":4,"method":"tools/list"});
    let bare = raise(&Raw::of(&bare), Revision::R2025_11_25)
        .expect("raised")
        .to_value();
    assert!(fields_of(&bare).iter().all(|(k, _)| k != "mcp-name"));
    assert!(bare["params"]["_meta"].is_object());

    let bad = json!({"jsonrpc":"2.0","id":5,"method":"tools/list","params":[1]});
    assert_eq!(
        raise(&Raw::of(&bad), Revision::R2025_11_25).unwrap_err(),
        crate::ir::Error("params")
    );
}

#[test]
fn lowering_strips_stateless_members_and_refuses_incomplete_results() {
    let mut r = json!({"tools":[],"resultType":"complete","cacheScope":"caller","ttlMs":1000});
    assert!(lower_result(&mut r));
    assert_eq!(r, json!({"tools":[]}));
    let mut ir = json!({"resultType":"input_required","inputRequests":{}});
    assert!(!lower_result(&mut ir));
    let mut task = json!({"resultType":"task"});
    assert!(!lower_result(&mut task));
}

#[test]
fn red_initialize_declares_no_stateless_only_capability() {
    let discovery = json!({
        "protocolVersion":"2026-07-28",
        "serverInfo":{"name":"busbar","version":"1.6.0"},
        "capabilities":{
            "tools":{"listChanged":true},"prompts":{"listChanged":true},
            "resources":{"listChanged":true,"subscribe":true},
            "completions":{},"logging":{},"extensions":{"x":{}}
        },
        "methods":["server/discover"]
    });
    let r = initialize_result(&discovery, Revision::R2025_11_25);
    assert_eq!(r["protocolVersion"], "2025-11-25");
    assert_eq!(r["serverInfo"]["name"], "busbar");
    let caps = r["capabilities"].as_object().unwrap();
    let keys: Vec<&str> = caps
        .iter()
        .map(|(k, _)| k)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        keys,
        ["completions", "logging", "prompts", "resources", "tools"]
    );
    assert_eq!(
        caps["resources"],
        json!({"listChanged": false, "subscribe": true}),
        "subscribe stays for the old revisions"
    );
    assert!(r.get("methods").is_none());

    let old = initialize_result(&discovery, Revision::R2024_11_05);
    assert!(old["capabilities"].get("completions").is_none());
    assert_eq!(old["capabilities"]["tools"], json!({"listChanged": false}));

    let none = initialize_result(&json!({"capabilities":{}}), Revision::R2025_06_18);
    assert_eq!(none["capabilities"], json!({}));
}

#[test]
fn event_stream_framing() {
    assert_eq!(
        frame(Some("0-1"), None, "{\"a\":1}"),
        "id: 0-1\ndata: {\"a\":1}\n\n"
    );
    assert_eq!(
        frame(None, Some(EVENT_MESSAGE), "a\nb"),
        "event: message\ndata: a\ndata: b\n\n"
    );
    assert_eq!(
        endpoint_event("/mcp", "0123"),
        "event: endpoint\ndata: /mcp?sessionId=0123\n\n"
    );
}

#[test]
fn the_param_mirror_names_every_annotated_string_integer_and_boolean_argument() {
    let schema = json!({"properties":{
        "region":{"type":"string","x-mcp-header":"Region"},
        "count":{"type":"integer","x-mcp-header":"Count"},
        "dry":{"type":"boolean","x-mcp-header":"Dry"},
        "ratio":{"type":"number","x-mcp-header":"Ratio"},
        "note":{"type":"string"},
        "opts":{"type":"object","properties":{"zone":{"type":"string","x-mcp-header":"Zone"}}}
    }});
    let args = json!({"region":"eu-west","count":3,"dry":false,"ratio":0.5,"note":"n",
        "opts":{"zone":"b"}});
    let mut mirror = param_mirror(Some(&schema), Some(&crate::raw::Raw::of(&args)));
    mirror.sort();
    assert_eq!(
        mirror,
        vec![
            ("mcp-param-count".to_string(), "3".to_string()),
            ("mcp-param-dry".to_string(), "false".to_string()),
            ("mcp-param-region".to_string(), "eu-west".to_string()),
            ("mcp-param-zone".to_string(), "b".to_string()),
        ]
    );
    assert!(param_mirror(None, Some(&crate::raw::Raw::of(&args))).is_empty());
    assert!(param_mirror(Some(&schema), None).is_empty());
}

#[test]
fn the_annotation_walk_keeps_header_order_case_and_last_decoded_argument_names() {
    let schema = br#"{"properties":{"opts":{"properties":{"zone":{"x-mcp-header":"Lower"},"Zone":{"x-mcp-header":"Upper"},"missing":{"x-mcp-header":"Missing"}}}}}"#;
    let args = br#"{"opts":{"zone":"old group"},"op\u0074s":{"zone":"old","zo\u006ee":"last","Zone":"distinct","other":true}}"#;
    let mut found = Vec::new();
    let _: ControlFlow<()> = annotations(
        schema,
        Span::new(0, schema.len()),
        Some(args),
        None,
        0,
        true,
        &mut |path, suffix, text| {
            found.push((
                path.to_string(),
                suffix.to_string(),
                text.map(|s| s.into_owned()),
            ));
            ControlFlow::Continue(())
        },
    );
    assert_eq!(
        found,
        [
            ("opts.zone".into(), "Lower".into(), Some("last".into())),
            ("opts.Zone".into(), "Upper".into(), Some("distinct".into())),
            ("opts.missing".into(), "Missing".into(), None),
        ]
    );
}

/// LOWERING CUTS ONLY THE STATELESS-ONLY MEMBERS' SPANS: an answer with nothing to lower is its own
/// bytes; one with them keeps every other member's order, spacing and number spelling, wherever
/// the cut members sit (first, between, last, all); an incomplete result is not expressible.
#[test]
fn lowering_an_answer_splices_its_own_bytes() {
    let plain = br#"{"id":1,"result":{"z":1.0,"a":1e3}}"#;
    let mut out = Vec::new();
    assert_eq!(
        lower_answer(plain, None, &mut out),
        Some(Lowered::Unchanged)
    );
    let cases: &[(&str, &str)] = &[
        (
            r#"{"id":1,"result":{"resultType":"complete","z":1.0,"a":1e3}}"#,
            r#"{"id":1,"result":{"z":1.0,"a":1e3}}"#,
        ),
        (
            r#"{"id":1,"result":{"z":1.0,"ttlMs":5,"a":1e3}}"#,
            r#"{"id":1,"result":{"z":1.0,"a":1e3}}"#,
        ),
        (
            r#"{"id":1,"result":{"z":1.0,"ttlMs":5,"cacheScope":"x"}}"#,
            r#"{"id":1,"result":{"z":1.0}}"#,
        ),
        (
            r#"{"id":1,"result":{"ttlMs":5,"cacheScope":"x"}}"#,
            r#"{"id":1,"result":{}}"#,
        ),
        (
            "{\n  \"id\": 1,\n  \"result\": {\n    \"ttlMs\": 5,\n    \"b\": [1, 2]\n  }\n}",
            "{\n  \"id\": 1,\n  \"result\": {\n    \"b\": [1, 2]\n  }\n}",
        ),
    ];
    for (given, lowered) in cases {
        assert_eq!(
            lower_answer(given.as_bytes(), None, &mut out),
            Some(Lowered::Spliced),
            "{given}"
        );
        assert_eq!(out, lowered.as_bytes(), "{given}");
    }
    assert_eq!(
        lower_answer(
            br#"{"id":1,"result":{"resultType":"input_required"}}"#,
            None,
            &mut out,
        ),
        Some(Lowered::Inexpressible)
    );
    assert_eq!(lower_answer(b"not json", None, &mut out), None);
}
/// M3-1: a bare CR is JSON whitespace, and every event-stream reader ends a line at one; a frame
/// splits on CR, LF and CRLF alike, so no `data:` line carries a CR.
#[test]
fn a_bare_cr_in_framed_data_ends_its_data_line() {
    let framed = frame(None, Some(EVENT_MESSAGE), "{\"a\":1\r,\"b\":2}");
    assert_eq!(
        framed,
        "event: message\ndata: {\"a\":1\ndata: ,\"b\":2}\n\n"
    );
    assert!(!framed.contains('\r'));
    assert_eq!(
        frame(None, None, "a\r\nb"),
        "data: a\ndata: b\n\n",
        "CRLF stays one break"
    );
}

#[test]
fn invalid_annotations_are_reported_instead_of_ignored() {
    for suffix in [
        busbar_plugin_sdk::json::json!(true),
        busbar_plugin_sdk::json::json!(""),
        busbar_plugin_sdk::json::json!("bad name"),
    ] {
        let schema = busbar_plugin_sdk::json::json!({"properties":{"a":{"x-mcp-header":suffix}}});
        assert!(validate_param_annotations(Some(&schema))
            .unwrap_err()
            .contains("field-name token"));
    }
    let duplicate = busbar_plugin_sdk::json::json!({"properties":{"a":{"x-mcp-header":"One"},"b":{"x-mcp-header":"one"}}});
    assert!(validate_param_annotations(Some(&duplicate))
        .unwrap_err()
        .contains("repeat"));
    let mut deep =
        busbar_plugin_sdk::json::json!({"properties":{"target":{"x-mcp-header":"Target"}}});
    for _ in 0..MAX_PARAM_DEPTH {
        deep = busbar_plugin_sdk::json::json!({"properties":{"nested":deep}});
    }
    assert!(validate_param_annotations(Some(&deep))
        .unwrap_err()
        .contains("depth"));
    let mut plain = busbar_plugin_sdk::json::json!({"properties":{"target":{"type":"string"}}});
    for _ in 0..=MAX_PARAM_DEPTH {
        plain = busbar_plugin_sdk::json::json!({"properties":{"nested":plain}});
    }
    validate_param_annotations(Some(&plain)).expect("ordinary deep properties need no mirror");
}
