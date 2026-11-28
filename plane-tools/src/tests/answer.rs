// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Each arrival is answered here or sent on, and what is answered here is the served engine's.

use busbar_plugin_sdk::json::JsonContainerTrait as _;
use busbar_plugin_sdk::json::JsonValueTrait as _;
use busbar_plugin_sdk::json::{json, Value};

use super::*;
use crate::tests::everyone;
use crate::tool_arrival::decide;

const SECTION: &[u8] = br#"{
  "fs": {
    "url": "https://mcp.example/fs",
    "pin": {"mechanism": "unpinned"},
    "tools_allow": {"read_file": {"schema_hash": "sha256:aa"}},
    "prompts_allow": {
      "greet": {"template": "Hello"},
      "confirm": {"template": "Sure?", "ask_caller": [{"ok": {"method": "elicitation/create"}}]}
    },
    "resources_allow": {"file:///readme": {"text": "hi"}}
  }
}"#;

fn catalogue() -> Catalogue {
    Catalogue::build(
        1,
        &crate::statement::test_support::read_tools_section(SECTION).expect("the section reads"),
    )
}

/// A stateless-revision request for `method`, decided as an arrival.
fn request(method: &str, params: Value) -> (Disposition, Value) {
    let mut params = params;
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    let body = json!({"jsonrpc": "2.0", "id": 9, "method": method, "params": params});
    let name = params
        .get("name")
        .or_else(|| params.get("uri"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let method_owned = method.to_string();
    let d = decide(Some(&Raw::of(&body)), |f| match f {
        "mcp-protocol-version" => Some(PROTOCOL_VERSION),
        "mcp-method" => Some(method_owned.as_str()),
        "mcp-name" => name.as_deref(),
        _ => None,
    });
    (d, params)
}

fn answer(
    disposition: &Disposition,
    params: Option<&Raw>,
    catalogue: &Catalogue,
    admit: &impl Fn(&str, &str) -> bool,
    hidden: impl Fn(&crate::catalogue::ToolEntry) -> bool,
) -> Answer {
    super::answer(
        disposition,
        crate::revision::Revision::R2026_07_28,
        params,
        catalogue,
        admit,
        hidden,
        |_| false,
    )
}

fn run(method: &str, params: Value) -> Answer {
    let (d, params) = request(method, params);
    answer(&d, Some(&Raw::of(&params)), &catalogue(), &everyone, |_| {
        false
    })
}

fn body(a: &Answer) -> Value {
    match a {
        Answer::Here { body, .. } => busbar_plugin_sdk::json::parse(body).expect("a document"),
        Answer::Far => panic!("answered elsewhere"),
    }
}

#[test]
fn the_catalogue_reads_are_answered_here() {
    for (method, member) in [
        ("tools/list", "tools"),
        ("prompts/list", "prompts"),
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
    ] {
        let a = run(method, json!({}));
        assert!(matches!(a, Answer::Here { status: 200, .. }), "{method}");
        assert!(body(&a)["result"][member].is_array(), "{method}");
        assert_eq!(body(&a)["id"], 9);
    }
    let read = run("resources/read", json!({"uri": "file:///readme"}));
    assert_eq!(body(&read)["result"]["contents"][0]["text"], "hi");
    let get = run("prompts/get", json!({"name": "fs_greet"}));
    assert_eq!(
        body(&get)["result"]["messages"][0]["content"]["text"],
        "Hello"
    );
    let done = run("completion/complete", json!({}));
    assert_eq!(body(&done)["result"]["completion"]["total"], 0);
}

#[test]
fn an_immediate_prompt_answer_uses_the_caller_revision() {
    use crate::revision::Revision;

    let cfg = crate::statement::test_support::read_tools_section(
        br#"{
        "fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
            "prompts_allow": {"clip": {"messages": [
                {"content": {"type": "audio", "data": "aGk=", "mime_type": "audio/wav"}}
            ]}}}
    }"#,
    )
    .expect("a prompt supported in later revisions");
    let catalogue = Catalogue::build(1, &cfg);
    let (d, params) = request("prompts/get", json!({"name": "fs_clip"}));
    let answer = |revision| {
        body(&super::answer(
            &d,
            revision,
            Some(&Raw::of(&params)),
            &catalogue,
            &everyone,
            |_| false,
            |_| false,
        ))
    };
    let refusal = answer(Revision::R2024_11_05);
    assert_eq!(refusal["id"], 9);
    assert_eq!(refusal["error"]["code"], crate::codec::CODE_INTERNAL);
    assert_eq!(
        answer(Revision::R2025_06_18)["result"]["messages"][0]["content"]["type"],
        "audio"
    );
}

#[test]
fn discover_counts_what_the_caller_reaches_and_names_the_revisions() {
    let a = run("server/discover", json!({}));
    let v = body(&a);
    assert_eq!(v["result"]["supportedVersions"], json!([PROTOCOL_VERSION]));
    assert_eq!(v["result"]["servers"], json!(["fs"]));
    assert_eq!(
        v["result"]["counts"],
        json!({"tools": 1, "prompts": 2, "resources": 1, "resourceTemplates": 0})
    );
    assert_eq!(v["result"]["registryEmpty"], false);
    assert_eq!(v["result"]["resultType"], "complete");
    assert_eq!(
        v["result"]["capabilities"]["extensions"],
        json!({ TASKS_EXTENSION_ID: {} })
    );
    let (d, params) = request("server/discover", json!({}));
    let none = answer(
        &d,
        Some(&Raw::of(&params)),
        &catalogue(),
        &|_: &str, _: &str| false,
        |_| false,
    );
    assert_eq!(body(&none)["result"]["servers"], json!([]));
}

#[test]
fn discover_hides_the_same_quarantined_tools_as_tools_list() {
    let cfg = crate::statement::test_support::read_tools_section(
        br#"{"only":{"url":"https://mcp.example","pin":{"mechanism":"unpinned"},"tools_allow":{"hidden":{}}}}"#,
    )
    .unwrap();
    let cat = Catalogue::build(1, &cfg);
    let (d, params) = request("server/discover", json!({}));
    let a = answer(&d, Some(&Raw::of(&params)), &cat, &everyone, |_| true);
    assert_eq!(body(&a)["result"]["counts"]["tools"], 0);
    assert_eq!(body(&a)["result"]["servers"], json!([]));
}

#[test]
fn discovery_carries_namespaced_server_info_metadata() {
    let a = run("server/discover", json!({}));
    let v = body(&a);
    assert_eq!(
        v["result"]["_meta"]["io.modelcontextprotocol/serverInfo"],
        v["result"]["serverInfo"]
    );
}

#[test]
fn resources_without_display_names_still_render_protocol_names() {
    let cfg = crate::statement::test_support::read_tools_section(br#"{"only":{"url":"https://mcp.example","pin":{"mechanism":"unpinned"},"resources_allow":{"file:///readme":{"text":"x"}},"resource_templates_allow":{"file:///{id}":{"text":"{id}"}}}}"#).unwrap();
    let cat = Catalogue::build(1, &cfg);
    let resources: Value =
        busbar_plugin_sdk::json::parse(&cat.resources_list(&json!(1), &everyone)).unwrap();
    assert_eq!(
        resources["result"]["resources"][0]["name"],
        "file:///readme"
    );
    let templates: Value =
        busbar_plugin_sdk::json::parse(&cat.resource_templates_list(&json!(1), &everyone)).unwrap();
    assert_eq!(
        templates["result"]["resourceTemplates"][0]["name"],
        "file:///{id}"
    );
}

/// A call, and a prompt that asks its caller first, are not answered here.
#[test]
fn a_call_and_an_asking_prompt_go_on() {
    assert_eq!(
        run("tools/call", json!({"name": "fs_read_file"})),
        Answer::Far
    );
    assert_eq!(
        run("prompts/get", json!({"name": "fs_confirm"})),
        Answer::Far
    );
}

#[test]
fn malformed_prompt_arguments_are_refused_before_rendering_or_asking() {
    for name in ["fs_greet", "fs_confirm"] {
        for args in [
            json!(null),
            json!([]),
            json!("loose text"),
            json!({"who": 5}),
            json!({"who": {"text": "Ann"}}),
        ] {
            let a = run("prompts/get", json!({"name": name, "arguments": args}));
            assert!(matches!(a, Answer::Here { status: 400, .. }));
            let v = body(&a);
            assert_eq!(v["id"], 9);
            assert_eq!(v["error"]["code"], -32602);
        }
    }
    for args in [json!({}), json!({"who": "Ann"})] {
        let a = run(
            "prompts/get",
            json!({"name": "fs_confirm", "arguments": args}),
        );
        assert_eq!(a, Answer::Far);
    }
}

#[test]
fn malformed_prompt_arguments_preserve_the_refusal_for_hidden_names() {
    let (d, params) = request(
        "prompts/get",
        json!({"name": "fs_confirm", "arguments": {"who": null}}),
    );
    let params = Raw::of(&params);
    let hidden = answer(&d, Some(&params), &catalogue(), &|_, _| false, |_| false);
    let empty = Catalogue::build(1, &Default::default());
    let absent = answer(&d, Some(&params), &empty, &everyone, |_| false);
    assert!(matches!(hidden, Answer::Here { status: 404, .. }));
    assert_eq!(hidden, absent);
}

/// A local refusal is answered with its own status and body.
#[test]
fn a_local_refusal_answers_its_own_status() {
    let a = run("resources/read", json!({"uri": "file:///nope"}));
    let Answer::Here { status, .. } = &a else {
        panic!("answered here")
    };
    assert_eq!(*status, 404);
    assert_eq!(body(&a)["error"]["code"], -32602);
}

/// A notification is acknowledged with no body; a refused arrival answers its refusal.
#[test]
fn a_notice_is_acknowledged_and_a_refusal_answered() {
    let notice = json!({"jsonrpc": "2.0", "method": "notifications/x"});
    let d = decide(Some(&Raw::of(&notice)), |_| None);
    let a = answer(&d, None, &catalogue(), &everyone, |_| false);
    assert_eq!(
        a,
        Answer::Here {
            status: STATUS_ACCEPTED,
            body: Vec::new()
        }
    );

    let d = decide(None, |_| None);
    let a = answer(&d, None, &catalogue(), &everyone, |_| false);
    assert!(matches!(a, Answer::Here { status: 400, .. }));
    assert_eq!(body(&a)["error"]["code"], -32700);
}
/// M3-5: a tool the kernel's verdict hides is gone from `server/discover`'s count as it is from
/// `tools/list`: the two answers agree on what this caller reaches.
#[test]
fn discover_counts_no_tool_the_verdict_hides() {
    let hide_all = |_: &crate::catalogue::ToolEntry| true;
    let (d, params) = request("tools/list", json!({}));
    let listed = answer(
        &d,
        Some(&Raw::of(&params)),
        &catalogue(),
        &everyone,
        hide_all,
    );
    let listed = body(&listed)["result"]["tools"]
        .as_array()
        .map_or(0, |tools| tools.len());
    let (d, params) = request("server/discover", json!({}));
    let discovered = answer(
        &d,
        Some(&Raw::of(&params)),
        &catalogue(),
        &everyone,
        hide_all,
    );
    assert_eq!(body(&discovered)["result"]["counts"]["tools"], listed);
}

/// M3-6: the server's identity rides where the schema carries it on every result,
/// `_meta["io.modelcontextprotocol/serverInfo"]`.
#[test]
fn discover_carries_server_info_in_meta() {
    let v = body(&run("server/discover", json!({})));
    assert_eq!(
        v["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "busbar"
    );
    assert_eq!(
        v["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn discovery_includes_a_server_that_only_publishes_resource_templates() {
    let section = br#"{"docs":{"url":"https://docs.example/mcp","pin":{"mechanism":"unpinned"},"resource_templates_allow":{"docs://{id}":{"text":"{id}"}}}}"#;
    let catalogue = Catalogue::build(
        1,
        &crate::statement::test_support::read_tools_section(section).unwrap(),
    );
    let bytes = discover(&catalogue, &json!(1), &everyone);
    let value: Value = busbar_plugin_sdk::json::parse(&bytes).unwrap();
    assert_eq!(value["result"]["servers"], json!(["docs"]));
    assert_eq!(value["result"]["counts"]["resourceTemplates"], 1);
    assert_eq!(value["result"]["registryEmpty"], false);
}

#[test]
fn discovery_checks_each_tools_visibility_once() {
    let checks = std::cell::Cell::new(0);
    let bytes = discover_visible(
        &catalogue(),
        &json!(1),
        &everyone,
        |_| {
            checks.set(checks.get() + 1);
            false
        },
        |_| false,
    );
    let value: Value = busbar_plugin_sdk::json::parse(&bytes).unwrap();
    assert_eq!(checks.get(), 1);
    assert_eq!(value["result"]["counts"]["tools"], 1);
    assert_eq!(value["result"]["servers"], json!(["fs"]));
}

#[test]
fn local_render_limit_includes_escaped_fields_and_the_complete_envelope() {
    let id = Raw::from_written(br#""job-7""#);
    let result = json!({
        "description": "quotes \" and tab \t",
        "messages": [
            {"role":"user","content":{"type":"image","data":"aGk=","mimeType":"image/png"}},
            {"role":"user","content":{"type":"resource","resource":{"uri":"docs://ref","blob":"YQ=="}}}
        ],
        "resultType": "complete"
    });
    let expected = complete_typed(&id, &result);
    assert_eq!(
        bounded_result(&id, &result, expected.len()),
        Ok(expected.clone())
    );
    assert!(bounded_result(&id, &result, expected.len() - 1).is_err());
}
