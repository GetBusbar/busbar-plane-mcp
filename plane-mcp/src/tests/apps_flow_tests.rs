// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP Apps through the plane: the session-scoped `ui://` URIs a listing publishes, the mapping record that
//! carries them to a read, the read relayed to the member, and the reply references rewritten. The Apps
//! gateway is off unless a member's `apps.enabled` is set and the caller declared the extension; the old
//! door's wanted behaviour, over the pure functions the `Plane` impl drives.

use busbar_contract::json::{json, Value};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

use crate::apps::{AppsCfg, Profile, ResourcePolicy, EXTENSION, MIME};
use crate::apps_flow::{
    finish_read, finish_read_as, profile_of, project_list, published, read_request, record_key,
    rewrite_reply, Listed, Mapping, RECORD_PREFIX,
};

const ORIGINAL: &str = "ui://dashboard/index.html";

fn enabled_cfg() -> AppsCfg {
    AppsCfg {
        enabled: true,
        resources: [(
            ORIGINAL.to_owned(),
            ResourcePolicy {
                digest: None,
                ui: crate::raw::Raw::of(&json!({})),
            },
        )]
        .into_iter()
        .collect(),
        ..AppsCfg::default()
    }
}

fn offered() -> Profile {
    Profile::parse(Some(
        &json!({"extensions": {EXTENSION: {"mimeTypes": [MIME]}}}),
    ))
    .unwrap()
}

fn meta() -> Value {
    json!({"ui": {"resourceUri": ORIGINAL}})
}

fn listing() -> Vec<u8> {
    busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "dash", "_meta": {"ui": {"resourceUri": ORIGINAL, "visibility": ["model", "app"]}, "ui/resourceUri": ORIGINAL}},
        {"name": "plain", "_meta": {"other": 1}},
        {"name": "off", "_meta": {"ui": {"resourceUri": ORIGINAL}}}
    ]}}))
    .unwrap()
}

#[test]
fn a_published_uri_is_per_caller_and_per_generation_and_reveals_nothing() {
    let a = published("bob", 7, "files", ORIGINAL);
    assert!(a.starts_with("ui://busbar/"));
    assert_eq!(a, published("bob", 7, "files", ORIGINAL));
    assert_ne!(a, published("joe", 7, "files", ORIGINAL));
    assert_ne!(a, published("bob", 8, "files", ORIGINAL));
    assert_ne!(a, published("bob", 7, "other", ORIGINAL));
    assert!(!a.contains("bob") && !a.contains("files") && !a.contains("dashboard"));
}

#[test]
fn only_a_published_uri_names_a_mapping_record() {
    let uri = published("bob", 7, "files", ORIGINAL);
    let key = record_key(&uri).expect("a record key");
    assert!(key.starts_with(RECORD_PREFIX));
    assert_eq!(record_key("ui://dashboard/index.html"), None);
    assert_eq!(record_key("ui://busbar/short"), None);
    assert_eq!(
        record_key(&format!("ui://busbar/{}", "zz".repeat(32))),
        None
    );
}

#[test]
fn the_capability_is_read_from_the_request_meta_and_absent_is_off() {
    let params = json!({"_meta": {crate::codec::META_CLIENT_CAPABILITIES:
        {"extensions": {EXTENSION: {"mimeTypes": [MIME]}}}}});
    assert!(profile_of(Some(&crate::raw::Raw::of(&params))).enabled());
    assert!(!profile_of(Some(&crate::raw::Raw::of(&json!({})))).enabled());
    assert!(!profile_of(None).enabled());
    let bad = json!({"_meta": {crate::codec::META_CLIENT_CAPABILITIES:
        {"extensions": {EXTENSION: {"mimeTypes": 5}}}}});
    assert!(
        !profile_of(Some(&crate::raw::Raw::of(&bad))).enabled(),
        "a malformed capability is none"
    );
}

#[test]
fn a_listing_publishes_session_uris_for_an_enabled_member_and_a_capable_caller() {
    let cfg = enabled_cfg();
    let off = AppsCfg::default();
    let m = meta();
    let tool_of = |name: &str| match name {
        "dash" => Some(Listed {
            server: "files",
            apps: &cfg,
            meta: Some(&m),
        }),
        "off" => Some(Listed {
            server: "legacy",
            apps: &off,
            meta: Some(&m),
        }),
        _ => None,
    };
    let done = project_list(&listing(), &offered(), "bob", 7, tool_of).expect("projected");
    let doc: Value = busbar_contract::json::parse(&done.body).unwrap();
    let tools = doc["result"]["tools"].as_array().unwrap();
    let uri = published("bob", 7, "files", ORIGINAL);
    assert_eq!(tools[0]["_meta"]["ui"]["resourceUri"], uri);
    assert!(
        tools[0]["_meta"].get("ui/resourceUri").is_none(),
        "the flat key is dropped"
    );
    assert_eq!(tools[1], json!({"name": "plain", "_meta": {"other": 1}}));
    assert_eq!(done.mappings.len(), 1);
    let (key, mapping) = &done.mappings[0];
    assert_eq!(Some(key.as_str()), record_key(&uri).as_deref());
    assert_eq!(
        mapping,
        &Mapping {
            server: "files".into(),
            tool: "dash".into(),
            original: ORIGINAL.into(),
            generation: 7
        }
    );
}

#[test]
fn a_caller_without_the_extension_sees_no_ui_metadata_and_no_mapping_is_made() {
    let cfg = enabled_cfg();
    let m = meta();
    let tool_of = |name: &str| {
        (name == "dash").then_some(Listed {
            server: "files",
            apps: &cfg,
            meta: Some(&m),
        })
    };
    let done = project_list(&listing(), &Profile::default(), "bob", 7, tool_of).unwrap();
    let doc: Value = busbar_contract::json::parse(&done.body).unwrap();
    let dash = &doc["result"]["tools"][0]["_meta"];
    assert!(dash.get("ui").is_none() && dash.get("ui/resourceUri").is_none());
    assert!(done.mappings.is_empty());
}

#[test]
fn a_tool_reply_may_reference_only_an_approved_ui_resource() {
    let cfg = enabled_cfg();
    let reply = busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
    "_meta": {"ui": {"resourceUri": ORIGINAL}},
    "content": [
        {"type": "text", "text": "ui://dashboard/index.html stays text"},
        {"type": "resource_link", "uri": ORIGINAL},
        {"type": "resource", "resource": {"uri": ORIGINAL, "text": "x"}}
    ]}}))
    .unwrap();
    let uri = published("bob", 7, "files", ORIGINAL);
    let done = rewrite_reply(&reply, "files", "dash", &cfg, true, "bob", 7).expect("rewritten");
    let doc: Value = busbar_contract::json::parse(&done.body).unwrap();
    assert_eq!(doc["result"]["_meta"]["ui"]["resourceUri"], uri);
    assert_eq!(
        doc["result"]["content"][0]["text"],
        "ui://dashboard/index.html stays text"
    );
    assert_eq!(doc["result"]["content"][1]["uri"], uri);
    assert_eq!(doc["result"]["content"][2]["resource"]["uri"], uri);
    assert_eq!(done.mappings.len(), 1, "one resource, one record");

    let stray = busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
        "content": [{"type": "resource_link", "uri": "ui://other/x"}]}}))
    .unwrap();
    assert_eq!(
        rewrite_reply(&stray, "files", "dash", &cfg, true, "bob", 7).unwrap_err(),
        "Unmapped UI reference in tool reply"
    );
    let flat = busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
        "_meta": {"ui/resourceUri": ORIGINAL}}}))
    .unwrap();
    assert!(rewrite_reply(&flat, "files", "dash", &cfg, true, "bob", 7).is_err());
}

#[test]
fn a_caller_without_the_extension_gets_a_reply_with_the_ui_stripped() {
    let cfg = enabled_cfg();
    let reply = busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
        "_meta": {"ui": {"resourceUri": ORIGINAL}, "ui/resourceUri": ORIGINAL, "keep": 1},
        "content": [{"type": "text", "text": "hi"}, {"type": "resource_link", "uri": ORIGINAL}]}}))
    .unwrap();
    let done = rewrite_reply(&reply, "files", "dash", &cfg, false, "bob", 7).unwrap();
    let doc: Value = busbar_contract::json::parse(&done.body).unwrap();
    assert_eq!(doc["result"]["_meta"], json!({"keep": 1}));
    assert_eq!(
        doc["result"]["content"],
        json!([{"type": "text", "text": "hi"}])
    );
    assert!(done.mappings.is_empty());
}

#[test]
fn the_read_asks_the_member_for_the_original_with_the_effective_capability() {
    let cfg = enabled_cfg();
    let mapping = Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    };
    let request = read_request(
        "https://fs.example/rpc",
        &json!(9),
        &mapping,
        &offered().effective(&cfg),
    );
    let body: Value = busbar_contract::json::parse(&request.body).unwrap();
    assert_eq!(body["method"], "resources/read");
    assert_eq!(body["id"], 9);
    assert_eq!(body["params"]["uri"], ORIGINAL);
    assert_eq!(
        body["params"]["_meta"][crate::codec::META_CLIENT_CAPABILITIES],
        json!({"extensions": {EXTENSION: {"mimeTypes": [MIME]}}})
    );
}

#[test]
fn the_member_s_html_is_judged_and_answered_under_the_published_uri() {
    let cfg = enabled_cfg();
    let mapping = Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    };
    let uri = published("bob", 7, "files", ORIGINAL);
    let good =
        busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}))
        .unwrap();
    let done = finish_read(&good, false, &json!(9), &mapping, &uri, &cfg).expect("an answer");
    let doc: Value = busbar_contract::json::parse(&done).unwrap();
    assert_eq!(doc["id"], 9);
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert_eq!(
        doc["result"]["contents"][0]["_meta"]["io.busbar/mutable"],
        true
    );

    let wrong =
        busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": "text/html", "text": "<p>hi</p>"}]}}))
        .unwrap();
    assert!(finish_read(&wrong, false, &json!(9), &mapping, &uri, &cfg).is_err());
    let error = busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 9, "error": {"code": -1, "message": "no"}}),
    )
    .unwrap();
    assert_eq!(
        finish_read(&error, false, &json!(9), &mapping, &uri, &cfg).unwrap_err(),
        "UI resource returned an invalid result."
    );
}

/// A STDIO MEMBER'S UI RESOURCE is read on its channel under the attachment's own id (`<slot>.1`, the id
/// `demux` reads the slot from) and answered to the caller under the caller's id; an answer under any other id
/// is not the read's.
#[test]
fn a_stdio_members_ui_resource_is_read_under_the_channels_id_and_answered_under_the_callers() {
    let cfg = enabled_cfg();
    let mapping = Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    };
    let uri = published("bob", 7, "files", ORIGINAL);
    let request = read_request("", &json!("4.1"), &mapping, &offered());
    let sent: Value = busbar_contract::json::parse(&request.body).unwrap();
    assert_eq!(sent["id"], "4.1");
    assert_eq!(sent["method"], "resources/read");
    let line = busbar_contract::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": "4.1", "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}),
    )
    .unwrap();
    let done = finish_read_as(&line, false, &json!("4.1"), &json!(9), &mapping, &uri, &cfg)
        .expect("an answer");
    let doc: Value = busbar_contract::json::parse(&done).unwrap();
    assert_eq!(doc["id"], 9, "the caller's id");
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert!(
        finish_read_as(&line, false, &json!("5.1"), &json!(9), &mapping, &uri, &cfg).is_err(),
        "another attachment's answer is not this read's"
    );
}

/// AN APPROVED `ui://` RESOURCE IS SERVED AND AN UNAPPROVED ONE IS REFUSED: the same member answer is served
/// under the published URI while the operator's policy approves the resource, and refused once the policy does
/// not (no resource approved, or only another one), so a member cannot serve a UI the operator never approved.
#[test]
fn an_approved_ui_resource_is_served_and_an_unapproved_one_is_refused() {
    let approved = enabled_cfg();
    let mapping = Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    };
    let uri = published("bob", 7, "files", ORIGINAL);
    let answer =
        busbar_contract::json::to_vec(&json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}))
        .unwrap();

    let served = finish_read(&answer, false, &json!(9), &mapping, &uri, &approved).expect("served");
    let doc: Value = busbar_contract::json::parse(&served).unwrap();
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert_eq!(doc["result"]["contents"][0]["text"], "<p>hi</p>");

    let none_approved = AppsCfg {
        enabled: true,
        ..AppsCfg::default()
    };
    assert_eq!(
        finish_read(&answer, false, &json!(9), &mapping, &uri, &none_approved).unwrap_err(),
        "UI resource is not approved"
    );

    let other_approved = AppsCfg {
        enabled: true,
        resources: [(
            "ui://other/x".to_owned(),
            ResourcePolicy {
                digest: None,
                ui: crate::raw::Raw::of(&json!({})),
            },
        )]
        .into_iter()
        .collect(),
        ..AppsCfg::default()
    };
    assert_eq!(
        finish_read(&answer, false, &json!(9), &mapping, &uri, &other_approved).unwrap_err(),
        "UI resource is not approved"
    );
}

/// THE TREE FUNCTIONS THESE REPLACED (54c40cb, verbatim but for their names): the byte functions are
/// compared with them over bodies written as an upstream may write them (whitespace, key order,
/// escapes, repeated keys), as bytes and error text.
mod reference {
    use crate::apps::{self, AppsCfg, Profile};
    use crate::apps_flow::{mapping_for, Listed, Rewritten};
    use busbar_contract::json::{self, JsonValueMutTrait as _, JsonValueTrait as _, Value};

    fn tool_meta(meta: Option<&Value>, legacy: bool) -> Result<Option<Value>, String> {
        Ok(apps::tool_meta(meta, legacy)?
            .map(|ui| crate::codec::wire_json::parse(ui.as_bytes()).expect("a document")))
    }

    /// A `tools/list` answer with each Apps tool's `_meta.ui` stated for this caller: its `resourceUri` published
    /// (and a mapping made) when the member is enabled and the caller declared the extension, the UI metadata
    /// stripped when it did not. A tool of a member that is not enabled is left as it is.
    pub(crate) fn old_project_list<'x>(
        body: &[u8],
        profile: &Profile,
        principal: &str,
        generation: u64,
        tool_of: impl Fn(&str) -> Option<Listed<'x>>,
    ) -> Result<Rewritten, String> {
        let mut wire = json::parse_value(body).map_err(|_| "Invalid Apps tool list")?;
        let mut mappings = Vec::new();
        if let Some(tools) =
            json::pointer_mut(&mut wire, "/result/tools").and_then(Value::as_array_mut)
        {
            for tool in tools {
                let Some(name) = tool.get("name").and_then(Value::as_str).map(str::to_owned) else {
                    continue;
                };
                let Some(listed) = tool_of(&name).filter(|l| l.apps.enabled) else {
                    continue;
                };
                let Some(meta) = tool.get_mut("_meta").and_then(Value::as_object_mut) else {
                    continue;
                };
                if !profile.effective(listed.apps).enabled() {
                    meta.remove(&"ui");
                    meta.remove(&"ui/resourceUri");
                    continue;
                }
                let Some(mut ui) = tool_meta(listed.meta, listed.apps.allow_legacy_resource_meta)?
                else {
                    continue;
                };
                if let Some(original) = ui
                    .get("resourceUri")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    let uri = mapping_for(
                        &mut mappings,
                        principal,
                        generation,
                        listed.server,
                        &name,
                        &original,
                    )
                    .ok_or("The Apps resource could not be published.")?;
                    ui["resourceUri"] = Value::from(uri.as_str());
                }
                meta.insert("ui", ui);
                meta.remove(&"ui/resourceUri");
            }
        }
        Ok(Rewritten {
            body: crate::codec::json(&wire),
            mappings,
        })
    }

    /// Rewrite only the protocol-defined resource references of a `tools/call` answer (`_meta.ui.resourceUri`, a
    /// `resource_link` and an embedded `resource`), never text, HTML or arbitrary tool data. With the extension
    /// off the references are removed; with it on each must be a resource the operator approved for the member.
    pub(crate) fn old_rewrite_reply(
        body: &[u8],
        server: &str,
        tool: &str,
        cfg: &AppsCfg,
        enabled: bool,
        principal: &str,
        generation: u64,
    ) -> Result<Rewritten, String> {
        let mut wire = json::parse_value(body).map_err(|_| "Invalid Apps tool reply")?;
        let mut mappings = Vec::new();
        let mut rewrite = |uri: &mut Value| -> Result<(), String> {
            let Some(original) = uri.as_str().filter(|u| u.starts_with("ui://")) else {
                return Ok(());
            };
            if !cfg.resources.contains_key(original) {
                return Err("Unmapped UI reference in tool reply".into());
            }
            let published =
                mapping_for(&mut mappings, principal, generation, server, tool, original)
                    .ok_or("The Apps resource could not be published.")?;
            *uri = Value::from(published.as_str());
            Ok(())
        };
        if let Some(result) = wire.get_mut("result") {
            if let Some(meta) = result.get_mut("_meta").and_then(Value::as_object_mut) {
                if !enabled {
                    meta.remove(&"ui");
                    meta.remove(&"ui/resourceUri");
                } else {
                    if meta.contains_key(&"ui/resourceUri") {
                        return Err("Flat result UI metadata is unsupported".into());
                    }
                    if let Some(uri) = meta.get_mut(&"ui").and_then(|u| u.get_mut("resourceUri")) {
                        rewrite(uri)?;
                    }
                }
            }
            if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
                if !enabled {
                    content.retain(|c| {
                        !c.get("uri")
                            .or_else(|| json::pointer(c, "/resource/uri"))
                            .and_then(Value::as_str)
                            .is_some_and(|u| u.starts_with("ui://"))
                    });
                } else {
                    for item in content {
                        match item.get("type").and_then(Value::as_str) {
                            Some("resource_link") => {
                                if let Some(uri) = item.get_mut("uri") {
                                    rewrite(uri)?;
                                }
                            }
                            Some("resource") => {
                                if let Some(uri) = json::pointer_mut(item, "/resource/uri") {
                                    rewrite(uri)?;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(Rewritten {
            body: crate::codec::json(&wire),
            mappings,
        })
    }
}

#[test]
fn the_byte_rewriters_answer_as_the_tree_rewriters_did() {
    let cfg = enabled_cfg();
    let off = AppsCfg::default();
    let m = meta();
    let flat = json!({"ui/resourceUri": ORIGINAL, "x": 1});
    let bad_meta = json!({"ui": 5});
    let tool_of = |name: &str| match name {
        "dash" => Some(Listed {
            server: "files",
            apps: &cfg,
            meta: Some(&m),
        }),
        "flat" => Some(Listed {
            server: "files",
            apps: &cfg,
            meta: Some(&flat),
        }),
        "bad" => Some(Listed {
            server: "files",
            apps: &cfg,
            meta: Some(&bad_meta),
        }),
        "off" => Some(Listed {
            server: "legacy",
            apps: &off,
            meta: Some(&m),
        }),
        _ => None,
    };
    let lists = [
        r#"{ "jsonrpc" : "2.0", "id":1, "result": { "tools": [ {"name":"dash","_meta":{"ui/resourceUri":"ui://dashboard/index.html","ui":{"visibility":["app"],"resourceUri":"ui://dashboard/index.html"},"z":1,"a":"é"}}, {"name":"plain","_meta":{"other":1}}, {"name":"off","_meta":{"ui":{}}} ], "nextCursor":"c", "tools": [ {"name":"dash","_meta":{"ui":{}}} ] } }"#,
        r#"{"result":{"tools":[{"name":"dash","_meta":{"k":1.50}},{"name":"flat","_meta":{"ui/resourceUri":"ui://dashboard/index.html"}},{"name":"dash"},{"name":5,"_meta":{}},{"_meta":{}},{"name":"dash","_meta":[]}]}}"#,
        r#"{"result":{"tools":[{"name":"bad","_meta":{"ui":5}}]}}"#,
        r#"{"result":{"tools":{}}}"#,
        r#"{"result":[]}"#,
        r#"{"result":null}"#,
        r#"{"error":{"code":1}}"#,
        r#"[]"#,
        r#"nope"#,
        r#"{"result":{"tools":[{"name":"dash","_meta":{"ui":{"resourceUri":"https://x"}}}]}}"#,
    ];
    for profile in [offered(), Profile::default()] {
        for body in lists {
            let old = reference::old_project_list(body.as_bytes(), &profile, "bob", 7, tool_of)
                .map(|r| (r.body, r.mappings));
            let new = project_list(body.as_bytes(), &profile, "bob", 7, tool_of)
                .map(|r| (r.body, r.mappings));
            assert_eq!(old, new, "project_list {body}");
        }
    }
    let replies = [
        r#"{ "id":3, "result": { "content":[ {"type":"text","text":"ui://dashboard/index.html"}, {"type":"resource_link","uri":"ui://dashboard/index.html","name":"n"}, {"type":"resource","resource":{"uri":"ui://dashboard/index.html","text":"h"}}, {"type":"resource_link","uri":5}, {"type":"image","uri":"ui://dashboard/index.html"}, {"type":"resource","resource":5} ], "_meta":{"ui":{"resourceUri":"ui://dashboard/index.html"},"k":[1,2]}, "isError":false } }"#,
        r#"{"result":{"_meta":{"ui/resourceUri":"ui://dashboard/index.html"}}}"#,
        r#"{"result":{"_meta":{"ui":{"resourceUri":"ui://other/x"}}}}"#,
        r#"{"result":{"content":[{"type":"resource_link","uri":"ui://other/x"}]}}"#,
        r#"{"result":{"content":[{"uri":"ui://other/x"},{"resource":{"uri":"ui://dashboard/index.html"}},{"uri":3,"resource":{"uri":"ui://dashboard/index.html"}},{"type":"text"}]}}"#,
        r#"{"result":{"content":"x","_meta":"y"}}"#,
        r#"{"result":{"_meta":{"ui":5}}}"#,
        r#"{"result":5}"#,
        r#"{"id":1}"#,
        r#"nope"#,
    ];
    for enabled in [true, false] {
        for body in replies {
            let old = reference::old_rewrite_reply(
                body.as_bytes(),
                "files",
                "dash",
                &cfg,
                enabled,
                "bob",
                7,
            )
            .map(|r| (r.body, r.mappings));
            let new = rewrite_reply(body.as_bytes(), "files", "dash", &cfg, enabled, "bob", 7)
                .map(|r| (r.body, r.mappings));
            assert_eq!(old, new, "rewrite_reply {body} enabled={enabled}");
        }
    }
}

#[test]
fn negotiated_consumers_publish_stable_session_and_profile_addresses() {
    let profile = offered();
    let scope = crate::apps_flow::consumer("bob", "session-one", &profile);
    assert_eq!(
        scope,
        crate::apps_flow::consumer("bob", "session-one", &profile)
    );
    let first = published(&scope, 7, "files", ORIGINAL);
    let second = published(
        &crate::apps_flow::consumer("bob", "session-two", &profile),
        7,
        "files",
        ORIGINAL,
    );
    assert_ne!(first, second);
    let other = Profile::parse(Some(
        &json!({"extensions": {EXTENSION: {"mimeTypes": [MIME, "text/html"]}}}),
    ))
    .unwrap();
    assert_ne!(
        first,
        published(
            &crate::apps_flow::consumer("bob", "session-one", &other),
            7,
            "files",
            ORIGINAL
        )
    );
}

#[test]
fn model_and_negotiated_app_tools_are_callable_in_their_projection() {
    let cfg = enabled_cfg();
    let model = json!({"ui": {"visibility": ["model"]}});
    let app = json!({"ui": {"visibility": ["app"]}});
    assert!(crate::apps_flow::call_visible(
        Some(&model),
        &cfg,
        &Profile::default()
    ));
    assert!(crate::apps_flow::call_visible(
        Some(&model),
        &cfg,
        &offered()
    ));
    assert!(crate::apps_flow::call_visible(Some(&app), &cfg, &offered()));
}
