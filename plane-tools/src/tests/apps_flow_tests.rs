// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP Apps through the plane: the session-scoped `ui://` URIs a listing publishes, the mapping record that
//! carries them to a read, the read relayed to the member, and the reply references rewritten. The Apps
//! gateway is off unless a member's `apps.enabled` is set and the caller declared the extension; the old
//! door's wanted behaviour, over the pure functions the `Plane` impl drives.

use busbar_plugin_sdk::json::{json, Value};
use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _};

use crate::apps::{AppsCfg, Profile, ResourcePolicy, EXTENSION, MIME};
use crate::apps_flow::{
    finish_read, finish_read_as, project_list, read_request, record_key, rewrite_reply, Listed,
    Mapping, ReadError, Scope, Session, RECORD_PREFIX,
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
    busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "dash", "_meta": {"ui": {"resourceUri": ORIGINAL, "visibility": ["model", "app"]}, "ui/resourceUri": ORIGINAL}},
        {"name": "plain", "_meta": {"other": 1}},
        {"name": "off", "_meta": {"ui": {"resourceUri": ORIGINAL}}}
    ]}}))
    .unwrap()
}

fn session(id: &str) -> Session {
    Session::initialized(
        crate::sessions::SessionId::new(id).expect("a valid id"),
        &offered(),
    )
    .expect("negotiated Apps")
}

fn scope(session: Option<&Session>) -> Scope<'_> {
    Scope {
        session,
        principal: "bob",
        generation: 7,
    }
}

fn mapping() -> Mapping {
    Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    }
}

fn dash_uri(scope: Scope<'_>, cfg: &AppsCfg) -> String {
    scope
        .published(&mapping(), &scope.effective(cfg))
        .expect("published")
}

#[test]
fn a_published_uri_is_stable_and_bound_to_its_publication_identity() {
    let cfg = enabled_cfg();
    let session1 = session("0123456789abcdef0123456789abcdef");
    let session2 = session("abcdef0123456789abcdef0123456789");
    let scope = scope(Some(&session1));
    let mapping = mapping();
    let effective = scope.effective(&cfg);
    let a = dash_uri(scope, &cfg);
    assert!(a.starts_with("ui://busbar/"));
    assert_eq!(Some(a.clone()), scope.published(&mapping, &effective));
    for different in [
        Scope {
            principal: "joe",
            ..scope
        },
        Scope {
            generation: 8,
            ..scope
        },
        Scope {
            session: Some(&session2),
            ..scope
        },
    ] {
        assert_ne!(
            Some(a.as_str()),
            different.published(&mapping, &effective).as_deref()
        );
    }
    for different in [
        Mapping {
            server: "other".into(),
            ..mapping.clone()
        },
        Mapping {
            tool: "another_public_tool".into(),
            ..mapping.clone()
        },
        Mapping {
            original: "ui://dashboard/settings.html".into(),
            ..mapping.clone()
        },
    ] {
        assert_ne!(
            Some(a.as_str()),
            scope.published(&different, &effective).as_deref()
        );
    }
    let mut another_profile = effective.clone();
    another_profile.0.insert("application/example".into());
    assert_ne!(
        Some(a.as_str()),
        scope.published(&mapping, &another_profile).as_deref()
    );
    assert!(!a.contains("bob") && !a.contains("files") && !a.contains("dashboard"));
    assert!(Scope {
        session: None,
        ..scope
    }
    .published(&mapping, &effective)
    .is_none());
}

#[test]
fn only_a_published_uri_names_a_mapping_record() {
    let session = session("0123456789abcdef0123456789abcdef");
    let uri = dash_uri(scope(Some(&session)), &enabled_cfg());
    let key = record_key(&uri).expect("a record key");
    assert!(key.to_string().starts_with(RECORD_PREFIX));
    assert_eq!(record_key("ui://dashboard/index.html"), None);
    assert_eq!(record_key("ui://busbar/short"), None);
    assert_eq!(
        record_key(&format!("ui://busbar/{}", "zz".repeat(32))),
        None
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
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let done = project_list(&listing(), scope, tool_of).expect("projected");
    let doc: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    let tools = doc["result"]["tools"].as_array().unwrap();
    let uri = dash_uri(scope, &cfg);
    assert_eq!(tools[0]["_meta"]["ui"]["resourceUri"], uri);
    assert!(
        tools[0]["_meta"].get("ui/resourceUri").is_none(),
        "the flat key is dropped"
    );
    assert_eq!(tools[1], json!({"name": "plain", "_meta": {"other": 1}}));
    assert_eq!(done.mappings.len(), 1);
    let (key, mapping) = &done.mappings[0];
    assert_eq!(Some(*key), record_key(&uri));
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
fn two_public_tools_sharing_a_resource_get_independent_current_mappings() {
    use crate::catalogue::Catalogue;
    use crate::tools_config::{McpServerDefCfg, ToolAllowCfg, ToolsCfg};

    let mut def: McpServerDefCfg = busbar_plugin_sdk::json::parse_str(
        r#"{"url":"https://mcp.example/files","pin":{"mechanism":"unpinned"}}"#,
    )
    .unwrap();
    def.apps = enabled_cfg();
    for (upstream, alias) in [("dash", None), ("show", Some("open_dashboard"))] {
        def.tools_allow.insert(
            upstream.into(),
            ToolAllowCfg {
                meta: Some(meta()),
                publish_as: alias.map(str::to_owned),
                ..ToolAllowCfg::default()
            },
        );
    }
    let mut config = ToolsCfg::default();
    config.servers.insert("files".into(), def);
    let catalogue = Catalogue::build(7, &config);
    let cfg = &config.servers["files"].apps;
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let body = catalogue.tools_list(&1, &crate::tests::everyone, |_| false);
    let done = project_list(&body, scope, |name| {
        let entry = catalogue.tool(name)?;
        Some(Listed {
            server: &entry.server,
            apps: cfg,
            meta: entry.meta.as_ref(),
        })
    })
    .unwrap();
    // Compare the bounded, per-row path used by the plane with the document rewrite.
    // This checks the actual projection bytes and the mappings published beside them.
    for caller in [
        scope,
        Scope {
            session: None,
            ..scope
        },
    ] {
        let mappings = std::cell::RefCell::new(Vec::new());
        let project = |tool: &crate::catalogue::ToolEntry| {
            crate::apps_flow::list_projection(tool, cfg, caller, &mut mappings.borrow_mut())
        };
        let actual = catalogue
            .list_reply(
                &1,
                crate::catalogue::ListKind::Tools(
                    crate::revision::Revision::R2026_07_28,
                    &|_| false,
                    &|_| false,
                    &project,
                ),
                &crate::tests::everyone,
            )
            .unwrap();
        let expected = project_list(&body, caller, |name| {
            let entry = catalogue.tool(name)?;
            Some(Listed {
                server: &entry.server,
                apps: cfg,
                meta: entry.meta.as_ref(),
            })
        })
        .unwrap();
        assert_eq!(actual, expected.body);
        assert_eq!(mappings.into_inner(), expected.mappings);
    }
    let body: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    let tools = body["result"]["tools"].as_array().unwrap();
    let legacy_tuple = crate::codec::json(&("mcp-apps-uri-v2", "bob", 7, "files", ORIGINAL));
    let former_uri = format!(
        "ui://busbar/{}",
        crate::ask::Hex(crate::digest::sha256(&legacy_tuple).as_ref()),
    );
    assert_eq!(done.mappings.len(), 2);
    assert_ne!(
        tools[0]["_meta"]["ui"]["resourceUri"],
        tools[1]["_meta"]["ui"]["resourceUri"]
    );
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let uri = tool["_meta"]["ui"]["resourceUri"].as_str().unwrap();
        let key = record_key(uri).unwrap();
        let (_, row) = done
            .mappings
            .iter()
            .find(|(stored, _)| stored == &key)
            .unwrap();
        let entry = catalogue.tool(name).unwrap();
        assert_eq!(row.tool, name);
        assert!(scope.matches(uri, row, entry, cfg));
        let other_name = if name == "files_dash" {
            "open_dashboard"
        } else {
            "files_dash"
        };
        let other = catalogue.tool(other_name).unwrap();
        assert!(!scope.matches(uri, row, other, cfg));
        assert!(!scope.matches(&former_uri, row, entry, cfg));
    }
    assert_eq!(&*catalogue.tool("open_dashboard").unwrap().tool, "show");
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
    let done = project_list(&listing(), scope(None), tool_of).unwrap();
    let doc: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    let dash = &doc["result"]["tools"][0]["_meta"];
    assert!(dash.get("ui").is_none() && dash.get("ui/resourceUri").is_none());
    assert!(done.mappings.is_empty());
}

#[test]
fn a_tool_reply_may_reference_only_an_approved_ui_resource() {
    let mut cfg = enabled_cfg();
    let ui = json!({"prefersBorder": true});
    cfg.resources.get_mut(ORIGINAL).unwrap().ui = crate::raw::Raw::of(&ui);
    let html = "<p>Hi, 雪</p>\r\n";
    let resource = json!({
        "uri": ORIGINAL, "mimeType": MIME, "text": html,
        "_meta": {"ui": ui, "upstream": "kept"}
    });
    let reply = busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
    "_meta": {"ui": {"resourceUri": ORIGINAL}},
    "content": [
        {"type": "text", "text": "ui://dashboard/index.html stays text"},
        {"type": "resource_link", "uri": ORIGINAL},
        {"type": "resource", "resource": resource, "annotations": {"audience": ["user"]}}
    ]}}))
    .unwrap();
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let uri = dash_uri(scope, &cfg);
    let done = rewrite_reply(&reply, "files", "dash", &cfg, scope).expect("rewritten");
    let doc: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    assert_eq!(doc["result"]["_meta"]["ui"]["resourceUri"], uri);
    assert_eq!(
        doc["result"]["content"][0]["text"],
        "ui://dashboard/index.html stays text"
    );
    assert_eq!(doc["result"]["content"][1]["uri"], uri);
    let embedded = &doc["result"]["content"][2];
    assert_eq!(embedded["annotations"], json!({"audience": ["user"]}));
    let served = &embedded["resource"];
    assert_eq!(served["uri"], uri);
    assert_eq!(served["text"].as_str().unwrap().as_bytes(), html.as_bytes());
    assert_eq!(served["_meta"]["ui"], ui);
    assert_eq!(served["_meta"]["upstream"], "kept");
    assert_eq!(served["_meta"]["io.busbar/mutable"], true);
    assert_eq!(done.mappings.len(), 1, "one resource, one record");

    let read = busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 4,
        "result": {"contents": [resource]}}))
    .unwrap();
    let read = finish_read(&read, false, &4, &mapping(), &uri, &cfg).unwrap();
    let read: Value = busbar_plugin_sdk::json::parse(&read).unwrap();
    assert_eq!(served, &read["result"]["contents"][0]);

    cfg.max_resource_bytes = html.len() - 1;
    assert_eq!(
        rewrite_reply(&reply, "files", "dash", &cfg, scope).unwrap_err(),
        "UI resource needs exactly one bounded text or blob content"
    );

    let stray = busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
        "content": [{"type": "resource_link", "uri": "ui://other/x"}]}}))
    .unwrap();
    assert_eq!(
        rewrite_reply(&stray, "files", "dash", &cfg, scope).unwrap_err(),
        "Unmapped UI reference in tool reply"
    );
    let flat = busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
        "_meta": {"ui/resourceUri": ORIGINAL}}}))
    .unwrap();
    assert!(rewrite_reply(&flat, "files", "dash", &cfg, scope).is_err());
}

#[test]
fn a_caller_without_the_extension_gets_a_reply_with_the_ui_stripped() {
    let cfg = enabled_cfg();
    let ordinary = json!({"type": "text", "text": "Dashboard ready", "uri": ORIGINAL});
    let reply = busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": 3, "result": {
    "_meta": {"ui": {"resourceUri": ORIGINAL}, "ui/resourceUri": ORIGINAL, "keep": 1},
    "content": [ordinary, {"type": "resource_link", "uri": ORIGINAL}, {
        "type": "resource", "resource": {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>Hi</p>"}
    }]}}))
    .unwrap();
    let done = rewrite_reply(&reply, "files", "dash", &cfg, scope(None)).unwrap();
    let doc: Value = busbar_plugin_sdk::json::parse(&done.body).unwrap();
    assert_eq!(doc["result"]["_meta"], json!({"keep": 1}));
    assert_eq!(doc["result"]["content"], json!([ordinary]));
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
    let body: Value = busbar_plugin_sdk::json::parse(&request.body).unwrap();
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
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let uri = dash_uri(scope, &cfg);
    let good = busbar_plugin_sdk::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}),
    )
    .unwrap();
    let done = finish_read(&good, false, &json!(9), &mapping, &uri, &cfg).expect("an answer");
    let doc: Value = busbar_plugin_sdk::json::parse(&done).unwrap();
    assert_eq!(doc["id"], 9);
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert_eq!(
        doc["result"]["contents"][0]["_meta"]["io.busbar/mutable"],
        true
    );

    let wrong = busbar_plugin_sdk::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": "text/html", "text": "<p>hi</p>"}]}}),
    )
    .unwrap();
    assert!(finish_read(&wrong, false, &json!(9), &mapping, &uri, &cfg).is_err());
    let error = busbar_plugin_sdk::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 9, "error": {"code": -1, "message": "no"}}),
    )
    .unwrap();
    assert_eq!(
        finish_read(&error, false, &json!(9), &mapping, &uri, &cfg).unwrap_err(),
        ReadError::Upstream(-1)
    );
    for response in [
        json!({"jsonrpc":"2.0","id":9,"error":{"code":-1}}),
        json!({"jsonrpc":"2.0","id":9,"error":{"code":-1,"message":null}}),
        json!({"jsonrpc":"2.0","id":9,"error":{"code":"-1","message":"no"}}),
        json!({"jsonrpc":"2.0","id":"9","error":{"code":-1,"message":"no"}}),
    ] {
        let bytes = busbar_plugin_sdk::json::to_vec(&response).unwrap();
        assert_eq!(
            finish_read(&bytes, false, &json!(9), &mapping, &uri, &cfg).unwrap_err(),
            ReadError::Invalid,
            "{response}"
        );
    }
}

/// The member receives the read's own request id. The released response echoes the caller's id.
#[test]
fn a_ui_resource_read_checks_the_upstream_id_and_answers_under_the_callers_id() {
    let cfg = enabled_cfg();
    let mapping = Mapping {
        server: "files".into(),
        tool: "dash".into(),
        original: ORIGINAL.into(),
        generation: 7,
    };
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let uri = dash_uri(scope, &cfg);
    let request = read_request("/mcp", &json!("read-7"), &mapping, &offered());
    let sent: Value = busbar_plugin_sdk::json::parse(&request.body).unwrap();
    assert_eq!(sent["id"], "read-7");
    assert_eq!(sent["method"], "resources/read");
    let line = busbar_plugin_sdk::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": "read-7", "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}),
    )
    .unwrap();
    let done = finish_read_as(
        &line,
        false,
        &json!("read-7"),
        &json!(9),
        &mapping,
        &uri,
        &cfg,
    )
    .expect("an answer");
    let doc: Value = busbar_plugin_sdk::json::parse(&done).unwrap();
    assert_eq!(doc["id"], 9, "the caller's id");
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert!(
        finish_read_as(
            &line,
            false,
            &json!("read-8"),
            &json!(9),
            &mapping,
            &uri,
            &cfg
        )
        .is_err(),
        "another read's answer must be discarded"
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
    let session = session("0123456789abcdef0123456789abcdef");
    let scope = scope(Some(&session));
    let uri = dash_uri(scope, &approved);
    let answer = busbar_plugin_sdk::json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 9, "result": {"contents": [
        {"uri": ORIGINAL, "mimeType": MIME, "text": "<p>hi</p>"}]}}),
    )
    .unwrap();

    let served = finish_read(&answer, false, &json!(9), &mapping, &uri, &approved).expect("served");
    let doc: Value = busbar_plugin_sdk::json::parse(&served).unwrap();
    assert_eq!(doc["result"]["contents"][0]["uri"], uri);
    assert_eq!(doc["result"]["contents"][0]["text"], "<p>hi</p>");

    let none_approved = AppsCfg {
        enabled: true,
        ..AppsCfg::default()
    };
    assert_eq!(
        finish_read(&answer, false, &json!(9), &mapping, &uri, &none_approved).unwrap_err(),
        ReadError::Policy("UI resource is not approved".into())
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
        ReadError::Policy("UI resource is not approved".into())
    );
}

/// THE TREE FUNCTIONS THESE REPLACED (54c40cb, verbatim but for their names): the byte functions are
/// compared with them over bodies written as an upstream may write them (whitespace, key order,
/// escapes, repeated keys), as bytes and error text.
mod reference {
    use crate::apps::{self, AppsCfg};
    use crate::apps_flow::{mapping_for, Listed, Rewritten, Scope};
    use busbar_plugin_sdk::json::{self, JsonValueMutTrait as _, JsonValueTrait as _, Value};

    fn tool_meta(meta: Option<&Value>, legacy: bool) -> Result<Option<Value>, String> {
        Ok(apps::tool_meta(meta, legacy)?
            .map(|ui| crate::codec::wire_json::parse(ui.as_bytes()).expect("a document")))
    }

    /// A `tools/list` answer with each Apps tool's `_meta.ui` stated for this caller: its `resourceUri` published
    /// (and a mapping made) when the member is enabled and the caller declared the extension, the UI metadata
    /// stripped when it did not. A tool of a member that is not enabled is left as it is.
    pub(crate) fn old_project_list<'x>(
        body: &[u8],
        scope: Scope<'_>,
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
                let effective = scope.effective(listed.apps);
                if !effective.enabled() {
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
                        scope,
                        &effective,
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
        scope: Scope<'_>,
    ) -> Result<Rewritten, String> {
        let effective = scope.effective(cfg);
        let enabled = effective.enabled();
        let mut wire = json::parse_value(body).map_err(|_| "Invalid Apps tool reply")?;
        let mut mappings = Vec::new();
        let mut rewrite = |uri: &mut Value| -> Result<(), String> {
            let Some(original) = uri.as_str().filter(|u| u.starts_with("ui://")) else {
                return Ok(());
            };
            if !cfg.resources.contains_key(original) {
                return Err("Unmapped UI reference in tool reply".into());
            }
            let published = mapping_for(&mut mappings, scope, &effective, server, tool, original)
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
fn unaffected_byte_rewrites_answer_as_the_tree_rewriters_did() {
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
    let session = session("0123456789abcdef0123456789abcdef");
    for scope in [scope(Some(&session)), scope(None)] {
        for body in lists {
            let old = reference::old_project_list(body.as_bytes(), scope, tool_of)
                .map(|r| (r.body, r.mappings));
            let new = project_list(body.as_bytes(), scope, tool_of).map(|r| (r.body, r.mappings));
            assert_eq!(old, new, "project_list {body}");
        }
    }
    let replies = [
        r#"{ "id":3, "result": { "content":[ {"type":"text","text":"ui://dashboard/index.html"}, {"type":"resource_link","uri":"ui://dashboard/index.html","name":"n"}, {"type":"resource","resource":{"uri":"https://docs.example/dashboard","text":"h"}}, {"type":"resource_link","uri":5}, {"type":"resource","resource":5} ], "_meta":{"ui":{"resourceUri":"ui://dashboard/index.html"},"k":[1,2]}, "isError":false } }"#,
        r#"{"result":{"_meta":{"ui/resourceUri":"ui://dashboard/index.html"}}}"#,
        r#"{"result":{"_meta":{"ui":{"resourceUri":"ui://other/x"}}}}"#,
        r#"{"result":{"content":[{"type":"resource_link","uri":"ui://other/x"}]}}"#,
        r#"{"result":{"content":[{"type":"text","uri":"https://docs.example/dashboard"},{"type":"text"}]}}"#,
        r#"{"result":{"content":"x","_meta":"y"}}"#,
        r#"{"result":{"_meta":{"ui":5}}}"#,
        r#"{"result":5}"#,
        r#"{"id":1}"#,
        r#"nope"#,
    ];
    for scope in [scope(Some(&session)), scope(None)] {
        for body in replies {
            let old = reference::old_rewrite_reply(body.as_bytes(), "files", "dash", &cfg, scope)
                .map(|r| (r.body, r.mappings));
            let new = rewrite_reply(body.as_bytes(), "files", "dash", &cfg, scope)
                .map(|r| (r.body, r.mappings));
            assert_eq!(old, new, "rewrite_reply {body}");
        }
    }
}
