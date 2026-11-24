// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The catalogue answers as the served engine does: both grants for every capability, the
//! published name, the normalised description, the caching hints, and an approval visible from the
//! generation that carries it and no earlier one.

use busbar_contract::json::{json, Value};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

use super::*;
use crate::tests::everyone;

/// Two servers: `fs` with an approved tool, a pending tool, a renamed tool, a prompt, a resource
/// and a template; `db` with one approved tool.
const SECTION: &[u8] = br#"{
  "fs": {
    "url": "https://mcp.example/fs",
    "pin": {"mechanism": "unpinned"},
    "tools_allow": {
      "read_file": {"schema_hash": "sha256:aa", "description": "Reads <b>a</b> file."},
      "write_file": {},
      "stat": {"schema_hash": "  ", "publish_as": "file_stat"}
    },
    "prompts_allow": {"summarise": {"description": "Summarise."}},
    "resources_allow": {"file:///readme": {"name": "readme", "mime_type": "text/plain", "text": "hi"}},
    "resource_templates_allow": {"file:///logs/{date}": {"name": "log", "text": "log {date}"}}
  },
  "db": {
    "url": "https://mcp.example/db",
    "pin": {"mechanism": "unpinned"},
    "tools_allow": {"query": {"schema_hash": "sha256:bb"}}
  }
}"#;

fn catalogue(generation: u64, section: &[u8]) -> Catalogue {
    Catalogue::build(
        generation,
        &crate::statement::test_support::read_tools_section(section).expect("the section reads"),
    )
}

/// A caller holding exactly `grants`, each `kind:name`.
fn holding(grants: &'static [&'static str]) -> impl Fn(&str, &str) -> bool {
    move |kind, name| grants.contains(&format!("{kind}:{name}").as_str())
}

fn read(bytes: Vec<u8>) -> Value {
    busbar_contract::json::parse(&bytes).expect("a document")
}

fn names(listing: &Value, member: &str, key: &str) -> Vec<String> {
    listing["result"][member]
        .as_array()
        .expect("a list")
        .iter()
        .map(|e| e[key].as_str().expect("a string").to_string())
        .collect()
}

/// Every capability is listed under its published name, in published-name order, pending ones
/// included, and each is rendered as the served engine renders it.
#[test]
fn the_whole_catalogue_is_listed_under_published_names_pending_included() {
    let c = catalogue(1, SECTION);
    let tools = read(c.tools_list(&json!(1), &everyone, |_| false));
    assert_eq!(
        names(&tools, "tools", "name"),
        ["db_query", "file_stat", "fs_read_file", "fs_write_file"]
    );
    let read_file = &tools["result"]["tools"][2];
    assert_eq!(read_file["description"], "Reads a file.");
    assert_eq!(read_file["inputSchema"], json!({"type": "object"}));
    assert_eq!(
        read_file["_meta"],
        json!({"io.busbar/schemaHash": "sha256:aa"})
    );

    assert!(tools["result"]["tools"][3].get("_meta").is_none());
    assert!(tools["result"]["tools"][1].get("_meta").is_none());
    assert_eq!(c.tool("file_stat").map(|t| t.tool.as_str()), Some("stat"));
}

#[test]
fn configured_schemas_are_published_for_the_negotiated_revision() {
    let input = json!({"properties": {"yes": true, "no": false}, "required": ["yes"]});
    let outputs = [
        json!({"type": "object", "properties": {"yes": true}}),
        json!({"type": "array"}),
        json!({"oneOf": [{"type": "number"}, {"type": "string"}]}),
    ];
    for output in outputs {
        let section = json!({"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism":"unpinned"},
            "tools_allow": {"read": {"input_schema": input, "output_schema": output}}}});
        let catalogue = catalogue(1, &crate::codec::json(&section));
        let mut normalized = input.clone();
        normalized["type"] = json!("object");
        let entry = catalogue.tool("fs_read").unwrap();
        assert_eq!(
            busbar_contract::json::parse::<Value>(entry.guarded_schema()).unwrap(),
            normalized
        );
        for &revision in crate::revision::ALL {
            let listing =
                read(catalogue.tools_list_seen(&1, revision, &everyone, |_| false, |_| false));
            let tool = &listing["result"]["tools"][0];
            let mut expected = normalized.clone();
            if revision.has_sessions() {
                expected["properties"] = json!({"yes": {}, "no": {"not": {}}});
            }
            assert_eq!(tool["inputSchema"], expected, "{revision:?}");
            match revision {
                Revision::R2026_07_28 => assert_eq!(tool["outputSchema"], output),
                Revision::R2025_06_18 | Revision::R2025_11_25 if output["type"] == "object" => {
                    assert_eq!(
                        tool["outputSchema"],
                        json!({"type": "object", "properties": {"yes": {}}})
                    );
                }
                _ => assert!(tool.get("outputSchema").is_none(), "{revision:?}"),
            }
        }
    }
}

/// This stored park carries the v1 digest from before input schemas gained a root type at publication.
#[test]
fn a_stored_operator_park_still_matches_its_configured_schema() {
    let bytes = br#"{"digest":"","operator_v1":{"binding":{"contract_digest":"d4be11a62f21b3130da8691ef0ad47ffb3b49c4c669ed0c7df69c12881a5fb38","server":"fs","tool":"read"},"params":{"name":"fs_read","arguments":{}}},"relay":null,"requests":[["where",{"method":"roots/list","params":{}}]],"round":0}"#;
    let binding = crate::tool_tasks::Park::read(bytes)
        .unwrap()
        .operator
        .unwrap();
    let mut section = json!({"fs":{"url":"https://mcp.example/fs","pin":{"mechanism":"unpinned"},
        "tools_allow":{"read":{"schema_hash":"sha256:aa","input_schema":{"properties":{"path":{"type":"string"}}},
        "task_support":"required","task_ask_caller":[{"where":{"method":"roots/list","params":{}}}]}}}});
    let unchanged = catalogue(1, &crate::codec::json(&section));
    let entry = unchanged.tool("fs_read").unwrap();
    assert!(binding.matches(entry, 1));
    assert_eq!(
        crate::tool_tasks::OperatorBinding::capture(entry, 1).as_ref(),
        Some(binding.as_ref())
    );

    // An explicit root type is a different configured v1 contract even though its wire schema is identical.
    section["fs"]["tools_allow"]["read"]["input_schema"]["type"] = json!("object");
    let changed = catalogue(2, &crate::codec::json(&section));
    let explicit = changed.tool("fs_read").unwrap();
    assert_eq!(
        entry.render(Revision::R2026_07_28),
        explicit.render(Revision::R2026_07_28)
    );
    assert!(!binding.matches(explicit, 1));
}

/// Every listing is a complete, cacheable result: the id echoed, `resultType`, and both hints.
#[test]
fn every_listing_is_a_complete_cacheable_result() {
    let c = catalogue(1, SECTION);
    for listing in [
        c.tools_list(&json!("a"), &everyone, |_| false),
        c.prompts_list(&json!("a"), &everyone),
        c.resources_list(&json!("a"), &everyone),
        c.resource_templates_list(&json!("a"), &everyone),
    ] {
        let v = read(listing);
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], "a");
        assert_eq!(v["result"]["resultType"], "complete");
        assert_eq!(v["result"]["cacheScope"], CACHE_SCOPE);
        assert_eq!(v["result"]["ttlMs"], CACHE_TTL_MS);
    }
}

/// Two grants see two different catalogues and a third sees none.
#[test]
fn two_grants_see_two_catalogues_and_a_third_sees_none() {
    let c = catalogue(1, SECTION);
    let fs = holding(&["mcp_server:fs", "mcp_tool:fs_read_file"]);
    let db = holding(&["mcp_server:db", "mcp_tool:db_query"]);
    let none = holding(&[]);
    let list = |admit: &dyn Fn(&str, &str) -> bool| {
        names(
            &read(c.tools_list(&json!(1), &|k, n| admit(k, n), |_| false)),
            "tools",
            "name",
        )
    };
    assert_eq!(list(&fs), ["fs_read_file"]);
    assert_eq!(list(&db), ["db_query"]);
    assert!(list(&none).is_empty());
}

/// The server grant alone reaches nothing, and the capability grant alone reaches nothing: both
/// are asked for every kind of capability.
#[test]
fn the_server_grant_and_the_capability_grant_are_both_required() {
    let c = catalogue(1, SECTION);
    let halves: [&'static [&'static str]; 2] = [
        &["mcp_server:fs"],
        &[
            "mcp_tool:fs_read_file",
            "mcp_tool:fs_summarise",
            "mcp_tool:fs_file:///readme",
            "mcp_tool:fs_file:///logs/{date}",
        ],
    ];
    for half in halves {
        let admit = holding(half);
        assert!(c.tools_for(&admit).is_empty());
        assert!(c.prompts_for(&admit).is_empty());
        assert!(c.resources_for(&admit).is_empty());
        assert!(c.resource_templates_for(&admit).is_empty());
    }
    let prompt = holding(&["mcp_server:fs", "mcp_tool:fs_summarise"]);
    assert_eq!(c.prompts_for(&prompt).len(), 1);

    let resource = holding(&["mcp_server:fs", "mcp_tool:fs_file:///readme"]);
    let listed = read(c.resources_list(&json!(1), &resource));
    assert_eq!(names(&listed, "resources", "uri"), ["file:///readme"]);
    assert_eq!(listed["result"]["resources"][0]["mimeType"], "text/plain");
}

/// A caller reaching no template gets the empty list, never a refusal.
#[test]
fn a_caller_reaching_no_template_gets_an_empty_list() {
    let c = catalogue(1, SECTION);
    let v = read(c.resource_templates_list(&json!(1), &holding(&[])));
    assert_eq!(v["result"]["resourceTemplates"], json!([]));
    let all = read(c.resource_templates_list(&json!(1), &everyone));
    assert_eq!(
        names(&all, "resourceTemplates", "uriTemplate"),
        ["file:///logs/{date}"]
    );
}

/// A quarantined tool is hidden; the verdict is asked only of what the grants admitted.
#[test]
fn a_quarantined_tool_is_hidden_and_only_granted_tools_are_asked() {
    let c = catalogue(1, SECTION);
    let fs = holding(&["mcp_server:fs", "mcp_tool:fs_read_file"]);
    let v = read(c.tools_list(&json!(1), &fs, |t| {
        assert_eq!(
            &*t.namespaced, "fs_read_file",
            "an ungranted tool is never asked"
        );
        true
    }));
    assert_eq!(v["result"]["tools"], json!([]));
}

/// An APPROVAL IS VISIBLE FROM THE GENERATION THAT CARRIES IT, AND NOT BEFORE: the hash an
/// operator approves appears in the listing built over the section that holds it, while the
/// catalogue built before it still lists the tool as pending.
#[test]
fn an_approval_is_visible_from_its_generation_and_not_before() {
    let before = catalogue(1, SECTION);
    let approved = String::from_utf8(SECTION.to_vec()).expect("utf-8").replace(
        r#""write_file": {}"#,
        r#""write_file": {"schema_hash": "sha256:cc"}"#,
    );
    let after = catalogue(2, approved.as_bytes());
    let hash = |c: &Catalogue| {
        read(c.tools_list(&json!(1), &everyone, |_| false))["result"]["tools"][3]
            .get("_meta")
            .cloned()
    };
    assert_eq!(hash(&before), None);
    assert_eq!(
        hash(&after),
        Some(json!({"io.busbar/schemaHash": "sha256:cc"}))
    );
    assert_eq!((before.generation(), after.generation()), (1, 2));
}

#[test]
fn an_empty_section_is_an_empty_registry() {
    let c = catalogue(1, b"");
    assert!(c.is_empty());
    let v = read(c.tools_list(&json!(1), &everyone, |_| false));
    assert_eq!(v["result"]["tools"], json!([]));
    assert!(!catalogue(1, SECTION).is_empty());
}

#[test]
fn uri_template_backtracks_when_a_binding_contains_the_suffix() {
    let bound = match_uri_template("notes://{id}.md", "notes://v1.md.md").unwrap();
    assert_eq!(bound.get("id").map(String::as_str), Some("v1.md"));
    assert!(match_uri_template("notes://{id}.md", "notes://a/b.md").is_none());
}

#[test]
fn resource_lookup_does_not_probe_grants_for_unrelated_uris() {
    let c = catalogue(1, SECTION);
    let absent = c.resource_by_uri(
        &|_, _| panic!("unrelated URI must not request grants"),
        "file:///absent",
    );
    assert!(matches!(absent, Lookup::NotFound));
}

#[test]
fn uri_template_matches_overlapping_literal_suffixes() {
    let bound = match_uri_template("test:///{x}aa{y}", "test:///aaab").unwrap();
    assert_eq!(bound.get("x").map(String::as_str), Some("a"));
    assert_eq!(bound.get("y").map(String::as_str), Some("b"));
}

/// A tool visible to its app only is not listed to a caller whose host does not render the member's Apps, and
/// is listed to one that does (the host keeps it from the model); a model-visible tool is listed to both, and
/// the trust book's hiding wins over either.
#[test]
fn an_app_only_tool_is_listed_to_the_host_that_renders_it_and_to_no_one_else() {
    const APPS: &[u8] = br#"{
      "fs": {
        "url": "https://mcp.example/fs",
        "pin": {"mechanism": "unpinned"},
        "upstream_credentials": "connection",
        "oauth": {"issuer":"https://issuer.test", "resource":"https://mcp.example/fs", "client_id":"public", "redirect_uri":"https://client.test/cb", "authorization_endpoint":"https://issuer.test/authorize", "token_endpoint":"https://issuer.test/token"},
        "apps": {"enabled": true, "resources": {"ui://dash/index.html": {"ui": {}}}},
        "tools_allow": {
          "dash": {"schema_hash": "sha256:aa", "meta": {"ui": {"resourceUri": "ui://dash/index.html", "visibility": ["app"]}}},
          "read": {"schema_hash": "sha256:bb"}
        }
      }
    }"#;
    let mut apps: Value = busbar_contract::json::parse(APPS).unwrap();
    let hash = crate::apps::digest(
        "dash",
        "",
        &json!({}),
        Some(&apps["fs"]["tools_allow"]["dash"]["meta"]),
        false,
    )
    .unwrap();
    apps["fs"]["tools_allow"]["dash"]["schema_hash"] =
        busbar_contract::json::Value::from(hash.as_str());
    let c = Catalogue::build(1, &crate::tests::core_migration::grammar(&apps).unwrap());
    let listed = |app_sees: bool, hide_dash: bool| {
        names(
            &read(c.tools_list_seen(
                &json!(1),
                Revision::R2026_07_28,
                &everyone,
                |t: &ToolEntry| hide_dash && t.tool == "dash",
                |_: &ToolEntry| app_sees,
            )),
            "tools",
            "name",
        )
    };
    assert_eq!(listed(false, false), vec!["fs_read"]);
    assert_eq!(listed(true, false), vec!["fs_dash", "fs_read"]);
    assert_eq!(listed(true, true), vec!["fs_read"]);
    let call_params = crate::raw::Raw::of(&json!({"name": "fs_dash", "arguments": {}}));
    for app_sees in [false, true] {
        let params = crate::raw::Raw::empty_object();
        let discovery_op =
            crate::tool_ops::method_row_for("server/discover").expect("discovery operation");
        let discovery = crate::tool_arrival::Disposition::Request {
            row: discovery_op,
            id: crate::raw::Raw::of(&1),
        };
        let crate::answer::Answer::Here { body, .. } = crate::answer::answer(
            &discovery,
            Revision::R2026_07_28,
            Some(&params),
            &c,
            &everyone,
            |_| false,
            |_| app_sees,
        ) else {
            panic!("discovery is answered locally");
        };
        let doc = read(body);
        assert_eq!(
            doc["result"]["counts"]["tools"],
            json!(listed(app_sees, false).len())
        );

        let mut checked = false;
        let call = crate::call::admit_trusted(
            |name| c.tool_seen(name, |_| app_sees),
            &1,
            Some(&call_params),
            &|_| None,
            &everyone,
            &mut |_| {
                checked = true;
                crate::call::Trust::Verdict(u64::from(busbar_plugin_abi::plane::DISTRUST_NONE))
            },
            &mut |_, _| crate::ask::AskDecision::Proceed,
        );
        assert_eq!(checked, app_sees);
        if app_sees {
            assert!(matches!(call, crate::call::Admission::Go(_)));
        } else {
            let crate::call::Admission::Refused(refusal, _) = call else {
                panic!("app-only tool is hidden");
            };
            assert_eq!(refusal.status, 404);
        }
    }

    assert_eq!(
        names(
            &read(c.tools_list(&json!(1), &everyone, |_| false)),
            "tools",
            "name"
        ),
        vec!["fs_read"],
        "the plain listing is the one no host renders"
    );
}
