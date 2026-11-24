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
        &["mcp_tool:fs_read_file", "mcp_tool:fs_summarise"],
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
    let c = catalogue(1, &busbar_contract::json::to_vec(&apps).unwrap());
    let listed = |app_sees: bool, hide_dash: bool| {
        names(
            &read(c.tools_list_seen(
                &json!(1),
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

#[test]
fn watch_fingerprints_are_built_from_the_exact_listed_rows() {
    let c = catalogue(1, SECTION);
    let expected = [
        c.tools
            .values()
            .map(|t| row_fingerprint(&t.render()))
            .collect::<Vec<_>>(),
        c.prompts
            .values()
            .map(|p| row_fingerprint(&p.render()))
            .collect(),
        c.resources
            .values()
            .map(|r| row_fingerprint(&r.render()))
            .collect(),
        c.resource_templates
            .values()
            .map(|t| row_fingerprint(&t.render()))
            .collect(),
    ];
    let all = c.change_keys_visible(&everyone, &|_| false, [true; 3]);
    for (cached, expected) in c.list_fingerprints.iter().zip(expected) {
        assert_eq!(cached.0.get().unwrap().as_ref(), expected.as_slice());
    }
    assert_eq!(all, c.change_keys_visible(&everyone, &|_| false, [true; 3]));
    assert_eq!(
        [0; 3],
        c.change_keys_visible(&everyone, &|_| false, [false; 3])
    );
    let hidden = c.change_keys_visible(&everyone, &|_| true, [true; 3]);
    let denied = c.change_keys_visible(&|_, _| false, &|_| false, [true; 3]);
    assert_eq!(hidden[0], denied[0]);
    assert_ne!(all[0], hidden[0]);
    assert_eq!(&all[1..], &hidden[1..]);
}

#[test]
fn watch_fingerprints_initialize_only_watched_families_and_clones_start_cold() {
    let c = catalogue(1, SECTION);
    let cold = c.clone();
    assert!(c
        .list_fingerprints
        .iter()
        .all(|cache| cache.0.get().is_none()));
    c.change_keys_visible(&everyone, &|_| false, [false; 3]);
    assert!(c
        .list_fingerprints
        .iter()
        .all(|cache| cache.0.get().is_none()));
    c.change_keys_visible(&everyone, &|_| false, [true, false, false]);
    assert!(c.list_fingerprints[0].0.get().is_some());
    assert!(c.list_fingerprints[1..]
        .iter()
        .all(|cache| cache.0.get().is_none()));
    let first = c.list_fingerprints[0].0.get().unwrap().as_ptr();
    c.change_keys_visible(&everyone, &|_| false, [true, false, false]);
    assert_eq!(first, c.list_fingerprints[0].0.get().unwrap().as_ptr());
    assert_eq!(
        c, cold,
        "derived cache hydration must not affect catalogue equality"
    );
    let cloned = c.clone();
    assert_eq!(c, cloned);
    assert!(cloned
        .list_fingerprints
        .iter()
        .all(|cache| cache.0.get().is_none()));
    c.change_keys_visible(&everyone, &|_| false, [false, true, false]);
    assert!(c.list_fingerprints[1].0.get().is_some());
    assert!(c.list_fingerprints[2..]
        .iter()
        .all(|cache| cache.0.get().is_none()));
    c.change_keys_visible(&everyone, &|_| false, [false, false, true]);
    assert!(c
        .list_fingerprints
        .iter()
        .all(|cache| cache.0.get().is_some()));
}

#[test]
fn hydrated_fingerprints_do_not_render_rows_again() {
    let cache = RowFingerprints::default();
    let rendered = std::cell::Cell::new(0);
    let rows = || {
        rendered.set(rendered.get() + 1);
        std::iter::once(json!({"name": "one"}))
    };
    let first = cache.get(rows);
    assert_eq!(rendered.get(), 1);
    assert_eq!(first, cache.get(rows));
    assert_eq!(rendered.get(), 1);
}

#[test]
fn uri_template_binds_every_segment_of_a_long_path() {
    let mut template = String::from("notes://root");
    let mut uri = template.clone();
    let mut expected = BTreeMap::new();
    for index in 0..66 {
        let key = format!("p{index}");
        let value = format!("é{index}");
        template.push_str(&format!("/{{{key}}}"));
        uri.push_str(&format!("/{value}"));
        expected.insert(key, value);
    }
    assert_eq!(match_uri_template(&template, &uri), Some(expected));
}
