// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};

use super::*;

#[test]
fn a_present_nonstring_description_is_refused_not_hashed_as_absent() {
    for description in [json!(null), json!(false), json!(3), json!([]), json!({})] {
        assert!(observe(&json!({"tools":[{"name":"read","description":description}]})).is_err());
    }
    assert!(observe(&json!({"tools":[{"name":"read"}]})).is_ok());
    assert!(observe(&json!({"tools":[{"name":"read","description":""}]})).is_ok());
}

#[test]
fn a_non_object_input_schema_cannot_be_sighted() {
    for schema in [
        json!(null),
        json!(false),
        json!(7),
        json!("object"),
        json!([]),
    ] {
        let page = json!({"tools": [{"name":"read", "inputSchema": schema}]});
        assert!(validate_tools(&page).is_err());
        assert!(observe(&page).is_err());
    }
    assert_eq!(
        observe(&json!({"tools":[{"name":"read"}]})),
        observe(&json!({"tools":[{"name":"read","inputSchema":{}}]})),
    );
}

#[test]
fn a_previously_demoted_approved_tool_can_be_removed_from_the_live_catalogue() {
    let digest = tool_digest("read", "", &json!({}));
    let offered = seen(json!([{"name":"write"}]));
    for state in ["drifted", "quarantined"] {
        let items = [item("read", state, Some(&digest))];
        let changes = drift(&items, &offered);
        assert_eq!(changes.removed, ["read"]);
        assert!(changes.changed.is_empty());
        assert_eq!(drift(&items, &never()).changed, ["read"]);
    }
}

#[test]
fn the_last_kernel_row_decides_whether_a_missing_tool_is_reported_once() {
    let digest = tool_digest("read", "", &json!({}));
    let registration = rooted(&digest);
    let offered = seen(json!([{"name":"write"}]));
    let approved = item("read", "approved", Some(&digest));
    let demoted = item("read", "drifted", Some(&digest));
    let revoked = item("read", "new", Some(&digest));

    for (rows, expected) in [
        ([approved, demoted], json!(["read"])),
        ([demoted, revoked], json!([])),
    ] {
        let view: Value =
            busbar_plugin_sdk::json::parse(&trust_view("fs", &registration, &offered, &rows))
                .unwrap();
        assert_eq!(view["removed"], expected);
    }
}

fn def(doc: Value) -> McpServerDefCfg {
    busbar_plugin_sdk::json::from_value(&doc).expect("a registration")
}

fn schema() -> Value {
    json!({ "type": "object", "properties": { "path": { "type": "string" } } })
}

fn rooted(hash: &str) -> McpServerDefCfg {
    def(json!({
        "url": "https://fs.example/rpc",
        "pin": { "mechanism": "cert_spki", "key": "sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" },
        "tools_allow": { "read": { "schema_hash": hash }, "write": {} }
    }))
}

fn seen(tools: Value) -> Sighting {
    Sighting::Seen(observe(&json!({ "tools": tools })).expect("a tool list"))
}

#[test]
fn the_digest_frames_its_parts_and_reads_the_schema_canonically() {
    let a = tool_digest("read", "reads", &json!({"a": 1, "b": [true, null]}));
    let b = tool_digest("read", "reads", &json!({"b": [true, null], "a": 1}));
    assert_eq!(a, b, "key order is not drift");
    assert!(a.starts_with("sha256:") && a.len() == 7 + 64, "{a}");
    assert_ne!(
        a,
        tool_digest("read", "reads!", &json!({"a": 1, "b": [true, null]}))
    );
    assert_ne!(
        a,
        tool_digest("rea", "dreads", &json!({"a": 1, "b": [true, null]}))
    );
    assert_eq!(
        canonical_json(&json!({"z": {"y": 1, "x": "q\""}, "a": []})),
        r#"{"a":[],"z":{"x":"q\"","y":1}}"#
    );
}

#[test]
fn an_observation_is_read_strictly() {
    assert!(observe(&json!({})).is_err());
    assert!(observe(&json!({ "tools": [ { "description": "x" } ] })).is_err());
    assert!(observe(&json!({ "tools": [ { "name": " " } ] })).is_err());
    let obs = observe(&json!({ "tools": [ { "name": "read" } ] })).unwrap();
    assert_eq!(
        obs.capabilities["read"],
        tool_digest("read", "", &json!({}))
    );
}

fn never() -> Sighting {
    Sighting::Never
}

fn item<'a>(name: &'a str, word: &'static str, approved: Option<&str>) -> KernelItem<'a> {
    let bytes = |digest: &str| -> &'static [u8] {
        let hex = digest.strip_prefix("sha256:").expect("a sha256 digest");
        let bytes: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        Box::leak(bytes.into_boxed_slice())
    };
    KernelItem {
        item: name,
        word,
        approved: approved.map(bytes),
    }
}

#[test]
fn the_views_state_reads_the_kernels_trust_state_and_the_last_sighting() {
    let digest = tool_digest("read", "reads a file", &schema());
    let approved = [item("read", "approved", Some(&digest))];
    assert_eq!(state(&approved, &never()), State::Approved);
    let good =
        seen(json!([{ "name": "read", "description": "reads a file", "inputSchema": schema() }]));
    let same = [item("read", "same", Some(&digest))];
    assert_eq!(state(&same, &good), State::Approved);
    let pulled = seen(json!([
        { "name": "read", "description": "reads a file", "inputSchema": { "type": "object" } },
        { "name": "extra" }
    ]));

    let drifted = [item("read", "drifted", Some(&digest))];
    assert_eq!(state(&drifted, &pulled), State::Quarantined);
    let d = drift(&drifted, &pulled);
    assert_eq!(
        (d.changed, d.added, d.removed),
        (vec!["read".to_string()], vec!["extra".to_string()], vec![])
    );

    assert_eq!(
        state(&same, &pulled),
        State::Quarantined,
        "`extra` is still added"
    );
    assert!(drift(&same, &pulled).changed.is_empty());
    let failed: Sighting = Sighting::Failed("down".to_string());
    assert_eq!(state(&same, &failed), State::Error);
    assert_eq!(state(&[], &good), State::Pending);
    assert_eq!(state(&[item("read", "new", None)], &good), State::Pending);
    let gone = seen(json!([]));
    assert_eq!(drift(&same, &gone).removed, vec!["read".to_string()]);
}

#[test]
fn the_views_render_the_served_engines_fields_in_its_order() {
    let digest = tool_digest("read", "reads a file", &schema());
    let def = rooted(&digest);
    let good =
        seen(json!([{ "name": "read", "description": "reads a file", "inputSchema": schema() }]));
    let items = [item("read", "same", Some(&digest))];
    let view: Value =
        busbar_plugin_sdk::json::parse(&trust_view("fs", &def, &good, &items)).unwrap();
    assert_eq!(
        view,
        json!({
            "name": "fs", "state": "approved", "pin_mechanism": "cert_spki",
            "pin_changed": false, "added": [], "changed": [], "removed": [],
            "observed_tools": 1, "failure": null,
            "capabilities": [
                { "tool": "read", "status": "approved", "approved_digest": digest },
                { "tool": "write", "status": "pending", "approved_digest": null }
            ]
        })
    );
    assert!(
        trust_view("fs", &def, &good, &items).starts_with(br#"{"name":"fs","state":"approved","#)
    );
    let health: Value =
        busbar_plugin_sdk::json::parse(&health_view("fs", &never(), &items)).unwrap();
    assert_eq!(
        health,
        json!({ "name": "fs", "state": "approved", "serving": true, "contacted": false,
                "failure": null, "observed_tools": 0 })
    );
}

#[test]
fn the_catalogue_hash_is_the_sha256_of_the_name_ordered_lines() {
    assert_eq!(
        catalogue_hash(&Observation::default()),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "nothing observed hashes the empty input"
    );
    let observed = |pairs: &[(&str, &str)]| Observation {
        capabilities: pairs
            .iter()
            .map(|(n, d)| ((*n).to_string(), (*d).to_string()))
            .collect(),
    };

    let both = "sha256:565ff8ab7ea738e662ae1bcc2a51a3cdab3a59a386ef2bb3b3727c15e63470fd";
    assert_eq!(
        catalogue_hash(&observed(&[("read", "sha256:aa"), ("write", "sha256:bb")])),
        both
    );
    assert_eq!(
        catalogue_hash(&observed(&[("write", "sha256:bb"), ("read", "sha256:aa")])),
        both
    );
    assert_ne!(
        catalogue_hash(&observed(&[("read", "sha256:aa"), ("write", "sha256:bc")])),
        both,
        "one capability's digest moved is another catalogue"
    );
}

#[test]
fn the_views_read_the_verdict_the_kernel_enforces() {
    let digest = tool_digest("read", "reads a file", &schema());
    let def = rooted(&digest);
    let good =
        seen(json!([{ "name": "read", "description": "reads a file", "inputSchema": schema() }]));

    let restored = [item("read", "quarantined", Some(&digest))];
    assert_eq!(state(&restored, &never()), State::Quarantined);
    let health: Value =
        busbar_plugin_sdk::json::parse(&health_view("fs", &never(), &restored)).unwrap();
    assert_eq!(
        (&health["state"], &health["serving"]),
        (&json!("quarantined"), &json!(false)),
        "a restored quarantine does not serve: {health}"
    );
    let view: Value =
        busbar_plugin_sdk::json::parse(&trust_view("fs", &def, &never(), &restored)).unwrap();
    assert_eq!(view["changed"], json!(["read"]), "{view}");
    assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");

    let revoked = [item("read", "new", Some(&digest))];
    for sighting in [Sighting::Never, good] {
        assert_eq!(state(&revoked, &sighting), State::Pending, "{sighting:?}");
        let health: Value =
            busbar_plugin_sdk::json::parse(&health_view("fs", &sighting, &revoked)).unwrap();
        assert_eq!(health["serving"], false, "{health}");
        let view: Value =
            busbar_plugin_sdk::json::parse(&trust_view("fs", &def, &sighting, &revoked)).unwrap();
        assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");
    }
}

#[path = "reported_trust.rs"]
mod reported;

#[test]
fn demoted_capability_keeps_its_approved_digest_visible() {
    let old = format!("sha256:{}", "ab".repeat(32));
    let registration = rooted(&old);
    let items = [item("read", "drifted", Some(&old))];
    let view: Value =
        busbar_plugin_sdk::json::parse(&trust_view("fs", &registration, &never(), &items)).unwrap();
    assert_eq!(view["capabilities"][0]["approved_digest"], json!(old));
    assert_eq!(view["capabilities"][0]["status"], "rejected");
}

#[test]
fn page_shape_validation_matches_observation_validation() {
    for page in [
        json!({}),
        json!({"tools":[{"name":"read"},{"name":"read"}]}),
        json!({"tools":[{"name":"read","description":3}]}),
        json!({"tools":[{"name":"read","inputSchema":{"type":"object"}}]}),
    ] {
        assert_eq!(validate_tools(&page), observe(&page).map(|_| ()));
    }
}

/// Reference tree-based trust implementation used for byte-equivalence checks.
mod reference {
    use super::super::{Observation, Sighting, State};
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelItem {
        pub item: String,
        pub word: String,
        pub approved: Option<String>,
    }

    impl KernelItem {
        fn serves(&self) -> bool {
            self.approved.is_some() && (self.word == "approved" || self.word == "same")
        }

        fn demoted(&self) -> bool {
            self.word == "drifted" || self.word == "quarantined"
        }
    }

    use crate::tools_config::McpServerDefCfg;
    use busbar_plugin_sdk::json::{self, json, Value};
    crate::use_json_traits!(JsonContainerTrait, JsonValueTrait);
    use std::collections::BTreeMap;

    pub fn old_observe(result: &Value) -> Result<Observation, String> {
        old_validate_tools(result)?;
        let mut capabilities = BTreeMap::new();
        for item in result["tools"].as_array().expect("validated tools") {
            let name = item["name"].as_str().expect("validated name");
            let digest = crate::apps::digest(
                name,
                item.get("description")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                item.get("inputSchema").unwrap_or(&json!({})),
                item.get("_meta"),
                true,
            )?;
            capabilities.insert(name.to_string(), digest);
        }
        Ok(Observation { capabilities })
    }

    pub fn old_validate_tools(result: &Value) -> Result<(), String> {
        visit_tools(result, |_, _, _| {})
    }

    fn visit_tools(
        result: &Value,
        mut visit: impl FnMut(&str, &str, &Value),
    ) -> Result<(), String> {
        let Some(items) = result.get("tools").and_then(Value::as_array) else {
            return Err("the `tools/list` result carries no `tools` array".to_string());
        };
        let mut names = std::collections::BTreeSet::new();
        let empty_schema = json!({});
        for item in items {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                return Err("a `tools/list` entry carries no `name`".to_string());
            };
            if name.trim().is_empty() {
                return Err("a `tools/list` entry carries an empty `name`".to_string());
            }
            let description = match item.get("description").map(Value::as_str) {
                None => "",
                Some(Some(description)) => description,
                Some(None) => {
                    return Err(
                        "a `tools/list` entry carries a `description` that is not a string"
                            .to_string(),
                    )
                }
            };
            if !names.insert(name) {
                return Err("a `tools/list` result repeats a tool name".to_string());
            }
            crate::apps::tool_meta(item.get("_meta"), true)?;
            visit(
                name,
                description,
                item.get("inputSchema").unwrap_or(&empty_schema),
            );
        }
        Ok(())
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Drift {
        pub added: Vec<String>,
        pub changed: Vec<String>,
        pub removed: Vec<String>,
    }

    #[must_use]
    pub fn old_drift(items: &[KernelItem], sighting: &Sighting) -> Drift {
        let Sighting::Seen(obs) = sighting else {
            return Drift {
                changed: items
                    .iter()
                    .filter(|i| i.demoted())
                    .map(|i| i.item.clone())
                    .collect(),
                ..Drift::default()
            };
        };
        let indexed: BTreeMap<_, _> = items
            .iter()
            .map(|item| (item.item.as_str(), item))
            .collect();
        let held = |name: &str| indexed.get(name).copied();
        let mut d = Drift::default();
        for name in obs.capabilities.keys() {
            match held(name) {
                Some(i) if i.demoted() => d.changed.push(name.clone()),
                Some(i) if i.serves() => {}
                _ => d.added.push(name.clone()),
            }
        }
        for i in indexed.values() {
            if (i.serves() || (i.approved.is_some() && i.demoted()))
                && !obs.capabilities.contains_key(&i.item)
            {
                d.removed.push(i.item.clone());
            }
        }
        d
    }

    #[must_use]
    pub fn old_state(items: &[KernelItem], sighting: &Sighting) -> State {
        if matches!(sighting, Sighting::Failed(_)) {
            return State::Error;
        }
        if items.iter().any(KernelItem::demoted) {
            return State::Quarantined;
        }
        if !items.iter().any(KernelItem::serves) {
            return State::Pending;
        }
        let d = old_drift(items, sighting);
        if d.added.is_empty() && d.changed.is_empty() && d.removed.is_empty() {
            State::Approved
        } else {
            State::Quarantined
        }
    }

    fn observed(sighting: &Sighting) -> usize {
        match sighting {
            Sighting::Seen(o) => o.capabilities.len(),
            _ => 0,
        }
    }

    fn failure(sighting: &Sighting) -> Option<&str> {
        match sighting {
            Sighting::Failed(reason) => Some(reason),
            _ => None,
        }
    }

    #[derive(serde::Serialize)]
    struct CapabilityView<'a> {
        tool: &'a str,
        status: &'static str,
        approved_digest: Option<&'a str>,
    }

    #[derive(serde::Serialize)]
    struct TrustView<'a> {
        name: &'a str,
        state: &'static str,
        pin_mechanism: &'static str,
        pin_changed: bool,
        added: Vec<String>,
        changed: Vec<String>,
        removed: Vec<String>,
        observed_tools: usize,
        failure: Option<&'a str>,
        capabilities: Vec<CapabilityView<'a>>,
    }

    #[derive(serde::Serialize)]
    struct HealthView<'a> {
        name: &'a str,
        state: &'static str,
        serving: bool,
        contacted: bool,
        failure: Option<&'a str>,
        observed_tools: usize,
    }

    #[must_use]
    pub fn old_trust_view(
        name: &str,
        def: &McpServerDefCfg,
        sighting: &Sighting,
        items: &[KernelItem],
    ) -> String {
        let d = old_drift(items, sighting);
        let mut capabilities: BTreeMap<&str, CapabilityView<'_>> = items
            .iter()
            .filter_map(|i| {
                let digest = i.approved.as_deref()?;
                Some((
                    i.item.as_str(),
                    CapabilityView {
                        tool: &i.item,
                        status: if i.serves() {
                            "approved"
                        } else if i.demoted() {
                            "rejected"
                        } else {
                            "pending"
                        },
                        approved_digest: Some(digest),
                    },
                ))
            })
            .collect();

        let others = items.iter().map(|i| i.item.as_str());
        for tool in others.chain(def.tools_allow.keys().map(String::as_str)) {
            capabilities.entry(tool).or_insert(CapabilityView {
                tool,
                status: "pending",
                approved_digest: None,
            });
        }
        let view = TrustView {
            name,
            state: old_state(items, sighting).word(),
            pin_mechanism: def.pin.mechanism.token(),

            pin_changed: false,
            added: d.added,
            changed: d.changed,
            removed: d.removed,
            observed_tools: observed(sighting),
            failure: failure(sighting),
            capabilities: capabilities.into_values().collect(),
        };
        json::to_string(&view).unwrap_or_default()
    }

    #[must_use]
    pub fn old_health_view(name: &str, sighting: &Sighting, items: &[KernelItem]) -> String {
        let derived = old_state(items, sighting);
        let view = HealthView {
            name,
            state: derived.word(),
            // The last verdict of a repeated name governs.
            serving: failure(sighting).is_none()
                && items.iter().enumerate().any(|(n, item)| {
                    item.serves() && items[n + 1..].iter().all(|later| later.item != item.item)
                }),
            contacted: !matches!(sighting, Sighting::Never),
            failure: failure(sighting),
            observed_tools: observed(sighting),
        };
        json::to_string(&view).unwrap_or_default()
    }
}

fn lists() -> Vec<Value> {
    let parse = |t: &str| crate::codec::wire_json::parse(t.as_bytes()).expect("a document");
    [
        r#"{"tools":[{"name":"read","description":"reads","inputSchema":{"b":1,"a":[1,2.50]},"_meta":{"ui":{"resourceUri":"ui://x/y","visibility":["app"]}}},{"name":"write"}]}"#,
        r#"{ "tools" : [ {"description":"x","name":"zé","inputSchema":{"type":"object","properties":{"p":{"type":"string"}}}} ] }"#,
        r#"{"tools":[]}"#,
        r#"{"tools":{}}"#,
        r#"{"tools":[1]}"#,
        r#"{"tools":[{"name":5}]}"#,
        r#"{"tools":[{"name":" "}]}"#,
        r#"{"tools":[{"name":"a"},{"name":"a"}]}"#,
        r#"{"tools":[{"name":"a","description":5}]}"#,
        r#"{"tools":[{"name":"a","description":null}]}"#,
        r#"{"tools":[{"name":"a","_meta":{"ui":5}}]}"#,
        r#"{"tools":[{"name":"a","_meta":{"ui/resourceUri":"ui://x/y"}}]}"#,
        r#"{"other":1}"#,
        r#"[]"#,
    ]
    .iter()
    .map(|t| parse(t))
    .collect()
}

#[test]
fn the_byte_readers_answer_as_the_tree_readers_did() {
    for page in lists() {
        assert_eq!(
            reference::old_observe(&page),
            observe(&page),
            "observe {page}"
        );
        assert_eq!(
            reference::old_validate_tools(&page),
            super::validate_tools(&page),
            "validate {page}"
        );
        assert_eq!(
            reference::old_observe(&page),
            observe(&crate::raw::Raw::of(&page)),
            "observe (written) {page}"
        );
    }
}

fn old_items(items: &[KernelItem<'_>]) -> Vec<reference::KernelItem> {
    items
        .iter()
        .map(|i| reference::KernelItem {
            item: i.item.to_string(),
            word: i.word.to_string(),
            approved: i.approved.map(|d| {
                let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
                format!("sha256:{hex}")
            }),
        })
        .collect()
}

#[test]
fn the_lazily_written_views_are_the_tree_views_bytes() {
    let digest = |n: &str| format!("sha256:{}", n.repeat(64));
    let def = rooted(&digest("a"));
    let obs = |names: &[&str]| {
        Sighting::Seen(Observation {
            capabilities: names.iter().map(|n| (n.to_string(), digest("b"))).collect(),
        })
    };
    let sets: Vec<Vec<KernelItem<'_>>> = vec![
        vec![],
        vec![item("read", "same", Some(&digest("a")))],
        vec![
            item("read", "same", Some(&digest("a"))),
            item("write", "drifted", Some(&digest("c"))),
        ],
        vec![
            item("read", "quarantined", Some(&digest("a"))),
            item("extra", "new", None),
        ],
        vec![
            item("read", "approved", Some(&digest("a"))),
            item("read", "drifted", Some(&digest("a"))),
        ],
        vec![
            item("gone", "approved", Some(&digest("a"))),
            item("write", "new", None),
        ],
    ];
    let sightings = [
        Sighting::Never,
        Sighting::Failed("down \"now\"".into()),
        obs(&[]),
        obs(&["read"]),
        obs(&["read", "write", "other"]),
        obs(&["other"]),
    ];
    for items in &sets {
        let old_items = old_items(items);
        for sighting in &sightings {
            assert_eq!(
                reference::old_trust_view("fs", &def, sighting, &old_items).into_bytes(),
                trust_view("fs", &def, sighting, items),
                "trust_view {items:?} {sighting:?}"
            );
            assert_eq!(
                reference::old_health_view("fs", sighting, &old_items).into_bytes(),
                health_view("fs", sighting, items),
                "health_view {items:?} {sighting:?}"
            );
            assert_eq!(
                reference::old_state(&old_items, sighting),
                state(items, sighting)
            );
            let old = reference::old_drift(&old_items, sighting);
            let new = drift(items, sighting);
            assert_eq!(
                (old.added, old.changed, old.removed),
                (new.added, new.changed, new.removed)
            );
        }
    }
}

/// P2-8: a server that also offers a tool nobody approved goes on serving the approved ones, and the
/// health view says so while the state asks for a look.
#[test]
fn an_unapproved_extra_tool_quarantines_the_state_and_not_the_approved_tools() {
    let digest = tool_digest("read", "reads a file", &schema());
    let extra = seen(json!([
        { "name": "read", "description": "reads a file", "inputSchema": schema() },
        { "name": "new", "description": "nobody approved this", "inputSchema": schema() }
    ]));
    let items = [item("read", "approved", Some(&digest))];
    let health: Value = busbar_plugin_sdk::json::parse(&health_view("fs", &extra, &items)).unwrap();
    assert_ne!(health["state"], "approved", "{health}");
    assert_eq!(health["serving"], true, "{health}");
    let failed = Sighting::<Observation>::Failed("down".into());
    let health: Value =
        busbar_plugin_sdk::json::parse(&health_view("fs", &failed, &items)).unwrap();
    assert_eq!(health["serving"], false, "{health}");
}
