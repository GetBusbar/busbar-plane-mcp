// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust surface's derivations: the digest, the observation, the state, the changes
//! queue and the views.

use busbar_contract::json::{json, Value};

use super::*;

#[test]
fn a_present_nonstring_description_is_refused_not_hashed_as_absent() {
    for description in [json!(null), json!(false), json!(3), json!([]), json!({})] {
        assert!(observe(&json!({"tools":[{"name":"read","description":description}]})).is_err());
    }
    assert!(observe(&json!({"tools":[{"name":"read"}]})).is_ok());
    assert!(observe(&json!({"tools":[{"name":"read","description":""}]})).is_ok());
}

fn def(doc: Value) -> McpServerDefCfg {
    busbar_contract::json::from_value(&doc).expect("a registration")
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

/// The digest frames its three parts and reads the schema canonically: key order is not
/// drift, a changed description or schema is.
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

/// A tool list is strict about names and defaults the optional fields, which are hashed at
/// their default.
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

/// No contact yet, of the default observation type.
fn never() -> Sighting {
    Sighting::Never
}

/// One kernel trust-state item, as `trust.state` answers it.
fn item<'a>(name: &'a str, word: &'static str, approved: Option<&str>) -> KernelItem<'a> {
    // The 32 digest bytes of `sha256:<64 hex>`, held for the rest of the test run.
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

/// The view's state, in precedence order, and the changes queue on each axis, read off the
/// KERNEL's trust state (ARCHITECT Q3): the plane derives no verdict of its own.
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

/// The views name every field the served engine's did, in its order.
#[test]
fn the_views_render_the_served_engines_fields_in_its_order() {
    let digest = tool_digest("read", "reads a file", &schema());
    let def = rooted(&digest);
    let good =
        seen(json!([{ "name": "read", "description": "reads a file", "inputSchema": schema() }]));
    let items = [item("read", "same", Some(&digest))];
    let view: Value = busbar_contract::json::parse(&trust_view("fs", &def, &good, &items)).unwrap();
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
    let health: Value = busbar_contract::json::parse(&health_view("fs", &never(), &items)).unwrap();
    assert_eq!(
        health,
        json!({ "name": "fs", "state": "approved", "serving": true, "contacted": false,
                "failure": null, "observed_tools": 0 })
    );
}

/// THE CATALOGUE HASH the kernel's trust book records is the SHA-256 of the observed set,
/// one `name NUL digest LF` line per capability in name order: pinned to the bytes, so a
/// change of framing or order is a different hash.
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

/// THE VIEWS READ THE VERDICT THE KERNEL ENFORCES. After a restart the kernel replays a
/// durable demotion (every item `quarantined`) while the plane has sighted nothing
/// (`Never`), and a revoked counterparty or an unapproved pin answers every item `new`
/// beside the configured digest.
#[test]
fn the_views_read_the_verdict_the_kernel_enforces() {
    let digest = tool_digest("read", "reads a file", &schema());
    let def = rooted(&digest);
    let good =
        seen(json!([{ "name": "read", "description": "reads a file", "inputSchema": schema() }]));

    let restored = [item("read", "quarantined", Some(&digest))];
    assert_eq!(state(&restored, &never()), State::Quarantined);
    let health: Value =
        busbar_contract::json::parse(&health_view("fs", &never(), &restored)).unwrap();
    assert_eq!(
        (&health["state"], &health["serving"]),
        (&json!("quarantined"), &json!(false)),
        "a restored quarantine does not serve: {health}"
    );
    let view: Value =
        busbar_contract::json::parse(&trust_view("fs", &def, &never(), &restored)).unwrap();
    assert_eq!(view["changed"], json!(["read"]), "{view}");
    assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");

    let revoked = [item("read", "new", Some(&digest))];
    for sighting in [Sighting::Never, good] {
        assert_eq!(state(&revoked, &sighting), State::Pending, "{sighting:?}");
        let health: Value =
            busbar_contract::json::parse(&health_view("fs", &sighting, &revoked)).unwrap();
        assert_eq!(health["serving"], false, "{health}");
        let view: Value =
            busbar_contract::json::parse(&trust_view("fs", &def, &sighting, &revoked)).unwrap();
        assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");
    }
}

#[path = "reported_trust.rs"]
mod reported;

#[test]
fn demoted_capability_keeps_its_approved_digest_visible() {
    // The kernel holds a digest as 32 bytes: the view writes it as `sha256:` and 64 hex digits.
    let old = format!("sha256:{}", "ab".repeat(32));
    let registration = rooted(&old);
    let items = [item("read", "drifted", Some(&old))];
    let view: Value =
        busbar_contract::json::parse(&trust_view("fs", &registration, &never(), &items)).unwrap();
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

/// THE TREE FUNCTIONS THESE REPLACED (54c40cb's trust.rs, verbatim but for their names): the byte
/// readers and the lazily written views answer as they did, byte for byte and in the error text.
mod reference {
    use super::super::{Observation, Sighting, State};
    /// One item of the kernel's trust state (`trust.state`): the kernel owns every
    /// approval and every verdict; the plane's views read them, they derive none.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelItem {
        /// The item (the tool, as `tools_allow` names it).
        pub item: String,
        /// Its state word: `new`, `same`, `drifted`, `quarantined` or `approved`.
        pub word: String,
        /// The digest the kernel holds it approved at; `None` = none.
        pub approved: Option<String>,
    }

    impl KernelItem {
        /// The kernel serves it: its word is `approved` or `same` and it holds an approved digest. A
        /// digest beside any other word (`new` for a revoked counterparty or an unapproved pin) is the
        /// configured approval the kernel is not honouring now.
        fn serves(&self) -> bool {
            self.approved.is_some() && (self.word == "approved" || self.word == "same")
        }

        /// The kernel holds it demoted: `drifted`, or `quarantined` (a durable demotion it replayed
        /// after a restart included), whatever the plane last sighted.
        fn demoted(&self) -> bool {
            self.word == "drifted" || self.word == "quarantined"
        }
    }

    use crate::tools_config::McpServerDefCfg;
    use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait as _, Value};
    use std::collections::BTreeMap;

    /// THE OBSERVATION a `tools/list` result carries, or why it is not one. Strict about the shape: a
    /// missing `description` is the empty string and a missing `inputSchema` is `{}`, both hashed at
    /// their defaulted value, so an upstream that later supplies one has drifted.
    ///
    /// # Errors
    ///
    /// The result carries no `tools` array, or an entry with no (or an empty) `name`.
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

    /// Validate a tools page without computing digests which its eventual observation will compute.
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

    /// The changes queue: what the server offers now against what the kernel holds approved.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Drift {
        /// Offered now, approved at nothing.
        pub added: Vec<String>,
        /// Approved, and the kernel holds it drifted (or quarantined): the rug-pull row.
        pub changed: Vec<String>,
        /// Approved, and no longer offered.
        pub removed: Vec<String>,
    }

    /// The changes queue of `sighting` against the kernel's `items`. The verdict on a tool offered at
    /// another digest is the kernel's word, never a comparison here, so a tool the kernel holds demoted
    /// is `changed` with or without a successful sighting (after a restart the plane has sighted
    /// nothing while the kernel replayed the demotion); `added` and `removed` need a sighting.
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
        for i in items {
            if i.serves() && !obs.capabilities.contains_key(&i.item) {
                d.removed.push(i.item.clone());
            }
        }
        d
    }

    /// The view's state, read off the verdict the kernel enforces. Order is precedence: a failed
    /// contact is never reported as trust; a tool the kernel holds demoted is quarantine; nothing the
    /// kernel serves is pending; drift is quarantine.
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

    /// How many tools the last successful sighting carried.
    fn observed(sighting: &Sighting) -> usize {
        match sighting {
            Sighting::Seen(o) => o.capabilities.len(),
            _ => 0,
        }
    }

    /// Why the last contact failed, when it did.
    fn failure(sighting: &Sighting) -> Option<&str> {
        match sighting {
            Sighting::Failed(reason) => Some(reason),
            _ => None,
        }
    }

    /// One capability's standing status, in the trust view.
    #[derive(serde::Serialize)]
    struct CapabilityView<'a> {
        tool: &'a str,
        status: &'static str,
        approved_digest: Option<&'a str>,
    }

    /// THE TRUST VIEW of one registration (`connect` and `changes` answer it), field for field the
    /// served engine's: its name, the derived state, the pin mechanism, the identity axis, the changes
    /// queue, the observation's size, the failure and every capability's standing status in name order.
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

    /// THE HEALTH VIEW (`health` answers it): the one bit a caller polls for, and why.
    #[derive(serde::Serialize)]
    struct HealthView<'a> {
        name: &'a str,
        state: &'static str,
        serving: bool,
        contacted: bool,
        failure: Option<&'a str>,
        observed_tools: usize,
    }

    /// The trust view of registration `name` (`def`) under `sighting` and the kernel's trust state of
    /// it (`items`), serialized in declaration order.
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

    /// The health view of registration `name` under `sighting` and the kernel's trust state of it
    /// (`items`), serialized in declaration order.
    #[must_use]
    pub fn old_health_view(name: &str, sighting: &Sighting, items: &[KernelItem]) -> String {
        let derived = old_state(items, sighting);
        let view = HealthView {
            name,
            state: derived.word(),
            serving: derived == State::Approved,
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
        // the same page as written bytes
        assert_eq!(
            reference::old_observe(&page),
            observe(&crate::raw::Raw::of(&page)),
            "observe (written) {page}"
        );
    }
}

/// The kernel items in the form the tree functions read them.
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
            item("read", "approved", Some(&digest("a"))),
            item("read", "new", None),
            item("gone", "same", Some(&digest("a"))),
            item("gone", "same", Some(&digest("c"))),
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
        let items = items;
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

#[test]
fn normal_operator_views_walk_kernel_items_a_bounded_number_of_times() {
    use std::cell::Cell;

    struct Counted<'a> {
        entries: Vec<KernelItem<'a>>,
        visits: Cell<usize>,
    }
    impl<'a> Items<'a> for Counted<'a> {
        fn items(&self) -> impl Iterator<Item = KernelItem<'a>> {
            self.entries.iter().copied().inspect(|_| {
                self.visits.set(self.visits.get() + 1);
            })
        }
    }

    let names: Vec<_> = (0..128).map(|i| format!("tool-{i:03}")).collect();
    let digest = [0_u8; 32];
    let items = Counted {
        entries: names
            .iter()
            .map(|name| KernelItem {
                item: name,
                word: "same",
                approved: Some(&digest),
            })
            .collect(),
        visits: Cell::new(0),
    };
    let sighting = Sighting::Seen(Observation {
        capabilities: names
            .iter()
            .map(|name| (name.clone(), String::new()))
            .collect(),
    });
    let def = rooted(&format!("sha256:{}", "0".repeat(64)));
    let old = old_items(&items.entries);
    for trust in [false, true] {
        items.visits.set(0);
        let actual = if trust {
            trust_view("fs", &def, &sighting, &items)
        } else {
            health_view("fs", &sighting, &items)
        };
        let expected = if trust {
            reference::old_trust_view("fs", &def, &sighting, &old)
        } else {
            reference::old_health_view("fs", &sighting, &old)
        };
        assert_eq!(actual, expected.into_bytes());
        assert!(
            items.visits.get() <= 10 * names.len(),
            "trust={trust}: {} kernel item visits for {} tools",
            items.visits.get(),
            names.len()
        );
    }
}
