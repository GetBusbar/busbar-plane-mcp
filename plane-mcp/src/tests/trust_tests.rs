// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust surface's derivations: the digest, the observation, the state, the changes
//! queue and the views.

use busbar_contract::json::json;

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

/// One kernel trust-state item, as `trust.state` answers it.
fn item(name: &str, word: &str, approved: Option<&str>) -> KernelItem {
    KernelItem {
        item: name.to_string(),
        word: word.to_string(),
        approved: approved.map(str::to_string),
    }
}

/// The view's state, in precedence order, and the changes queue on each axis, read off the
/// KERNEL's trust state (ARCHITECT Q3): the plane derives no verdict of its own.
#[test]
fn the_views_state_reads_the_kernels_trust_state_and_the_last_sighting() {
    let digest = tool_digest("read", "reads a file", &schema());
    let approved = [item("read", "approved", Some(&digest))];
    assert_eq!(state(&approved, &Sighting::Never), State::Approved);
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
    let failed = Sighting::Failed("down".to_string());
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
    let view: Value =
        busbar_contract::json::parse_str(&trust_view("fs", &def, &good, &items)).unwrap();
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
        trust_view("fs", &def, &good, &items).starts_with(r#"{"name":"fs","state":"approved","#)
    );
    let health: Value =
        busbar_contract::json::parse_str(&health_view("fs", &Sighting::Never, &items)).unwrap();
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
    assert_eq!(state(&restored, &Sighting::Never), State::Quarantined);
    let health: Value =
        busbar_contract::json::parse_str(&health_view("fs", &Sighting::Never, &restored)).unwrap();
    assert_eq!(
        (&health["state"], &health["serving"]),
        (&json!("quarantined"), &json!(false)),
        "a restored quarantine does not serve: {health}"
    );
    let view: Value =
        busbar_contract::json::parse_str(&trust_view("fs", &def, &Sighting::Never, &restored))
            .unwrap();
    assert_eq!(view["changed"], json!(["read"]), "{view}");
    assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");

    let revoked = [item("read", "new", Some(&digest))];
    for sighting in [Sighting::Never, good] {
        assert_eq!(state(&revoked, &sighting), State::Pending, "{sighting:?}");
        let health: Value =
            busbar_contract::json::parse_str(&health_view("fs", &sighting, &revoked)).unwrap();
        assert_eq!(health["serving"], false, "{health}");
        let view: Value =
            busbar_contract::json::parse_str(&trust_view("fs", &def, &sighting, &revoked)).unwrap();
        assert_ne!(view["capabilities"][0]["status"], "approved", "{view}");
    }
}

#[path = "reported_trust.rs"]
mod reported;

#[test]
fn demoted_capability_keeps_its_approved_digest_visible() {
    let registration = rooted("sha256:old");
    let items = [item("read", "drifted", Some("sha256:old"))];
    let view: Value = busbar_contract::json::parse_str(&trust_view(
        "fs",
        &registration,
        &Sighting::Never,
        &items,
    ))
    .unwrap();
    assert_eq!(view["capabilities"][0]["approved_digest"], "sha256:old");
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
