// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::client::jsonrpc::tools_list;
use crate::connections::AuthorizationBinding;
use serde_json::json;

fn binding() -> AuthorizationBinding {
    AuthorizationBinding {
        issuer: "https://issuer.test".into(),
        resource: "https://upstream.test/mcp".into(),
        redirect_uri: "https://busbar.test/callback".into(),
        client_id: "public-client".into(),
    }
}
fn activate(plane: &McpDoor, caller: &str) -> DiscoveryKey {
    table(plane, |t| {
        let key = key(caller, "server");
        t.grant_consent(key.clone(), binding(), ["read".into()].into())
            .unwrap();
        let a = t
            .begin_authorization(&key, [1; 32], [2; 32], 1000, 5000)
            .unwrap();
        let p = t
            .consume_callback(&key, &a.state, &binding(), 1100)
            .unwrap();
        t.complete_authorization(p, 1200, 10000).unwrap();
        t.discovery_key(&key, 1200).unwrap()
    })
}
fn sighting(tool: &str) -> PublishedList {
    let result = json!({"tools":[{"name":tool,"inputSchema":{"type":"object"}}]});
    let response = busbar_contract::abi::sdk::exchange::ExchangeResponse {
        status: 200,
        reason: None,
        fields: vec![],
        body: busbar_contract::jsonrpc::result_bytes(b"1", &crate::codec::json(&result)),
    };
    PublishedList {
        generation: 1,
        sighting: std::sync::Arc::new(sighting_of(Ok(response), 1)),
    }
}
#[test]
fn user_discovery_never_uses_another_credentials_cache_or_global_sighting() {
    let plane = McpDoor::default();
    let bob = activate(&plane, "bob-key");
    let joe = activate(&plane, "joe-key");
    assert_ne!(bob.session_key(), joe.session_key());
    plane.connection_lists.insert(bob, sighting("bob_private"));
    plane.connection_lists.insert(joe, sighting("joe_private"));
    let bob_list = list(&plane, "bob-key", "server", 2000);
    let crate::trust::Sighting::Seen(bob) = &*bob_list.sighting else {
        panic!("Bob discovery")
    };
    assert!(bob.capabilities.contains_key("bob_private"));
    assert!(!bob.capabilities.contains_key("joe_private"));
    assert!(matches!(
        *list(&plane, "other-key", "server", 2000).sighting,
        crate::trust::Sighting::Never
    ));
    assert!(plane.sightings.with_all(|s| s.is_empty()));
}
#[test]
fn expiry_revocation_and_refresh_fence_cache_and_sessions() {
    let plane = McpDoor::default();
    let before = activate(&plane, "bob");
    plane
        .connection_lists
        .insert(before.clone(), sighting("private"));
    assert!(matches!(
        *list(&plane, "bob", "server", 10000).sighting,
        crate::trust::Sighting::Never
    ));
    let after = table(&plane, |t| {
        let k = key("bob", "server");
        let p = t.begin_refresh(&k, 2000, 5000).unwrap();
        t.complete_refresh(p, 2100, 20000).unwrap();
        t.discovery_key(&k, 2200).unwrap()
    });
    assert_ne!(before.session_key(), after.session_key());
    assert!(matches!(
        *list(&plane, "bob", "server", 2200).sighting,
        crate::trust::Sighting::Never
    ));
    plane.connection_lists.insert(after, sighting("new"));
    table(&plane, |t| t.revoke(&key("bob", "server")).unwrap());
    assert!(matches!(
        *list(&plane, "bob", "server", 2200).sighting,
        crate::trust::Sighting::Never
    ));
}
#[test]
fn negotiation_returns_all_hops_to_governed_dispatch_without_a_connector() {
    let plane = McpDoor::default();
    let mut n = door_sessions::Negotiating::begin(
        &plane,
        "server",
        "bob-revision-1",
        tools_list("https://upstream.test/mcp", 1, None),
    );
    let door_sessions::Governed::Send(init) =
        n.governed_answer(&plane, "server", 400, vec![], vec![])
    else {
        panic!("must negotiate through governed emit")
    };
    let v: Value = serde_json::from_slice(&init.body).unwrap();
    assert_eq!(v["method"], "initialize");
    assert_eq!(init.url, "https://upstream.test/mcp");
    // Even an upstream auth refusal never falls back to an unauthenticated connector.
    let mut refused = door_sessions::Negotiating::begin(
        &plane,
        "server",
        "bob",
        tools_list("https://upstream.test/mcp", 1, None),
    );
    assert!(matches!(
        refused.governed_answer(&plane, "server", 401, vec![], vec![]),
        door_sessions::Governed::Done(door_sessions::Negotiated::Answer(401, ..))
    ));
}
#[test]
fn token_parser_captures_credentials_and_sanitizes_bad_token_values() {
    let token=busbar_contract::abi::sdk::cred::json_reply::<TokenReply>(br#"{"access_token":"access-secret","refresh_token":"refresh-secret","token_type":"Bearer","expires_in":60}"#).unwrap();
    assert!(!token.access_token.is_empty());
    assert!(!token.refresh_token.unwrap().is_empty());
    let Err(error) = busbar_contract::abi::sdk::cred::json_reply::<TokenReply>(
        br#"{"access_token":"secret","token_type":"Bearer","expires_in":"do-not-print-me"}"#,
    ) else {
        panic!("bad expiry accepted")
    };
    assert!(!error.to_string().contains("do-not-print-me"));
}
#[test]
fn connection_methods_are_distinct_operations_and_route_only_to_named_member() {
    for method in [
        "connections/authorize",
        "connections/callback",
        "connections/refresh",
        "connections/revoke",
        "connections/discover",
    ] {
        let row = crate::tool_ops::method_row_for(method).unwrap();
        let d = Disposition::Request { row, id: json!(1) };
        let v = json!({"params":{"server":"configured","client_id":"spoofed-client"}});
        assert_eq!(route(&d, Some(&v)), Some("configured"));
        assert_eq!(key("verified", "configured").downstream_client, "verified");
    }
}

/// A `tools/call` unit of `caller` under `held`.
fn call_unit(held: &Arc<Held>) -> CallUnit {
    CallUnit {
        apps_profile: crate::apps::Profile::default(),
        app_read: None,
        key: 1,
        held: Some(Arc::clone(held)),
        disposition: Disposition::Notice {
            method: String::new(),
        },
        params: Some(json!({ "name": "server_read" })),
        framing: None,
        param_fields: Vec::new(),
        ticket: None,
        issued: 0,
        entitled: BTreeMap::new(),
        member: None,
        attempt: 0,
        relay: None,
        pending: None,
        claim: None,
        verified: None,
        joined_fetch: None,
        program: None,
        program_list: None,
        readied: None,
        program_ready: None,
        task: None,
        line: None,
        child_work: ChildWork::default(),
        session: None,
        negotiating: None,
        connection: None,
    }
}

fn connected_held() -> Arc<Held> {
    let section = statement::test_support::read_tools_section(
        br#"{"server": {"url": "https://upstream.test/mcp", "pin": {"mechanism": "unpinned"}}}"#,
    )
    .expect("the section reads");
    Arc::new(Held::of(1, section))
}

/// SP-P4: one `tools/call` step on a per-user connection derives its discovery key once, at the
/// bind; the trust verdict's list and the relay's session partition read it.
#[test]
fn a_connection_step_derives_its_discovery_key_once() {
    let plane = McpDoor::default();
    let held = connected_held();
    let expected = activate(&plane, "bob");
    plane
        .connection_lists
        .insert(expected.clone(), sighting("read"));
    let mut unit = call_unit(&held);
    let ticket = Ticket {
        slot: 1,
        generation: 1,
    };
    let probe = crate::probe::Scope::open();
    // The bind's derivation, carried on the unit's connection as the bind carries it.
    let bound = scoped_key(&plane, "bob", "server", 1300, &held, &unit.apps_profile)
        .expect("the bound connection's key");
    assert_eq!(bound, expected);
    let k = key("bob", "server");
    unit.connection = Some(Unit {
        public: table(&plane, |t| t.get(&k).cloned()).expect("the connection"),
        key: k,
        scope_url: "https://upstream.test/mcp".into(),
        token_url: "https://issuer.test/token".into(),
        phase: Phase::Bound,
        handle: None,
        status: 0,
        bytes: busbar_contract::secure::SecureVec::new(),
        fields: Vec::new(),
        discovery: Some(bound),
    });
    // The trust verdict's list, then the relay's session partition.
    let listed = called_list(&plane, ticket, "bob", &mut unit, &held, "server");
    let parted = partition(&plane, ticket, "bob", &mut unit, "server");
    assert_eq!(
        probe.count(crate::probe::Derive::DiscoveryKey),
        1,
        "SP-P4: the step derives its discovery key once"
    );
    let crate::trust::Sighting::Seen(seen) = &*listed.sighting else {
        panic!("the bound connection's discovery is read")
    };
    assert!(seen.capabilities.contains_key("read"));
    assert_eq!(parted, Some(expected.session_key()));
}
