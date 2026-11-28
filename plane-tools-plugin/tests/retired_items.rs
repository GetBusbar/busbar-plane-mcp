// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE STATES NO RETIRED ITEM (E01 phase 2, the 1.6.0 retire): read from the describe the loader admitted,
//! the bytes core sees. Who may call a route is its `D_ROUTE_CALLER` class, never an auth mask
//! (`RouteRec.auth` is 0 on every route). Driven through the SDK's safe test host. No `unsafe`.

use busbar_plugin_sdk::plane::{self as p, tag};
use busbar_plugin_sdk::records::Rec;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use std::collections::BTreeMap;

/// Every kind item of the admitted describe, in order: (tag, body).
fn described() -> Vec<(u16, Vec<u8>)> {
    let harness =
        Harness::admit_linked(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("admitted");
    harness
        .registry()
        .described(harness.identity())
        .expect("describe")
        .items
        .iter()
        .map(|(t, b)| (*t, b.to_vec()))
        .collect()
}

/// Every route states `RouteRec.auth` 0 and exactly one `D_ROUTE_CALLER`, a class core defines.
#[test]
fn every_route_states_a_caller_class_and_no_auth_mask() {
    let items = described();
    let mut routes = Vec::new();
    let mut classes: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (t, body) in &items {
        if *t == tag::D_ROUTE {
            let (rec, _) = Rec { tag: *t, body }
                .pod_tail::<p::RouteRec>()
                .expect("a RouteRec");
            assert_eq!(rec.auth, 0, "route {}: an auth mask", rec.route);
            routes.push(rec.route);
        } else if *t == tag::D_ROUTE_CALLER {
            let (rec, tail) = Rec { tag: *t, body }
                .pod_tail::<p::RouteCallerRec>()
                .expect("a RouteCallerRec");
            assert!(tail.is_empty(), "route {}", rec.route);
            classes.entry(rec.route).or_default().push(rec.class);
        }
    }
    assert!(!routes.is_empty(), "the plane states its routes");
    for route in &routes {
        let stated = classes.get(route).map(Vec::as_slice).unwrap_or_default();
        assert_eq!(stated.len(), 1, "route {route}: one D_ROUTE_CALLER");
        assert!(
            [p::CALLER_HOLDER, p::CALLER_ANYONE, p::CALLER_SIGNED].contains(&stated[0]),
            "route {route}: class {}",
            stated[0]
        );
    }
    assert_eq!(
        classes.keys().copied().collect::<Vec<_>>(),
        {
            let mut sorted = routes.clone();
            sorted.sort_unstable();
            sorted
        },
        "a D_ROUTE_CALLER names a declared route"
    );
}

/// The describe tags 1.6.0 retires that a plane could state at the top level, by number (the names leave the
/// ABI with the retire): `D_ROUTE_CRED_HEADER` 0x018E (a signed route's carrier is its bound auth instance's
/// `D_CARRIER`), `D_ROUTE_CHALLENGE` 0x019B (core answers the 401 and serves the RFC 9728 document itself), and
/// `D_DIALECT` 0x0181 (succeeded by `D_PROVIDER_PROTOCOL`), `D_DIALECT_AUTH` 0x0186 and the `DA_*` rows
/// 0x0187..=0x018D (gone: a keyed member's outbound binding is its `auth:`, never a plane row).
const RETIRED_DESCRIBE_TAGS: &[(u16, &str)] = &[
    (0x0181, "D_DIALECT"),
    (0x0186, "D_DIALECT_AUTH"),
    (0x0187, "DA_KEY_HEADER"),
    (0x0188, "DA_OWN_HEADER"),
    (0x0189, "DA_PASSTHROUGH_HEADER"),
    (0x018A, "DA_FAMILY"),
    (0x018B, "DA_SIGN_SERVICE"),
    (0x018C, "DA_REGION_AFTER"),
    (0x018D, "DA_REGION_DEFAULT"),
    (0x018E, "D_ROUTE_CRED_HEADER"),
    (0x019B, "D_ROUTE_CHALLENGE"),
];

/// No route states a challenge or a credential header, and no retired describe tag appears at all: the 401 and
/// its protected-resource document are core's.
#[test]
fn the_describe_states_no_retired_tag_and_no_route_challenge() {
    let items = described();
    for (number, name) in RETIRED_DESCRIBE_TAGS {
        assert!(
            items.iter().all(|(t, _)| t != number),
            "the plane states the retired {name} ({number:#06x})"
        );
    }
    // And none the ABI itself lists as retired for the plane kind.
    for (t, _) in &items {
        assert!(
            !p::RETIRED_TAGS.contains(t),
            "the plane states the retired tag {t:#06x}"
        );
    }
    assert!(
        items.iter().any(|(t, _)| *t == tag::D_ROUTE),
        "the scan reads the plane's routes"
    );
}

/// The plane's one provider protocol word is stated in the successor item, `D_PROVIDER_PROTOCOL`.
#[test]
fn the_provider_protocol_word_is_stated_in_the_successor_item() {
    let words: Vec<Vec<u8>> = described()
        .into_iter()
        .filter(|(t, _)| *t == tag::D_PROVIDER_PROTOCOL)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(words, [b"mcp".to_vec()]);
}

/// The route challenge left the plane, so the plane names the resource it is by its mount (D_MOUNT, stated once,
/// `/mcp`): core binds the endpoint to `<public_url>/mcp` when no `canonical_uri` is written. Without it the seat
/// is bound to no audience and a key minted for `<public_url>/mcp` is refused 401 at the endpoint.
#[test]
fn the_describe_states_the_mcp_mount_once() {
    let mounts: Vec<Vec<u8>> = described()
        .into_iter()
        .filter(|(t, _)| *t == tag::D_MOUNT)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(mounts, [b"/mcp".to_vec()], "one D_MOUNT naming `/mcp`");
    assert_eq!(tag::D_MOUNT, 0x01B4);
}
