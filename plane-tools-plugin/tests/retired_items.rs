// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE STATES NO RETIRED ITEM (E01 phase 2, the 1.6.0 retire): read from the describe the loader admitted,
//! the bytes core sees. Who may call a route is its `D_ROUTE_CALLER` class, never an auth mask
//! (`RouteRec.auth` is 0 on every route). Driven through the SDK's safe test host. No `unsafe`.

use busbar_plugin_abi::plane::{self as p, tag};
use busbar_plugin_abi::records::Rec;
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
