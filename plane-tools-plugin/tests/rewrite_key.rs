// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REWRITE KEYS THIS PLANE APPLIES (SECURITY, PT2b F13G, Z2-35 old-key bypass): core hands a plane a hook's
//! REWRITE only when it is one JSON object whose every top-level key the plane states as `D_REWRITE_KEY`, and a
//! plane that states none takes no REWRITE. Read from the describe the loader admitted, the bytes core sees.

use busbar_plugin_sdk::plane::tag;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;

/// What `call::rewritten` reads, written out by hand.
const APPLIES: &[&str] = &["messages"];

#[test]
fn the_describe_states_exactly_the_rewrite_keys_the_plane_applies() {
    let harness =
        Harness::admit_linked(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("admitted");
    let stated: Vec<String> = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image has a describe")
        .items
        .into_iter()
        .filter(|(t, _)| *t == tag::D_REWRITE_KEY)
        .map(|(_, body)| String::from_utf8(body).expect("a D_REWRITE_KEY body is text"))
        .collect();
    assert_eq!(
        stated, APPLIES,
        "D_REWRITE_KEY is exactly the keys the rewrite applies"
    );
}
