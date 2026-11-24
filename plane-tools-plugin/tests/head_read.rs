// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT HEAD FIELDS THIS PLANE READS (SECURITY ABI wave 2, Z2-16 step 0): core lends a plane a client
//! head field only when its describe states it as `D_HEAD_READ` (a lowercase exact name, or a name ending in one
//! `*` as a prefix; at most 64), and never a credential carrier. A plane that states none is lent none.
//! Read from the describe the loader admitted, the bytes core sees. Driven through the SDK's safe test host.

use busbar_plugin_abi::plane::{self, tag};
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;

/// What this plane's code reads, written out by hand from its read sites (session.rs call head, session/flows.rs, session/streams.rs, checks.rs).
const READS: &[&str] = &["accept", "content-type", "last-event-id", "mcp-*", "origin"];

/// The eight head fields the engine used to hard-code by name (`CLIENT_CREDENTIAL_FIELDS` of the kernel's
/// plane port): every one a credential carrier. They were a deny-list, so none is a field a plane reads: the
/// allow-list this plane states must never name one of them exactly (a prefix may cover a family that holds
/// one, `x-goog-*` and `x-goog-api-key`; core withholds the carrier whatever a prefix states).
const ENGINE_FORMER_LITERALS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-amz-security-token",
    "x-admin-token",
];

fn stated() -> Vec<String> {
    let harness =
        Harness::admit_linked(&busbar_plane_tools::PLUGIN, FakeNeeds::new()).expect("admitted");
    harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image has a describe")
        .items
        .into_iter()
        .filter(|(t, _)| *t == tag::D_HEAD_READ)
        .map(|(_, body)| String::from_utf8(body).expect("a D_HEAD_READ body is text"))
        .collect()
}

#[test]
fn the_describe_states_exactly_the_head_fields_the_plane_reads() {
    let mut stated = stated();
    let mut reads: Vec<String> = READS.iter().map(|s| (*s).to_owned()).collect();
    stated.sort();
    reads.sort();
    assert_eq!(
        stated, reads,
        "D_HEAD_READ is exactly the fields the code reads"
    );
}

#[test]
fn every_stated_name_is_legal_unique_and_within_the_limit() {
    let stated = stated();
    assert!(stated.len() <= 64, "at most 64 D_HEAD_READ items");
    for name in &stated {
        assert!(
            plane::head_read_ok(name),
            "{name} is not a legal D_HEAD_READ body"
        );
    }
    let mut sorted = stated.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        stated.len(),
        "a D_HEAD_READ name is stated twice"
    );
}

/// Review item (f): the engine's former literals are all credential carriers, which core never lends. The plane
/// states none of them exactly, so the stated set is disjoint from the deny-list the engine used to hold.
#[test]
fn the_plane_states_no_credential_carrier_the_engine_used_to_name() {
    let stated = stated();
    for carrier in ENGINE_FORMER_LITERALS {
        assert!(
            !stated.iter().any(|name| name == carrier),
            "{carrier} is a credential carrier: core never lends it, a plane never states it"
        );
    }
}
