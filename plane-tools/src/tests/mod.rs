// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub(crate) fn everyone(_: &str, _: &str) -> bool {
    true
}

mod admin_tests;
mod apps_flow_tests;
mod child_tests;
pub(crate) mod commit_ops;
mod core_connections;
mod describe_tests;
mod method_inventory_tests;
mod no_auth_vocabulary;
mod projection_tests;
mod roots_tests;
mod sanitize_complexity_tests;
mod settings_schema;
mod wire_format_pins;

#[test]
fn a_positive_verification_ttl_expires_at_its_exact_boundary() {
    let section = crate::statement::test_support::read_tools_section(
        br#"{"fs":{"url":"https://fs.example/mcp","pin":{"mechanism":"unpinned"},"verify_ttl":"1s","tools_allow":{"read":{}}}}"#
    ).expect("registration");
    let freshness = crate::Freshness::of(&section.servers["fs"]);
    let generation = freshness.invalidate().expect("positive ttl");
    freshness.passed(generation, "read", [1; 32], 11);
    assert_eq!(freshness.digest("read", 1_000_000_010), Some([1; 32]));
    assert_eq!(freshness.digest("read", 1_000_000_011), None);

    // Zero TTL skips caching and always returns None.
    let zero_section = crate::statement::test_support::read_tools_section(
        br#"{"fs":{"url":"https://fs.example/mcp","pin":{"mechanism":"unpinned"},"verify_ttl":"0s","tools_allow":{"read":{}}}}"#,
    )
    .expect("registration");
    let zero_freshness = crate::Freshness::of(&zero_section.servers["fs"]);
    assert_eq!(zero_freshness.invalidate(), None);
    assert_eq!(zero_freshness.digest("read", 100), None);
}
