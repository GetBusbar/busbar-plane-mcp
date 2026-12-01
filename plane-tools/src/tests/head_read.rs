//! D_HEAD_READ (the client head fields the plane reads): every name is legal, unique and within the
//! limit, and none is a credential carrier core used to name. That the describe states exactly these
//! names is `testing/conformance/cases.toml`'s `[[describe.items]]`.

use crate::describe::HEAD_READ;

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

#[test]
fn every_stated_name_is_legal_unique_and_within_the_limit() {
    assert!(HEAD_READ.len() <= 64, "at most 64 D_HEAD_READ items");
    for name in HEAD_READ {
        assert!(
            busbar_plugin_sdk::plane::head_read_ok(name),
            "{name} is not a legal D_HEAD_READ body"
        );
    }
    let mut sorted = HEAD_READ.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        HEAD_READ.len(),
        "a D_HEAD_READ name is stated twice"
    );
}

#[test]
fn the_plane_states_no_credential_carrier_the_engine_used_to_name() {
    for carrier in ENGINE_FORMER_LITERALS {
        assert!(
            !HEAD_READ.contains(carrier),
            "{carrier} is a credential carrier: core never lends it, a plane never states it"
        );
    }
}
