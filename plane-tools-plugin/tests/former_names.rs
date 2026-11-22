// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLANE-RENAME-NOUNS: this plane was renamed `mcp` -> `tools` (identity `busbar-plane-mcp` ->
//! `busbar-plane-tools`). A 1.6-dev `plugins:` row whose `module` names the old alias or the old
//! identity still loads: the image keeps both as `former_names` words beside its alias, and the
//! registry resolves every one of them to this image (the `"sqlite,busbar-store-sqlite-plugin"`
//! pattern of the plugin ABI). A word the plane never had is still refused.
//!
//! Driven through the SDK's safe test host. No `unsafe`.

use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::FakeNeeds;

/// A settings bag the plane opens as it is.
const BAG: &[u8] = br#"{"format": 2, "servers": {"files": {"pin": {"mechanism": "cert_spki"}, "core_upstream": true}}}"#;

fn harness() -> Harness {
    Harness::admit(&busbar_plane_tools::PLUGIN, FakeNeeds::new())
        .unwrap_or_else(|refusal| panic!("former_names: the image was refused: {refusal:?}"))
}

#[test]
fn a_row_naming_the_alias_the_old_alias_or_the_old_identity_opens_this_plane() {
    let harness = harness();
    assert_eq!(harness.identity(), "busbar-plane-tools");
    for module in ["busbar-plane-tools", "tools", "mcp", "busbar-plane-mcp"] {
        if let Err(error) = harness.open_spec(&harness.spec_for(module, "tools", BAG)) {
            panic!("a plugins: row with module: {module} must open the tools plane: {error:?}");
        }
    }
}

#[test]
fn a_word_the_plane_never_had_is_refused() {
    let harness = harness();
    assert!(
        harness
            .open_spec(&harness.spec_for("busbar-plane-tools-never", "tools", BAG))
            .is_err(),
        "only the identity and the former_names words resolve to this image"
    );
}
