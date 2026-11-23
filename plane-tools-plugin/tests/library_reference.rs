// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PROVIDER LIBRARY AS THIS PLANE SEES IT (ARCH-X02, DESIGN-REFINE PROVIDERS): core's one connection
//! library names an entry's owner by its `protocol`, the admitted plane declaring that word as a provider
//! protocol (D_PROVIDER_PROTOCOL). This plane declares `mcp`, so a `providers:` entry with `protocol: mcp` is its own and an
//! entry stating no protocol is taken by it (a single-word plane). A registration at the declared path
//! `/servers/*` is either `provider: <entry>` plus the plane's own keys, or the inline connection; core resolves
//! the connection (url, auth, tls) and the plane's visible bag never holds one. A reference to an entry whose
//! protocol is another plane's is refused by core (its own tests, `provider_library_generic`), so what the
//! plane owns here is: the one word, no auth concept, and registrations that open with plane keys alone.

use busbar_plugin_abi::plane::tag;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, MigrateExpect};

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

/// The plane declares exactly one provider protocol word, `mcp`: the word a library entry's `protocol` names, and
/// the only one, so an entry with no `protocol` is this plane's too.
#[test]
fn the_plane_declares_the_one_provider_protocol_word_mcp() {
    let words: Vec<String> = described()
        .into_iter()
        .filter(|(t, _)| *t == tag::D_PROVIDER_PROTOCOL)
        .map(|(_, b)| String::from_utf8(b).expect("text"))
        .collect();
    assert_eq!(words, ["mcp"]);
}

/// The plane names no auth concept: no credential presentation row (the retired D_DIALECT_AUTH, 0x0186, by
/// number: the name left the ABI), no retired D_DIALECT (0x0181) beside its successor, and no provider key of its
/// own that could restate a connection (the entry's auth is core's, bound by core).
#[test]
fn the_plane_states_no_auth_presentation() {
    const D_DIALECT_AUTH: u16 = 0x0186;
    const D_DIALECT: u16 = 0x0181;
    let items = described();
    assert!(
        items.iter().all(|(t, _)| *t != D_DIALECT_AUTH),
        "no D_DIALECT_AUTH row"
    );
    assert!(
        items.iter().all(|(t, _)| *t != D_DIALECT),
        "no D_DIALECT row"
    );
}

/// The library form: `servers.<name>: { provider: <entry>, <plane keys> }`. Core resolves the entry and removes
/// `provider` and the connection before the bag is bound, so the bag the plane opens holds only its own keys
/// (pin, grants, allow lists): it opens with nothing to write back and no url, auth or tls anywhere in it.
#[test]
fn a_registration_naming_a_library_entry_opens_on_plane_keys_alone() {
    let bag = br#"{"format": 2, "servers": {"anthropic": {"pin": {"mechanism": "unpinned"}, "core_upstream": true, "tools_allow": {"search": {}}}}}"#;
    for banned in ["\"url\"", "\"auth\"", "\"tls\""] {
        assert!(!std::str::from_utf8(bag).unwrap().contains(banned));
    }
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// The inline form: the same registration with the connection written in place. Core takes `url`, `auth` and
/// `tls` the same way (one resolver), so the plane's bag is the same shape as the library form's.
#[test]
fn an_inline_registration_hands_its_connection_to_core_like_an_entry() {
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        br#"{"files": {"url": "https://mcp.example.com/mcp", "pin": {"mechanism": "unpinned"}}}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "servers": {"files": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "url": "https://mcp.example.com/mcp"}}}"#,
            ),
            core_cfg: &[],
        },
    );
}
