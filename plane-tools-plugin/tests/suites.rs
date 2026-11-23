// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind's conformance (IF section 14, through `busbar-plugin-test` only, no unsafe): the plane suite over the
//! plugin's own static, with the cases its generic driver serves (an unserved reserved route, a listing the
//! caller's grants decide, a notification, a message that is not JSON); the migrate suite (round 31: `open` is
//! the migration, keyed on the plane's own `format` marker); and C-ERRORS' plane arm. The flows that need
//! caller-scoped records, the trust book, COMMIT or CONNECT are `tests/flows.rs`.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{CALLER_ANYONE, CALLER_HOLDER};
use busbar_plugin_abi::types::{Bytes, Str};
use busbar_plugin_test::errors;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect, Pair, PlaneCase, PlaneIn};

/// The canonical bag: one registration, in the current shape, as an operator writes it. Core writes its own
/// values (`public_url`, the caller-connection list) at the plane's declared paths before every open and
/// refuses a config that already holds them, so the plane's CONFIG never carries them back.
const CANONICAL: &[u8] = br#"{"format": 2, "servers": {"files": {"pin": {"mechanism": "cert_spki"}, "core_upstream": true}}}"#;

/// What an operator wrote in 1.5.x: the `tools:` section, a registration carrying url and pin.
const OLDER: &[u8] = br#"{"files": {"url": "https://mcp.example.com/mcp",
    "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}}"#;

/// Retired discovery id stays unserved by the plane; the endpoint keeps its id.
const RETIRED_DISCOVERY_ROUTE: u32 = 1;
const ROUTE_MCP: u32 = 2;

fn headers() -> [Pair<'static>; 2] {
    [
        Pair {
            name: Str::new("content-type"),
            value: Bytes::new(b"application/json"),
        },
        Pair {
            name: Str::new("mcp-protocol-version"),
            value: Bytes::new(b"2026-07-28"),
        },
    ]
}

fn arrival<'a>(
    route: u32,
    method: &'a str,
    path: &'a str,
    auth: u32,
    headers: &'a [Pair<'a>],
) -> PlaneIn<'a> {
    PlaneIn {
        route,
        flags: 0,
        auth,
        method,
        path,
        query: "",
        headers,
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

const PROMPTS_LIST: &[u8] = br#"{"jsonrpc": "2.0", "id": 1, "method": "prompts/list", "params": {"_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}}}"#;

const NOTICE: &[u8] = br#"{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9, "_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}"#;

#[test]
fn the_plane_suite() {
    let heads = headers();
    let cases = [
        PlaneCase {
            req: arrival(
                RETIRED_DISCOVERY_ROUTE,
                "GET",
                "/mcp",
                CALLER_ANYONE,
                &heads,
            ),
            body: b"",
            upstream: &[],
            lookups: &[],
            expect_status: 501,
        },
        PlaneCase {
            req: arrival(ROUTE_MCP, "POST", "/mcp", CALLER_HOLDER, &heads),
            body: PROMPTS_LIST,
            upstream: &[],
            lookups: &[],
            expect_status: 200,
        },
        PlaneCase {
            req: arrival(ROUTE_MCP, "POST", "/mcp", CALLER_HOLDER, &heads),
            body: NOTICE,
            upstream: &[],
            lookups: &[],
            expect_status: 202,
        },
        PlaneCase {
            req: arrival(ROUTE_MCP, "POST", "/mcp", CALLER_HOLDER, &heads),
            body: b"{ this is not json",
            upstream: &[],
            lookups: &[],
            expect_status: 400,
        },
    ];
    suites::plane(
        &busbar_plane_tools::PLUGIN,
        CANONICAL,
        FakeNeeds::new(),
        &cases,
    );
}

#[test]
fn a_canonical_bag_opens_with_nothing_to_write_back() {
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        CANONICAL,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn an_older_bag_converts_and_hands_its_url_to_core() {
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        OLDER,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "servers": {"files": {"core_upstream": true, "pin": {"mechanism": "cert_spki"}, "url": "https://mcp.example.com/mcp", "tls": {"pin_spki": ["sha256:AAAA"]}}}}"#,
            ),
            core_cfg: &[],
        },
    );
}

/// Core carries 1.5.x first: its migration converts the legacy registration into this `auth` form.
/// Core is handed the exchange unchanged, the reference written back as the operator wrote it,
/// and the plane keeps only that the member exchanges its token.
#[test]
fn an_older_token_exchange_registration_hands_its_exchange_to_core() {
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        br#"{"fs": {"url": "https://mcp.example.com/mcp", "pin": {"mechanism": "unpinned"},
            "auth": {"token_exchange": {"token_url": "https://as.example.com/token", "subject_token": {"module": "env", "settings": {"key": "BUSBAR_TOKEN"}}, "resource": "https://mcp.example.com"}}}}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "servers": {"fs": {"core_upstream": true, "exchanges_token": true, "pin": {"mechanism": "unpinned"}, "url": "https://mcp.example.com/mcp", "auth": {"token_exchange": {"token_url": "https://as.example.com/token", "subject_token": {"module": "env", "settings": {"key": "BUSBAR_TOKEN"}}, "resource": "https://mcp.example.com"}}}}}"#,
            ),
            core_cfg: &[],
        },
    );
}

#[test]
fn settings_newer_than_the_plugin_are_refused() {
    suites::migrate(
        &busbar_plane_tools::PLUGIN,
        br#"{"format": 3, "servers": {}}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_VERSION),
    );
}

#[test]
fn the_declared_error_numbers_are_the_diagnostics_file() {
    let file = errors::diagnostics(
        include_bytes!("../../docs/diagnostics.json"),
        "busbar-plane-tools",
    )
    .expect("docs/diagnostics.json is well formed");
    assert_eq!(file, busbar_plane_tools::ERRORS);
}

#[test]
fn the_image_declares_only_its_own_registration_maps() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit_linked(
        &busbar_plane_tools::PLUGIN,
        FakeNeeds::new(),
    )
    .expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("describe");
    let paths: Vec<&str> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_UPSTREAM_PATH)
        .map(|(_, bytes)| std::str::from_utf8(bytes).expect("pointer text"))
        .collect();
    assert_eq!(paths, ["/servers/*"]);
}

#[test]
fn the_plane_states_its_member_sets_and_the_words_it_names_them_by() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit_linked(
        &busbar_plane_tools::PLUGIN,
        FakeNeeds::new(),
    )
    .expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("describe");
    let groups: Vec<&str> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_GROUP_PATH)
        .map(|(_, bytes)| std::str::from_utf8(bytes).expect("pointer text"))
        .collect();
    assert_eq!(groups, ["/pools/*"]);
    let words: Vec<(String, String)> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_METRIC_LABEL)
        .map(|(_, bytes)| {
            let (mut slot, mut word) = (String::new(), String::new());
            for rec in busbar_plugin_abi::records::Records::new(&bytes[..]).flatten() {
                let text = String::from_utf8(rec.body.to_vec()).expect("text");
                if rec.tag == busbar_plugin_abi::plane::tag::ML_SLOT {
                    slot = text;
                } else if rec.tag == busbar_plugin_abi::plane::tag::ML_WORD {
                    word = text;
                }
            }
            (slot, word)
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("member_set_label", "pool"),
        ("member_label", "server"),
        ("noun.member_set", "pool"),
        ("noun.member_sets", "pools"),
        ("noun.member", "server"),
        ("noun.members", "servers"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(words, want);
}
