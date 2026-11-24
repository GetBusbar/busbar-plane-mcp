// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE'S LADDER, PINNED BY GOLDENS (DESIGN-REFINE M3, M6, flag 10; MG-5): one golden bag per rung the
//! plane converts from, each settled to the current format and compared byte for byte with its expected bag
//! (`plane-tools/tests/goldens/format-<n>/`: `bag.json` and `current.json`, one line each). Format 0 is the bag
//! with no marker: the block core hands from a 1.5.5 config after its step 0 has moved the root this plane
//! adopts (`D_ADOPTS_ROOT mcp → endpoint`, `AR_INTO`) into it, the adopted-root landing case. That rung and
//! the declaration core's step consumes for it (`ADOPTED_ROOTS`) are frozen: a later restructure is a new
//! rung, never an edit of these. The plane declares no legacy class map (`D_LEGACY_CLASS`).
//!
//! KNOWN DIFFERENCE, stated and not changed here: `current` in `migrate.rs` returns the normalized CONFIG for
//! a format-2 bag (doc: "2 = current (normalized CONFIG is returned)"), so "nothing written for a current
//! bag" holds as "the written bag equals the bag". The expected bytes follow the code path: the plane
//! writes through `busbar_contract::json`, whose key order is insertion order, not sorted.

use super::*;
use crate::describe::ADOPTED_ROOTS;

/// One rung: the marker it carries (0 = none), its golden bag and the current bag it settles to.
struct Rung {
    format: u64,
    bag: &'static [u8],
    current: &'static [u8],
}

/// Every rung the plane converts from. Format 1 was never an mcp bag shape (it is refused as unknown);
/// format [`FORMAT`] is current and has no rung.
const RUNGS: &[Rung] = &[Rung {
    format: 0,
    bag: include_bytes!("../../tests/goldens/format-0/bag.json"),
    current: include_bytes!("../../tests/goldens/format-0/current.json"),
}];

/// A golden bag of the current format.
const CURRENT_BAG: &[u8] = include_bytes!("../../tests/goldens/format-2/bag.json");

/// The one rung the plane has: the 1.5.5 block as core's step 0 lands it.
fn landed() -> &'static Rung {
    RUNGS.first().expect("the plane converts a 1.5.5 block")
}

/// A golden file's bytes without the line end the file is stored with.
fn golden(file: &[u8]) -> &[u8] {
    file.strip_suffix(b"\n").unwrap_or(file)
}

/// The marker a golden bag carries (0 = none).
fn marker(bag: &[u8]) -> u64 {
    let value = json::parse_value(bag).expect("a golden bag is JSON");
    value.get("format").map_or(0, |format| {
        format.as_u64().expect("a golden marker is a number")
    })
}

#[test]
fn every_rung_settles_to_its_golden_current_bag_byte_for_byte() {
    for rung in RUNGS {
        assert_eq!(
            marker(rung.bag),
            rung.format,
            "format-{} bag carries its rung's marker",
            rung.format
        );
        let settled = settle(rung.bag)
            .unwrap_or_else(|fail| panic!("format-{} settles: {}", rung.format, fail.text()));
        let written = settled.config.expect("a bag writes its normalized CONFIG");
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(golden(rung.current)),
            "format-{} settles to its golden current bag",
            rung.format
        );
        assert_eq!(written.as_slice(), golden(rung.current));
        assert_eq!(marker(&written), FORMAT, "format-{}", rung.format);
    }
}

#[test]
fn a_current_bag_is_written_as_it_is() {
    assert_eq!(marker(CURRENT_BAG), FORMAT);
    let bag = golden(CURRENT_BAG);
    let settled = settle(bag).expect("a current bag reads");
    assert_eq!(settled.config.as_deref(), Some(bag));
}

#[test]
fn every_rung_reads_to_the_resource_its_current_bag_reads_to() {
    let older = settle(landed().bag).expect("the rung settles");
    let current = settle(golden(CURRENT_BAG)).expect("the current bag reads");
    assert_eq!(older.resource, current.resource);
    assert_eq!(
        older.section.servers.keys().collect::<Vec<_>>(),
        current.section.servers.keys().collect::<Vec<_>>()
    );
}

#[test]
fn a_marker_above_current_is_refused_newer_and_writes_nothing() {
    let newer = FORMAT.saturating_add(1);
    let bag = format!(r#"{{"format":{newer}}}"#);
    let fail = settle(bag.as_bytes()).expect_err("a newer bag is refused");
    assert_eq!(fail.code(), refused::R_VERSION);
    assert!(fail.text().starts_with("NEWER"), "{}", fail.text());
}

/// `check` and `open` settle every golden through the one conversion: the same bag gives the same bytes
/// every time it is settled.
#[test]
fn check_and_open_settle_the_same_bytes_for_every_golden() {
    for bag in [landed().bag, golden(CURRENT_BAG)] {
        let first = settle(bag).expect("the golden settles").config;
        let again = settle(bag).expect("the golden settles").config;
        assert_eq!(first, again);
    }
}

/// THE ADOPTED-ROOT LANDING CASE: the `mcp:` root core's step 0 moves into the block lands at `endpoint`
/// (`AR_INTO`); the format-0 rung reads it, binds its `canonical_uri` to core's routes and keeps the
/// resource facts. The `AR_INTO` path is the plane's first rung: frozen.
#[test]
fn the_adopted_root_lands_in_the_first_rung_and_is_frozen() {
    assert_eq!(
        ADOPTED_ROOTS,
        &[("mcp", "endpoint")],
        "AR_INTO is the first rung's shape: a restructure is a new rung, never an edit here"
    );
    assert_eq!(ENDPOINT_KEY, "endpoint");
    let landed = landed();
    assert_eq!(landed.format, 0);
    let bag = json::parse_value(landed.bag).expect("JSON");
    for &(_, into) in ADOPTED_ROOTS {
        assert!(bag.get(into).is_some(), "the landing bag holds `{into}`");
    }
    let settled = settle(landed.bag).expect("the landing bag settles");
    assert_eq!(
        settled.resource.allowed_origins,
        vec!["https://app.example.com".to_owned()]
    );
    assert!(settled.section.servers.contains_key("files"));
    assert!(
        !settled.section.servers.contains_key(ENDPOINT_KEY),
        "the reserved key is no server"
    );
}

// Exercise the real describe/check/open entry points, including CONFIG and CORE_CFG framing.
#[test]
fn declared_formats_and_check_records_match_open_for_all_goldens() {
    use busbar_plugin_abi::host::{Host, HostFns};
    use busbar_plugin_abi::plugin::__rt::{
        host::{OpenAnswer, OutLease},
        image::Admitted,
        kind,
    };
    use busbar_plugin_abi::plugin::OPEN_DRY_RUN;
    use busbar_plugin_abi::records::{tag, Records, FMT_CHECK_SETTLES};
    use busbar_plugin_abi::types::Status;

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    let image = Admitted::linked(&crate::PLUGIN).expect("linked plane");
    let mut out = OutLease::new(vec![0; 65536], 65536).expect("answer storage");
    assert_eq!(image.describe(&HOST, &mut out), Status::OK);
    out.with_answer(|bytes| {
        let records = || Records::new(bytes).map(|record| record.expect("describe record"));
        let facts = records().find(|r| r.tag == tag::D_FACTS).unwrap();
        assert_eq!(
            facts
                .pod::<busbar_plugin_abi::records::MaskRec>()
                .unwrap()
                .mask,
            crate::describe::FACTS
        );
        assert_ne!(
            crate::describe::FACTS & busbar_plugin_abi::plane::FB_TRIP_ONLY,
            0
        );
        let mut paths =
            records().filter(|r| r.tag == busbar_plugin_abi::plane::tag::D_CALLER_UPSTREAMS_PATH);
        assert_eq!(paths.next().unwrap().text().unwrap(), "/caller_upstreams");
        assert!(paths.next().is_none());
    });
    let formats = out.with_answer(|bytes| {
        Records::new(bytes)
            .map(|r| r.expect("describe record"))
            .find(|r| r.tag == tag::D_FORMATS)
            .expect("D_FORMATS")
            .body
            .to_vec()
    });
    let words: Vec<u32> = formats
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().expect("format word")))
        .collect();
    assert_eq!(
        words,
        vec![
            u32::try_from(FORMAT).unwrap(),
            0,
            0,
            0,
            FMT_CHECK_SETTLES,
            0
        ]
    );
    let declared: Vec<u64> = (u64::from(words[1])..u64::from(words[0]))
        .filter(|format| *format != 1)
        .collect();
    assert_eq!(RUNGS.iter().map(|r| r.format).collect::<Vec<_>>(), declared);
    assert_eq!(
        settle(br#"{"format":1}"#)
            .expect_err("format 1 never shipped")
            .code(),
        refused::R_VERSION
    );

    let records = |bytes: &[u8]| -> Vec<(u16, Vec<u8>)> {
        Records::new(bytes)
            .map(|r| r.expect("settled record"))
            .filter(|r| matches!(r.tag, tag::CONFIG | tag::CORE_CFG))
            .map(|r| (r.tag, r.body.to_vec()))
            .collect()
    };
    for (bag, expected_config) in RUNGS
        .iter()
        .map(|r| (r.bag, golden(r.current)))
        .chain(std::iter::once((golden(CURRENT_BAG), golden(CURRENT_BAG))))
    {
        let mut checked = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, bag.to_vec(), OPEN_DRY_RUN, &mut checked)
        else {
            panic!("check must perform no I/O")
        };
        assert_eq!(status, Status::OK, "check format {}", marker(bag));
        assert!(instance.is_none());
        let mut opened = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, bag.to_vec(), 0, &mut opened)
        else {
            panic!("opening the golden needs no I/O")
        };
        assert_eq!(status, Status::OK, "open format {}", marker(bag));
        assert!(instance.is_some());
        let checked_records = checked.with_answer(records);
        let configs: Vec<_> = checked_records
            .iter()
            .filter(|(tag_id, _)| *tag_id == tag::CONFIG)
            .map(|(_, body)| body.as_slice())
            .collect();
        assert_eq!(configs, [expected_config]);
        assert_eq!(
            checked_records,
            opened.with_answer(records),
            "format {}",
            marker(bag)
        );
        drop(instance);
    }
    // Direct plugin entry points consume an already-bound view. The loader collision cases
    // are covered separately through the native-style Harness in vendor_spec.
    let visible = json!({"format": 2, "servers": {"files":{"pin":{"mechanism":"unpinned"},
        "tools_allow":{"read":{"publish_as":"List Files"}}}}});
    for (facts, accepted) in [
        (json!([]), true),
        (
            json!({"caller_upstreams":[], "token_exchange_upstreams":[]}),
            true,
        ),
        (
            json!({"caller_upstreams":[], "token_exchange_upstreams":["files"]}),
            false,
        ),
    ] {
        let mut bag = visible.clone();
        bag["caller_upstreams"] = facts;
        let bytes = json::to_vec(&bag).unwrap();
        for flags in [OPEN_DRY_RUN, 0] {
            let mut output = OutLease::new(vec![0; 65536], 65536).unwrap();
            let OpenAnswer::Done(status, instance) =
                image.open::<kind::Plane>(&HOST, bytes.clone(), flags, &mut output)
            else {
                panic!("bound settings require no I/O")
            };
            assert_eq!(status == Status::OK, accepted);
            assert_eq!(instance.is_some(), accepted && flags == 0);
            if accepted {
                let config = output.with_answer(records);
                assert_eq!(config.len(), 1);
                assert_eq!(config[0].0, tag::CONFIG);
                assert_eq!(json::parse::<Value>(&config[0].1).unwrap(), visible);
            }
        }
    }
}
