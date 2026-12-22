// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `report.json` (`busbar.conformance.report/1`) generated from `@modelcontextprotocol/conformance` result directories.

#[path = "../examples/mcp_report/report.rs"]
mod report;

use std::fs;
use std::path::{Path, PathBuf};

use busbar_plugin_sdk::json::{JsonValueTrait, Value};
const _: () = {
    fn check<T: JsonValueTrait + ?Sized>() {}
    let _ = check::<Value>;
};

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mcp-report-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn scenario(results: &Path, name: &str, stamp: &str, checks: &str) {
    let dir = results.join(format!("server-{name}-{stamp}"));
    fs::create_dir_all(&dir).expect("scenario directory");
    fs::write(dir.join("checks.json"), checks).expect("checks.json");
}

const STAMP: &str = "2026-11-26T10-00-00-000Z";
const LATER: &str = "2026-11-26T11-00-00-000Z";

fn check(id: &str, status: &str) -> String {
    format!(
        r#"{{"id": "{id}", "name": "N", "description": "d", "status": "{status}", "timestamp": "t"}}"#
    )
}

fn roster(dir: &Path, names: &[&str]) -> PathBuf {
    let path = dir.join("required.scenarios");
    fs::write(&path, names.join("\n") + "\n").expect("roster");
    path
}

#[test]
fn counts_are_the_kits_own_check_statuses_over_the_required_scenarios() {
    let dir = scratch("counts");
    scenario(
        &dir,
        "initialize",
        STAMP,
        &format!("[{}, {}]", check("a", "SUCCESS"), check("b", "SUCCESS")),
    );
    scenario(
        &dir,
        "tools-list",
        STAMP,
        &format!(
            "[{}, {}, {}, {}]",
            check("c", "SUCCESS"),
            check("d", "FAILURE"),
            check("e", "WARNING"),
            check("f", "SKIPPED")
        ),
    );
    // Informational lines are the kit's notes, not cases.
    scenario(
        &dir,
        "ping",
        STAMP,
        &format!("[{}, {}]", check("g", "INFO"), check("h", "SUCCESS")),
    );
    // Not required for the revision: the kit ran it, the roster does not score it.
    scenario(
        &dir,
        "unscored-extension",
        STAMP,
        &format!("[{}]", check("z", "FAILURE")),
    );
    let required = roster(&dir, &["initialize", "tools-list", "ping"]);

    let t = report::tally(&dir, &required).expect("tally");
    assert_eq!((t.passed, t.failed, t.skipped, t.total), (4, 2, 1, 7));
}

#[test]
fn the_newest_result_directory_of_a_scenario_is_the_one_read() {
    let dir = scratch("newest");
    scenario(
        &dir,
        "ping",
        STAMP,
        &format!("[{}]", check("old", "FAILURE")),
    );
    scenario(
        &dir,
        "ping",
        LATER,
        &format!("[{}]", check("new", "SUCCESS")),
    );
    let required = roster(&dir, &["ping"]);
    let t = report::tally(&dir, &required).expect("tally");
    assert_eq!((t.passed, t.failed, t.total), (1, 0, 1));
}

#[test]
fn a_required_scenario_with_no_directory_or_no_evaluated_check_is_one_failed_case() {
    let dir = scratch("missing");
    scenario(&dir, "ping", STAMP, &format!("[{}]", check("n", "INFO")));
    let required = roster(&dir, &["ping", "never-ran"]);
    let t = report::tally(&dir, &required).expect("tally");
    assert_eq!((t.passed, t.failed, t.total), (0, 2, 2));
}

#[test]
fn unreadable_evidence_is_an_error_never_a_count() {
    let dir = scratch("broken");
    scenario(&dir, "ping", STAMP, "not json");
    let required = roster(&dir, &["ping"]);
    assert!(report::tally(&dir, &required).is_err());
    let empty = scratch("empty-roster");
    let none = roster(&empty, &[]);
    assert!(report::tally(&empty, &none).is_err());
    scenario(&empty, "ping", STAMP, &format!("[{}]", check("x", "BOGUS")));
    let one = roster(&empty, &["ping"]);
    assert!(report::tally(&empty, &one).is_err());
}

/// A roster that was never written is missing evidence: no report is written, so the row reads not-run
/// rather than a zero-case report.
#[test]
fn a_missing_required_roster_is_an_error_and_writes_no_report() {
    let dir = scratch("missing-roster");
    scenario(&dir, "ping", STAMP, &format!("[{}]", check("a", "SUCCESS")));
    let legs = dir.join("legs.tsv");
    fs::write(&legs, "official-control\tpass\n").expect("legs");
    let required = dir.join("never-written.scenarios");
    let path = |p: &Path| p.display().to_string();
    let args = [
        "--results".to_string(),
        path(&dir),
        "--required".to_string(),
        path(&required),
        "--legs".to_string(),
        path(&legs),
        "--name".to_string(),
        "@modelcontextprotocol/conformance".to_string(),
        "--version".to_string(),
        "0.2.0-alpha.12".to_string(),
        "--commit".to_string(),
        "0".repeat(64),
        "--out".to_string(),
        path(&dir),
    ];
    let outcome = report::run(&args);
    assert!(
        outcome.is_err(),
        "a roster that does not exist was read as an empty one"
    );
    assert!(!dir.join("report.json").exists());
}

#[test]
fn the_controls_are_read_from_the_legs_that_ran() {
    let ran = |text: &str| report::controls(&report::legs(text));
    assert_eq!(
        ran("official-control\tpass\nbattery-control\tpass\nnegative-control\tpass\n"),
        ("pass", "graded-red")
    );
    assert_eq!(
        ran("official-control\tpass\nbattery-control\tfail\nnegative-control\tpass\n"),
        ("fail", "graded-red")
    );
    assert_eq!(
        ran("official-control\tpass\nbattery-control\tpass\nnegative-control\tfail\n"),
        ("pass", "not-red")
    );
    // A control leg that never ran does not hold, and is not a pass.
    assert_eq!(ran("official-control\tpass\n"), ("not-run", "not-run"));
    assert_eq!(ran(""), ("not-run", "not-run"));
}

#[test]
fn the_report_is_the_gates_schema() {
    let dir = scratch("render");
    scenario(
        &dir,
        "ping",
        STAMP,
        &format!("[{}, {}]", check("a", "SUCCESS"), check("b", "FAILURE")),
    );
    let required = roster(&dir, &["ping"]);
    let tally = report::tally(&dir, &required).expect("tally");
    let baseline = dir.join("control-baseline.json");
    fs::write(&baseline, r#"{"_comment": [], "expectedFailures": [{"a": 1}, {"b": 2}, {"c": 3}], "pinnedObservations": {}}"#)
        .expect("baseline");
    let suite = report::Suite {
        name: "@modelcontextprotocol/conformance".to_string(),
        version: "0.2.0-alpha.12".to_string(),
        commit: "0".repeat(64),
    };
    let legs =
        report::legs("official-control\tpass\nbattery-control\tpass\nnegative-control\tpass\n");
    let cases = report::baseline_cases(&baseline).expect("baseline cases");
    assert_eq!(cases, 3);
    let bytes = report::render(
        &suite,
        &tally,
        &legs,
        Some((
            "testing/mcp-conformance/control/control-baseline.json",
            cases,
        )),
    );
    let v: Value = busbar_plugin_sdk::json::parse(&bytes).expect("report is JSON");
    assert_eq!(v["schema"].as_str(), Some("busbar.conformance.report/1"));
    assert_eq!(
        v["suite"]["name"].as_str(),
        Some("@modelcontextprotocol/conformance")
    );
    assert_eq!(v["suite"]["version"].as_str(), Some("0.2.0-alpha.12"));
    assert_eq!(v["passed"].as_u64(), Some(1));
    assert_eq!(v["failed"].as_u64(), Some(1));
    assert_eq!(v["skipped"].as_u64(), Some(0));
    assert_eq!(v["total"].as_u64(), Some(2));
    let controls = &v["controls"];
    assert_eq!(controls["control"].as_str(), Some("pass"));
    assert_eq!(controls["negative_control"].as_str(), Some("graded-red"));
    assert_eq!(
        controls["baseline"]["file"].as_str(),
        Some("testing/mcp-conformance/control/control-baseline.json")
    );
    assert_eq!(controls["baseline"]["cases"].as_u64(), Some(3));
    assert!(controls["baseline"]["sha256"].as_str().is_some());

    let none = report::render(&suite, &tally, &legs, None);
    let v: Value = busbar_plugin_sdk::json::parse(&none).expect("report is JSON");
    assert!(v["controls"]["baseline"].is_null());
}
