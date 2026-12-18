// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `mcp` conformance harness's own checks (`examples/mcp_harness`): the controller capability
//! manifest (`testing/conformance/run.sh`), the H2 pricing witness (`h2-unpriced-refuses.sh`) and the
//! official-suite evidence reader (`mcp-conformance.sh`, `mcp-revisions.sh`, `mcp-client.sh`).

#[path = "../examples/mcp_harness/capabilities.rs"]
mod capabilities;
#[path = "../examples/mcp_harness/evidence.rs"]
mod evidence;
#[path = "../examples/mcp_harness/unpriced.rs"]
mod unpriced;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use busbar_plugin_sdk::json::Value;

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mcp-harness-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn json(text: &str) -> Value {
    busbar_plugin_sdk::json::parse_value(text.as_bytes()).expect("fixture JSON")
}

fn quoted(text: &str) -> String {
    busbar_plugin_sdk::json::to_string(text).expect("JSON string")
}

// ---- the pricing witness (was testing/conformance/test_mcp_unpriced.py) ----

const WARNING: &str = "tools.rate_card has no configured rate for lane 'mcp_server:probe' \
billable class(es) bytes; these classes remain unpriced. Raw counts remain available.";

fn refusal(lane: &str, unit: &str, code: &str) -> String {
    let message = format!(
        "usage cannot be priced: the rate card in force names no price for class `{unit}` of `{lane}`"
    );
    format!(
        r#"{{"error": {{"code": {}, "message": {}}}}}"#,
        quoted(code),
        quoted(&message)
    )
}

fn error() -> String {
    refusal("mcp_server:probe", "bytes", "unpriced_class")
}

#[test]
fn unpriced_exact_refusal_and_warning_pass() {
    for lane in ["mcp_server:probe", "mcp\u{1f}mcp_server:probe"] {
        let body = json(&refusal(lane, "bytes", "unpriced_class"));
        assert_eq!(unpriced::judge("409", &body, WARNING), Ok(()), "{lane:?}");
    }
}

#[test]
fn unpriced_zero_partial_or_unrelated_response_cannot_pass() {
    let cases = [
        ("200", String::from(r#"{"spend_cents": 0}"#)),
        ("200", String::from(r#"{"spend_cents": 1}"#)),
        ("200", error()),
        ("500", error()),
        ("409", String::from("{}")),
        ("409", refusal("mcp_server:probe", "bytes", "internal")),
        (
            "409",
            refusal("mcp_server:probe", "tool_calls", "unpriced_class"),
        ),
        (
            "409",
            refusal("mcp_server:other", "bytes", "unpriced_class"),
        ),
        (
            "409",
            refusal(
                "another-plane\u{1f}mcp_server:probe",
                "bytes",
                "unpriced_class",
            ),
        ),
    ];
    for (status, body) in cases {
        let judged = unpriced::judge(status, &json(&body), WARNING);
        assert!(judged.is_err(), "{status} {body} passed");
    }
}

#[test]
fn unpriced_every_monetary_field_is_refused_in_both_envelopes() {
    let message = "usage cannot be priced: the rate card in force names no price for class `bytes` of `mcp_server:probe`";
    for field in ["spend_cents", "spend_micros"] {
        let outer = format!(
            r#"{{"error": {{"code": "unpriced_class", "message": {}}}, "{field}": 0}}"#,
            quoted(message)
        );
        let nested = format!(
            r#"{{"error": {{"code": "unpriced_class", "message": {}, "{field}": 0}}}}"#,
            quoted(message)
        );
        for body in [outer, nested] {
            assert!(
                unpriced::judge("409", &json(&body), WARNING).is_err(),
                "{body} passed"
            );
        }
    }
}

#[test]
fn unpriced_absent_wrong_or_unrelated_warning_cannot_pass() {
    let logs = [
        String::new(),
        WARNING.replace("bytes", "tool_calls"),
        WARNING.replace("mcp_server:probe", "mcp_server:other"),
        WARNING.replace("these classes remain unpriced", "priced at zero"),
    ];
    for log in logs {
        assert!(
            unpriced::judge("409", &json(&error()), &log).is_err(),
            "{log:?} passed"
        );
    }
}

// ---- the controller capability manifest (was testing/conformance/capabilities.py) ----

const REPO: &str = "GetBusbar/busbar-plane-mcp";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

fn manifest(dir: &Path, text: &str) -> PathBuf {
    let path = dir.join("capabilities.json");
    fs::write(&path, text).expect("manifest");
    path
}

fn record(ready: bool, suites: &str) -> String {
    format!(
        r#"{{"schema": "busbar.conformance.capabilities/1", "repo": "{REPO}", "source": "{HEAD}", "toolchain_ready": {ready}, "suites": {suites}}}"#
    )
}

#[test]
fn capabilities_a_provisioned_suite_runs() {
    let dir = scratch("cap-runs");
    let path = manifest(
        &dir,
        &record(
            true,
            r#"{"mcp": {"available": true}, "other": {"available": false, "reason": "no fixture"}}"#,
        ),
    );
    assert_eq!(capabilities::unavailable(&path, REPO, HEAD, "mcp"), None);
}

#[test]
fn capabilities_the_controller_limitation_is_the_verdict_reason() {
    let dir = scratch("cap-limited");
    let path = manifest(
        &dir,
        &record(
            true,
            r#"{"mcp": {"available": false, "reason": "no isolated loopback network"}}"#,
        ),
    );
    assert_eq!(
        capabilities::unavailable(&path, REPO, HEAD, "mcp").as_deref(),
        Some("no isolated loopback network")
    );
    let ready = manifest(&dir, &record(false, r#"{"mcp": {"available": true}}"#));
    assert_eq!(
        capabilities::unavailable(&ready, REPO, HEAD, "mcp").as_deref(),
        Some("controller has not staged the required pinned offline toolchain")
    );
    let absent = manifest(&dir, &record(true, r#"{"other": {"available": true}}"#));
    assert_eq!(
        capabilities::unavailable(&absent, REPO, HEAD, "mcp").as_deref(),
        Some("controller has not provisioned an isolated runtime for this suite")
    );
}

#[test]
fn capabilities_a_manifest_that_does_not_bind_this_source_is_refused() {
    let dir = scratch("cap-binding");
    let path = manifest(&dir, &record(true, r#"{"mcp": {"available": true}}"#));
    let refused = |repo: &str, head: &str| capabilities::unavailable(&path, repo, head, "mcp");
    let binding = Some(String::from(
        "controller capability manifest refused: manifest does not bind the admitted repository and source",
    ));
    assert_eq!(refused("GetBusbar/other", HEAD), binding);
    assert_eq!(
        refused(REPO, "1123456789abcdef0123456789abcdef01234567"),
        binding
    );
    assert_eq!(
        refused(REPO, "0123456789ABCDEF0123456789abcdef01234567"),
        binding
    );
    assert_eq!(refused(REPO, "main"), binding);
}

#[test]
fn capabilities_invalid_declarations_are_refused_with_a_public_reason() {
    let dir = scratch("cap-invalid");
    let cases = [
        (String::from("[]"), "invalid manifest fields"),
        (
            format!(
                r#"{{"schema": "busbar.conformance.capabilities/1", "repo": "{REPO}", "source": "{HEAD}", "suites": {{}}}}"#
            ),
            "invalid manifest fields",
        ),
        (
            record(true, "{}").replace("capabilities/1", "capabilities/2"),
            "unsupported manifest schema",
        ),
        (
            record(true, "{}").replace("true", "1"),
            "invalid toolchain or suite declarations",
        ),
        (
            record(true, "[]"),
            "invalid toolchain or suite declarations",
        ),
        (
            record(true, r#"{"-mcp": {"available": true}}"#),
            "invalid suite capability",
        ),
        (
            record(true, r#"{"mcp": {"available": true, "command": "sh"}}"#),
            "invalid suite capability",
        ),
        (
            record(true, r#"{"mcp": {"available": "no"}}"#),
            "invalid suite capability",
        ),
        (
            record(true, r#"{"mcp": {"available": false, "reason": "  "}}"#),
            "invalid public limitation",
        ),
        (
            record(
                true,
                r#"{"mcp": {"available": false, "reason": "line\nbreak"}}"#,
            ),
            "invalid public limitation",
        ),
        (
            record(true, r#"{"mcp": {"available": false}}"#),
            "unavailable suite needs a public limitation",
        ),
        (
            record(true, r#"{"mcp": {"available": false, "reason": null}}"#),
            "unavailable suite needs a public limitation",
        ),
        (String::from("{not json"), "JSONDecodeError"),
    ];
    for (text, why) in cases {
        let path = manifest(&dir, &text);
        assert_eq!(
            capabilities::unavailable(&path, REPO, HEAD, "mcp"),
            Some(format!("controller capability manifest refused: {why}")),
            "{text}"
        );
    }
    let long = "x".repeat(2001);
    let path = manifest(
        &dir,
        &record(
            true,
            &format!(r#"{{"mcp": {{"available": false, "reason": "{long}"}}}}"#),
        ),
    );
    assert_eq!(
        capabilities::unavailable(&path, REPO, HEAD, "mcp").as_deref(),
        Some("controller capability manifest refused: invalid public limitation")
    );
}

#[test]
fn capabilities_file_errors_name_only_their_kind() {
    let dir = scratch("cap-files");
    let missing = dir.join("absent.json");
    assert_eq!(
        capabilities::unavailable(&missing, REPO, HEAD, "mcp").as_deref(),
        Some("controller capability manifest refused: FileNotFoundError")
    );
    assert_eq!(
        capabilities::unavailable(&dir, REPO, HEAD, "mcp").as_deref(),
        Some("controller capability manifest refused: IsADirectoryError")
    );
    let big = manifest(&dir, &" ".repeat(65537));
    assert_eq!(
        capabilities::unavailable(&big, REPO, HEAD, "mcp").as_deref(),
        Some("controller capability manifest refused: manifest exceeds its byte limit")
    );
}

#[test]
fn capabilities_verdict_is_an_armed_failure_with_the_limitation() {
    let text = capabilities::verdict("mcp", "no \"fixture\"");
    let verdict = json(&text);
    assert!(text.ends_with("}\n"));
    let expected = json(
        r#"{"suite": "mcp", "status": "fail", "armed": true, "reason": "required external evaluation could not run safely: no \"fixture\""}"#,
    );
    assert_eq!(verdict, expected);
}

// ---- the official-suite evidence (was testing/mcp-conformance/scripts/official-suite-evidence.py) ----

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().copied().map(String::from).collect()
}

#[test]
fn evidence_requirements_listing_separates_scored_and_unscored_server_scenarios() {
    let listing = "Required for 2026-07-28 (12 scenarios)\n\
Server scenarios:\n  - initialize the handshake\n  - tools-list\n\
Run and reported, but never scored:\n    - ping [server]\n    - auth/basic [authorization]\n    - sampling [client]\n\
Client scenarios:\n  - not-a-server-row\n";
    let (required, unscored) =
        evidence::server_listing(listing, "2026-07-28", "--requirements").expect("listing");
    assert_eq!(required, set(&["initialize", "tools-list"]));
    assert_eq!(unscored, set(&["ping"]));
    assert!(evidence::server_listing(listing, "2025-11-25", "--requirements").is_err());
}

#[test]
fn evidence_listing_refuses_repeats_bad_entries_and_overlaps() {
    let repeated = "Server scenarios:\n  - initialize\n  - initialize\n";
    assert!(evidence::server_listing(repeated, "2025-06-18", "--spec-version").is_err());
    let bad = "Server scenarios:\n  - init!alize\n";
    assert!(evidence::server_listing(bad, "2025-06-18", "--spec-version").is_err());
    let entry = "Server scenarios:\n  - a\nRun and reported, but never scored:\n    - b server\n";
    assert!(evidence::server_listing(entry, "2025-06-18", "--spec-version").is_err());
    let overlap =
        "Server scenarios:\n  - a\nRun and reported, but never scored:\n    - a [server]\n";
    assert!(evidence::server_listing(overlap, "2025-06-18", "--spec-version").is_err());
}

#[test]
fn evidence_spec_version_listings_without_a_heading() {
    let roster = "  - initialize\n  - tools-list extra words\n\n";
    let (required, unscored) =
        evidence::server_listing(roster, "2025-06-18", "--spec-version").expect("roster");
    assert_eq!(required, set(&["initialize", "tools-list"]));
    assert!(unscored.is_empty());
    let (empty, _) =
        evidence::server_listing("\n", "2024-11-05", "--spec-version").expect("legacy");
    assert!(empty.is_empty());
    assert!(evidence::server_listing("", "2025-06-18", "--spec-version").is_err());
    assert!(evidence::server_listing(roster, "2025-06-18", "--requirements").is_err());
    assert!(evidence::server_listing("prose\n  - a\n", "2025-06-18", "--spec-version").is_err());
}

const STAMP: &str = "2026-11-26T10-00-00-000Z";
const LATER: &str = "2026-11-26T11-00-00-000Z";

fn check(id: &str, status: &str, description: &str) -> String {
    format!(
        r#"{{"id": {}, "status": "{status}", "description": {}}}"#,
        quoted(id),
        quoted(description)
    )
}

fn result(dir: &Path, name: &str, checks: &[String]) {
    fs::create_dir_all(dir.join(name)).expect("result directory");
    fs::write(
        dir.join(name).join("checks.json"),
        format!("[{}]", checks.join(", ")),
    )
    .expect("checks.json");
}

#[test]
fn evidence_stamps_have_the_kits_exact_shape() {
    assert_eq!(
        evidence::stamp_start(&format!("server-ping-{STAMP}")),
        Some(11)
    );
    assert_eq!(evidence::stamp_start(&format!("-{STAMP}")), Some(0));
    assert_eq!(
        evidence::stamp_start("server-ping-2026-11-26T10-00-00-00Z"),
        None
    );
    assert_eq!(evidence::stamp_start("server-ping"), None);
}

#[test]
fn evidence_server_results_keep_the_newest_stamp_and_cover_the_roster() {
    let dir = scratch("ev-server");
    let pass = [check("a", "SUCCESS", "")];
    result(
        &dir,
        &format!("server-initialize-{STAMP}"),
        &[check("a", "FAILURE", "old")],
    );
    result(&dir, &format!("server-initialize-{LATER}"), &pass);
    result(&dir, &format!("server-ping-{STAMP}"), &pass);
    result(&dir, &format!("client-ping-{STAMP}"), &pass);
    result(&dir, "server-unstamped", &pass);
    let results = evidence::scenario_results(evidence::Role::Server, &dir).expect("results");
    let names: Vec<&str> = results.keys().map(String::as_str).collect();
    assert_eq!(names, ["initialize", "ping"]);
    assert!(results["initialize"].ends_with(format!("server-initialize-{LATER}")));

    let required = set(&["initialize", "tools-list"]);
    let errors = evidence::coverage(&required, &BTreeSet::new(), &results).expect("coverage");
    assert_eq!(
        errors,
        [
            "missing scenarios: tools-list",
            "unexpected scenarios: ping"
        ]
    );
    let errors =
        evidence::coverage(&set(&["initialize"]), &set(&["ping"]), &results).expect("coverage");
    assert!(errors.is_empty(), "{errors:?}");
    assert!(evidence::coverage(&BTreeSet::new(), &BTreeSet::new(), &results).is_err());
}

#[test]
fn evidence_server_summary_counts_checks_and_writes_failure_rows() {
    let dir = scratch("ev-summary");
    result(
        &dir,
        &format!("server-initialize-{STAMP}"),
        &[check("a", "SUCCESS", ""), check("i", "INFO", "")],
    );
    result(
        &dir,
        &format!("server-tools-list-{STAMP}"),
        &[
            check("b", "SUCCESS", ""),
            check("c d", "FAILURE", "  the   server\nanswered\t-32600 "),
            check("e", "WARNING", ""),
            check("f", "SKIPPED", ""),
        ],
    );
    result(
        &dir,
        &format!("server-broken-{STAMP}"),
        &[String::from(r#"{"status": "SUCCESS"}"#)],
    );
    let results = evidence::scenario_results(evidence::Role::Server, &dir).expect("results");
    let failures = dir.join("failures.tsv");
    let (row, errors) = evidence::summarize(
        evidence::Role::Server,
        &results,
        "2026-07-28",
        Some(failures.as_path()),
    );
    assert_eq!(row, "3\t1\t2\t1\t1\t1");
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors[0].starts_with("broken: invalid evidence in "),
        "{errors:?}"
    );
    assert!(errors[0].ends_with("invalid check identity"), "{errors:?}");
    assert!(errors[1].starts_with("tools-list: "), "{errors:?}");
    assert!(
        errors[1].ends_with("did not supply passing checks"),
        "{errors:?}"
    );
    assert_eq!(
        fs::read_to_string(&failures).expect("failures.tsv"),
        "2026-07-28\ttools-list\tc d\tthe server answered -32600\n"
    );

    let (_, quiet) = evidence::summarize(evidence::Role::Server, &results, "control", None);
    assert_eq!(quiet.len(), 2);
    assert_eq!(
        fs::read_to_string(&failures)
            .expect("failures.tsv")
            .lines()
            .count(),
        1
    );
}

#[test]
fn evidence_unknown_statuses_and_empty_lists_are_invalid() {
    let dir = scratch("ev-invalid");
    result(
        &dir,
        &format!("server-odd-{STAMP}"),
        &[check("a", "PASSED", "")],
    );
    result(&dir, &format!("server-empty-{STAMP}"), &[]);
    let results = evidence::scenario_results(evidence::Role::Server, &dir).expect("results");
    let (row, errors) = evidence::summarize(evidence::Role::Server, &results, "x", None);
    assert_eq!(row, "2\t0\t0\t0\t0\t0");
    assert!(errors[0].ends_with("no nonempty check list"), "{errors:?}");
    assert!(
        errors[1].ends_with("unknown check status 'PASSED'"),
        "{errors:?}"
    );
}

#[test]
fn evidence_client_results_nest_by_scenario_path_and_match_the_announced_roster() {
    let dir = scratch("ev-client");
    let warn = [check("a", "WARNING", "")];
    result(
        &dir,
        &format!("auth/2025-03-26-oauth-metadata-backcompat-{STAMP}"),
        &warn,
    );
    result(
        &dir,
        &format!("auth/2025-03-26-oauth-endpoint-fallback-{STAMP}"),
        &warn,
    );
    let results = evidence::scenario_results(evidence::Role::Client, &dir).expect("results");
    let identities: BTreeSet<String> = results.keys().cloned().collect();
    assert_eq!(
        identities,
        set(&[
            "auth/2025-03-26-oauth-endpoint-fallback",
            "auth/2025-03-26-oauth-metadata-backcompat"
        ])
    );
    let log = "Running backcompat suite (2 scenarios) in parallel...\n";
    assert_eq!(
        evidence::check_client_roster(log, "backcompat", &identities),
        Ok(())
    );
    let (row, errors) = evidence::summarize(evidence::Role::Client, &results, "backcompat", None);
    assert_eq!(row, "2\t0\t0\t2");
    assert!(errors.is_empty(), "{errors:?}");

    assert!(evidence::check_client_roster("", "backcompat", &identities).is_err());
    let twice = format!("{log}{log}");
    assert!(evidence::check_client_roster(&twice, "backcompat", &identities).is_err());
    let three = "Running backcompat suite (3 scenarios) in parallel...\n";
    assert!(evidence::check_client_roster(three, "backcompat", &identities).is_err());
    let other = set(&["auth/a", "auth/b"]);
    assert!(evidence::check_client_roster(log, "backcompat", &other).is_err());
    let core = "Running core suite (2 scenarios) in parallel...\n";
    assert!(evidence::check_client_roster(core, "core", &identities).is_err());
}

#[test]
fn evidence_client_scenarios_pass_on_success_or_warning_without_failure() {
    assert!(evidence::passed(evidence::Role::Client, &[0, 0, 1, 0, 0]));
    assert!(evidence::passed(evidence::Role::Client, &[1, 0, 0, 1, 0]));
    assert!(!evidence::passed(evidence::Role::Client, &[1, 1, 0, 0, 0]));
    assert!(!evidence::passed(evidence::Role::Client, &[0, 0, 0, 1, 1]));
    assert!(evidence::passed(evidence::Role::Server, &[1, 0, 0, 0, 1]));
    assert!(!evidence::passed(evidence::Role::Server, &[1, 0, 1, 0, 0]));
    assert!(!evidence::passed(evidence::Role::Server, &[1, 0, 0, 1, 0]));
}
