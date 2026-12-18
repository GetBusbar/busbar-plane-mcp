// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read scenario identities and scored checks from the pinned official MCP suite
//! (`@modelcontextprotocol/conformance`).
//!
//! - `list-server <listing> <revision> <selector> <required out> <unscored out>`: the scored and the
//!   run-but-unscored server scenarios of `list --server <selector> <revision>`.
//! - `cover-server <results> <required> <unscored> <label>`: every scored scenario has a result and no
//!   result is unexplained.
//! - `summarize-server <results> <required> <unscored> <label> <failures.tsv or "">` and
//!   `summarize-client <results> <log> <suite> <failures.tsv>`: one tab-separated summary row on stdout
//!   and one `failures.tsv` row per failed check. A scenario is whole only when its own checks pass.
//!
//! Result directories are the kit's own: `<scenario>-<YYYY-MM-DDTHH-MM-SS-mmmZ>` (`server-` prefixed in
//! server mode, nested by scenario path in client mode); the newest stamp of an identity counts.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

pub const STATUSES: [&str; 5] = ["SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO"];
const SUCCESS: usize = 0;
const FAILURE: usize = 1;
const WARNING: usize = 2;
const SKIPPED: usize = 3;
const INFO: usize = 4;
const CORE: [&str; 5] = [
    "initialize",
    "tools_call",
    "elicitation-sep1034-client-defaults",
    "sse-retry",
    "auth/metadata-default",
];
const BACKCOMPAT: [&str; 2] = [
    "auth/2025-03-26-oauth-metadata-backcompat",
    "auth/2025-03-26-oauth-endpoint-fallback",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

/// `[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*`
pub fn is_scenario(name: &str) -> bool {
    name.split('/').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn record_identity(identities: &mut BTreeSet<String>, name: &str) -> Result<(), String> {
    if !is_scenario(name) || identities.contains(name) {
        return Err(format!("invalid or repeated scenario in roster: '{name}'"));
    }
    identities.insert(String::from(name));
    Ok(())
}

fn first_word(text: &str) -> &str {
    text.split_once(' ').map_or(text, |(word, _)| word)
}

/// `Required for <revision> (` at the very start of a `--requirements` listing.
fn requirements_revision(text: &str) -> Option<&str> {
    let (revision, rest) = text.strip_prefix("Required for ")?.split_once(' ')?;
    (!revision.is_empty() && rest.starts_with('(')).then_some(revision)
}

/// `    - <scenario> [server|client|authorization]`
fn unscored_entry(line: &str) -> Option<(&str, &str)> {
    let (name, role) = line
        .strip_prefix("    - ")?
        .strip_suffix(']')?
        .split_once(" [")?;
    (is_scenario(name) && matches!(role, "server" | "client" | "authorization"))
        .then_some((name, role))
}

/// The required and the unscored server scenarios of a `list --server <selector> <revision>` listing.
pub fn server_listing(
    text: &str,
    revision: &str,
    selector: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let mut required = BTreeSet::new();
    let mut unscored = BTreeSet::new();
    let mut server_heading = false;
    let mut section = "";
    if selector == "--requirements" && requirements_revision(text) != Some(revision) {
        return Err(format!("missing requirements listing for {revision}"));
    }
    for line in text.lines() {
        if line.starts_with("Server scenarios") {
            server_heading = true;
            section = "required";
        } else if line == "Run and reported, but never scored:" {
            section = "unscored";
        } else if line.chars().next().is_some_and(|c| !c.is_whitespace()) {
            section = "";
        } else if section == "required" {
            if let Some(entry) = line.strip_prefix("  - ") {
                record_identity(&mut required, first_word(entry))?;
            }
        } else if section == "unscored" && line.starts_with("    - ") {
            let Some((name, role)) = unscored_entry(line) else {
                return Err(format!("invalid unscored scenario entry: '{line}'"));
            };
            if role == "server" {
                record_identity(&mut unscored, name)?;
            }
        }
    }
    if !server_heading {
        // The pinned legacy selector has no server scenarios for 2024-11-05.
        // A successful listing with only entries also has no role heading.
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let empty_legacy = lines.is_empty() && revision == "2024-11-05";
        let unheaded_roster = !lines.is_empty() && lines.iter().all(|l| l.starts_with("  - "));
        let shaped = empty_legacy || unheaded_roster;
        if selector != "--spec-version" || !shaped {
            return Err(String::from("missing server scenario section in listing"));
        }
        for line in lines {
            record_identity(
                &mut required,
                first_word(line.strip_prefix("  - ").unwrap_or_default()),
            )?;
        }
    }
    if required.intersection(&unscored).next().is_some() {
        return Err(String::from(
            "listing marks a required server scenario as unscored",
        ));
    }
    Ok((required, unscored))
}

/// The selected client suite announced its own size once, and wrote exactly that many identities.
pub fn check_client_roster(
    log: &str,
    suite: &str,
    identities: &BTreeSet<String>,
) -> Result<(), String> {
    let opening = format!("Running {suite} suite (");
    let announced: Vec<&str> = log
        .lines()
        .filter_map(|line| {
            let count = line
                .strip_prefix(opening.as_str())?
                .strip_suffix(" scenarios) in parallel...")?;
            (!count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())).then_some(count)
        })
        .collect();
    let [count] = announced.as_slice() else {
        return Err(format!(
            "missing or repeated roster announcement for the {suite} suite"
        ));
    };
    if identities.is_empty() || count.parse::<usize>().ok() != Some(identities.len()) {
        return Err(format!(
            "the {suite} suite announced {count} scenarios and wrote {} distinct result identities",
            identities.len()
        ));
    }
    let exact_backcompat = identities.len() == BACKCOMPAT.len()
        && BACKCOMPAT.iter().all(|name| identities.contains(*name));
    if suite == "backcompat" && !exact_backcompat {
        return Err(String::from("unexpected backcompat roster"));
    }
    if suite == "core" {
        let missing: BTreeSet<&str> = CORE
            .iter()
            .copied()
            .filter(|name| !identities.contains(*name))
            .collect();
        if !missing.is_empty() {
            let missing: Vec<&str> = missing.into_iter().collect();
            return Err(format!(
                "core roster is missing scenarios: {}",
                missing.join(", ")
            ));
        }
    }
    Ok(())
}

/// The byte offset of a trailing `-YYYY-MM-DDTHH-MM-SS-mmmZ` stamp.
pub fn stamp_start(name: &str) -> Option<usize> {
    const SHAPE: &[u8] = b"-dddd-dd-ddTdd-dd-dd-dddZ";
    let start = name.len().checked_sub(SHAPE.len())?;
    let tail = name.as_bytes().get(start..)?;
    let shaped = tail.iter().zip(SHAPE).all(|(&b, &s)| {
        if s == b'd' {
            b.is_ascii_digit()
        } else {
            b == s
        }
    });
    shaped.then_some(start)
}

fn keep_newest(results: &mut BTreeMap<String, PathBuf>, name: String, path: PathBuf) {
    // Timestamps sort in chronological order for the same identity.
    let newer = results.get(&name).is_none_or(|old| path > *old);
    if newer {
        results.insert(name, path);
    }
}

fn collect(
    role: Role,
    directory: &Path,
    prefix: &str,
    results: &mut BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    let mut paths = BTreeSet::new();
    let entries = fs::read_dir(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", directory.display()))?;
        paths.insert(entry.path());
    }
    for path in paths {
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(String::from) else {
            continue;
        };
        let stamp = stamp_start(&name);
        match (role, stamp) {
            (Role::Server, Some(start)) => {
                if name.starts_with("server-") {
                    let scenario = String::from(name.get(7..start).unwrap_or_default());
                    keep_newest(results, scenario, path);
                }
            }
            (Role::Server, None) => {}
            (Role::Client, Some(start)) => {
                let scenario = format!("{prefix}{}", name.get(..start).unwrap_or_default());
                keep_newest(results, scenario, path);
            }
            (Role::Client, None) => {
                let nested = format!("{prefix}{name}/");
                collect(role, &path, &nested, results)?;
            }
        }
    }
    Ok(())
}

/// Each scenario identity's newest result directory.
pub fn scenario_results(role: Role, directory: &Path) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut results = BTreeMap::new();
    collect(role, directory, "", &mut results)?;
    Ok(results)
}

/// Every expected scenario ran and every other result is a listed unscored one.
pub fn coverage(
    expected: &BTreeSet<String>,
    unscored: &BTreeSet<String>,
    results: &BTreeMap<String, PathBuf>,
) -> Result<Vec<String>, String> {
    if expected.is_empty() {
        return Err(String::from("scenario expectations are empty"));
    }
    let mut errors = Vec::new();
    let missing: Vec<&str> = expected
        .iter()
        .map(String::as_str)
        .filter(|name| !results.contains_key(*name))
        .collect();
    if !missing.is_empty() {
        errors.push(format!("missing scenarios: {}", missing.join(", ")));
    }
    let extras: Vec<&str> = results
        .keys()
        .map(String::as_str)
        .filter(|name| !expected.contains(*name) && !unscored.contains(*name))
        .collect();
    if !extras.is_empty() {
        errors.push(format!("unexpected scenarios: {}", extras.join(", ")));
    }
    Ok(errors)
}

/// A field as Python's `bool()` reads it.
fn truthy(value: &Value) -> bool {
    if value.is_null() {
        return false;
    }
    if let Some(flag) = value.as_bool() {
        return flag;
    }
    if let Some(text) = value.as_str() {
        return !text.is_empty();
    }
    if let Some(items) = value.as_array() {
        return !items.is_empty();
    }
    if let Some(members) = value.as_object() {
        return !members.is_empty();
    }
    busbar_plugin_sdk::json::to_string(value)
        .ok()
        .and_then(|text| text.parse::<f64>().ok())
        .is_none_or(|number| number != 0.0)
}

fn text_of(value: &Value) -> String {
    if let Some(text) = value.as_str() {
        return String::from(text);
    }
    if value.as_bool() == Some(true) {
        return String::from("True");
    }
    busbar_plugin_sdk::json::to_string(value).unwrap_or_default()
}

fn repr(value: Option<&Value>) -> String {
    match value {
        None => String::from("None"),
        Some(v) => match v.as_str() {
            Some(text) => format!("'{text}'"),
            None => text_of(v),
        },
    }
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// One scenario's per-status counts and, when `rows` is set, its failure rows.
fn scenario_checks(
    path: &Path,
    label: &str,
    name: &str,
    rows: bool,
) -> Result<([u64; 5], Vec<String>), String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let checks = busbar_plugin_sdk::json::parse_value(&bytes).map_err(|e| e.to_string())?;
    let list = checks
        .as_array()
        .filter(|list| !list.is_empty())
        .ok_or("no nonempty check list")?;
    let mut counts = [0u64; 5];
    let mut failure_rows = Vec::new();
    for check in list.iter() {
        let id = check
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|id| !id.is_empty() && check.as_object().is_some())
            .ok_or("invalid check identity")?;
        let status = check.get("status");
        let index = status
            .and_then(|v| v.as_str())
            .and_then(|s| STATUSES.iter().position(|known| *known == s));
        let Some(index) = index else {
            return Err(format!("unknown check status {}", repr(status)));
        };
        counts[index] += 1;
        if index == FAILURE && rows {
            let detail = [check.get("description"), check.get("errorMessage")]
                .into_iter()
                .flatten()
                .find(|v| truthy(v))
                .map(text_of)
                .unwrap_or_default();
            let detail: String = squeeze(&detail).chars().take(200).collect();
            failure_rows.push(format!("{label}\t{name}\t{}\t{detail}\n", squeeze(id)));
        }
    }
    Ok((counts, failure_rows))
}

fn append(path: &Path, rows: &[String]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    for row in rows {
        file.write_all(row.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Whether one scenario's statuses make it whole.
pub fn passed(role: Role, counts: &[u64; 5]) -> bool {
    let has = |index: usize| counts[index] > 0;
    match role {
        Role::Server => has(SUCCESS) && !has(FAILURE) && !has(WARNING) && !has(SKIPPED),
        Role::Client => (has(SUCCESS) || has(WARNING)) && !has(FAILURE),
    }
}

/// The summary row (server: scenarios, whole, passed, failed, warned, skipped; client: scenarios,
/// passed, failed, warned) and the per-scenario errors. Failed checks are appended to `failures`.
pub fn summarize(
    role: Role,
    results: &BTreeMap<String, PathBuf>,
    label: &str,
    failures: Option<&Path>,
) -> (String, Vec<String>) {
    let mut errors = Vec::new();
    let mut counts = [0u64; 5];
    let mut whole = 0u64;
    for (name, result) in results {
        let path = result.join("checks.json");
        let judged =
            scenario_checks(&path, label, name, failures.is_some()).and_then(|(local, rows)| {
                if let (Some(failures), false) = (failures, rows.is_empty()) {
                    append(failures, &rows)?;
                }
                Ok(local)
            });
        match judged {
            Ok(local) => {
                for (total, count) in counts.iter_mut().zip(local) {
                    *total += count;
                }
                if passed(role, &local) {
                    whole += 1;
                } else {
                    errors.push(format!(
                        "{name}: {} did not supply passing checks",
                        path.display()
                    ));
                }
            }
            Err(why) => errors.push(format!(
                "{name}: invalid evidence in {}: {why}",
                path.display()
            )),
        }
    }
    let n = results.len();
    let row = match role {
        Role::Server => format!(
            "{n}\t{whole}\t{}\t{}\t{}\t{}",
            counts[SUCCESS], counts[FAILURE], counts[WARNING], counts[SKIPPED]
        ),
        Role::Client => format!(
            "{n}\t{}\t{}\t{}",
            counts[SUCCESS], counts[FAILURE], counts[WARNING]
        ),
    };
    (row, errors)
}

fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn write_names(path: &str, names: &BTreeSet<String>) -> Result<(), String> {
    let mut text = String::new();
    for name in names {
        text.push_str(name);
        text.push('\n');
    }
    fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn names(path: &str) -> Result<BTreeSet<String>, String> {
    Ok(read(path)?.lines().map(String::from).collect())
}

fn report(label: &str, errors: &[String]) -> i32 {
    for error in errors {
        eprintln!("{label}: {error}");
    }
    i32::from(!errors.is_empty())
}

fn dispatch(args: &[String]) -> Result<i32, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list-server", listing, revision, selector, required_out, unscored_out] => {
            let (required, unscored) = server_listing(&read(listing)?, revision, selector)?;
            write_names(required_out, &required)?;
            write_names(unscored_out, &unscored)?;
            Ok(0)
        }
        ["summarize-client", directory, log, label, failures] => {
            let results = scenario_results(Role::Client, Path::new(directory))?;
            let identities: BTreeSet<String> = results.keys().cloned().collect();
            check_client_roster(&read(log)?, label, &identities)?;
            let failures = (!failures.is_empty()).then(|| Path::new(*failures));
            let (row, errors) = summarize(Role::Client, &results, label, failures);
            println!("{row}");
            Ok(report(label, &errors))
        }
        ["cover-server", directory, required, unscored, label] => {
            let expected = names(required)?;
            let results = scenario_results(Role::Server, Path::new(directory))?;
            let errors = coverage(&expected, &names(unscored)?, &results)?;
            if errors.is_empty() {
                println!("  ok: {} required scenarios, all executed", expected.len());
            }
            Ok(report(label, &errors))
        }
        ["summarize-server", directory, required, unscored, label, failures] => {
            let expected = names(required)?;
            let results = scenario_results(Role::Server, Path::new(directory))?;
            let mut errors = coverage(&expected, &names(unscored)?, &results)?;
            let scored: BTreeMap<String, PathBuf> = results
                .into_iter()
                .filter(|(name, _)| expected.contains(name))
                .collect();
            let failures = (!failures.is_empty()).then(|| Path::new(*failures));
            let (row, more) = summarize(Role::Server, &scored, label, failures);
            println!("{row}");
            errors.extend(more);
            Ok(report(label, &errors))
        }
        _ => Err(String::from(
            "usage: evidence list-server|summarize-client|cover-server|summarize-server ARGS...",
        )),
    }
}

/// `evidence <operation> ARGS...`: 0 when the evidence is complete and passing.
pub fn run(args: &[String]) -> i32 {
    match dispatch(args) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("official suite evidence: {why}");
            1
        }
    }
}
