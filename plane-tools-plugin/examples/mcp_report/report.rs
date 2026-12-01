// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `mcp` row's `report.json` (busbar.conformance.report/1) for `busbar-conformance gate`.
//!
//! Counts are the official kit's own: the per-check statuses of `server-<scenario>-<stamp>/checks.json`
//! (SUCCESS, FAILURE, WARNING, SKIPPED; INFO lines are the kit's notes, not cases) over the scenarios
//! the pinned kit requires for the revision (`required.scenarios`). A required scenario with no result
//! directory, or with no evaluated check, is one failed case: absent is not passed. Nothing is waived
//! here; a failure the suite's own baseline excuses is still a failure in this report.
//! Controls come from the legs the driver recorded: a leg that did not run is `not-run`, never a pass.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use busbar_plugin_sdk::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

pub const SCHEMA: &str = "busbar.conformance.report/1";

pub struct Suite {
    pub name: String,
    pub version: String,
    pub commit: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub total: u64,
}

/// `<name>-<YYYY-MM-DDTHH-MM-SS-mmmZ>` to `<name>`: the kit's result directory stamp, by its exact shape.
fn unstamped(rest: &str) -> Option<&str> {
    const STAMP: &[u8] = b"-dddd-dd-ddTdd-dd-dd-dddZ";
    if rest.len() <= STAMP.len() {
        return None;
    }
    let (scenario, stamp) = rest.split_at_checked(rest.len() - STAMP.len())?;
    let shaped = stamp.bytes().zip(STAMP).all(|(b, s)| match s {
        b'd' => b.is_ascii_digit(),
        other => b == *other,
    });
    shaped.then_some(scenario)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    busbar_plugin_sdk::json::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// The counts over the required scenarios of `required`, read from the kit's directories in `results`.
pub fn tally(results: &Path, required: &Path) -> Result<Tally, String> {
    let text = fs::read_to_string(required).map_err(|e| format!("{}: {e}", required.display()))?;
    let roster: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if roster.is_empty() {
        return Err(format!(
            "{}: the pinned kit listed no required scenario",
            required.display()
        ));
    }
    let mut newest: BTreeMap<String, String> = BTreeMap::new();
    let entries = fs::read_dir(results).map_err(|e| format!("{}: {e}", results.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", results.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.path().is_dir() {
            continue;
        }
        let Some(scenario) = name.strip_prefix("server-").and_then(unstamped) else {
            continue;
        };
        let slot = newest.entry(scenario.to_string()).or_default();
        if name > *slot {
            *slot = name;
        }
    }
    let mut t = Tally::default();
    for scenario in roster {
        let Some(dir) = newest.get(scenario) else {
            t.failed += 1;
            t.total += 1;
            continue;
        };
        let checks = read_json(&results.join(dir).join("checks.json"))?;
        let list = checks
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| format!("{scenario}: checks.json is not a non-empty array"))?;
        let mut evaluated = false;
        for check in list.iter() {
            let id_value = check.get("id");
            let id = id_value
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{scenario}: a check has no id"))?;
            match check.get("status").as_str() {
                Some("SUCCESS") => {
                    evaluated = true;
                    t.passed += 1;
                    t.total += 1;
                }
                Some("FAILURE" | "WARNING") => {
                    evaluated = true;
                    t.failed += 1;
                    t.total += 1;
                }
                Some("SKIPPED") => {
                    t.skipped += 1;
                    t.total += 1;
                }
                Some("INFO") => {}
                other => return Err(format!("{scenario}:{id}: unknown check status {other:?}")),
            }
        }
        if !evaluated {
            t.failed += 1;
            t.total += 1;
        }
    }
    Ok(t)
}

/// `<leg>\t<pass|fail>` lines, one per leg that ran.
pub fn legs(text: &str) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some((name, outcome)) = line.split_once('\t') {
            out.insert(name.trim().to_string(), outcome.trim() == "pass");
        }
    }
    out
}

/// `(control, negative_control)` in the report's words. The control holds only when both control legs
/// ran and passed; the negative control grades red only when its leg passed (every broken peer red).
pub fn controls(legs: &BTreeMap<String, bool>) -> (&'static str, &'static str) {
    let control = match (legs.get("official-control"), legs.get("battery-control")) {
        (Some(true), Some(true)) => "pass",
        (Some(false), _) | (_, Some(false)) => "fail",
        _ => "not-run",
    };
    let negative = match legs.get("negative-control") {
        Some(true) => "graded-red",
        Some(false) => "not-red",
        None => "not-run",
    };
    (control, negative)
}

/// The number of cases the battery control's baseline accepts (its `expectedFailures`).
pub fn baseline_cases(path: &Path) -> Result<u64, String> {
    let v = read_json(path)?;
    let failures = v.get("expectedFailures");
    let list = failures
        .as_array()
        .ok_or_else(|| format!("{}: no expectedFailures array", path.display()))?;
    Ok(list.iter().count() as u64)
}

/// The report. The baseline's sha256 is left for the gate, which re-hashes the file itself.
pub fn render(
    suite: &Suite,
    t: &Tally,
    legs: &BTreeMap<String, bool>,
    baseline: Option<(&str, u64)>,
) -> Vec<u8> {
    let (control, negative) = controls(legs);
    let baseline = match baseline {
        Some((file, cases)) => json!({"file": file, "sha256": "", "cases": cases}),
        None => json!(null),
    };
    let (name, version, commit) = (
        suite.name.as_str(),
        suite.version.as_str(),
        suite.commit.as_str(),
    );
    let (schema, passed, total, failed, skipped) = (SCHEMA, t.passed, t.total, t.failed, t.skipped);
    let report = json!({
        "schema": schema,
        "suite": {"name": name, "version": version, "commit": commit},
        "passed": passed,
        "total": total,
        "failed": failed,
        "skipped": skipped,
        "controls": {"control": control, "negative_control": negative, "baseline": baseline},
    });
    busbar_plugin_sdk::json::to_vec(&report).unwrap_or_default()
}

/// The driver: `--out DIR --results DIR --required FILE --legs FILE --name N --version V --commit C
/// [--baseline FILE --baseline-path REL]`. A run that executed no subject leg has no results directory:
/// its counts are zero and the gate grades it `fail`, never a pass.
pub fn run(args: &[String]) -> Result<(), String> {
    let mut opts: BTreeMap<&str, &str> = BTreeMap::new();
    let mut it = args.iter();
    while let Some(key) = it.next() {
        let key = key
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {key}"))?;
        let value = it.next().ok_or_else(|| format!("--{key} needs a value"))?;
        opts.insert(key, value);
    }
    let need = |k: &str| {
        opts.get(k)
            .copied()
            .ok_or_else(|| format!("--{k} is required"))
    };
    let results = Path::new(need("results")?);
    let required = Path::new(need("required")?);
    let t = if required.is_file() {
        tally(results, required)?
    } else {
        Tally::default()
    };
    let legs = legs(&fs::read_to_string(need("legs")?).unwrap_or_default());
    let baseline = match (opts.get("baseline"), opts.get("baseline-path")) {
        (Some(file), Some(rel)) if legs.contains_key("battery-control") => {
            Some((*rel, baseline_cases(Path::new(file))?))
        }
        _ => None,
    };
    let suite = Suite {
        name: need("name")?.to_string(),
        version: need("version")?.to_string(),
        commit: need("commit")?.to_string(),
    };
    let bytes = render(&suite, &t, &legs, baseline);
    let out = Path::new(need("out")?).join("report.json");
    fs::write(&out, bytes).map_err(|e| format!("{}: {e}", out.display()))
}
