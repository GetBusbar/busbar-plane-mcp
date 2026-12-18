// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Refuse suites whose isolated runtime was not provisioned by the controller.
//!
//! The manifest (`CONFORMANCE_CAPABILITIES`) is a read-only controller mount, not candidate
//! authorization. It allows the driver (`testing/conformance/run.sh`) to preserve an honest verdict for
//! each required suite while the controller continues to enforce filesystem, process and network
//! isolation. No manifest field is an executable, endpoint, environment variable or command.
#![allow(dead_code)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;

use busbar_plugin_sdk::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

pub const SCHEMA: &str = "busbar.conformance.capabilities/1";
const FIELDS: [&str; 5] = ["schema", "repo", "source", "toolchain_ready", "suites"];
const LIMIT: u64 = 65536;

/// File errors can embed host paths: only the error's kind is public.
fn os_name(error: &std::io::Error) -> String {
    let name = match error.kind() {
        ErrorKind::NotFound => "FileNotFoundError",
        ErrorKind::PermissionDenied => "PermissionError",
        ErrorKind::IsADirectory => "IsADirectoryError",
        _ => "OSError",
    };
    String::from(name)
}

fn is_sha(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[A-Za-z0-9][A-Za-z0-9_.-]*`
fn is_suite_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_public_limitation(reason: &str) -> bool {
    !reason.trim().is_empty()
        && reason.chars().count() <= 2000
        && !reason.chars().any(|c| u32::from(c) < 32)
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

/// One suite row: `available` (a boolean) and an optional public `reason`, nothing else.
fn check_row(name: &str, row: &Value) -> Result<(), String> {
    let only_known = row.as_object().is_some_and(|members| {
        members.iter().all(|(key, _)| {
            let key: &str = key;
            key == "available" || key == "reason"
        })
    });
    let available = row.get("available").and_then(|v| v.as_bool());
    if !is_suite_name(name) || !only_known || available.is_none() {
        return Err(String::from("invalid suite capability"));
    }
    let reason = row.get("reason").filter(|v| !v.is_null());
    if let Some(reason) = reason {
        if !reason.as_str().is_some_and(is_public_limitation) {
            return Err(String::from("invalid public limitation"));
        }
    }
    if available == Some(false) && reason.is_none() {
        return Err(String::from("unavailable suite needs a public limitation"));
    }
    Ok(())
}

/// `Ok(None)` when the suite can execute, `Ok(Some(limitation))` when the controller says it cannot,
/// `Err(detail)` when the manifest itself is refused.
fn judge(path: &Path, repo: &str, source: &str, suite: &str) -> Result<Option<String>, String> {
    let mut stream = File::open(path).map_err(|e| os_name(&e))?;
    let meta = stream.metadata().map_err(|e| os_name(&e))?;
    if meta.is_dir() {
        return Err(String::from("IsADirectoryError"));
    }
    if !meta.file_type().is_file() {
        return Err(String::from("manifest is not a regular file"));
    }
    let mut payload = Vec::new();
    stream
        .by_ref()
        .take(LIMIT + 1)
        .read_to_end(&mut payload)
        .map_err(|e| os_name(&e))?;
    if payload.len() as u64 > LIMIT {
        return Err(String::from("manifest exceeds its byte limit"));
    }
    let record = busbar_plugin_sdk::json::parse_value(&payload)
        .map_err(|_| String::from("JSONDecodeError"))?;
    let complete = record
        .as_object()
        .is_some_and(|members| members.len() == FIELDS.len())
        && FIELDS.iter().all(|field| record.get(*field).is_some());
    if !complete {
        return Err(String::from("invalid manifest fields"));
    }
    if text(&record, "schema") != Some(SCHEMA) {
        return Err(String::from("unsupported manifest schema"));
    }
    if !is_sha(source)
        || text(&record, "repo") != Some(repo)
        || text(&record, "source") != Some(source)
    {
        return Err(String::from(
            "manifest does not bind the admitted repository and source",
        ));
    }
    let ready = record.get("toolchain_ready").and_then(|v| v.as_bool());
    let suites = record.get("suites").filter(|v| v.as_object().is_some());
    let (Some(ready), Some(suites)) = (ready, suites) else {
        return Err(String::from("invalid toolchain or suite declarations"));
    };
    if let Some(members) = suites.as_object() {
        for (name, row) in members.iter() {
            let name: &str = name;
            check_row(name, row)?;
        }
    }
    if !ready {
        return Ok(Some(String::from(
            "controller has not staged the required pinned offline toolchain",
        )));
    }
    let Some(row) = suites.get(suite) else {
        return Ok(Some(String::from(
            "controller has not provisioned an isolated runtime for this suite",
        )));
    };
    if row.get("available").and_then(|v| v.as_bool()) == Some(false) {
        return Ok(text(row, "reason").map(String::from));
    }
    Ok(None)
}

/// A bounded public limitation, or `None` when the suite can execute.
pub fn unavailable(path: &Path, repo: &str, source: &str, suite: &str) -> Option<String> {
    match judge(path, repo, source, suite) {
        Ok(limitation) => limitation,
        Err(detail) => Some(format!("controller capability manifest refused: {detail}")),
    }
}

fn quote(value: &str) -> String {
    busbar_plugin_sdk::json::to_string(value).unwrap_or_default()
}

/// The suite's `busbar.conformance.verdict/1`: a required failure, armed, with the limitation.
pub fn verdict(suite: &str, why: &str) -> String {
    let reason = format!("required external evaluation could not run safely: {why}");
    format!(
        "{{\n  \"suite\": {},\n  \"status\": \"fail\",\n  \"armed\": true,\n  \"reason\": {}\n}}\n",
        quote(suite),
        quote(&reason)
    )
}

/// `capabilities <suite> <verdict path>` with `CONFORMANCE_CAPABILITIES`, `CONF_REPO` and `CONF_HEAD`
/// set: 0 when the suite may run; 1, with the verdict written, when it may not.
pub fn run(args: &[String]) -> i32 {
    let [suite, verdict_path] = args else {
        eprintln!("capabilities: usage: capabilities <suite> <verdict>");
        return 2;
    };
    let mut env = Vec::new();
    for key in ["CONFORMANCE_CAPABILITIES", "CONF_REPO", "CONF_HEAD"] {
        match std::env::var(key) {
            Ok(value) => env.push(value),
            Err(_) => {
                eprintln!("capabilities: {key} is not set");
                return 2;
            }
        }
    }
    let [manifest, repo, head] = env.as_slice() else {
        return 2;
    };
    let Some(why) = unavailable(Path::new(manifest), repo, head, suite) else {
        return 0;
    };
    if let Err(error) = fs::write(verdict_path, verdict(suite, &why)) {
        eprintln!("capabilities: {verdict_path}: {error}");
    }
    1
}
