// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A PLANE KNOWS NO AUTH (owner rule: "plugins know only how to talk to core"; "auth and planes
//! have no concept of each other; core auths and then calls the plane"). The plane's shipped source
//! and its settings schema name no route auth mask (`AUTH_*`), no OAuth form and no token-exchange
//! form, and reach into no auth-kind interface. Outbound credentials are core's providers library;
//! a missing caller connection is core's opaque `CONNECT_REQUIRED`; the plane states only facts.

use std::path::{Path, PathBuf};

/// Words no shipped line of the plane may carry, matched without regard to case.
const FORBIDDEN_WORDS: &[&str] = &["oauth", "token_exchange", "tokenexchange", "token-exchange"];

/// Interface paths of another kind a plane never names.
const FORBIDDEN_PATHS: &[&str] = &["abi::auth", "kinds::auth"];

/// Plane interface items the 1.6.0 retire removes that a plane could reach for to do auth or a caller's
/// connection itself (matched exactly, as code): a route challenge or credential header (core answers the 401
/// and reads the bound auth instance's carrier), a minted ticket (core issues), a CONNECT (core serves the
/// consent; the plane only renders `RF_CONNECT_URL`).
const FORBIDDEN_ITEMS: &[&str] = &[
    "D_ROUTE_CHALLENGE",
    "D_ROUTE_CRED_HEADER",
    "tag::MINT",
    "MINT_ONCE",
    "P_MINTED",
    "MT_SCOPE",
    "MT_AUDIENCE",
    "MT_PREFIX",
    "MT_RECORD",
    "tag::CONNECT",
    "P_CONNECT",
    "CN_UPSTREAM",
    "CN_RETURN_TO",
];

/// The crate's `src/` directory.
fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every shipped `.rs` file under `src/`: test modules (`src/tests/`, `*_tests.rs`, `tests.rs`)
/// are not shipped and may name what they prove absent.
fn shipped_sources() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![src()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() {
                if name != "tests" {
                    stack.push(path);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// The code of one line: a whole-line comment is no code, and a trailing `// ` comment is cut.
fn code_of(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") {
        return "";
    }
    match line.find(" // ") {
        Some(at) => &line[..at],
        None => line,
    }
}

/// Every `AUTH_` that starts an identifier in `code`.
fn auth_masks(code: &str) -> bool {
    let bytes = code.as_bytes();
    code.match_indices("AUTH_").any(|(at, _)| {
        at == 0 || {
            let before = bytes[at - 1];
            !(before.is_ascii_alphanumeric() || before == b'_')
        }
    })
}

/// The violations in one text: `file:line: text`.
fn violations(file: &str, text: &str, strip_comments: bool) -> Vec<String> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let code = if strip_comments { code_of(line) } else { line };
        // Core's resolved member list is an ABI field, not a provider configuration form.
        let lower = code
            .replace(r#""token_exchange_upstreams""#, "")
            .to_ascii_lowercase();
        let hit = auth_masks(code)
            || FORBIDDEN_WORDS.iter().any(|w| lower.contains(w))
            || FORBIDDEN_PATHS.iter().any(|p| code.contains(p))
            || FORBIDDEN_ITEMS.iter().any(|i| code.contains(i));
        if hit {
            found.push(format!("{file}:{}: {}", n + 1, line.trim()));
        }
    }
    found
}

#[test]
fn the_shipped_plane_source_names_no_auth_vocabulary() {
    let root = src();
    let mut found = Vec::new();
    for path in shipped_sources() {
        let text = std::fs::read_to_string(&path).unwrap();
        let file = path.strip_prefix(&root).unwrap().display().to_string();
        found.extend(violations(&file, &text, true));
    }
    assert!(
        found.is_empty(),
        "the plane names auth vocabulary ({} lines):\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn the_settings_schema_names_no_auth_vocabulary() {
    let text = std::fs::read_to_string(src().join("settings.schema.json")).unwrap();
    let found = violations("settings.schema.json", &text, false);
    assert!(
        found.is_empty(),
        "the plane's settings schema names auth vocabulary ({} lines):\n{}",
        found.len(),
        found.join("\n")
    );
}

#[test]
fn the_scan_sees_what_it_forbids() {
    // The scanner itself: a planted line of each shape is found, a comment and a longer
    // identifier are not.
    assert_eq!(
        violations("f", "auth: plane::AUTH_PRINCIPAL,", true).len(),
        1
    );
    assert_eq!(violations("f", "pub oauth: Option<Cfg>,", true).len(), 1);
    assert_eq!(violations("f", "token_exchange: None,", true).len(), 1);
    assert!(violations("f", r#""token_exchange_upstreams": {}"#, false).is_empty());
    assert_eq!(
        violations("f", r#""token_exchange_upstreams_extra": {}"#, false).len(),
        1
    );
    assert_eq!(
        violations(
            "f",
            r#""token_exchange_upstreams": {"token_exchange": {}}"#,
            false
        )
        .len(),
        1
    );
    assert_eq!(
        violations("f", "use busbar_plugin_sdk::abi::auth::X;", true).len(),
        1
    );
    assert_eq!(violations("f", "\"oauth_connection\": {}", false).len(), 1);
    assert!(violations("f", "// OAuth, AUTH_PUBLIC", true).is_empty());
    assert!(violations("f", "let x = P_AUTH_X; // OAuth", true).is_empty());
    // A retired route, issue or connect item is found as code, never in a comment.
    assert_eq!(
        violations("f", "d.item(route_record::D_ROUTE_CHALLENGE, &c);", true).len(),
        1
    );
    assert_eq!(
        violations("f", "out.put_pod(tag::MINT, &rec)?;", true).len(),
        1
    );
    assert_eq!(
        violations("f", "if rec.tag == tag::CONNECT_ANS {", true).len(),
        1
    );
    assert!(violations("f", "// states no CONNECT or MINT", true).is_empty());
    assert!(violations("f", "rec.tag == tag::RF_CONNECT_URL", true).is_empty());
}
