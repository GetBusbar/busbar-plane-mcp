// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies shipped plane sources and `settings.schema.json` contain no auth-plugin
//! vocabulary or retired auth/connect ABI items.

use std::path::{Path, PathBuf};

const FORBIDDEN_WORDS: &[&str] = &["oauth", "token_exchange", "tokenexchange", "token-exchange"];

const FORBIDDEN_PATHS: &[&str] = &["abi::auth", "kinds::auth"];

/// Retired route-challenge, ticket-minting, and connect ABI items forbidden in shipped plane code.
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

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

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

/// Matches `AUTH_` only at an identifier boundary (ignoring substrings like `P_AUTH_X`).
fn auth_masks(code: &str) -> bool {
    let bytes = code.as_bytes();
    code.match_indices("AUTH_").any(|(at, _)| {
        at == 0 || {
            let before = bytes[at - 1];
            !(before.is_ascii_alphanumeric() || before == b'_')
        }
    })
}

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
