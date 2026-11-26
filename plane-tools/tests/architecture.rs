// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces dialect isolation against `architecture/legacy-edges.tsv`: new core-to-dialect,
//! dialect-to-dialect, or stale baseline edges fail.

use std::collections::BTreeSet;
use std::path::Path;

const BASELINE: &str = include_str!("architecture/legacy-edges.tsv");

// Legacy wire modules tracked alongside `dialects/<revision>/` by the edge guard.
fn dialect(module: &str) -> Option<&str> {
    if let Some(rest) = module.strip_prefix("dialects::") {
        return rest.split("::").next();
    }
    [
        "adapt",
        "codec",
        "client::compat",
        "client::jsonrpc",
        "client::peer",
    ]
    .into_iter()
    .find(|name| module == *name || module.starts_with(&format!("{name}::")))
}

/// Tokenizes Rust identifiers and punctuation, ignoring comments and string/char literals.
fn tokens(source: &str) -> Vec<String> {
    let b = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            let mut depth = 1;
            i += 2;
            while i < b.len() && depth > 0 {
                if b[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if b[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if b[i] == b'r' && {
            let mut j = i + 1;
            while j < b.len() && b[j] == b'#' {
                j += 1;
            }
            j < b.len() && b[j] == b'"'
        } {
            let start = i;
            i += 1;
            while b[i] == b'#' {
                i += 1;
            }
            let hashes = i - start - 1;
            i += 1;
            while i < b.len() {
                if b[i] == b'"'
                    && b.get(i + 1..i + 1 + hashes)
                        .is_some_and(|suffix| suffix.iter().all(|c| *c == b'#'))
                {
                    i += 1 + hashes;
                    break;
                }
                i += 1;
            }
        } else if b[i] == b'"'
            || (b[i] == b'\'' && (b.get(i + 2) == Some(&b'\'') || b.get(i + 1) == Some(&b'\\')))
        {
            let quote = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i = (i + 2).min(b.len());
                } else if b[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
        } else if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            if b[i..].starts_with(b"r#")
                && b.get(i + 2)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            {
                i += 2;
            }
            let start = i;
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(source[start..i].to_owned());
        } else {
            if !b[i].is_ascii_whitespace() {
                out.push(char::from(b[i]).to_string());
            }
            i += 1;
        }
    }
    out
}

fn paths(tokens: &[String], at: &mut usize, mut prefix: Vec<String>, out: &mut Vec<String>) {
    while *at < tokens.len() {
        let word = &tokens[*at];
        if word == "{" {
            *at += 1;
            while *at < tokens.len() && tokens[*at] != "}" {
                paths(tokens, at, prefix.clone(), out);
                if tokens.get(*at).is_some_and(|t| t == ",") {
                    *at += 1;
                } else {
                    break;
                }
            }
            if tokens.get(*at).is_some_and(|t| t == "}") {
                *at += 1;
            }
            break;
        }
        if word == "*" {
            out.push(prefix.join("::"));
            *at += 1;
            break;
        }
        if !word.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            break;
        }
        prefix.push(word.clone());
        *at += 1;
        if tokens.get(*at).is_some_and(|t| t == ":")
            && tokens.get(*at + 1).is_some_and(|t| t == ":")
        {
            *at += 2;
        } else {
            out.push(prefix.join("::"));
            if tokens.get(*at).is_some_and(|token| token == "as") && tokens.get(*at + 1).is_some() {
                *at += 2;
            }
            break;
        }
    }
}

fn dependencies(source: &str, module: &str) -> BTreeSet<String> {
    let tokens = tokens(source);
    let mut out = Vec::new();
    for i in 0..tokens.len().saturating_sub(2) {
        if tokens[i + 1] == ":" && tokens[i + 2] == ":" {
            let mut prefix: Vec<String> = match tokens[i].as_str() {
                "crate" => Vec::new(),
                "self" => module.split("::").map(str::to_owned).collect(),
                "super" => {
                    let mut parts: Vec<_> = module.split("::").map(str::to_owned).collect();
                    parts.pop();
                    parts
                }
                _ => continue,
            };
            let mut start = i + 3;
            while tokens.get(start).is_some_and(|t| t == "super")
                && tokens.get(start + 1).is_some_and(|t| t == ":")
                && tokens.get(start + 2).is_some_and(|t| t == ":")
            {
                prefix.pop();
                start += 3;
            }
            paths(&tokens, &mut start, prefix, &mut out);
        }
    }
    out.into_iter().collect()
}

fn collect(root: &Path, dir: &Path, edges: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        let relative = path
            .strip_prefix(root)
            .expect("within source")
            .to_str()
            .expect("UTF-8 path");
        if path.is_dir() {
            if path.file_name().expect("directory name") != "tests" {
                collect(root, &path, edges);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let module = if relative == "wire_json.rs" {
                "codec::wire_json".to_owned()
            } else {
                relative
                    .trim_end_matches(".rs")
                    .trim_end_matches("/mod")
                    .replace('/', "::")
            };
            let source = std::fs::read_to_string(&path).expect("source file");
            for dependency in dependencies(&source, &module) {
                if let Some(target) = dialect(&dependency) {
                    if module != "registry" && dialect(&module) != Some(target) {
                        edges.insert(format!("{relative}\t{target}"));
                    }
                }
            }
        }
    }
}

#[test]
fn core_and_dialects_have_only_the_remaining_legacy_edges() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut actual = BTreeSet::new();
    collect(&root, &root, &mut actual);
    let baseline: BTreeSet<_> = BASELINE
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        actual, baseline,
        "new forbidden edge or stale legacy edge; migrate code and shrink the baseline"
    );
}

#[test]
fn dependency_reader_handles_grouped_relative_and_commented_paths() {
    let source = r###"
        // crate::adapt::ignored
        /* outer /* crate::adapt::ignored */ comment */
        const S: &str = r#"crate::adapt::ignored"#;
        use crate :: { codec::{json as r#value, wire_json::at as _}, revision::Revision };
        use super::jsonrpc::Headers;
        crate::dialects::r2024::read();
    "###;
    assert_eq!(
        dependencies(source, "client::compat"),
        BTreeSet::from([
            "codec::json".to_owned(),
            "codec::wire_json::at".to_owned(),
            "revision::Revision".to_owned(),
            "client::jsonrpc::Headers".to_owned(),
            "dialects::r2024::read".to_owned(),
        ])
    );
}

#[test]
fn dependency_reader_follows_grouped_crate_imports_and_globs() {
    assert_eq!(
        dependencies(
            "use crate::adapt::*; use crate::{codec::*, client::peer::classify};",
            "ledger"
        ),
        BTreeSet::from([
            "adapt".to_owned(),
            "codec".to_owned(),
            "client::peer::classify".to_owned(),
        ])
    );
}

fn read_repo_file(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text from the first `start` up to the first `end` after it.
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` is in the source"));
    let rest = &source[from..];
    let to = rest
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` follows `{start}`"));
    &rest[..to]
}

#[test]
fn a_refused_sse_ask_records_its_audit_line() {
    let source = read_repo_file("src/session.rs");
    let body = between(&source, "fn fail_sse_ask(", "fn relay_sse_ask(");
    assert!(
        !body.contains("(refusal, _)"),
        "the refusal's call line is discarded:\n{body}"
    );
    assert!(
        body.contains("record_line("),
        "the refusal leaves no audit row:\n{body}"
    );
}

#[test]
fn an_sse_ask_reply_is_redeemed_once_by_an_awaited_commit() {
    let source = read_repo_file("src/session.rs");
    let body = between(
        &source,
        "fn sse_ask_reply_loaded(",
        "fn sse_ask_reply_upstream(",
    );
    assert!(
        !body.contains("delete_caller_at"),
        "a blind delete lets two concurrent replies both forward:\n{body}"
    );
    assert!(
        body.contains("commit_redeem"),
        "the pending ask is not redeemed by a conditional commit:\n{body}"
    );
}

#[test]
fn a_live_task_timer_considers_a_pending_sse_resume_before_ticking() {
    let source = read_repo_file("src/session.rs");
    let body = between(
        &source,
        "fn piece_from_core(",
        "return self.task_tick(h, s, out);",
    );
    assert!(
        body.contains("sse_resume"),
        "a live task's timer always ticks the lease, so a waiting SSE resume is never sent"
    );
}

#[test]
fn an_ask_published_without_a_receipt_deletes_the_ask_it_replaces() {
    let source = read_repo_file("src/session.rs");
    let body = between(
        &source,
        "if !needs_issuance_receipt(",
        "return self.published(",
    );
    assert!(
        body.contains("delete_caller_at"),
        "the redeemed ask stays readable after its successor is stored:\n{body}"
    );
}

#[test]
fn a_screened_task_read_is_retried_once() {
    let source = read_repo_file("src/task_flow.rs");
    let ready = between(&source, "fn task_read_ready(", "fn task_commit(");
    let before = between(ready, "Some(Verb::Get) =>", "self.task_read_retry(");
    let guard = before.rsplit_once("if ").map_or(before, |(_, guard)| guard);
    let condition = guard.split('{').next().unwrap_or_default();
    assert!(
        condition.contains("retried"),
        "the retry does not consult `retried`, so a screened recovery never settles: {condition}"
    );
}

#[test]
fn documented_certificate_pins_do_not_carry_a_refused_key() {
    let docs = read_repo_file("../docs/mcp.md");
    let refused: Vec<(usize, &str)> = docs
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("mechanism: cert_spki") && line.contains("key:"))
        .map(|(index, line)| (index + 1, line))
        .collect();
    assert!(
        refused.is_empty(),
        "`pin.key` is refused beside `cert_spki`; write `tls.pin_spki`: {refused:#?}"
    );
}

#[test]
fn the_dependency_policy_names_the_ed25519_version_it_requires() {
    let policy = read_repo_file("../deny.toml");
    assert!(
        policy.contains("{ crate = \"ed25519-dalek:<3.0.0\""),
        "the policy requires ed25519-dalek 3"
    );
    assert!(
        !policy.contains("ed25519-dalek 2"),
        "the policy's reasons name a version its own rows ban"
    );
}

#[test]
fn result_ir_is_consumed_through_the_revision_registry() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let caller = std::fs::read_to_string(root.join("client/jsonrpc.rs")).expect("caller");
    assert!(caller.contains("crate::registry::input_required_kind(result)"));
    for path in [
        "ir/mod.rs",
        "registry.rs",
        "dialects/reader.rs",
        "dialects/writer.rs",
    ] {
        assert!(root.join(path).is_file(), "missing IR layer: {path}");
    }
    let registry = std::fs::read_to_string(root.join("registry.rs")).expect("registry");
    for revision in ["r2024_11_05", "r2025_06_18", "r2025_11_25", "r2026_07_28"] {
        assert!(registry.contains(revision), "missing revision: {revision}");
    }
}
