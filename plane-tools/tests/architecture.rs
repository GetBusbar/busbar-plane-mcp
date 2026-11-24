// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Migration guard: remove a baseline edge whenever its last use is removed. New core-to-dialect
//! and dialect-to-dialect edges fail, as do stale baseline entries. Revision identities and
//! negotiation are the registry; they must not depend on a wire implementation.

use std::collections::BTreeSet;
use std::path::Path;

const BASELINE: &str = include_str!("architecture/legacy-edges.tsv");

// The pre-IR implementation is spread over these files. New revision implementations belong
// under dialects/<revision>/; each such directory is a separate dialect for this guard.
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

/// Rust identifiers and punctuation, excluding comments and string/character literals. Keeping
/// paths as tokens handles whitespace and grouped imports without matching documentation.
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
