// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies conformance launchers invoke the official MCP conformance CLI unmodified, with no
//! injected Node hooks (`-r`, `--require`, `--import`, `--loader`, `--experimental-loader`, `NODE_OPTIONS`)
//! or `globalThis.fetch` wrapper.

use std::fs;
use std::path::Path;

fn launchers() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testing/mcp-conformance");
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).expect("testing/mcp-conformance") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|e| e == "sh") {
            let text = fs::read_to_string(&path).expect("launcher text");
            out.push((path.display().to_string(), text));
        }
    }
    assert!(
        out.iter().any(|(p, _)| p.ends_with("mcp-revisions.sh")),
        "mcp-revisions.sh is one of the launchers read"
    );
    out
}

/// The shell's own lines of `text`: full-line comments dropped, backslash continuations joined.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for line in text.lines() {
        if open.is_none() && line.trim_start().starts_with('#') {
            continue;
        }
        let mut logical = open.take().unwrap_or_default();
        // An even run of trailing backslashes is escaped backslashes, not a continuation.
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        if backslashes % 2 == 1 {
            logical.push_str(&line[..line.len() - 1]);
            open = Some(logical);
        } else {
            logical.push_str(line);
            out.push(logical);
        }
    }
    out.extend(open);
    out
}

/// Whether `token` is the `node` command, by path, quoted, or opening a substitution (`"$(node`).
fn is_node(token: &str) -> bool {
    token
        .trim_end_matches(['"', '\''])
        .rsplit(['/', '(', '`', '"', '\'', ';', '&', '|'])
        .next()
        == Some("node")
}

/// Every judge invocation in one logical line, each as the words between `node` and the judge's path.
fn judge_invocations(line: &str) -> Vec<Vec<&str>> {
    let mut found = Vec::new();
    let mut open: Option<Vec<&str>> = None;
    for token in line.split_whitespace() {
        if token.contains("MCP_OFFICIAL_CLI") {
            found.extend(open.take());
        } else if is_node(token) {
            open = Some(Vec::new());
        } else if let Some(options) = open.as_mut() {
            options.push(token);
        }
    }
    found
}

/// Whether a node option loads code into the process ahead of the script it runs.
fn is_hook(option: &str) -> bool {
    let option = option.trim_matches(['"', '\'']);
    option.starts_with("-r")
        || ["--require", "--import", "--loader", "--experimental-loader"]
            .into_iter()
            .any(|hook| {
                option
                    .strip_prefix(hook)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
            })
}

/// Whether the launcher `text` runs the judge, and runs it bare, or what it does instead.
fn bare(text: &str) -> Result<(), String> {
    let lines = logical_lines(text);
    if let Some(line) = lines.iter().find(|line| line.contains("NODE_OPTIONS")) {
        return Err(format!(
            "`NODE_OPTIONS` puts code of ours inside the kit's process: {line}"
        ));
    }
    let mut inspected = 0;
    for line in &lines {
        for options in judge_invocations(line) {
            inspected += 1;
            if let Some(hook) = options.into_iter().find(|option| is_hook(option)) {
                return Err(format!(
                    "the judge is run with `{hook}`, code of ours inside the kit's process: {line}"
                ));
            }
        }
    }
    if inspected == 0 {
        return Err("no `node \"$MCP_OFFICIAL_CLI\"` invocation was found to inspect".to_string());
    }
    if text.contains("globalThis.fetch =") {
        return Err("a wrapper replaces the judge's own globalThis.fetch".to_string());
    }
    Ok(())
}

#[test]
fn the_official_kit_runs_bare_with_no_code_injected_into_its_process() {
    for (path, text) in launchers() {
        if let Err(why) = bare(&text) {
            panic!("{path}: {why}");
        }
    }
}

/// A launcher the reader finds no judge in proves nothing about how the judge is run.
#[test]
fn a_launcher_with_no_judge_invocation_is_refused() {
    let renamed = "#!/usr/bin/env bash\nnode \"$OFFICIAL_KIT\" server --url \"$url\"\n";
    assert!(bare(renamed).is_err());
    let commented = "# node \"$MCP_OFFICIAL_CLI\" server --url \"$url\"\n";
    assert!(bare(commented).is_err());
}

/// A hook reaches the judge from outside its own line too: through the environment set above it, or on a
/// continuation line of the same command.
#[test]
fn a_hook_set_away_from_the_judges_line_is_refused() {
    let judge = "node \"$MCP_OFFICIAL_CLI\" server --url \"$url\"\n";
    for text in [
        format!("export NODE_OPTIONS=--import=./x.mjs\n{judge}"),
        format!("NODE_OPTIONS=\"--require ./x.js\"\nexport NODE_OPTIONS\n{judge}"),
        format!(
            "node \\\n  --import ./x.mjs \\\n  {}",
            &judge["node ".len()..]
        ),
    ] {
        assert!(bare(&text).is_err(), "accepted: {text}");
    }
}

/// Node's short and experimental spellings of the same hooks.
#[test]
fn every_spelling_of_a_node_hook_is_refused() {
    for hook in [
        "-r ./x.js",
        "-r./x.js",
        "--experimental-loader ./x.mjs",
        "--experimental-loader=./x.mjs",
    ] {
        let text = format!("node {hook} \"$MCP_OFFICIAL_CLI\" server --url \"$url\"\n");
        assert!(bare(&text).is_err(), "accepted: {text}");
    }
}

/// The judge's own arguments are not hooks, whatever line of the command they stand on.
#[test]
fn a_bare_judge_with_its_own_arguments_is_accepted() {
    let text = "node \"$MCP_OFFICIAL_CLI\" server \\\n  --url \"$url\" -o \"$out\"\n";
    assert_eq!(bare(text), Ok(()));
}
