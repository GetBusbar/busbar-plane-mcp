// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The official MCP conformance kit runs as its authors ship it (owner rule THIRD-PARTY-CONFORMANCE; audit
//! finding M5): `node "$MCP_OFFICIAL_CLI" ...`, bare. No code of ours is loaded into the judge's process
//! (`node --import`, `--require`, `NODE_OPTIONS`), and nothing wraps the judge's own `globalThis.fetch`.
//! What the kit found is read from its own `-o` result directories, outside the judge.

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

#[test]
fn the_official_kit_runs_bare_with_no_code_injected_into_its_process() {
    for (path, text) in launchers() {
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            if line.contains("MCP_OFFICIAL_CLI") && line.contains("node ") {
                for hook in ["--import", "--require", "--loader", "NODE_OPTIONS"] {
                    let triggered = if hook == "NODE_OPTIONS" {
                        line.contains(hook)
                    } else {
                        line.split_whitespace().any(|tok| {
                            tok == hook
                                || tok
                                    .strip_prefix(hook)
                                    .is_some_and(|rest| rest.starts_with('='))
                        })
                    };
                    assert!(
                        !triggered,
                        "{path}: the judge is run with `{hook}`, code of ours inside the kit's process: {line}"
                    );
                }
            }
        }
        assert!(
            !text.contains("globalThis.fetch ="),
            "{path}: a wrapper replaces the judge's own globalThis.fetch"
        );
    }
}
