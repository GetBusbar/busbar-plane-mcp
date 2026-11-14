// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOCS DO NOT ADVERTISE A PIN MECHANISM THE CODE REFUSES (design mcp-issuer §5): the
//! `pin.mechanism` row of core's `docs/mcp.md`, at the core rev this plane pins, against the
//! plane's own [`PIN_MECHANISMS`]. Every mechanism the plane accepts appears in the row; one it
//! refuses appears only where the row marks it refused. A core doc regression fails here at the
//! next routine pin bump.

use super::*;

/// The pinned core checkout's `docs/<page>`, found through `cargo metadata`: the `busbar-contract`
/// manifest lies at `crates/busbar-contract/Cargo.toml` in cargo's checkout of core.
fn pinned_core_doc(page: &str) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata JSON");
    let manifest = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|p| p["name"] == "busbar-contract")
        .and_then(|p| p["manifest_path"].as_str())
        .expect("busbar-contract is a dependency");
    let root = std::path::Path::new(manifest)
        .ancestors()
        .nth(3)
        .expect("the core checkout root");
    let path = root.join("docs").join(page);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the pinned core's {} must exist: {e}", path.display()))
}

/// The `pin.mechanism` row's cells, split on `|`, each without its escaping, spaces or backticks.
fn mechanism_row(doc: &str) -> (String, Vec<String>) {
    let row = doc
        .lines()
        .find(|l| l.trim_start().starts_with("| `pin.mechanism` |"))
        .expect("the docs carry a `pin.mechanism` row");
    let cells = row
        .split('|')
        .map(|c| {
            c.trim()
                .trim_end_matches('\\')
                .trim()
                .trim_matches('`')
                .to_string()
        })
        .collect();
    (row.to_string(), cells)
}

/// Whether the plane refuses `token` outright, as a registration's whole validation would.
fn refused(token: &str) -> bool {
    let def: crate::tools_config::McpServerDefCfg = serde_json::from_value(serde_json::json!({
        "url": "https://mcp.example/fs",
        "pin": { "mechanism": token },
    }))
    .unwrap_or_else(|e| panic!("`{token}` is a grammar token: {e}"));
    crate::tools_config::validate_server("fs", &def)
        .is_err_and(|e| e.contains(&format!("`{token}`")) && e.contains("authenticates nothing"))
}

#[test]
fn the_pinned_core_docs_list_every_accepted_mechanism_and_no_refused_one_unmarked() {
    let doc = pinned_core_doc("mcp.md");
    let (row, cells) = mechanism_row(&doc);
    let raw: Vec<&str> = row.split('|').collect();
    let mut accepted = 0;
    for abi in PIN_MECHANISMS {
        let token = super::text(abi.token);
        if refused(&token) {
            let quoted = format!("`{token}`");
            for cell in raw.iter().filter(|c| c.contains(&quoted)) {
                assert!(
                    cell.contains("refused"),
                    "docs/mcp.md advertises `{token}`, which the plane refuses: {row}"
                );
            }
        } else {
            accepted += 1;
            assert!(
                cells.iter().any(|c| *c == token),
                "docs/mcp.md's `pin.mechanism` row is missing the accepted `{token}`: {row}"
            );
        }
    }
    assert!(accepted > 0, "the plane accepts some mechanism");
}
