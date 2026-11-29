// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `mcp` conformance harness's own checks, one tool:
//!
//! - `capabilities <suite> <verdict>`: refuse a suite whose isolated runtime the controller did not
//!   provision (`testing/conformance/run.sh`; see `capabilities.rs`).
//! - `judge-unpriced <http status> <usage body> <busbar log>`: the H2 missing-price witness
//!   (`testing/mcp-conformance/mcp-subject/h2-unpriced-refuses.sh`; see `unpriced.rs`).
//! - `evidence <list-server|cover-server|summarize-server|summarize-client> ...`: scenario identities and
//!   scored checks from the pinned official suite (`mcp-conformance.sh`, `mcp-revisions.sh`,
//!   `mcp-client.sh`; see `evidence.rs`).
//!
//! `testing/conformance/mcp.sh` builds it once and exports `MCP_HARNESS_BIN`; the harness scripts reach
//! it through `testing/mcp-conformance/scripts/harness.sh`.

mod capabilities;
mod evidence;
mod unpriced;

fn usage() -> i32 {
    eprintln!("usage: mcp_harness <capabilities|judge-unpriced|evidence> ARGS...");
    2
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.split_first() {
        Some((tool, rest)) => match tool.as_str() {
            "capabilities" => capabilities::run(rest),
            "judge-unpriced" => unpriced::run(rest),
            "evidence" => evidence::run(rest),
            _ => usage(),
        },
        None => usage(),
    };
    std::process::exit(code);
}
