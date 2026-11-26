// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Writes the `mcp` conformance row's `$CONFORMANCE_OUT/report.json` from the official kit's own result
//! directories. Driven by `testing/conformance/mcp.sh`; see `report.rs`.

mod report;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(why) = report::run(&args) {
        eprintln!("mcp_report: {why}");
        std::process::exit(1);
    }
}
