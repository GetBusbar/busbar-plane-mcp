// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP conformance harness CLI (`capabilities`, `judge-unpriced`, `evidence`).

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
