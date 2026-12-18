// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The allocation guard of the request path's body read: a POSTed `tools/call` is validated once and
//! written once, with no document tree built and written again.
//!
//! Counts allocations via `stats_alloc` (`#![forbid(unsafe_code)]`, R131) on the main thread
//! (`harness = false`) so no test-harness thread allocates concurrently inside the measured window.

#![forbid(unsafe_code)]

use std::alloc::System;

use stats_alloc::{Region, StatsAlloc};

#[global_allocator]
static ALLOC: StatsAlloc<System> = StatsAlloc::new(System);

fn allocations(f: impl FnOnce()) -> usize {
    let region = Region::new(&ALLOC);
    f();
    let change = region.change();
    change.allocations + change.reallocations
}

const TOOLS_CALL: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello \u00e9","n":1.0,"list":[1,2,3],"nested":{"a":true,"b":null}}}}"#;

/// The per-request read of a `tools/call` (no session): the allocations of reading it once and writing
/// it once. BEFORE (a tree built, then written for the arrival and again for the message): see the log.
const BUDGET: usize = 4;

fn a_tools_call_body_is_read_once_and_written_once() {
    // A first read settles any lazily built state.
    let _ = busbar_plane_tools::read_post(TOOLS_CALL, None, None);
    let mut read = None;
    let count = allocations(|| read = Some(busbar_plane_tools::read_post(TOOLS_CALL, None, None)));
    let read = read.expect("read");
    eprintln!("arrival-allocs tools/call: {count}");
    assert_eq!(read.arrival_text(), "Stateless");
    assert!(read.raw.is_some());
    assert!(
        count <= BUDGET,
        "a tools/call body read made {count} allocations, budget {BUDGET}"
    );
}

fn main() {
    const NAME: &str = "a_tools_call_body_is_read_once_and_written_once";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|arg| arg == name);
    let exact = flag("--exact");
    let mut filters: Vec<&str> = Vec::new();
    let mut skips: Vec<&str> = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--skip" => skips.extend(rest.next().map(String::as_str)),
            "--format" | "--test-threads" | "--logfile" | "--color" | "-Z" => {
                rest.next();
            }
            option if option.starts_with('-') => {}
            filter => filters.push(filter),
        }
    }
    let matches = |pattern: &str| {
        if exact {
            NAME == pattern
        } else {
            NAME.contains(pattern)
        }
    };
    let selected = !flag("--ignored")
        && (filters.is_empty() || filters.iter().any(|f| matches(f)))
        && !skips.iter().any(|s| matches(s));
    if flag("--list") {
        if selected {
            println!("{NAME}: test");
        }
        return;
    }
    if selected {
        a_tools_call_body_is_read_once_and_written_once();
        println!("test {NAME} ... ok");
    }
}
