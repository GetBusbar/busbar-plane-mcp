// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The allocation guard of the request path's body read: a POSTed `tools/call` is validated once and
//! written once, with no document tree built and written again.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn bump() {
    let _ = COUNT.try_with(|c| c.set(c.get() + 1));
}

// SAFETY: every call is `System`'s own; the counter is a thread-local cell.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump();
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        bump();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        bump();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn allocations(f: impl FnOnce()) -> usize {
    let before = COUNT.with(Cell::get);
    f();
    COUNT.with(Cell::get) - before
}

const TOOLS_CALL: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello \u00e9","n":1.0,"list":[1,2,3],"nested":{"a":true,"b":null}}}}"#;

/// The per-request read of a `tools/call` (no session): the allocations of reading it once and writing
/// it once. BEFORE (a tree built, then written for the arrival and again for the message): see the log.
const BUDGET: usize = 4;

#[test]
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
