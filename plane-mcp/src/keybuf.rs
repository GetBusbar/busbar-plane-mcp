// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Lookup keys composed from parts (`kind:name`, `scope:server`) without a String per lookup: the key is
//! written into one per-thread buffer that every lookup reuses.

use std::cell::Cell;
use std::fmt::{self, Write as _};

thread_local! {
    static KEY: Cell<String> = const { Cell::new(String::new()) };
}

/// Render `args` into the thread's reused key buffer and hand the key to `f`. The buffer is taken out for the
/// call and put back after it, so a nested `with` simply starts from an empty buffer.
pub(crate) fn with<R>(args: fmt::Arguments<'_>, f: impl FnOnce(&str) -> R) -> R {
    let mut key = KEY.with(Cell::take);
    key.clear();
    let wrote = key.write_fmt(args);
    let out = f(if wrote.is_ok() { key.as_str() } else { "" });
    KEY.with(|slot| slot.set(key));
    out
}
