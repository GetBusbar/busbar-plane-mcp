// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BLACK-BOX CASES' ADDRESS (this crate's `links` row): the composition root reads it as
//! `DEP_BUSBAR_DOOR_CELLS_<CRATE>_BLACKBOX` and runs every `*.json` case under `tests/blackbox/` through
//! its plane-agnostic runner, the same for a path dependency and a pinned one. The root cells (loader-driven
//! Rust cases) are gone with the old door: the SDK safe test host drives the plane's own suites.

use std::error::Error;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    println!(
        "cargo::metadata=blackbox={}",
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?)
            .join("tests/blackbox")
            .display()
    );
    Ok(())
}
