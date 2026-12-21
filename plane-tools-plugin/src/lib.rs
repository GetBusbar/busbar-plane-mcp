// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cdylib wrapper exporting `busbar_plane_tools::PLUGIN` as `busbar_plugin`.

#![forbid(unsafe_code)]

pub use busbar_plane_tools::{Mcp, ERRORS, PLUGIN};

// Exported only under `dropped-in` (cdylib builds) so static linkage carries no `busbar_plugin` symbol.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_plane_tools::PLUGIN);
