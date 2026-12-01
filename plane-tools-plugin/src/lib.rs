// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **mcp plane as a droppable busbar plugin**: the `cdylib` a signed tarball carries (`kind: plane`, former
//! name `mcp`). The logic crate holds the plugin (`busbar_plane_tools::PLUGIN`); this crate exports it as the
//! image's one symbol, `busbar_plugin` (`export!`). A build that links the logic crate registers `PLUGIN` and
//! carries no symbol.

#![forbid(unsafe_code)]

pub use busbar_plane_tools::{Mcp, ERRORS, PLUGIN};

// The exported entry, behind `dropped-in` (the cdylib build only): a build that links this crate as a row, alone
// or beside others, must carry no `busbar_plugin` symbol.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_plane_tools::PLUGIN);
