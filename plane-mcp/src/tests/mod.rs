// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Crate-level suites exercise the plane through its internal interfaces.

/// A grant check that admits every grant: the unit suites' stand-in for a caller entitled to all.
pub(crate) fn everyone(_: &str, _: &str) -> bool {
    true
}

/// The operator trust verbs, the sighting and the hiding of quarantined tools.
mod admin_tests;
/// One root term: the adopted `mcp:` root and its audience as core's route binding.
mod adopts_mcp_root;
/// MCP Apps: published ui:// URIs, the relayed read, the rewritten replies.
mod apps_flow_tests;
/// A stdio member's own requests while a call is outstanding (C-MCP-CHANNEL).
mod child_tests;
/// The operation lists a COMMIT was once written from: the commit-writer tests' oracle input.
pub(crate) mod commit_ops;
/// Core owns caller connections and the route audience (ARCH-X02): no `connections/*` verb, the settled audience.
mod core_connections;
/// Legacy settings pass through the real core migration before plane policy is read.
pub(crate) mod core_migration;
/// The declared describe tables and the diagnostics catalog file.
mod describe_tests;
/// The stdio client leg against busbar's method inventory (`tests/method_inventory.rs`).
mod method_inventory_tests;
/// A plane knows no auth: no route auth mask, OAuth or token-exchange form in the shipped source.
mod no_auth_vocabulary;
/// The hook projection of a tools/call.
mod projection_tests;
/// The roots epoch record.
mod roots_tests;
/// The sanitiser's complexity guards (`tests/sanitize_complexity.rs`).
mod sanitize_complexity_tests;
/// Authored registration policy metadata stays separate from lifecycle settings.
mod settings_schema;
/// The bytes the JSON-value swap must keep: the ask-state record format and key order on the wire.
mod wire_format_pins;
