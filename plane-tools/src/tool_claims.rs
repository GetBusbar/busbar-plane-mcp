// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Fixed mount path for MCP; validation rejects any other configured path.
pub const DEFAULT_MOUNT: &str = "/mcp";

/// Continuation mount path nested by the unit that created a task.
pub const TASK_RUN_MOUNT: &str = "/mcp/tasks/run";

#[cfg(test)]
#[path = "tests/claims.rs"]
mod tests;
