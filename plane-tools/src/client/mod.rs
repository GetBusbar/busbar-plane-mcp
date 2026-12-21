// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure upstream MCP client wire builders and response readers (no I/O, sessions, or clocks).

pub mod compat;
pub mod jsonrpc;
pub mod peer;

#[cfg(test)]
#[path = "tests/wire_bytes_pins.rs"]
mod wire_bytes_pins;
