// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

//! THE CLIENT DIRECTION'S WIRE DIALECT: what busbar sends an upstream MCP server and how it reads
//! the answer. Pure builders and readers over values; nothing here opens a connection, holds a
//! session or reads a clock. The engine that drives them hands every fact in as an argument.

/// The session revisions, spoken as a client: lowering, the ladder's reading, the message address.
pub mod compat;
pub mod jsonrpc;
/// One upstream call carried across the revisions, as a sans-I/O state machine.
pub mod negotiate;
pub mod peer;
pub mod verb;
