// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exact JSON values at MCP wire boundaries, before envelope validation and correlation.
//!
//! [`parse`] is the contract's reader (`busbar_contract::json::parse_value`): the
//! `MAX_JSON_DEPTH` bound, exact numeric lexemes, literal object keys, the last duplicate key
//! winning, trailing bytes refused. Every request and answer this plane relays is read here.

use busbar_contract::json::{self, Value};

/// Parse one wire document exactly (see the module text).
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, json::Error> {
    json::parse_value(bytes)
}

/// Parse one event's text with the same type and number guarantees as [`parse`].
pub(crate) fn parse_str(text: &str) -> Result<Value, json::Error> {
    parse(text.as_bytes())
}
