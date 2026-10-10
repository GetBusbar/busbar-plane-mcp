// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP wire vocabulary: revision, method names, `_meta` keys, mirror headers, and JSON-RPC error codes.
#[path = "wire_json.rs"]
pub(crate) mod wire_json;

use crate::client::jsonrpc::Headers;
use wire_json::{at, is_null, member, text};

pub const RESULT_TYPE_COMPLETE: &str = "complete";

#[must_use]
pub fn json(value: &impl serde::Serialize) -> Vec<u8> {
    busbar_plugin_sdk::json::to_vec(value).unwrap_or_default()
}

pub const RESULT_TYPE_INPUT_REQUIRED: &str = "input_required";

pub const PROTOCOL_VERSION: &str = crate::revision::Revision::R2026_07_28.wire();

pub const METHOD_TOOLS_CALL: &str = "tools/call";

pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// Required per-request capability map; absence is refused rather than treated as empty.
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

const META_LOGGING_LEVEL: &str = "io.busbar/loggingLevel";
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";

pub const H_MCP_METHOD: &str = "mcp-method";
pub const H_MCP_NAME: &str = "mcp-name";
pub const H_PROTOCOL_VERSION: &str = "mcp-protocol-version";

/// JSON-RPC 2.0 invalid request.
pub const CODE_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 method not found (HTTP 404).
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 invalid params (includes missing or incomplete `params._meta`).
pub const CODE_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 internal error.
pub const CODE_INTERNAL: i64 = -32603;
/// MCP `HeaderMismatchError` (HTTP 400).
pub const CODE_HEADER_MISMATCH: i64 = -32020;
/// MCP `MissingRequiredClientCapability`.
pub const CODE_MISSING_CLIENT_CAPABILITY: i64 = -32021;
/// MCP `UnsupportedProtocolVersionError` (HTTP 400).
pub const CODE_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// Busbar server-error code (JSON-RPC 2.0 §5.1, HTTP 503) for an unavailable upstream server.
pub const CODE_UPSTREAM_UNAVAILABLE: i64 = -32030;
/// MCP 2025-11-25 `URLElicitationRequiredError`.
pub const CODE_URL_ELICITATION_REQUIRED: i64 = -32042;
/// Policy refusal (first JSON-RPC 2.0 implementation-defined server error code).
pub const CODE_REFUSED: i64 = -32000;

pub const IMPLEMENTED_METHODS: &[&str] = &[
    "server/discover",
    "tools/list",
    METHOD_TOOLS_CALL,
    "prompts/list",
    "prompts/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "completion/complete",
    "tasks/get",
    "tasks/update",
    "tasks/cancel",
    "subscriptions/listen",
];

#[must_use]
pub fn name_source_of(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        "tasks/get" | "tasks/update" | "tasks/cancel" => Some("taskId"),
        _ => None,
    }
}

/// Extracts implied HTTP headers (`accept`, `mcp-method`, `mcp-name`, `mcp-protocol-version`)
/// from a request body using last-key-wins semantics.
pub fn mirrored(body: &[u8], out: &mut Headers) {
    out.clear();
    let params = at(body, "/params");
    let meta = params.and_then(|p| member(body, p.start, "_meta"));
    let wants_stream = meta.is_some_and(|m| {
        member(body, m.start, META_LOGGING_LEVEL).is_some()
            || member(body, m.start, META_LOG_LEVEL).is_some()
            || member(body, m.start, "progressToken").is_some_and(|t| !is_null(body, t))
    });
    out.push(
        "accept",
        if wants_stream {
            "text/event-stream, application/json"
        } else {
            "application/json, text/event-stream"
        },
    );
    if let Some(method) = at(body, "/method").and_then(|s| text(body, s)) {
        out.push_sentinel(H_MCP_METHOD, &method);
        if let Some(name) = name_source_of(&method)
            .and_then(|source| params.and_then(|p| member(body, p.start, source)))
            .and_then(|s| text(body, s))
        {
            out.push_sentinel(H_MCP_NAME, &name);
        }
    }
    if let Some(version) = meta
        .and_then(|m| member(body, m.start, META_PROTOCOL_VERSION))
        .and_then(|s| text(body, s))
        .filter(|v| !v.is_empty())
    {
        out.push(H_PROTOCOL_VERSION, &version);
    }
}

#[cfg(test)]
#[path = "tests/codec_tests.rs"]
mod codec_tests;

#[cfg(test)]
#[path = "tests/wire_json.rs"]
mod wire_json_tests;

#[cfg(test)]
#[path = "tests/metadata_path.rs"]
mod metadata_path;

#[cfg(test)]
pub use metadata_path::*;
