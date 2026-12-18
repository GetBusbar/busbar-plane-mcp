// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MCP WIRE VOCABULARY, written down once: the revision string, the method names, the `_meta`
//! keys, the mirror headers and the JSON-RPC error code table.
#[path = "wire_json.rs"]
pub(crate) mod wire_json;

use crate::client::jsonrpc::Headers;
use wire_json::{at, is_null, member, text};

/// The discriminator on a result this node is handing over as finished.
pub const RESULT_TYPE_COMPLETE: &str = "complete";

/// `value`'s compact JSON bytes, the members a [`busbar_plugin_sdk::jsonrpc`] `*_bytes` envelope
/// splices in.
///
/// ONE ALLOCATION, NEEDED: the one build of a value's bytes. What keeps it: the value's owner (a
/// `Raw` held by the call, a record being written, an envelope being sent) for as long as that owner
/// lives; it is released when the owner is dropped (`tests/allocation_release.rs`).
#[must_use]
pub fn json(value: &impl serde::Serialize) -> Vec<u8> {
    busbar_plugin_sdk::json::to_vec(value).unwrap_or_default()
}

/// The discriminator on a result that asks the caller for something first.
pub const RESULT_TYPE_INPUT_REQUIRED: &str = "input_required";

/// THE STATELESS REVISION: the one the plane's dispatch is written against, and the one busbar
/// speaks to an upstream first.
pub const PROTOCOL_VERSION: &str = crate::revision::Revision::R2026_07_28.wire();

/// Invoke a tool by name, with arguments.
pub const METHOD_TOOLS_CALL: &str = "tools/call";

/// THE `_meta` KEY CARRYING A REQUEST'S PROTOCOL VERSION (at `params._meta`).
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// THE `_meta` KEY CARRYING THE CLIENT'S CAPABILITIES FOR ONE REQUEST: required, and absent is a
/// refusal rather than the empty capability set.
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// The `_meta` member a request names a log level in (the frames only a stream carries).
const META_LOGGING_LEVEL: &str = "io.busbar/loggingLevel";
/// The standard `_meta` key carrying the client's requested minimum log level (`2026-07-28`).
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";

/// The header mirroring the body's `method`. REQUIRED on every request.
pub const H_MCP_METHOD: &str = "mcp-method";
/// The header mirroring the target name on methods selected by [`name_source_of`], including task verbs.
pub const H_MCP_NAME: &str = "mcp-name";
/// The header mirroring the `_meta` protocol version.
pub const H_PROTOCOL_VERSION: &str = "mcp-protocol-version";

/// The envelope was not a request. JSON-RPC standard.
pub const CODE_INVALID_REQUEST: i64 = -32600;
/// The method named is not one this node answers. JSON-RPC standard; MCP pairs it with `404`.
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
/// The parameters were not admissible — including a missing or incomplete `params._meta`, which is
/// a member of `params` and so is the standard "invalid params" rather than a header defect.
pub const CODE_INVALID_PARAMS: i64 = -32602;
/// Something on this side failed. JSON-RPC standard.
pub const CODE_INTERNAL: i64 = -32603;
/// MCP `HeaderMismatchError`: an HTTP header disagreed with the body it mirrors. Always `400`.
pub const CODE_HEADER_MISMATCH: i64 = -32020;
/// MCP `MissingRequiredClientCapability`: the caller did not declare a capability the answer would
/// have needed.
pub const CODE_MISSING_CLIENT_CAPABILITY: i64 = -32021;
/// MCP `UnsupportedProtocolVersionError`: carries `data.requested` and `data.supported`. Always
/// `400`.
pub const CODE_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
/// An upstream MCP server is unavailable: core's walk ended with no member left to carry the call (its breaker
/// cell is open, or the call it dispatched went unanswered). Busbar's own code in JSON-RPC 2.0 §5.1's
/// implementation-defined server-error range, apart from [`CODE_REFUSED`] so a client can tell an unavailable
/// server from a policy refusal; `data` carries `reason`, `server` and `retry_after_ms` (`docs/mcp.md`, "What a
/// tripped upstream returns"). Core's status, `503`.
pub const CODE_UPSTREAM_UNAVAILABLE: i64 = -32030;
/// MCP 2025-11-25 `URLElicitationRequiredError`: the request waits on a URL-mode elicitation the caller
/// completes out of band (here: consent to an upstream connection at core's address); `data.elicitations`
/// lists them.
pub const CODE_URL_ELICITATION_REQUIRED: i64 = -32042;
/// A policy said no. The first code in JSON-RPC's implementation-defined server-error range,
/// because every reserved code is wrong for a specific reason.
pub const CODE_REFUSED: i64 = -32000;

/// THE METHODS THIS DIALECT DISPATCHES. A method absent from here takes the `-32601` / `404` arm.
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

/// WHICH `params` MEMBER CARRIES A REQUEST'S SUBJECT, for the methods that address one.
///
/// Read in both directions (the server validates the `Mcp-Name` mirror, the client composes it).
#[must_use]
pub fn name_source_of(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        "tasks/get" | "tasks/update" | "tasks/cancel" => Some("taskId"),
        _ => None,
    }
}

/// The fields THIS BODY implies, by lower-case name: the `Accept` preference (a request that named
/// a logging level or a progress token asked for the frames only a stream carries), the method,
/// the target name where the method has one, and the protocol version its `_meta` states.
///
/// Read where the body lies: the last of a duplicate key, a member that is not a string stating
/// nothing.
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
