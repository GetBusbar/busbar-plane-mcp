// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S FACTS THE RELAY BENCH NAMES: exactly the subset of `plane-mcp/tests/support/door_facts.rs`
//! the bench drives (the same values, so the bench's call is the tests' relayed call), and every
//! item here is used.

/// `codec::H_PROTOCOL_VERSION`: the revision's header.
pub const H_PROTOCOL_VERSION: &str = "mcp-protocol-version";

/// `codec::H_MCP_METHOD`: the mirrored method's header.
pub const H_MCP_METHOD: &str = "mcp-method";

/// `codec::H_MCP_NAME`: the mirrored name's header.
pub const H_MCP_NAME: &str = "mcp-name";

/// `codec::PROTOCOL_VERSION`: the revision this plane speaks.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// The door witness's relayed call: a `tools/call` of `fs_read_file`, its path argument mirrored.
pub const RELAY_CALL: &[u8] = br#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"fs_read_file","arguments":{"path":"/a"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;

/// THE RELAYED-CALL SCRIPT's server (the plugin crate's `tests/relayed_call.rs`): one
/// server with one approved tool (its `path` argument mirrored in `Mcp-Param-Path`), one
/// tool awaiting approval, and the `roots` grant with nothing declared to disclose.
pub const RELAY_SECTION: &[u8] = br#"{"fs": {"url": "https://mcp.example/fs/rpc?v=1", "pin": {"mechanism": "cert_spki", "key": "sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}, "grants": {"roots": true}, "tools_allow": {"read_file": {"schema_hash": "sha256:aa", "input_schema": {"type": "object", "properties": {"path": {"type": "string", "x-mcp-header": "Path"}}}}, "draft": {}}}}"#;

/// The far end's answers to the relayed call: a result, a JSON-RPC error, and a result streamed
/// after a progress frame.
pub const RELAY_FAR_OK: &[u8] =
    br#"{"jsonrpc":"2.0","id":0,"result":{"content":[{"type":"text","text":"hi"}]}}"#;
/// See [`RELAY_FAR_OK`].
pub const RELAY_FAR_ERROR: &[u8] =
    br#"{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"nope"}}"#;
/// See [`RELAY_FAR_OK`].
pub const RELAY_FAR_SSE: &[u8] = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progressToken\":\"busbar-0\",\"progress\":1}}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"content\":[]}}\n\n";

/// `door::ROUTES` as `(verb, target, carrier)`, in order: a route's index is the claim an
/// arrival carries.
pub const ROUTES: &[(&str, &str, &str)] = &[
    ("GET", "/.well-known/oauth-protected-resource/mcp", "http"),
    ("POST", "/mcp", "http"),
    ("GET", "/mcp", "http"),
    ("DELETE", "/mcp", "http"),
    ("POST", "/mcp", "sse"),
    ("POST", "/mcp/tasks/run", "http"),
    ("POST", "/mcp", "stdio"),
];

/// The claim (route index) of `(verb, target)` on `carrier`.
#[must_use]
pub fn claim(verb: &str, target: &str, carrier: &str) -> u32 {
    let i = ROUTES
        .iter()
        .position(|&(v, t, c)| v == verb && t == target && c == carrier)
        .expect("the door routes it");
    u32::try_from(i).expect("a small table")
}
