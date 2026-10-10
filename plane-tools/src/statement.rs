// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WORDS THE PLANE STATES: the two grant kinds, the endpoint's refusal statuses and bodies and the
//! trust verbs' OpenAPI fragment. What the old statement also carried (sections, needs, claims, tails) is
//! now the describe tables (`describe.rs`) and core's config.

/// The grant kind that admits traffic on this plane: one registered server.
pub const SCOPE: &str = "mcp_server";
/// The second grant kind: one tool of a registered server, keyed on its published name.
pub const SCOPE_TOOL: &str = "mcp_tool";

/// The status of a verb the endpoint does not serve for the request as it came: a GET or DELETE
/// that names no session.
pub const STATUS_METHOD_NOT_ALLOWED: u32 = 405;

/// The body of a GET or DELETE the endpoint does not serve, as written.
const METHOD_NOT_ALLOWED_BODY: &[u8] = concat!(
    r#"{"error":"method_not_allowed","error_description":""#,
    "A GET or DELETE here must name an MCP session (Mcp-Session-Id). MCP 2026-07-28 is \
     POST only; 2025-11-25 and 2025-06-18 open a session with a POSTed `initialize`; a \
     2024-11-05 client opens its event stream with a GET that accepts text/event-stream \
     and names no MCP-Protocol-Version.",
    r#""}"#
)
.as_bytes();

/// The body of a GET or DELETE the endpoint does not serve.
#[must_use]
pub fn method_not_allowed_body() -> &'static [u8] {
    METHOD_NOT_ALLOWED_BODY
}

/// The status an arrival from a browser origin the deployment does not admit is refused with.
pub const STATUS_FORBIDDEN_ORIGIN: u32 = 403;

/// The DNS-rebinding refusal's body as written.
const FORBIDDEN_ORIGIN_BODY: &[u8] = br#"{"error":"invalid_origin","error_description":"This Origin is not allowed. Browser origins must be listed in mcp.allowed_origins."}"#;

/// THE DNS-REBINDING REFUSAL's body: an OAuth-style error object, not a JSON-RPC one.
#[must_use]
pub fn forbidden_origin_body() -> &'static [u8] {
    FORBIDDEN_ORIGIN_BODY
}

/// THE TRUST VERBS' OpenAPI FRAGMENT, each path relative to the admin mount (the kernel keys it
/// under the mount): the served engine's text. Each verb's `200` names its typed body by `$ref`,
/// and the neutral `components.schemas` key carries those bodies (`McpTrustView`, the
/// `McpCapabilityView` it nests, `McpHealthView`) as data, since a door links no schema generator;
/// the kernel's fold inserts them into the admin document's `#/components/schemas`. They are the committed admin `openapi.json`'s entries verbatim, which a drift test holds,
/// except `security`: the fragment names no admin credential scheme, core states its own when it folds a verb in.
pub const ADMIN_OPENAPI: &str = r##"{"/tools/{name}/connect":{"post":{"summary":"Fetch a registered MCP server's LIVE tool list, hash it, and record the observation. Approves nothing: adopting what was seen is a separate operator act","parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK (the derived trust state and changes queue; a refresh that landed a quarantine is still a 200 — the drift is in the body)","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpTrustView"}}}},"400":{"description":"Bad Request: the server is configured `upstream_credentials: passthrough`, so its credential belongs to a caller and an operator-driven refresh has none; nothing is contacted (plain text naming the server and the reason)","content":{"text/plain":{"schema":{"type":"string"}}}},"404":{"description":"Not Found: no MCP server is registered under that name (the answer carries no body)"},"503":{"description":"Service Unavailable: the kernel could not read this server's trust state (plain text: `the kernel could not read this server's trust state`)","content":{"text/plain":{"schema":{"type":"string"}}}}}}},"/tools/{name}/changes":{"get":{"summary":"The changes queue for one MCP server, derived from the LAST observation. Contacts nothing","parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpTrustView"}}}},"404":{"description":"Not Found: no MCP server is registered under that name (the answer carries no body)"},"503":{"description":"Service Unavailable: the kernel could not read this server's trust state (plain text: `the kernel could not read this server's trust state`)","content":{"text/plain":{"schema":{"type":"string"}}}}}}},"/tools/{name}/health":{"get":{"summary":"Whether one MCP server currently serves, and why not when it does not","parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpHealthView"}}}},"404":{"description":"Not Found: no MCP server is registered under that name (the answer carries no body)"},"503":{"description":"Service Unavailable: the kernel could not read this server's trust state (plain text: `the kernel could not read this server's trust state`)","content":{"text/plain":{"schema":{"type":"string"}}}}}}},"components":{"schemas":{"McpTrustView":{"description":"THE TRUST VIEW of one registered MCP server — `POST /tools/{name}/connect` and\n`GET /tools/{name}/changes` answer with this.","properties":{"added":{"description":"Offered now, never ruled on.","items":{"type":"string"},"type":"array"},"capabilities":{"description":"Every capability's standing status, in name order.","items":{"$ref":"#/components/schemas/McpCapabilityView"},"type":"array"},"changed":{"description":"Approved, but offered at a DIFFERENT digest. THIS IS THE RUG-PULL ROW.","items":{"type":"string"},"type":"array"},"failure":{"description":"Why the last contact failed, when it did.","type":["string","null"]},"name":{"type":"string"},"observed_tools":{"description":"How many tools the last successful observation carried.","format":"uint","minimum":0,"type":"integer"},"pin_changed":{"description":"The presented identity is not the locked one. Its own axis: adopting a new identity is a\ndifferent act from adopting new content.","type":"boolean"},"pin_mechanism":{"description":"The operator's word for the authenticity root. Never interpreted by the machine.","type":"string"},"removed":{"description":"Approved, and no longer offered.","items":{"type":"string"},"type":"array"},"state":{"description":"`pending`, `approved`, `quarantined` or `error`. DERIVED from the approval and\nthe last sighting on every read, so there is no stored state to go stale.","type":"string"}},"required":["name","state","pin_mechanism","pin_changed","added","changed","removed","observed_tools","failure","capabilities"],"type":"object"},"McpCapabilityView":{"description":"ONE CAPABILITY'S STANDING STATUS, the three-way answer a trust view has to render.\n\nThree and not two: `approved at a digest`, `rejected`, and `allowed but never ruled on`. The\nthird is `pending` and it is the one a queue exists to drain, so collapsing it into \"not\napproved\" would hide the operator's whole worklist.","properties":{"approved_digest":{"description":"The digest held by the kernel, when there is one. Rejection or pending status does not imply\nthat this historical or configured approval currently permits serving.","type":["string","null"]},"status":{"description":"`approved`, `rejected` or `pending`.","type":"string"},"tool":{"description":"The bare tool name, as the upstream spells it.","type":"string"}},"required":["tool","status","approved_digest"],"type":"object"},"McpHealthView":{"description":"THE HEALTH VIEW — `GET /tools/{name}/health`. Deliberately smaller than the trust view: health\nanswers \"can busbar use this server right now, and if not why\", and a dashboard polling it should\nnot be re-rendering the whole changes queue to find out.","properties":{"contacted":{"description":"`false` until a refresh has ever landed. A server that has never been contacted is not\nunhealthy, and reporting it as such would page somebody for a declarative deployment.","type":"boolean"},"failure":{"type":["string","null"]},"name":{"type":"string"},"observed_tools":{"format":"uint","minimum":0,"type":"integer"},"serving":{"description":"Whether busbar serves at least one of this server's tools now. An offered tool nobody\napproved makes `state` `quarantined` without ending this. Named separately from `state`\nbecause it is the one bit a caller usually wants and deriving it from a word is how a client\nends up hard-coding a spelling.","type":"boolean"},"state":{"type":"string"}},"required":["name","state","serving","contacted","failure","observed_tools"],"type":"object"}}}}"##;

#[cfg(test)]
#[path = "tests/statement_support.rs"]
pub mod test_support;

#[cfg(test)]
#[path = "tests/statement_vocabulary.rs"]
mod vocabulary;

#[cfg(test)]
pub(crate) use vocabulary::*;
