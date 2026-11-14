// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MCP PLANE'S DOOR, its declarations: what the plane states once in its Statement tail, what
//! each generation publishes in its snapshot, and how `validate`/`open` read the settings blob.
//!
//! ## What the kernel hands the plane
//!
//! The settings blob is the plane's own section value, the `tools:` map, as JSON, with the kernel's
//! reserved sub-keys already read and stripped: the hook bindings and `upstream_credentials` never
//! reach the plane, and neither do the kernel-owned trust keys each entry carries
//! (the tail's trust keys), which the kernel parses and judges first. The plane judges the
//! rest with the grammar the engine uses, [`crate::tools_config::ToolsCfg`] and
//! [`crate::tools_config::validate_server`].
//!
//! ## What is written down here and pinned elsewhere
//!
//! The tail's strings, the route table and the admin routes are stated here as constants. The
//! engine that still serves MCP states the same facts in its own declaration and router, and a test
//! on the engine's side pins the two equal, entry by entry, until the engine is gone.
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

use busbar_contract::abi::host::conn::connector::{
    Need, DIRECTION_OUTBOUND, EGRESS_OPERATOR_INFRASTRUCTURE, EGRESS_PROVIDER, KEEP_NAMED,
};
use busbar_contract::abi::mechanism::call::{AbiStr, Blob};
use busbar_contract::abi::mechanism::door::{Section, SECTION_DECLARING, SECTION_SELECTS};
use busbar_contract::abi::plane::{
    AdminRoute, BillableClass, OpClass, PinMechanism, PlaneTail, RecordChain, RecordRetention,
    TrustKey, ANSWER_LAYOUT, CHAIN_DIGESTS_SCOPE, CHAIN_LENGTH_PREFIXED, INGRESS_REQUEST_RESPONSE,
    INGRESS_RESPONSE_STREAM, MECHANISM_PEER_KEY, MECHANISM_ROOT, SHAPE_PIECEWISE, TRUST_PIN,
    TRUST_PRIVATE_REACH, TRUST_REVERIFY_TTL,
};
use busbar_contract::abi::sdk::door::abi_str;
use busbar_contract::abi::sdk::plane::dealt_section;
use busbar_contract::abi::sdk::publish::{
    admin_route, class_index, record_retention, AdminRouteSpec, ServedRoute, SnapshotSpec,
};
use busbar_contract::records::Retention;

use crate::tool_claims::{
    CARRIER_HTTP, CARRIER_SSE, CARRIER_STDIO, DEFAULT_METADATA, DEFAULT_MOUNT, TASK_RUN_MOUNT,
};
use crate::tools_config::{ToolsCfg, DEFAULT_MCP_VERIFY_TTL, SUBJECT_NOUN};

/// The grant kind that admits traffic on this plane: one registered server.
pub const SCOPE: &str = "mcp_server";
/// The second grant kind: one tool of a registered server, keyed on its published name.
pub const SCOPE_TOOL: &str = "mcp_tool";
/// The section this plane owns beside `tools:`: its endpoint block.
pub const ENDPOINT_SECTION: &str = "mcp";

/// The fee unit this plane declares: one per request.
pub const FEE_PER_REQUEST: &str = busbar_contract::plane::PER_REQUEST;

/// THE SECTIONS THE PLANE'S STATEMENT DECLARES: `tools:`, which it owns and judges, and its endpoint
/// block beside it. The endpoint block also selects the plane: a document that states the
/// MCP endpoint (`mcp:`) uses the plane, with or without a `tools:` section.
/// The names are literals (the config-schema census reads a door-only plane's sections off this
/// table); a test holds them equal to the grammar's `tools_config::SECTION` and [`ENDPOINT_SECTION`].
pub const SECTIONS: &[Section] = &[
    Section {
        name: abi_str("tools"),
        flags: SECTION_DECLARING,
        ..Section::ZERO
    },
    Section {
        name: abi_str("mcp"),
        flags: SECTION_SELECTS,
        ..Section::ZERO
    },
];

/// The structured host TLS selector: optional `tls.ca_cert_pem` plus the unchanged sibling
/// `client_identity`. This is not a PEM string and is resolved separately for each member.
pub const TLS_FROM: &str = "settings.*.tls";

/// THE SECRET REFERENCES ITS SECTION HOLDS, by settings path (`*` = every registration, every
/// entry): a server's RFC 8693 subject token (busbar's own), a stdio child's environment values
/// that are references (a pipe has no header block, so `env:` is the one channel a child gets a
/// credential through), and busbar's client certificate and key for a mutual handshake
/// ([`CLIENT_IDENTITY_FROM`]). The kernel enumerates them so `--validate` and boot resolve each one.
pub const SECRET_REFS: &[AbiStr] = &[
    abi_str("settings.*.token_exchange.subject_token"),
    abi_str("settings.*.env.*"),
    abi_str("settings.*.client_identity.cert"),
    abi_str("settings.*.client_identity.key"),
];

/// The far end's response fields the plane reads: the answer's media type (a JSON document or an
/// event stream) and a session revision's session id.
pub const KEEP_RESPONSE_HEADERS: &[AbiStr] = &[
    abi_str(crate::framing::CONTENT_TYPE),
    abi_str(crate::adapt::H_SESSION_ID),
];

/// The index of [`NEEDS`]' first need: the relayed calls to the registered servers reached at a URL.
pub const NEED_UPSTREAM: u32 = 0;

/// The index of [`NEEDS`]' second need: the `transport: stdio` registrations, each a PROGRAM the
/// host keeps running.
pub const NEED_PROGRAM: u32 = 1;

/// Public PKCE token exchange endpoint, with a host-protected one-shot body.
pub const NEED_TOKEN: u32 = 2;

/// Host-generated launch fields retained on the program need's first successful lease head.
pub const KEEP_PROGRAM_HEADERS: &[AbiStr] = &[
    abi_str(busbar_contract::conn::PROGRAM_GENERATION_FIELD),
    abi_str(busbar_contract::conn::PROGRAM_INSTANCE_FIELD),
    abi_str(busbar_contract::conn::PROGRAM_IDENTITY_FIELD),
];

/// THE PLANE'S CONNECTION NEEDS: outbound over http to the servers the operator registered at a URL,
/// governed as upstreams a plane reaches (no auth style is named here: each member's credential is
/// the binding the kernel seals for it, and it adds the fields when it sends), each held to its
/// registration's anchors: its pin's key and its client identity ([`CLIENT_IDENTITY_FROM`]); and
/// the `transport: stdio` servers, each the program its registration names, run by the host as the
/// operator's own infrastructure with no credential (a pipe carries none), one long-lived child
/// per server.
pub const NEEDS: &[Need] = &[
    {
        let mut n = Need::EMPTY.with_keep_response_headers(KEEP_RESPONSE_HEADERS);
        n.direction = DIRECTION_OUTBOUND;
        n.egress_class = EGRESS_PROVIDER;
        n.transport = abi_str(CARRIER_HTTP);

        n.target_from = abi_str("settings.*.url");

        n.trust_from = abi_str(TLS_FROM);
        n.keep_mode = KEEP_NAMED;
        n
    },
    {
        let mut n = Need::EMPTY.with_keep_response_headers(KEEP_PROGRAM_HEADERS);
        n.direction = DIRECTION_OUTBOUND;
        n.egress_class = EGRESS_OPERATOR_INFRASTRUCTURE;
        n.transport = abi_str(CARRIER_STDIO);

        n.target_from = abi_str(busbar_contract::section::MEMBER_PROGRAM);
        n.keep_mode = KEEP_NAMED;
        n
    },
    {
        let mut n = Need::EMPTY.with_keep_response_headers(KEEP_RESPONSE_HEADERS);
        n.direction = DIRECTION_OUTBOUND;
        n.egress_class = EGRESS_PROVIDER;
        n.transport = abi_str(CARRIER_HTTP);
        n.target_from = abi_str("settings.*.oauth.token_endpoint");
        n.trust_from = abi_str(TLS_FROM);
        n.keep_mode = KEEP_NAMED;
        n
    },
];

/// The one wire dialect: JSON-RPC 2.0, carried over each of the plane's transports.
const DIALECTS: &[AbiStr] = &[abi_str("jsonrpc")];

const SCOPE_KINDS: &[AbiStr] = &[abi_str(SCOPE), abi_str(SCOPE_TOOL)];

const BILLABLE_CLASSES: &[BillableClass] = &[
    BillableClass {
        class: abi_str(crate::tool_meta::CLASS_TOOL_CALLS.as_str()),
        family: abi_str("count"),
    },
    BillableClass {
        class: abi_str(crate::tool_meta::CLASS_BYTES.as_str()),
        family: abi_str("byte"),
    },
    BillableClass {
        class: abi_str(FEE_PER_REQUEST),

        family: abi_str("count"),
    },
];

/// The tail index of the fee unit's class in [`BILLABLE_CLASSES`].
pub const CLASS_FEE_INDEX: u32 = 2;

const FEE_UNITS: &[AbiStr] = &[abi_str(FEE_PER_REQUEST)];

const RECORD_KINDS: &[AbiStr] = &[
    abi_str(crate::tool_records::KIND_CALL),
    abi_str(crate::tool_records::KIND_DEMOTION),
    abi_str(crate::tool_records::KIND_APPROVAL),
    abi_str(crate::tool_records::KIND_TASK),
];

/// The retention rule of each record kind that is not purged by age ([`RECORD_KINDS`] indexes): a
/// task's record is kept while it is active, so a purge drops only the terminal ones. Every other
/// kind lists no rule and is purged by age.
const RECORD_RETENTIONS: &[RecordRetention] =
    &[record_retention(RECORD_TASK, Retention::TerminalOnly)];

/// The index of the call record's kind in [`RECORD_KINDS`].
pub const RECORD_CALL: u32 = 0;

/// The index of the task kind in [`RECORD_KINDS`]: a task's result chunks are written under it.
pub const RECORD_TASK: u32 = 3;

/// THE CALL LOG IS A CHAIN: each caller's call records are hash-chained by the host, the prelude
/// (`prev_hash`, the scope, `seq`) LengthPrefixed with the scope in the digest, then the plane's own
/// fields ([`crate::record::call_suffix`]) joined raw.
const RECORD_CHAINS: &[RecordChain] = &[RecordChain {
    kind: RECORD_CALL,
    framing: CHAIN_LENGTH_PREFIXED,
    flags: CHAIN_DIGESTS_SCOPE,
    _reserved: 0,
}];

/// `cert_spki` and `mtls` seal a peer key into the member route. `local_program` instead verifies
/// the host's successful configured-launch receipt on the program need; its public key is the
/// exact command path, never an executable-byte claim or secret-bearing descriptor hash. `pinned_pubkey` verifies no manifest signature in this build and is refused
/// by validation; `unpinned` remains explicitly unauthenticated and cannot approve tools.
const PIN_MECHANISMS: &[PinMechanism] = &[
    PinMechanism {
        token: abi_str("pinned_pubkey"),
        flags: 0,
        _reserved: 0,
    },
    PinMechanism {
        token: abi_str("cert_spki"),
        flags: MECHANISM_ROOT | MECHANISM_PEER_KEY,
        _reserved: 0,
    },
    PinMechanism {
        token: abi_str("mtls"),
        flags: MECHANISM_ROOT | MECHANISM_PEER_KEY,
        _reserved: 0,
    },
    PinMechanism {
        token: abi_str("local_program"),
        flags: MECHANISM_ROOT,
        _reserved: 0,
    },
    PinMechanism {
        token: abi_str("unpinned"),
        flags: 0,
        _reserved: 0,
    },
];

/// The kernel-owned trust keys of one entry;
/// declaration order is judgement order. The pin carries no fingerprint: a server here offers
/// none an operator could approve out of band.
const TRUST_KEYS: &[TrustKey] = &[
    {
        let mut k = TrustKey::EMPTY.with_mechanisms(PIN_MECHANISMS);
        k.key = abi_str("pin");
        k.role = TRUST_PIN;
        k
    },
    {
        let mut k = TrustKey::EMPTY;
        k.key = abi_str("verify_ttl");
        k.role = TRUST_REVERIFY_TTL;
        k.default = abi_str(DEFAULT_MCP_VERIFY_TTL);
        k
    },
    {
        let mut k = TrustKey::EMPTY;
        k.key = abi_str("allow_private");
        k.role = TRUST_PRIVATE_REACH;
        k
    },
    {
        let mut k = TrustKey::EMPTY;
        k.key = abi_str(crate::tools_config::TOOL_APPROVALS_KEY);
        k.role = busbar_contract::abi::plane::TRUST_ITEM_APPROVALS;
        k.default = abi_str(crate::tools_config::TOOL_APPROVAL_FIELD);
        k
    },
];

/// The operation classes, in [`crate::tool_ops::OP_CLASSES`] order, each named by its own key.
const OP_CLASS_TABLE: &[OpClass] = &{
    const N: usize = crate::tool_ops::OP_CLASSES.len();
    let mut table = [OpClass::ZERO; N];
    let mut i = 0;
    while i < N {
        let key = abi_str(crate::tool_ops::OP_CLASSES[i].as_str());
        table[i] = OpClass { op: key, name: key };
        i += 1;
    }
    table
};

/// The tail index of an operation class, where the table holds it (the SDK's one index rule,
/// [`class_index`]).
#[must_use]
pub fn op_class_index(op: busbar_contract::ids::OpClassId) -> Option<u32> {
    class_index(crate::tool_ops::OP_CLASSES, op)
}

/// The status of a verb the endpoint does not serve for the request as it came: a GET or DELETE
/// that names no session (a GET naming no revision and accepting an event stream is the
/// `2024-11-05` stream instead).
pub const STATUS_METHOD_NOT_ALLOWED: u32 = 405;

/// An OAuth-style error object (`{"error", "error_description"}`), serialized from borrowed words.
#[derive(serde::Serialize)]
struct OAuthError {
    error: &'static str,
    error_description: &'static str,
}

/// The body of a GET or DELETE the endpoint does not serve: what each revision opens instead.
#[must_use]
pub fn method_not_allowed_body() -> Vec<u8> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the method-not-allowed refusal's body, written once per refusal"
    )]
    let body: Vec<u8> = serde_json::to_vec(&OAuthError {
        error: "method_not_allowed",
        error_description:
            "A GET or DELETE here must name an MCP session (Mcp-Session-Id). MCP 2026-07-28 is \
             POST only; 2025-11-25 and 2025-06-18 open a session with a POSTed `initialize`; a \
             2024-11-05 client opens its event stream with a GET that accepts text/event-stream \
             and names no MCP-Protocol-Version.",
    })
    .unwrap_or_default();
    body
}

/// The status an arrival from a browser origin the deployment does not admit is refused with.
pub const STATUS_FORBIDDEN_ORIGIN: u32 = 403;

/// THE DNS-REBINDING REFUSAL's body (the served engine's `ForbiddenOrigin` words, as its envelope
/// rendered them): an OAuth-style error object, not a JSON-RPC one.
#[must_use]
pub fn forbidden_origin_body() -> Vec<u8> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the forbidden-origin refusal's body, written once per refusal"
    )]
    let body: Vec<u8> = serde_json::to_vec(&OAuthError {
        error: "invalid_origin",
        error_description:
            "This Origin is not allowed. Browser origins must be listed in mcp.allowed_origins.",
    })
    .unwrap_or_default();
    body
}

/// THE BROWSER ORIGINS the deployment admits beyond loopback: the `mcp:` block's
/// `allowed_origins` (none when it writes no block).
///
/// # Errors
///
/// The block, written and malformed, in its grammar's words.
pub fn allowed_origins(owned: &[u8]) -> Result<Vec<String>, String> {
    Ok(mcp_block(owned)?
        .map(|cfg| cfg.allowed_origins)
        .unwrap_or_default())
}

/// The `mcp:` block among the sections `owned` keys by name; `None` when it writes none.
fn mcp_block(owned: &[u8]) -> Result<Option<crate::endpoint::McpCfg>, String> {
    use serde::Deserialize as _;
    if owned.is_empty() {
        return Ok(None);
    }
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "config: the owned sections are read once per generation, at open, refusing in serde's words"
    )]
    let value: serde_json::Value = serde_json::from_slice(owned).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the endpoint block is read once per generation, at open, refusing in serde's words"
    )]
    let block: Result<Option<crate::endpoint::McpCfg>, String> = value
        .get(ENDPOINT_SECTION)
        .map(|block| crate::endpoint::McpCfg::deserialize(block).map_err(|e| e.to_string()))
        .transpose();
    block
}

const TAIL_VALUE: PlaneTail = {
    let mut t = PlaneTail::EMPTY
        .with_dialects(DIALECTS)
        .with_scope_kinds(SCOPE_KINDS)
        .with_op_classes(OP_CLASS_TABLE)
        .with_billable_classes(BILLABLE_CLASSES)
        .with_fee_units(FEE_UNITS)
        .with_record_kinds(RECORD_KINDS)
        .with_record_chains(RECORD_CHAINS)
        .with_trust_keys(TRUST_KEYS)
        .with_admin_routes(ADMIN_ROUTES);

    t.flags = busbar_contract::abi::plane::TAIL_HOOKS_GATED;
    t.ingress = INGRESS_REQUEST_RESPONSE | INGRESS_RESPONSE_STREAM;
    t.dispatch_shape = SHAPE_PIECEWISE;
    t.answer_layout = ANSWER_LAYOUT;
    t.scope = abi_str(SCOPE);
    t.label = abi_str("MCP");
    t.subject_noun = abi_str(SUBJECT_NOUN);

    t.admin_noun = abi_str("mcp-server");
    t.audit_kind = abi_str(SCOPE);

    t.signing_domain = abi_str("mcp/ask-state/v1");
    t.signing_kid_prefix = abi_str("busbar-mcp-ask-");
    t.cli_help = abi_str(crate::tool_meta::HELP_FLAGS);

    t.caller_credential_refusal = abi_str(crate::tools_config::REFUSE_PASSTHROUGH_SECTION);
    t.admin_openapi = Blob::json(ADMIN_OPENAPI.as_bytes());

    t.record_retentions = RECORD_RETENTIONS.as_ptr();
    t.record_retentions_len = RECORD_RETENTIONS.len();
    t
};

/// The Statement tail: the plane's static facts.
pub const TAIL: &PlaneTail = &TAIL_VALUE;

/// EVERY ROUTE THE PLANE SERVES, in the order the engine mounts them: the discovery document, the
/// endpoint's three verbs, and the event-framed answer on the same path.
pub const ROUTES: &[ServedRoute] = &[
    route("GET", DEFAULT_METADATA, CARRIER_HTTP, true),
    route("POST", DEFAULT_MOUNT, CARRIER_HTTP, false),
    route("GET", DEFAULT_MOUNT, CARRIER_HTTP, false),
    route("DELETE", DEFAULT_MOUNT, CARRIER_HTTP, false),
    route("POST", DEFAULT_MOUNT, CARRIER_SSE, false),
    route("POST", TASK_RUN_MOUNT, CARRIER_HTTP, false),
    route("POST", DEFAULT_MOUNT, CARRIER_STDIO, false),
];

/// One [`ROUTES`] row.
const fn route(
    verb: &'static str,
    target: &'static str,
    carrier: &'static str,
    open: bool,
) -> ServedRoute {
    ServedRoute {
        verb,
        target,
        carrier,
        open,
    }
}

/// The index of the task-run claim in [`ROUTES`].
pub const TASK_RUN_ROUTE: usize = 5;

/// The index of the line carrier's claim in [`ROUTES`].
pub const LINE_ROUTE: usize = 6;

/// The word each admin verb is audited under (`connect` reaches the operator's estate and can
/// quarantine a server, so it is audited; the two reads are not), in [`ADMIN_VERBS`] order.
pub const ADMIN_AUDIT: &[&str] = &["connect", "", ""];

/// THE TRUST VERBS' OpenAPI FRAGMENT, each path relative to the admin mount (the kernel keys it
/// under the mount): the served engine's text. Each verb's `200` names its typed body by `$ref`,
/// and the neutral `components.schemas` key carries those bodies (`McpTrustView`, the
/// `McpCapabilityView` it nests, `McpHealthView`) as data, since a door links no schema generator;
/// the kernel's fold inserts them into the admin document's `#/components/schemas`. They are the committed admin `openapi.json`'s entries verbatim, which a drift test holds.
pub const ADMIN_OPENAPI: &str = r##"{"/tools/{name}/connect":{"post":{"summary":"Fetch a registered MCP server's LIVE tool list, hash it, and record the observation. Approves nothing: adopting what was seen is a separate operator act","security":[{"adminToken":[]}],"parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK (the derived trust state and changes queue; a refresh that landed a quarantine is still a 200 — the drift is in the body)","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpTrustView"}}}}}}},"/tools/{name}/changes":{"get":{"summary":"The changes queue for one MCP server, derived from the LAST observation. Contacts nothing","security":[{"adminToken":[]}],"parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpTrustView"}}}}}}},"/tools/{name}/health":{"get":{"summary":"Whether one MCP server currently serves, and why not when it does not","security":[{"adminToken":[]}],"parameters":[{"name":"name","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"OK","content":{"application/json":{"schema":{"$ref":"#/components/schemas/McpHealthView"}}}}}}},"components":{"schemas":{"McpTrustView":{"description":"THE TRUST VIEW of one registered MCP server — `POST /tools/{name}/connect` and\n`GET /tools/{name}/changes` answer with this.","properties":{"added":{"description":"Offered now, never ruled on.","items":{"type":"string"},"type":"array"},"capabilities":{"description":"Every capability's standing status, in name order.","items":{"$ref":"#/components/schemas/McpCapabilityView"},"type":"array"},"changed":{"description":"Approved, but offered at a DIFFERENT digest. THIS IS THE RUG-PULL ROW.","items":{"type":"string"},"type":"array"},"failure":{"description":"Why the last contact failed, when it did.","type":["string","null"]},"name":{"type":"string"},"observed_tools":{"description":"How many tools the last successful observation carried.","format":"uint","minimum":0,"type":"integer"},"pin_changed":{"description":"The presented identity is not the locked one. Its own axis: adopting a new identity is a\ndifferent act from adopting new content.","type":"boolean"},"pin_mechanism":{"description":"The operator's word for the authenticity root. Never interpreted by the machine.","type":"string"},"removed":{"description":"Approved, and no longer offered.","items":{"type":"string"},"type":"array"},"state":{"description":"`pending`, `approved`, `quarantined` or `error`. DERIVED from the approval and\nthe last sighting on every read, so there is no stored state to go stale.","type":"string"}},"required":["name","state","pin_mechanism","pin_changed","added","changed","removed","observed_tools","failure","capabilities"],"type":"object"},"McpCapabilityView":{"description":"ONE CAPABILITY'S STANDING STATUS, the three-way answer a trust view has to render.\n\nThree and not two: `approved at a digest`, `rejected`, and `allowed but never ruled on`. The\nthird is `pending` and it is the one a queue exists to drain, so collapsing it into \"not\napproved\" would hide the operator's whole worklist.","properties":{"approved_digest":{"description":"The digest held by the kernel, when there is one. Rejection or pending status does not imply\nthat this historical or configured approval currently permits serving.","type":["string","null"]},"status":{"description":"`approved`, `rejected` or `pending`.","type":"string"},"tool":{"description":"The bare tool name, as the upstream spells it.","type":"string"}},"required":["tool","status","approved_digest"],"type":"object"},"McpHealthView":{"description":"THE HEALTH VIEW — `GET /tools/{name}/health`. Deliberately smaller than the trust view: health\nanswers \"can busbar use this server right now, and if not why\", and a dashboard polling it should\nnot be re-rendering the whole changes queue to find out.","properties":{"contacted":{"description":"`false` until a refresh has ever landed. A server that has never been contacted is not\nunhealthy, and reporting it as such would page somebody for a declarative deployment.","type":"boolean"},"failure":{"type":["string","null"]},"name":{"type":"string"},"observed_tools":{"format":"uint","minimum":0,"type":"integer"},"serving":{"description":"Whether this server currently SERVES: `state == approved`. Named separately from `state`\nbecause it is the one bit a caller usually wants and deriving it from a word is how a client\nends up hard-coding a spelling.","type":"boolean"},"state":{"type":"string"}},"required":["name","state","serving","contacted","failure","observed_tools"],"type":"object"}}}}"##;

/// The trust verbs the plane serves on the kernel's admin mount, relative to it: `(verb, target)`.
pub const ADMIN_VERBS: &[(&str, &str)] = &[
    ("POST", "/tools/{name}/connect"),
    ("GET", "/tools/{name}/changes"),
    ("GET", "/tools/{name}/health"),
];

/// [`ADMIN_VERBS`] in the ABI's spelling, each audited under its [`ADMIN_AUDIT`] word.
pub const ADMIN_ROUTES: &[AdminRoute] = &[
    admin_route(ADMIN_VERBS[0], 0, ADMIN_AUDIT[0]),
    admin_route(ADMIN_VERBS[1], 0, ADMIN_AUDIT[1]),
    admin_route(ADMIN_VERBS[2], 0, ADMIN_AUDIT[2]),
];

#[cfg(test)]
#[path = "tests/statement_support.rs"]
pub mod test_support;

/// The `tools:` section read from the value the host built. serde's words are read from a value
/// (as the SDK's `settings_as` reads them), so they name no line or column of a blob the operator
/// never wrote: core's refusal names the operator's own position after them.
///
/// # Errors
///
/// The first rule the section breaks, in the grammar's words.
fn read_tools_value<'de>(section: impl serde::Deserializer<'de>) -> Result<ToolsCfg, String> {
    use serde::Deserialize as _;
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the section is read once per generation, refusing in serde's words"
    )]
    let cfg = ToolsCfg::deserialize(section).map_err(|e| e.to_string())?;

    crate::tools_config::validate_published_names(&cfg)?;
    Ok(cfg)
}

/// ONE POOL of the section (the unified `pools:` its registrations resolved to, handed at the
/// section's reserved `pools` key): its interchangeable servers in the operator's order, the first
/// the primary, and the operations (bare tool names) it may perform twice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolPool {
    /// The member servers, in order.
    pub members: Vec<String>,
    /// The operations a member that answered with a failure may be repeated on another member for.
    pub repeatable: Vec<String>,
}

/// `validate`: the blob stage 3g deals a plane (`{<verb>: <section>}` for each stated verb the
/// document writes; the kernel's own judges hand the same shape), read at the `tools:` section. An
/// empty blob, or one that writes no `tools:`, is the empty section. The `mcp:` endpoint block it
/// may carry is judged as `open` judges it ([`judge_endpoint_block`]), so a block `open` would
/// refuse is refused here first.
///
/// # Errors
///
/// A blob that is not a JSON object, the `tools:` section's first broken rule, or the `mcp:`
/// block's.
pub fn read_dealt_tools(settings: &[u8]) -> Result<ToolsCfg, String> {
    let cfg = match dealt_section(settings, crate::tools_config::SECTION)? {
        None => ToolsCfg::default(),
        Some(section) => read_tools_value(section)?,
    };
    judge_endpoint_block(settings)?;
    Ok(cfg)
}

/// THE `mcp:` ENDPOINT BLOCK JUDGED, among the sections `owned` keys by name, by every reader
/// `open` lowers it through ([`admitted_endpoint`], [`resource_facts`], [`allowed_origins`]):
/// `validate` judges a dealt block with it and `refresh` the applied one, so neither answers READY
/// to a block `open` would refuse. Nothing written is nothing to judge.
///
/// # Errors
///
/// The block, written and malformed, in its grammar's words.
pub fn judge_endpoint_block(owned: &[u8]) -> Result<(), String> {
    admitted_endpoint(None, owned)?;
    allowed_origins(owned)?;
    Ok(())
}

/// THE SETTINGS `open` and `refresh` are handed: the section ([`read_tools_value`]) and the pools the
/// kernel carries at its reserved `pools` key. The operator's
/// own document never reaches this reader (`validate` reads the section as written).
///
/// # Errors
///
/// The section's refusal, or pools that are not `{name: {members: [..], repeatable: [..]}}`.
pub fn read_open(
    settings: &[u8],
) -> Result<(ToolsCfg, std::collections::BTreeMap<String, ToolPool>), String> {
    if settings.is_empty() {
        return Ok((ToolsCfg::default(), std::collections::BTreeMap::new()));
    }
    #[expect(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "config: the settings are read once per generation, at open, refusing in serde's words"
    )]
    let mut value: serde_json::Value =
        serde_json::from_slice(settings).map_err(|e| e.to_string())?;
    let stated = value
        .as_object_mut()
        .and_then(|m| m.remove(busbar_contract::section::RESERVED_POOLS_KEY));
    let mut pools = std::collections::BTreeMap::new();
    if let Some(stated) = stated {
        let map = stated
            .as_object()
            .ok_or("the section's pools are not a map")?;
        #[expect(
            clippy::disallowed_methods,
            clippy::disallowed_types,
            reason = "config: a pool's lists are read once per generation, at open, refusing in serde's words"
        )]
        let list = |v: Option<&serde_json::Value>| -> Result<Vec<String>, String> {
            v.map_or(Ok(Vec::new()), |v| {
                <Vec<String> as serde::Deserialize>::deserialize(v).map_err(|e| e.to_string())
            })
        };
        for (name, pool) in map {
            pools.insert(
                name.clone(),
                ToolPool {
                    members: list(pool.get(busbar_contract::section::POOL_MEMBERS_KEY))?,
                    repeatable: list(pool.get(busbar_contract::section::POOL_REPEATABLE_KEY))?,
                },
            );
        }
    }
    Ok((read_tools_value(value)?, pools))
}

/// The audience and metadata document of an endpoint mounted under the deployment's public base
/// URL: the fixed mount and its RFC 9728 document beneath that base.
#[must_use]
pub fn under_public_url(public_url: &str) -> (String, String) {
    let base = public_url.trim_end_matches('/');
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the endpoint is derived once per generation, at open"
    )]
    let endpoint: (String, String) = (
        format!("{base}{DEFAULT_MOUNT}"),
        format!("{base}{DEFAULT_METADATA}"),
    );
    endpoint
}

/// THE ENDPOINT THE PLANE STATES ITS CLAIMS UNDER : its own
/// `mcp:` block's canonical URI when the document writes one (`owned`, the other sections it owns,
/// keyed by section name), else the deployment's public base URL; `None` when it states neither.
/// The block is judged by its grammar ([`crate::endpoint::McpResource::from_cfg`]): the audience is
/// the canonical URI verbatim and the metadata document the one it derives.
///
/// # Errors
///
/// The block, written and malformed, in its grammar's words.
pub fn admitted_endpoint(
    public_url: Option<&str>,
    owned: &[u8],
) -> Result<Option<(String, String)>, String> {
    match mcp_block(owned)? {
        Some(cfg) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "config: the endpoint block is judged once per generation, refusing in its grammar's words"
            )]
            let resource =
                crate::endpoint::McpResource::from_cfg(&cfg).map_err(|e| e.to_string())?;
            #[expect(
                clippy::disallowed_methods,
                reason = "config: the endpoint is derived once per generation, at open"
            )]
            let endpoint = (
                resource.canonical_uri().to_string(),
                resource.metadata_url().to_string(),
            );
            Ok(Some(endpoint))
        }
        None => Ok(public_url.map(under_public_url)),
    }
}

/// The protected-resource facts its `mcp:` block states: its
/// authorization servers and scopes, as the JSON object `PlaneSnapshot::resource_facts` carries, from
/// which the kernel renders the RFC 9728 document; `None` when the document writes no block.
///
/// # Errors
///
/// The block, written and malformed, in its grammar's words.
pub fn resource_facts(owned: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(cfg) = mcp_block(owned)? else {
        return Ok(None);
    };
    /// The facts object, serialized from the resource's borrowed lists.
    #[derive(serde::Serialize)]
    struct Facts<'a> {
        authorization_servers: &'a [String],
        scopes_supported: &'a [String],
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the endpoint block is judged once per generation, refusing in its grammar's words"
    )]
    let resource = crate::endpoint::McpResource::from_cfg(&cfg).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the resource facts are written once per generation, at open"
    )]
    let facts = serde_json::to_vec(&Facts {
        authorization_servers: resource.authorization_servers(),
        scopes_supported: resource.scopes_supported(),
    })
    .unwrap_or_default();
    Ok(Some(facts))
}

/// One generation's snapshot under `admitted` (the endpoint's audience and metadata document,
/// [`admitted_endpoint`]), stating its protected-resource `facts` ([`resource_facts`]) beside; with
/// none it claims nothing.
#[must_use]
pub fn snapshot_spec_with(
    admitted: Option<(String, String)>,
    facts: Option<Vec<u8>>,
) -> SnapshotSpec {
    #[expect(
        clippy::disallowed_methods,
        reason = "config: each generation's snapshot states its claims once, at open"
    )]
    let (audience, resource_metadata, claims) = match admitted {
        Some((a, m)) => (
            Some(a),
            Some(m),
            ROUTES.iter().map(ServedRoute::claim_spec).collect(),
        ),
        None => (None, None, Vec::new()),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "config: each generation's snapshot states its admin routes once, at open"
    )]
    let admin_routes = ADMIN_ROUTES
        .iter()
        .zip(ADMIN_VERBS)
        .zip(ADMIN_AUDIT)
        .map(|((r, (verb, target)), audit)| AdminRouteSpec {
            audit_verb: (*audit).to_string(),
            ..AdminRouteSpec::new(verb, target, r.flags)
        })
        .collect();
    SnapshotSpec {
        claims,
        admin_routes,
        openapi: None,
        resource_facts: facts.filter(|_| audience.is_some()),
        audience,
        resource_metadata,
        listed: Vec::new(),
    }
}

#[cfg(test)]
#[path = "tests/statement.rs"]
mod tests;
