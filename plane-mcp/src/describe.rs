// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT THE PLANE DECLARES (IF §8.6 describe, MIN-3): the routes it serves (the discovery document, the
//! endpoint's verbs, the task-run continuation, the stdio line carrier of §12.23 and the three trust
//! verbs as `ROUTE_ADMIN` routes with their OpenAPI fragment), the methods it implements and the error
//! numbers its failures may carry. Every row is data in core's vocabulary: no auth plugin, no carrier
//! plugin and no listener is named here (core mounts what describe states).
//!
//! The tables are plain data so a test reads them without a host; [`describe`] writes them through the
//! SDK's `Describe`, the one writer.

use busbar_plugin_abi::plane::{self, tag, RouteRec};
use busbar_plugin_abi::plugin::Describe;
use busbar_plugin_abi::records::{Pod, Writer as _};

use crate::route_record::{self, Admission};
use crate::statement::ADMIN_OPENAPI;
use crate::tool_claims::{DEFAULT_METADATA, DEFAULT_MOUNT, TASK_RUN_MOUNT};

/// The error numbers this plane's failures and log lines may carry (D_ERRORS): strictly ascending, the
/// live rows of `docs/diagnostics.json` (a test holds the two equal). Core renders
/// `BUSBAR-busbar-plane-mcp-NNNN`; the texts live in the docs file, never in the binary.
pub const ERRORS: &[u16] = &[7108];

/// The JSON Schema of this instance's own settings (core validates the bag against it before `open`).
pub(crate) const INSTANCE_SCHEMA: &str = include_str!("settings.schema.json");

/// The methods this plane implements beside the four every plane has: `render` (a core refusal in MCP's error
/// shape), `rewrite` (a hook's edit of the projected call), `demux` (which attachment of a member's channel an
/// inbound message belongs to), `probe` (the health check of one member: its tool listing) and `admin` (the line
/// carriers' tick, and the end of a carrier).
pub(crate) const METHODS: u64 = plane::REQUIRED
    | plane::M_REWRITE
    | plane::M_RENDER
    | plane::M_DEMUX
    | plane::M_CHANNEL
    | plane::M_PROBE
    | plane::M_ADMIN;

/// The fact bits: core may call `probe` per member.
pub(crate) const FACTS: u64 = plane::FB_PROBES | plane::FB_CHANNEL_OPEN;

/// How often core calls `admin(ADMIN_TICK)`, in seconds: what the line carriers' asks, subscriptions and
/// keepalives are stepped on.
pub(crate) const TICK_S: u64 = 1;

/// `RouteRec.methods` bits (the transport method encoding, IF §8.6 / §12.26).
const GET: u32 = 1;
const POST: u32 = 4;
const DELETE: u32 = 32;

/// One route the plane serves: its id (`PlaneReq.route`), the methods, the `ROUTE_*` flags, who may
/// call it and the path pattern.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Route {
    pub id: u32,
    pub methods: u32,
    pub flags: u32,
    /// The `RouteRec.auth` word: 0, because the caller class says who may call (D6). Only the
    /// discovery document still states its old public word beside its class: core serves a route
    /// that no completion is bound to only under that word, so the RFC 9728 document stays served
    /// until core serves a `CALLER_ANYONE` route unbound (E01 phase 2).
    pub auth: u32,
    /// `D_ROUTE_CALLER` (D6): `CALLER_HOLDER` (a verified credential holder; an operator on a
    /// `ROUTE_ADMIN` route) or `CALLER_ANYONE`. How the caller is verified is core's binding of the
    /// route, never the plane's.
    pub caller: u32,
    pub path: &'static str,
    /// The route's record: scope, money, caller state, challenge (`route_record`).
    pub admission: Admission,
}

/// The route ids, one per surface (what `request` and `admin` switch on).
pub(crate) mod id {
    /// The OAuth protected-resource discovery document (open).
    pub const METADATA: u32 = 1;
    /// The MCP endpoint: POST (a message), GET (the event stream), DELETE (end the session).
    pub const MCP: u32 = 2;
    /// Where a task's continuation arrives.
    pub const TASK_RUN: u32 = 3;
    /// The process's own stdin/stdout line carrier (ROUTE_LINE, §12.23).
    pub const LINE: u32 = 4;
    /// Admin: fetch one server's live tool list and record the sighting.
    pub const ADMIN_CONNECT: u32 = 5;
    /// Admin: the changes queue of one server.
    pub const ADMIN_CHANGES: u32 = 6;
    /// Admin: one server's health.
    pub const ADMIN_HEALTH: u32 = 7;
}

/// The scope kind a server's name is judged under: a key granted `mcp_server: [github]` reaches
/// that server's tools and no other's (`docs/mcp.md`).
pub(crate) const KIND_SERVER: &str = "mcp_server";

/// `D_CHECKED_KIND` (plane kind, additive): one scope kind the plane checks a caller's grant under
/// that no route's admission states. Tail = the kind text.
pub(crate) const D_CHECKED_KIND: u16 = 0x019D;

/// The kinds this plane asks grants under that no route states: a call is judged per tool
/// (`mcp_tool`, `session.rs` `ask_grant`) beside the server its route walks, so a key or a role
/// binding may grant one tool of a server and not its others (`allowed_mcp_tools`).
pub(crate) const CHECKED_KINDS: &[&str] = &[crate::statement::SCOPE_TOOL];

/// `D_SESSION_CEILING_S` (plane kind, additive): the plane's session ceiling in whole seconds, a U64Rec.
pub(crate) const D_SESSION_CEILING_S: u16 = 0x019C;

/// THE SESSION CEILING THIS PLANE STATES, in whole seconds: NONE. The MCP specification (Streamable HTTP
/// transport, "Session Management", and the Lifecycle and Transports pages) fixes no session lifetime, no
/// idle limit and no request deadline: a server MAY terminate a session at any time and the client then
/// starts a new one, and the specification gives no number. Nothing of the plane's own is borrowed in its
/// place (owner, ENGINE-OPEN-3-PM.md): a plane that states none gets no ceiling, and core's own limits
/// (`limits.request_timeout`, per-call bounds) are what bound a request. Should the specification fix
/// one, put the number here with its section cited, and `describe` states it.
pub(crate) const SESSION_CEILING_S: Option<u64> = None;

/// The body of the `D_SESSION_CEILING_S` item (a U64Rec of whole seconds), or `None` when the plane
/// states no ceiling: core refuses a stated 0 as invalid, so "none" is the item's absence.
pub(crate) fn session_ceiling_item() -> Option<Vec<u8>> {
    SESSION_CEILING_S.map(|seconds| seconds.to_le_bytes().to_vec())
}

/// The challenge the MCP authorization specification requires on a 401: where the protected
/// resource's metadata is (RFC 9728). Core writes this instance's public URL in at mount.
pub(crate) const CHALLENGE: &str =
    "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/mcp\"";

/// A caller's MCP traffic: core's walk judges the server a call names against the key under
/// `mcp_server`, a unit is opened, and the session it runs in is the caller's own, so the route is
/// not served to a subject its callers share. Its 401 carries the specification's challenge.
const SESSION: Admission = Admission::walk(KIND_SERVER)
    .distinct()
    .challenged(CHALLENGE);

/// The routes, in id order.
pub(crate) const ROUTES: &[Route] = &[
    Route {
        id: id::METADATA,
        methods: GET,
        flags: 0,
        auth: plane::AUTH_PUBLIC,
        caller: plane::CALLER_ANYONE,
        path: DEFAULT_METADATA,
        // RFC 9728 metadata is public by definition: nobody is verified, nothing is judged.
        admission: Admission::free(),
    },
    Route {
        id: id::MCP,
        methods: GET | POST | DELETE,
        flags: 0,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: DEFAULT_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::TASK_RUN,
        methods: POST,
        flags: 0,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: TASK_RUN_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::LINE,
        methods: POST,
        flags: plane::ROUTE_LINE,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: DEFAULT_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::ADMIN_CONNECT,
        methods: POST,
        flags: plane::ROUTE_ADMIN,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: "/tools/{name}/connect",
        admission: Admission::free(),
    },
    Route {
        id: id::ADMIN_CHANGES,
        methods: GET,
        flags: plane::ROUTE_ADMIN,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: "/tools/{name}/changes",
        admission: Admission::free(),
    },
    Route {
        id: id::ADMIN_HEALTH,
        methods: GET,
        flags: plane::ROUTE_ADMIN,
        auth: 0,
        caller: plane::CALLER_HOLDER,
        path: "/tools/{name}/health",
        admission: Admission::free(),
    },
];

/// One describe item body: the fixed record, then its tail (text or nested records).
fn body_of<T: Pod>(rec: &T, tail: &[u8]) -> Vec<u8> {
    let mut body = rec.as_bytes().to_vec();
    body.extend_from_slice(tail);
    body
}

/// The body of `route`'s `D_ROUTE_CALLER` item: a `RouteCallerRec` (route, class), no tail.
pub(crate) fn caller_item(route: &Route) -> Vec<u8> {
    let rec = plane::RouteCallerRec {
        route: route.id,
        class: route.caller,
    };
    body_of(&rec, &[])
}

/// Write everything the plane declares. A row that does not fit makes the whole answer FAILED F_LIMIT
/// (the SDK's rule), never a short one.
pub(crate) fn describe(d: &mut Describe<'_>) {
    d.schema(INSTANCE_SCHEMA)
        .methods(METHODS)
        .facts(FACTS)
        .errors(ERRORS)
        .formats(busbar_plugin_abi::records::FormatsRec {
            settings: crate::migrate::FORMAT as u32,
            settings_oldest: 0,
            data: 0,
            data_oldest: 0,
            flags: busbar_plugin_abi::records::FMT_CHECK_SETTLES,
            _r: 0,
        });
    // Registration dial policy is consumed by core before the visible bag is bound. A caller's own upstream
    // connection is core's too (`connect`): the plane asks for no list of the members bound to one.
    d.upstream_path("/servers/*").public_url_path("/public_url");
    // Command environment references belong to core's registration settings after migration.
    // The one upstream dialect word: a `providers:` entry with `protocol: mcp` is this plane's, and an entry
    // stating no protocol is taken by it (a single-word plane). The plane names no auth concept: the entry's
    // `auth` is core's (ARCH-X02), so no credential presentation row is declared.
    d.item_text(tag::D_DIALECT, UPSTREAM_DIALECT);
    for (unit, class) in [
        (plane::UNIT_COUNT, "tool_calls"),
        (plane::UNIT_BYTES, "bytes"),
        (plane::UNIT_COUNT, "per_request"),
    ] {
        let mut body = Vec::with_capacity(16 + class.len());
        body.extend_from_slice(&unit.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&f64::NAN.to_le_bytes());
        body.extend_from_slice(class.as_bytes());
        d.item(tag::D_USAGE_CLASS, &body);
    }
    for route in ROUTES {
        let rec = RouteRec {
            route: route.id,
            methods: route.methods,
            flags: route.flags,
            auth: route.auth,
        };
        d.item(tag::D_ROUTE, &body_of(&rec, route.path.as_bytes()));
        // The route's record: every route states it, so none can be mounted unadmitted.
        d.item(
            route_record::D_ROUTE_ADMISSION,
            &route.admission.item(route.id),
        );
        d.item(tag::D_ROUTE_CALLER, &caller_item(route));
        if let Some(challenge) = route.admission.challenge_item(route.id) {
            d.item(route_record::D_ROUTE_CHALLENGE, &challenge);
        }
    }
    for kind in CHECKED_KINDS {
        d.item(D_CHECKED_KIND, kind.as_bytes());
    }
    if let Some(body) = session_ceiling_item() {
        d.item(D_SESSION_CEILING_S, &body);
    }
    d.item(tag::D_TICK_S, &TICK_S.to_le_bytes());
    d.item_text(tag::D_ADMIN_OPENAPI, ADMIN_OPENAPI);
    d.item_text(tag::D_ROOT_TERM, ROOT_TERM);
    for (from, into) in ADOPTED_ROOTS {
        d.item_nested(tag::D_ADOPTS_ROOT, |n| {
            n.put_text(tag::AR_FROM, from)?;
            n.put_text(tag::AR_INTO, into)
        });
    }
}

/// `D_DIALECT`: the one upstream dialect word this plane declares, the `protocol` of a library entry it owns.
pub(crate) const UPSTREAM_DIALECT: &str = "mcp";

/// `D_ROOT_TERM`: the one root config key this plane owns; core hands the whole `tools:` block over.
pub(crate) const ROOT_TERM: &str = "tools";

/// `D_ADOPTS_ROOT`: the 1.5.5 roots core's migrate moves into this plane's block, `(from, into)`. The
/// documented `mcp:` block lands at the reserved key `tools.endpoint` ([`crate::migrate::ENDPOINT_KEY`]).
pub(crate) const ADOPTED_ROOTS: &[(&str, &str)] = &[("mcp", crate::migrate::ENDPOINT_KEY)];

/// The routes a caller's credential is presented on: core binds the adopted `canonical_uri` to each of them
/// as `tools.routes.<id>.audience` (D6), the audience every one of them was judged under before.
pub(crate) const AUDIENCE_ROUTES: &[u32] = &[id::MCP, id::TASK_RUN, id::LINE];
