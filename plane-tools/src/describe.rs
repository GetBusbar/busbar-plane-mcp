// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT THE PLANE DECLARES (IF §8.6 describe, MIN-3): the routes it serves (the
//! endpoint's verbs, the task-run continuation, the stdio line carrier of §12.23 and the three trust
//! verbs as `ROUTE_ADMIN` routes with their OpenAPI fragment), the methods it implements and the error
//! numbers its failures may carry. Every row is data in core's vocabulary: no auth plugin, no carrier
//! plugin and no listener is named here (core mounts what describe states).
//!
//! The tables are plain data so a test reads them without a host; [`describe`] writes them through the
//! SDK's `Describe`, the one writer.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, RouteRec};
use busbar_plugin_abi::plugin::Describe;
use busbar_plugin_abi::records::{metric, Pod, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::vocab::route1::{self, Has, WriteFault};

use crate::route_record::Admission;
use crate::statement::ADMIN_OPENAPI;
use crate::tool_claims::{DEFAULT_MOUNT, TASK_RUN_MOUNT};

/// The error numbers this plane's failures and log lines may carry (D_ERRORS): strictly ascending, the
/// live rows of `docs/diagnostics.json` (a test holds the two equal). Core renders
/// `BUSBAR-busbar-plane-tools-NNNN`; the texts live in the docs file, never in the binary.
pub const ERRORS: &[u16] = &[7108];

/// The client head fields this plane reads (D_HEAD_READ; a trailing `*` is a prefix). Core lends a plane no
/// client head field it did not state, and never a credential carrier. `accept` and `last-event-id` choose
/// the stream a GET opens or resumes, `content-type` types the POST, `origin` is the DNS-rebinding check, and
/// the `mcp-*` family is the protocol's own (`mcp-session-id`, `mcp-protocol-version`, `mcp-method`,
/// `mcp-name`, `mcp-param-*`).
pub const HEAD_READ: &[&str] = &["accept", "content-type", "last-event-id", "mcp-*", "origin"];

/// The projection key under which this plane states the tool count of a call (`D_PROJECT_KEY`).
pub(crate) const TOOL_COUNT_KEY: &str = "tool_count";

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

/// Core may probe members, open channels, and keep a server eligible through sub-threshold failures.
pub(crate) const FACTS: u64 = plane::FB_PROBES | plane::FB_CHANNEL_OPEN | plane::FB_TRIP_ONLY;

/// How often core calls `admin(ADMIN_TICK)`, in seconds: what the line carriers' asks, subscriptions and
/// keepalives are stepped on.
pub(crate) const TICK_S: u64 = 1;

/// `RouteRec.methods` bits (the transport method encoding, IF §8.6 / §12.26).
const GET: u32 = 1;
const POST: u32 = 4;
const DELETE: u32 = 32;

/// One route the plane serves: its id (`PlaneReq.route`), the methods, the `ROUTE_*` flags, who may
/// call it (its class; `RouteRec.auth` is always 0) and the path pattern.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Route {
    pub id: u32,
    pub methods: u32,
    pub flags: u32,
    /// `D_ROUTE_CALLER` (D6): `CALLER_HOLDER` (a verified credential holder; an operator on a
    /// `ROUTE_ADMIN` route) or `CALLER_ANYONE`. How the caller is verified is core's binding of the
    /// route, never the plane's.
    pub caller: u32,
    pub path: &'static str,
    /// The route's record: scope, money, caller state (`route_record`).
    pub admission: Admission,
}

/// The route ids, one per surface (what `request` and `admin` switch on).
pub(crate) mod id {
    // Id 1 is retired; core owns discovery. Live ids must not be renumbered.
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

/// A caller's MCP traffic walks the server grant with a unit and keeps each caller's
/// session distinct. Core supplies the authentication challenge.
const SESSION: Admission = Admission::walk(KIND_SERVER).distinct();

/// The routes, in id order.
pub(crate) const ROUTES: &[Route] = &[
    Route {
        id: id::MCP,
        methods: GET | POST | DELETE,
        flags: 0,
        caller: plane::CALLER_HOLDER,
        path: DEFAULT_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::TASK_RUN,
        methods: POST,
        flags: 0,
        caller: plane::CALLER_HOLDER,
        path: TASK_RUN_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::LINE,
        methods: POST,
        flags: plane::ROUTE_LINE,
        caller: plane::CALLER_HOLDER,
        path: DEFAULT_MOUNT,
        admission: SESSION,
    },
    Route {
        id: id::ADMIN_CONNECT,
        methods: POST,
        flags: plane::ROUTE_ADMIN,
        caller: plane::CALLER_HOLDER,
        path: "/tools/{name}/connect",
        admission: Admission::free(),
    },
    Route {
        id: id::ADMIN_CHANGES,
        methods: GET,
        flags: plane::ROUTE_ADMIN,
        caller: plane::CALLER_HOLDER,
        path: "/tools/{name}/changes",
        admission: Admission::free(),
    },
    Route {
        id: id::ADMIN_HEALTH,
        methods: GET,
        flags: plane::ROUTE_ADMIN,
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

/// D168 (`plane::tag::D_ROUTE_EMPTY_WALK`): the Walk routes that serve with no configured member. MCP with no
/// tool server still answers `initialize` and an empty catalogue at its endpoint (docs/mcp.md), so the
/// endpoint route is mounted even when the `tools` block registers no server; caller verification, grants and
/// money stay the route's own admission.
pub(crate) const EMPTY_WALK_ROUTES: &[u32] = &[id::MCP];

/// The body of one `D_ROUTE_EMPTY_WALK` item: a `U32Rec` (the route id, `_r` 0), no tail.
pub(crate) fn empty_walk_item(route: u32) -> Vec<u8> {
    body_of(
        &U32Rec {
            value: route,
            _r: 0,
        },
        &[],
    )
}

/// What the route load rules need to know of this image: it implements `render` and declares `upstream`
/// (`upstream_path`), and no route selects resources.
pub(crate) const HAS: Has = Has {
    render: METHODS & plane::M_RENDER != 0,
    select_resources: false,
    upstream: true,
    selected_kinds: 0,
    walk_kind: false,
    method_get: GET,
};

/// `route`'s records in the one legal shape, written by the SDK's `route1::write_route` (DESIGN-REFINE R6):
/// `D_ROUTE` (the record with `auth` 0, then the path), `D_ROUTE_ADMISSION` (the record, then the walk kind)
/// and `D_ROUTE_CALLER` (the class). The writer judges the route by the loader's own rules first, so a route
/// the loader would refuse is a `WriteFault` here, never a describe item.
pub(crate) fn route_records(route: &Route) -> Result<Reply, WriteFault> {
    let mut out = Reply::new();
    route1::write_route(
        &mut out,
        &RouteRec {
            route: route.id,
            methods: route.methods,
            flags: route.flags,
            auth: 0,
        },
        route.path,
        &route.admission.rec(route.id),
        route.admission.walk_kind(),
        route.caller,
        HAS,
    )?;
    Ok(out)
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
    // Core consumes each registration's dial and credential policy before the plane opens.
    // Apps needs caller bindings and scoped calls need the resolved scope-binding members.
    d.upstream_path("/servers/*")
        .public_url_path("/public_url")
        .caller_upstreams_path("/caller_upstreams");
    // Where this plane's member sets sit in its `tools:` block (`tools.pools.<name>.members`), and the words it
    // names them and its members by on core's series and messages. Disjoint from the member path above.
    d.item_text(tag::D_GROUP_PATH, GROUP_PATH);
    for &(slot, word) in METRIC_WORDS {
        d.item_nested(tag::D_METRIC_LABEL, |n| {
            n.put_text(tag::ML_SLOT, slot)?;
            n.put_text(tag::ML_WORD, word)
        });
    }
    // The one counter the plane reports itself: per-caller-scoped calls a 2024-11-05-only member cannot carry.
    d.metric(
        LEGACY_UNSCOPABLE,
        metric::MX_COUNTER,
        LEGACY_UNSCOPABLE_METRIC,
        LEGACY_UNSCOPABLE_HELP,
        &[LEGACY_UNSCOPABLE_LABEL],
    );
    // Command environment references belong to core's registration settings after migration.
    // The one provider protocol word: a `providers:` entry with `protocol: mcp` is this plane's, and an entry
    // stating no protocol is taken by it (a single-word plane). The plane names no auth concept: the entry's
    // `auth` is core's (ARCH-X02), and no MCP entry is keyed, so the plane fills no outbound binding.
    d.item_text(tag::D_PROVIDER_PROTOCOL, PROVIDER_PROTOCOL);
    d.item_text(tag::D_PROJECT_KEY, TOOL_COUNT_KEY);
    d.item_text(tag::D_OUTPUT_CONTENT_TYPE, crate::output::CONTENT_TYPE);
    // The protected resource this instance is (D_MOUNT): core binds every route to `<public_url>/mcp` unless the
    // operator wrote the audience (`canonical_uri`, settled onto `routes.<id>.audience`). Since the route
    // challenge left the plane (core answers the 401), this is what names the resource when no
    // `canonical_uri` is written; without it the endpoint is served bound to no audience and every key minted
    // for `<public_url>/mcp` is refused 401.
    d.item_text(tag::D_MOUNT, DEFAULT_MOUNT);
    for name in HEAD_READ {
        plane::head_read(d, name);
    }
    // D_REWRITE_KEY (SECURITY, PT2b F13G): a hook's REWRITE is read for its `messages` alone (`call::rewritten`);
    // core hands this plane no REWRITE carrying any other key.
    plane::rewrite_key(d, "messages");
    // UsageClassRec (unit, flags, expected_units) + class. INTERFACE-MOVE row 10: flags 0, every class
    // PRICE-REQUIRED (fail closed: a lane whose rate card leaves one unpriced is refused at config apply); this plane
    // states no UC_PRICE_OPTIONAL class.
    const CLASS_FLAGS: u32 = 0;
    for (unit, class) in USAGE_CLASSES {
        let mut body = Vec::with_capacity(16 + class.len());
        body.extend_from_slice(&unit.to_le_bytes());
        body.extend_from_slice(&CLASS_FLAGS.to_le_bytes());
        body.extend_from_slice(&f64::NAN.to_le_bytes());
        body.extend_from_slice(class.as_bytes());
        d.item(tag::D_USAGE_CLASS, &body);
    }
    for route in ROUTES {
        // The route, its record and its class together: none can be mounted unadmitted or without a class.
        // Every route of the table writes (`every_route_is_written_by_the_sdk_in_the_one_legal_shape`); one the
        // load rules refused would be left out whole, never written half.
        if let Ok(records) = route_records(route) {
            for rec in Records::new(records.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }
    for kind in CHECKED_KINDS {
        d.item(D_CHECKED_KIND, kind.as_bytes());
    }
    for route in EMPTY_WALK_ROUTES {
        d.item(tag::D_ROUTE_EMPTY_WALK, &empty_walk_item(*route));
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

/// The class of one tool call: reported 1 when a request settles a call's answer, and expected 1 (EXPECT, on
/// the FORWARD of every `tools/call` the plane sends to a member) so a budget on it can reserve.
pub(crate) const CLASS_TOOL_CALLS: &str = "tool_calls";

/// The usage classes this plane ledgers (D_USAGE_CLASS), each with its physical unit: one tool call, its bytes
/// and the per-request fee, the three classes `usage` reports. Each is a unit in the one list, priced, limited
/// and budgeted under its own name; no sum is declared. None states a finite `expected_units`: a request on the
/// endpoint reports `tool_calls` only when it settles a call's answer (none for another method, an ask relayed
/// to the caller, or a task run that does not complete), so no default holds for every request. The request
/// that forwards a `tools/call` states its own expectation instead (EXPECT `tool_calls` = 1).
pub(crate) const USAGE_CLASSES: [(u32, &str); 3] = [
    (plane::UNIT_COUNT, CLASS_TOOL_CALLS),
    (plane::UNIT_BYTES, "bytes"),
    (plane::UNIT_COUNT, "per_request"),
];

/// `D_PROVIDER_PROTOCOL`: the one provider-entry `protocol` word this plane serves, the word a library entry it
/// owns names.
pub(crate) const PROVIDER_PROTOCOL: &str = "mcp";

/// `D_ROOT_TERM`: the one root config key this plane owns; core hands the whole `tools:` block over.
pub(crate) const ROOT_TERM: &str = "tools";

/// `D_GROUP_PATH`: where this plane's member sets sit in its block, `tools.pools.<name>`. Disjoint from
/// the `/servers/*` member path.
pub(crate) const GROUP_PATH: &str = "/pools/*";

/// `D_METRIC_LABEL`: the `(slot, word)` pairs this plane states: the label keys core publishes a member set
/// and a member under, and the nouns it speaks them in.
pub(crate) const METRIC_WORDS: &[(&str, &str)] = &[
    ("member_set_label", "pool"),
    ("member_label", "server"),
    ("noun.member_set", "pool"),
    ("noun.member_sets", "pools"),
    ("noun.member", "server"),
    ("noun.members", "servers"),
];

/// `D_METRIC` id of [`LEGACY_UNSCOPABLE_METRIC`], the plane's own number (unique in its describe).
pub(crate) const LEGACY_UNSCOPABLE: u32 = 1;

/// THE LEGACY-TRANSPORT SCOPE REFUSALS: every call, look or listing refused or failed because its member speaks
/// only the `2024-11-05` transport and its credential is asked for a per-caller scope
/// ([`crate::call::REASON_LEGACY_TRANSPORT_UNSCOPABLE`]). Core records it under `kind` and `instance`.
pub(crate) const LEGACY_UNSCOPABLE_METRIC: &str = "mcp_legacy_transport_unscopable_total";

/// Its help text.
const LEGACY_UNSCOPABLE_HELP: &str =
    "MCP calls, looks and listings refused because the server speaks only the 2024-11-05 transport and the credential is asked for a per-caller scope";

/// Its one label key: the operator's server name (bounded by configuration), nothing of the caller.
const LEGACY_UNSCOPABLE_LABEL: &str = "server";

/// Count one such refusal of `server` (the operator's registered name) on the answer being written.
pub(crate) fn count_legacy_unscopable(w: &mut impl Writer, server: &str) -> Result<(), Fail> {
    w.put_metric(LEGACY_UNSCOPABLE, metric::MX_ADD, 1.0, &[server])?;
    Ok(())
}

/// `D_ADOPTS_ROOT`, `(from, into)`. Kept only so describe stays byte-identical until the ABI change that drops
/// the row: 1.5.5 had no `mcp:` root, and the plane no longer reads an `endpoint` key (a format-2 bag that holds
/// one is refused as an unknown key).
pub(crate) const ADOPTED_ROOTS: &[(&str, &str)] = &[("mcp", "endpoint")];

/// The routes a caller's credential is presented on: a written `canonical_uri` is settled onto each of them
/// as `tools.routes.<id>.audience` (D6), the audience core judges each of them under.
pub(crate) const AUDIENCE_ROUTES: &[u32] = &[id::MCP, id::TASK_RUN, id::LINE];
