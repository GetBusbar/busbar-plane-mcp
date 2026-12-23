// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane descriptor tables (routes, methods, error codes, and config paths) written via `Describe`.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane::{self, tag, DescribeExt as _, RouteRec};
use busbar_plugin_sdk::plugin::Describe;
use busbar_plugin_sdk::records::{metric, Pod, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::vocab::route1::{self, Has, WriteFault};

use crate::route_record::Admission;
use crate::statement::ADMIN_OPENAPI;
use crate::tool_claims::{DEFAULT_MOUNT, TASK_RUN_MOUNT};

/// Error numbers this plane may emit (must match `docs/diagnostics.json` in ascending order).
pub const ERRORS: &[u16] = &[7108];

/// Client request header names (trailing `*` is a prefix) this plane reads; core never lends credential headers.
pub const HEAD_READ: &[&str] = &["accept", "content-type", "last-event-id", "mcp-*", "origin"];

pub(crate) const TOOL_COUNT_KEY: &str = "tool_count";

pub(crate) const INSTANCE_SCHEMA: &str = include_str!("settings.schema.json");

pub(crate) const METHODS: u64 = plane::REQUIRED
    | plane::M_REWRITE
    | plane::M_RENDER
    | plane::M_DEMUX
    | plane::M_CHANNEL
    | plane::M_PROBE
    | plane::M_ADMIN;

/// Core may probe members, open channels, and keep a server eligible through sub-threshold failures,
/// and tells the plane which upstreams exchange tokens as well as which are caller-bound
/// (`migrate::UpstreamBindings::Resolved`).
pub(crate) const FACTS: u64 = plane::FB_PROBES
    | plane::FB_CHANNEL_OPEN
    | plane::FB_TRIP_ONLY
    | plane::FB_UPSTREAM_BINDING_FACTS;

/// Interval in seconds for `admin(ADMIN_TICK)` driving line-carrier asks, subscriptions, and keepalives.
pub(crate) const TICK_S: u64 = 1;

/// Transport method bitmask values for `RouteRec.methods`.
const GET: u32 = 1;
const POST: u32 = 4;
const DELETE: u32 = 32;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Route {
    pub id: u32,
    pub methods: u32,
    pub flags: u32,
    /// `CALLER_HOLDER` or `CALLER_ANYONE`; `RouteRec.auth` is always 0.
    pub caller: u32,
    pub path: &'static str,
    pub admission: Admission,
}

pub(crate) mod id {
    // Id 1 is retired; core owns discovery. Live ids must not be renumbered.
    pub const MCP: u32 = 2;
    pub const TASK_RUN: u32 = 3;
    pub const LINE: u32 = 4;
    pub const ADMIN_CONNECT: u32 = 5;
    pub const ADMIN_CHANGES: u32 = 6;
    pub const ADMIN_HEALTH: u32 = 7;
}

pub(crate) const KIND_SERVER: &str = "mcp_server";

/// Additive descriptor tag for scope kinds checked outside route admission.
pub(crate) const D_CHECKED_KIND: u16 = 0x019D;

/// Scope kinds checked per tool (`mcp_tool`) in addition to the route's server walk.
pub(crate) const CHECKED_KINDS: &[&str] = &[crate::statement::SCOPE_TOOL];

/// Additive descriptor tag for the plane's session ceiling in seconds (`U64Rec`).
pub(crate) const D_SESSION_CEILING_S: u16 = 0x019C;

/// MCP Streamable HTTP specifies no session lifetime or idle limit, so no plane ceiling is declared.
pub(crate) const SESSION_CEILING_S: Option<u64> = None;

/// Encodes `D_SESSION_CEILING_S`; absent when unset because core rejects 0.
pub(crate) fn session_ceiling_item() -> Option<Vec<u8>> {
    SESSION_CEILING_S.map(|seconds| seconds.to_le_bytes().to_vec())
}

const SESSION: Admission = Admission::walk(KIND_SERVER).distinct();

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

fn body_of<T: Pod>(rec: &T, tail: &[u8]) -> Vec<u8> {
    let mut body = rec.as_bytes().to_vec();
    body.extend_from_slice(tail);
    body
}

/// Walk routes mounted even with zero registered servers (empty MCP still serves `initialize` and an empty catalogue).
pub(crate) const EMPTY_WALK_ROUTES: &[u32] = &[id::MCP];

pub(crate) fn empty_walk_item(route: u32) -> Vec<u8> {
    body_of(
        &U32Rec {
            value: route,
            _r: 0,
        },
        &[],
    )
}

pub(crate) const HAS: Has = Has {
    render: METHODS & plane::M_RENDER != 0,
    select_resources: false,
    upstream: true,
    selected_kinds: 0,
    walk_kind: false,
    method_get: GET,
};

/// Validates and encodes `D_ROUTE`, `D_ROUTE_ADMISSION`, and `D_ROUTE_CALLER` via SDK loader rules.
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

pub(crate) fn describe(d: &mut Describe<'_>) {
    d.schema(INSTANCE_SCHEMA)
        .methods(METHODS)
        .facts(FACTS)
        .errors(ERRORS)
        .formats(busbar_plugin_sdk::records::FormatsRec {
            settings: crate::migrate::FORMAT as u32,
            settings_oldest: 0,
            data: 0,
            data_oldest: 0,
            flags: busbar_plugin_sdk::records::FMT_CHECK_SETTLES,
            _r: 0,
        });
    // Core consumes dial/credential policy before open; apps and scoped calls need caller/scope bindings.
    d.upstream_path("/servers/*")
        .public_url_path("/public_url")
        .caller_upstreams_path("/caller_upstreams");
    d.item_text(tag::D_GROUP_PATH, GROUP_PATH);
    for &(slot, word) in METRIC_WORDS {
        d.item_nested(tag::D_METRIC_LABEL, |n| {
            n.put_text(tag::ML_SLOT, slot)?;
            n.put_text(tag::ML_WORD, word)
        });
    }
    d.metric(
        LEGACY_UNSCOPABLE,
        metric::MX_COUNTER,
        LEGACY_UNSCOPABLE_METRIC,
        LEGACY_UNSCOPABLE_HELP,
        &[LEGACY_UNSCOPABLE_LABEL],
    );
    d.item_text(tag::D_PROVIDER_PROTOCOL, PROVIDER_PROTOCOL);
    d.item_text(tag::D_PROJECT_KEY, TOOL_COUNT_KEY);
    d.item_text(tag::D_OUTPUT_CONTENT_TYPE, crate::output::CONTENT_TYPE);
    // Default protected-resource mount (`<public_url>/mcp`) when `canonical_uri` is unset;
    // without it, routes have no audience and audience-bound keys fail 401.
    d.item_text(tag::D_MOUNT, DEFAULT_MOUNT);
    for name in HEAD_READ {
        plane::head_read(d, name);
    }
    // Restricts hook REWRITE payloads to the `messages` key only.
    plane::rewrite_key(d, "messages");
    for thing in LEDGER_THINGS {
        d.ledger(thing);
    }
    for route in ROUTES {
        // Emit route, admission, and caller records atomically; omit the route on validation failure.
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
    plane::single_ask(d);
}

pub(crate) const CLASS_TOOL_CALLS: &str = "tool_calls";

pub(crate) const LEDGER_THINGS: [&str; 3] = [CLASS_TOOL_CALLS, "bytes", "per_request"];

pub(crate) const PROVIDER_PROTOCOL: &str = "mcp";

pub(crate) const ROOT_TERM: &str = "tools";

pub(crate) const GROUP_PATH: &str = "/pools/*";

pub(crate) const METRIC_WORDS: &[(&str, &str)] = &[
    ("member_set_label", "pool"),
    ("member_label", "server"),
    ("noun.member_set", "pool"),
    ("noun.member_sets", "pools"),
    ("noun.member", "server"),
    ("noun.members", "servers"),
];

pub(crate) const LEGACY_UNSCOPABLE: u32 = 1;

pub(crate) const LEGACY_UNSCOPABLE_METRIC: &str = "mcp_legacy_transport_unscopable_total";

const LEGACY_UNSCOPABLE_HELP: &str =
    "MCP calls, looks and listings refused because the server speaks only the 2024-11-05 transport and the credential is asked for a per-caller scope";

/// Label cardinality is bounded to configured server names (no caller data).
const LEGACY_UNSCOPABLE_LABEL: &str = "server";

pub(crate) fn count_legacy_unscopable(w: &mut impl Writer, server: &str) -> Result<(), Fail> {
    w.put_metric(LEGACY_UNSCOPABLE, metric::MX_ADD, 1.0, &[server])?;
    Ok(())
}

/// The top-level `mcp:` block, which core copies into the bag; `migrate::lift_endpoint` reads it as
/// `resource`.
pub(crate) const ADOPTED_ROOTS: &[(&str, &str)] = &[("mcp", "endpoint")];

/// Routes that receive `canonical_uri` as their settled audience.
pub(crate) const AUDIENCE_ROUTES: &[u32] = &[id::MCP, id::TASK_RUN, id::LINE];
