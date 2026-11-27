// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane's declared tables, read as data (IF §8.6 describe, §12.23 line carrier, §12.14 admin
//! routes, PLUGIN-ERROR-CODES r4): what core would refuse at `add` is caught here first.

use crate::describe::{id, Route, ERRORS, METHODS, ROUTES};
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
use busbar_plugin_abi::plane;
use busbar_plugin_abi::vocab::route1;
use std::collections::BTreeSet;

/// The repo's catalog, as written.
const CATALOG: &str = include_str!("../../../docs/diagnostics.json");
/// The WHO_* word core's load rules judge a stated caller class under (busbar-plugin-abi vocab.rs
/// `route1::judged_who`, private since the engine stopped exporting `caller_mask`).
fn judged_who(class: u32, flags: u32) -> u32 {
    if class == plane::CALLER_ANYONE {
        route1::WHO_OPTIONAL
    } else if class == plane::CALLER_PUBLIC {
        route1::WHO_PUBLIC
    } else if flags & plane::ROUTE_ADMIN != 0 {
        route1::WHO_OPERATOR
    } else {
        route1::WHO_PRINCIPAL
    }
}

fn catalog() -> Vec<busbar_contract::json::Value> {
    busbar_contract::json::parse_str(CATALOG).expect("docs/diagnostics.json is a JSON array")
}

#[test]
fn route_ids_are_unique_and_every_path_is_absolute() {
    let ids: BTreeSet<u32> = ROUTES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), ROUTES.len(), "a route id is declared twice");
    assert!(ROUTES.iter().all(|r| r.path.starts_with('/')));
}

#[test]
fn the_data_routes_serve_the_mount_and_the_task_run_path() {
    let by_id = |i: u32| -> &Route { ROUTES.iter().find(|r| r.id == i).expect("declared route") };
    assert_eq!(by_id(id::MCP).path, crate::tool_claims::DEFAULT_MOUNT);
    assert_eq!(by_id(id::MCP).caller, plane::CALLER_HOLDER);
    assert_eq!(by_id(id::TASK_RUN).path, crate::tool_claims::TASK_RUN_MOUNT);
    assert_eq!(ROUTES.iter().find(|r| r.id == 1).map(|r| r.path), None);
    assert_eq!(ROUTES.iter().find(|r| r.id == 1).map(|r| r.caller), None);
}

/// Core owns discovery; every plane route is written by the SDK in the one legal shape: `D_ROUTE` with
/// `RouteRec.auth` 0 and the path, `D_ROUTE_ADMISSION` (the record, then the walk kind), `D_ROUTE_CALLER`
/// (the route's class), those three records and no other, in that order. No route states an auth mask.
#[test]
fn every_route_is_written_by_the_sdk_in_the_one_legal_shape() {
    use busbar_plugin_abi::records::Records;
    for route in ROUTES {
        let records = crate::describe::route_records(route)
            .unwrap_or_else(|fault| panic!("{}: the load rules refuse it: {fault:?}", route.path));
        let recs: Vec<_> = Records::new(records.as_bytes())
            .map(|rec| rec.expect("framed"))
            .collect();
        assert_eq!(
            recs.iter().map(|rec| rec.tag).collect::<Vec<_>>(),
            [
                plane::tag::D_ROUTE,
                plane::tag::D_ROUTE_ADMISSION,
                plane::tag::D_ROUTE_CALLER
            ],
            "{}",
            route.path
        );
        let (head, path) = recs[0].pod_tail::<plane::RouteRec>().expect("RouteRec");
        assert_eq!(head.route, route.id, "{}", route.path);
        assert_eq!(head.methods, route.methods, "{}", route.path);
        assert_eq!(head.flags, route.flags, "{}", route.path);
        assert_eq!(head.auth, 0, "{}: no auth mask", route.path);
        assert_eq!(path, route.path.as_bytes());
        let (admission, kind) = recs[1]
            .pod_tail::<route1::RouteAdmissionRec>()
            .expect("RouteAdmissionRec");
        assert_eq!(admission, route.admission.rec(route.id), "{}", route.path);
        assert_eq!(kind, route.admission.walk_kind().as_bytes());
        let (caller, tail) = recs[2]
            .pod_tail::<plane::RouteCallerRec>()
            .expect("RouteCallerRec");
        assert_eq!(caller.route, route.id, "{}", route.path);
        assert_eq!(caller.class, route.caller, "{}", route.path);
        assert!(tail.is_empty(), "{}", route.path);
    }
}
/// MCP traffic stays a principal's and trust verbs stay an operator's.
#[test]
fn every_route_states_the_caller_class_its_old_word_meant() {
    for route in ROUTES {
        let (class, word) = match route.id {
            id::ADMIN_CONNECT | id::ADMIN_CHANGES | id::ADMIN_HEALTH => {
                (plane::CALLER_HOLDER, route1::WHO_OPERATOR)
            }
            _ => (plane::CALLER_HOLDER, route1::WHO_PRINCIPAL),
        };
        assert_eq!(route.caller, class, "{}", route.path);
        assert_eq!(
            judged_who(route.caller, route.flags),
            word,
            "{}",
            route.path
        );
    }
    assert_eq!(
        ROUTES.iter().map(|route| route.id).collect::<Vec<_>>(),
        vec![2, 3, 4, 5, 6, 7]
    );
}

#[test]
fn the_line_route_is_post_only_and_combines_with_no_other_flag() {
    let line: Vec<&Route> = ROUTES
        .iter()
        .filter(|r| r.flags & plane::ROUTE_LINE != 0)
        .collect();
    assert_eq!(line.len(), 1, "exactly one stdio line route");
    assert_eq!(line[0].flags, plane::ROUTE_LINE);
    assert_eq!(line[0].methods, 4, "ROUTE_LINE methods are exactly POST");
    assert_eq!(line[0].path, crate::tool_claims::DEFAULT_MOUNT);
}

#[test]
fn the_admin_routes_are_the_trust_verbs_and_operator_only() {
    let admin: Vec<&Route> = ROUTES
        .iter()
        .filter(|r| r.flags & plane::ROUTE_ADMIN != 0)
        .collect();
    assert_eq!(admin.len(), crate::statement::ADMIN_VERBS.len());
    for r in &admin {
        assert_eq!(r.flags, plane::ROUTE_ADMIN);
        assert_eq!(r.caller, plane::CALLER_HOLDER, "{}", r.path);
        assert_eq!(
            judged_who(r.caller, r.flags),
            route1::WHO_OPERATOR,
            "a holder on an admin route is an operator: {}",
            r.path
        );
    }
    let paths: BTreeSet<&str> = admin.iter().map(|r| r.path).collect();
    let verbs: BTreeSet<&str> = crate::statement::ADMIN_VERBS.iter().map(|v| v.1).collect();
    assert_eq!(paths, verbs);
    // D_ADMIN_OPENAPI covers exactly those paths (plus `components`).
    let doc: busbar_contract::json::Value =
        busbar_contract::json::parse_str(crate::statement::ADMIN_OPENAPI).unwrap();
    let keys: BTreeSet<&str> = doc
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k)
        .filter(|k| *k != "components")
        .collect();
    assert_eq!(keys, paths);
}

#[test]
fn the_methods_cover_the_door_render_and_demux() {
    for m in [
        plane::M_REQUEST,
        plane::M_UPSTREAM,
        plane::M_PIECE,
        plane::M_END,
        plane::M_RENDER,
        plane::M_DEMUX,
        plane::M_CHANNEL,
        plane::M_PROBE,
        plane::M_REWRITE,
    ] {
        assert_eq!(METHODS & m, m);
    }
    assert_eq!(
        crate::describe::FACTS & plane::FB_PROBES,
        plane::FB_PROBES,
        "a plane that implements probe states that core may call it"
    );
    assert_eq!(
        crate::describe::FACTS & plane::FB_CHANNEL_OPEN,
        plane::FB_CHANNEL_OPEN
    );
}

#[test]
fn the_declared_errors_are_the_catalog_live_numbers_and_ascending() {
    let live: Vec<u16> = catalog()
        .iter()
        .filter(|r| r["retired"] == false)
        .map(|r| u16::try_from(r["number"].as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(ERRORS, live.as_slice());
    assert!(ERRORS.windows(2).all(|w| w[0] < w[1]));
    assert!(ERRORS.contains(&7108));
}

#[test]
fn every_catalog_row_is_stamped_with_this_plugin_and_is_documented() {
    for row in catalog() {
        let n = row["number"].as_u64().unwrap();
        assert_eq!(row["plugin"], "busbar-plane-tools");
        assert_eq!(row["code"], format!("BUSBAR-busbar-plane-tools-{n:04}"));
        assert!(row["slug"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(row["title"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(row["summary"].as_str().is_some_and(|s| s.len() > 20));
        assert!(row["action"].as_str().is_some_and(|s| s.len() > 3));
        assert!(row["since"].as_str().is_some());
        assert!(row["retired"].is_boolean());
    }
}

// TEST-VALUE: MIN-3 removes declares.json (port 1880f83). The live diagnostic
// declaration is checked by the_declared_errors_are_the_catalog_live_numbers_and_ascending;
// method/fact declarations are checked by the_methods_cover_the_door_render_and_demux.

/// The line carriers' tick and carrier end are `admin` calls: the plane declares the method and its period.
#[test]
fn the_plane_declares_admin_and_its_tick() {
    assert_eq!(METHODS & plane::M_ADMIN, plane::M_ADMIN);
    assert_eq!(crate::describe::TICK_S, 1);
}

/// Every route retains its scope, money and caller isolation. Core owns challenges.
#[test]
fn every_route_states_a_record_that_fits_it() {
    use crate::describe::{KIND_SERVER, ROUTES};
    use crate::route_record::{Callers, Money, Scope};
    use busbar_plugin_abi::plane;
    for route in ROUTES {
        let admission = route.admission;
        if route.caller == plane::CALLER_HOLDER && route.flags != plane::ROUTE_ADMIN {
            assert_eq!(admission.scope, Scope::Walk(KIND_SERVER), "{}", route.path);
            assert_eq!(admission.money, Money::Unit, "{}", route.path);
            assert_eq!(admission.callers, Callers::Distinct, "{}", route.path);
        } else {
            assert_eq!(admission.scope, Scope::None, "{}", route.path);
            assert_eq!(admission.money, Money::None, "{}", route.path);
            assert_eq!(admission.callers, Callers::Shared, "{}", route.path);
        }
    }
    assert_eq!(ROUTES.len(), 6);
    assert_eq!(id::MCP, 2);
    assert_eq!(id::ADMIN_HEALTH, 7);
}

/// EVERY KIND THE PLANE ASKS A GRANT UNDER IS DECLARED (MCP-TOOLKIND): the server kind is the walk
/// kind its routes state, and the tool kind, which no route states, is declared as a checked kind
/// (`D_CHECKED_KIND`), so core lets an operator grant one tool of a server (`allowed_mcp_tools`).
#[test]
fn every_kind_the_plane_asks_is_stated_by_a_route_or_declared_checked() {
    use crate::describe::{CHECKED_KINDS, D_CHECKED_KIND, KIND_SERVER};
    use crate::route_record::Scope;
    use crate::statement::{SCOPE, SCOPE_TOOL};
    let walked: BTreeSet<&str> = ROUTES
        .iter()
        .filter_map(|r| match r.admission.scope {
            Scope::Walk(kind) => Some(kind),
            Scope::None => None,
        })
        .collect();
    assert_eq!(SCOPE, KIND_SERVER);
    assert!(walked.contains(SCOPE), "the server kind is a route's walk");
    assert_eq!(CHECKED_KINDS, [SCOPE_TOOL]);
    assert!(
        CHECKED_KINDS.iter().all(|kind| !walked.contains(kind)),
        "a checked kind is one no route states"
    );
    // The kind grammar core holds a checked kind to.
    for kind in CHECKED_KINDS {
        assert!((1..=64).contains(&kind.len()), "{kind}");
        assert!(kind.as_bytes()[0].is_ascii_lowercase(), "{kind}");
        assert!(
            kind.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{kind}"
        );
    }
    assert_eq!(D_CHECKED_KIND, 0x019D);
}

/// THE SESSION CEILING (OPEN-3 4): the MCP specification fixes no session lifetime, so the plane states
/// none and borrows no number; the item is absent (core refuses a stated 0), never a guess.
#[test]
fn session_ceiling_is_none_because_the_specification_states_no_number() {
    use crate::describe::{session_ceiling_item, D_SESSION_CEILING_S, SESSION_CEILING_S};
    assert_eq!(D_SESSION_CEILING_S, 0x019C);
    assert_eq!(SESSION_CEILING_S, None);
    assert_eq!(session_ceiling_item(), None);
}

/// THE TWO OAUTH-STYLE BODIES ARE STORED AS WRITTEN: each constant is exactly the bytes the facade
/// writes for the `{"error", "error_description"}` object its own words make.
#[test]
fn the_stored_oauth_bodies_are_the_bytes_the_facade_writes() {
    #[derive(serde::Deserialize)]
    struct Words<'a> {
        #[serde(borrow)]
        error: std::borrow::Cow<'a, str>,
        #[serde(borrow)]
        error_description: std::borrow::Cow<'a, str>,
    }
    for (stored, error) in [
        (
            crate::statement::method_not_allowed_body(),
            "method_not_allowed",
        ),
        (crate::statement::forbidden_origin_body(), "invalid_origin"),
    ] {
        let words: Words<'_> = busbar_contract::json::parse(stored).expect("a JSON object");
        assert_eq!(words.error, error);
        assert_eq!(
            busbar_contract::json::to_vec(&crate::statement::OAuthError {
                error: &words.error,
                error_description: &words.error_description,
            })
            .expect("written"),
            stored
        );
    }
}

/// THE ENDPOINT SERVES AN EMPTY WALK (D168): MCP with no tool server still answers `initialize` and an
/// empty catalogue, so the endpoint route, and only it, is stated on `D_ROUTE_EMPTY_WALK`; the route is a
/// Walk route (core refuses the fact on any other), and the item is the route id in a `U32Rec`, no tail.
#[test]
fn the_endpoint_route_alone_serves_an_empty_walk() {
    use crate::describe::{empty_walk_item, EMPTY_WALK_ROUTES};
    use crate::route_record::Scope;
    assert_eq!(EMPTY_WALK_ROUTES, [id::MCP]);
    for route in EMPTY_WALK_ROUTES {
        let declared = ROUTES
            .iter()
            .find(|r| r.id == *route)
            .expect("an empty-walk route is a declared route");
        assert!(
            matches!(declared.admission.scope, Scope::Walk(_)),
            "{}: an empty-walk route is a Walk route",
            declared.path
        );
    }
    let mut want = id::MCP.to_le_bytes().to_vec();
    want.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(empty_walk_item(id::MCP), want);
    assert_eq!(plane::tag::D_ROUTE_EMPTY_WALK, 0x01BA);
}

/// THE PLANE'S LEDGER (SDK rc.2, money out of the plane ABI): the plane declares the things a settled call
/// counts as generic `D_LEDGER` items, each named once, price-required (flags 0), `tool_calls` among them; the
/// retired plane classes (D_USAGE_CLASS 0x0183, D_UNIT_SUM 0x01C8) are never stated.
#[test]
fn the_ledger_things_are_the_three_a_settled_call_counts() {
    use busbar_plugin_abi::host::{Host, HostFns};
    use busbar_plugin_abi::plugin::__rt::{host::OutLease, image::Admitted};
    use busbar_plugin_abi::records::Records;
    use busbar_plugin_abi::types::Status;

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    let image = Admitted::linked(&crate::PLUGIN).expect("linked plane");
    let mut out = OutLease::new(vec![0; 65536], 65536).expect("answer storage");
    assert_eq!(image.describe(&HOST, &mut out), Status::OK);
    let (things, retired) = out.with_answer(|bytes| {
        let recs: Vec<_> = Records::new(bytes)
            .map(|r| r.expect("describe record"))
            .collect();
        let things: Vec<(String, u32)> = recs
            .iter()
            .filter(|r| r.tag == crate::ledger::D_LEDGER)
            .map(|r| {
                let (thing, flags) = crate::ledger::decl(r.body).expect("a D_LEDGER body");
                (thing.to_owned(), flags)
            })
            .collect();
        let retired = recs
            .iter()
            .filter(|r| r.tag == 0x0183 || r.tag == 0x01C8)
            .count();
        (things, retired)
    });
    assert_eq!(
        things,
        [
            ("tool_calls".to_owned(), 0),
            ("bytes".to_owned(), 0),
            ("per_request".to_owned(), 0),
        ]
    );
    assert_eq!(retired, 0, "no retired plane money item is described");
}

/// A refusal of a per-caller-scoped call, look or listing on a `2024-11-05`-only member is counted once on the
/// answer that refuses it: one METRIC (`MX_ADD` 1) of the declared counter, its one label the operator's server
/// name and nothing else.
#[test]
fn a_legacy_transport_scope_refusal_is_counted_once_under_the_server_name() {
    use busbar_plugin_abi::records::{metric, tag, Records, Reply};
    let word_of =
        |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a word"));
    let mut answer = Reply::new();
    crate::describe::count_legacy_unscopable(&mut answer, "fs").expect("written");
    let records: Vec<_> = Records::new(answer.as_bytes())
        .map(|rec| rec.expect("framed"))
        .collect();
    assert_eq!(records.len(), 1, "one observation");
    assert_eq!(records[0].tag, tag::METRIC);
    let body = records[0].body;
    assert_eq!(word_of(body, 0), crate::describe::LEGACY_UNSCOPABLE);
    assert_eq!(word_of(body, 4), metric::MX_ADD);
    assert_eq!(
        f64::from_le_bytes(body[8..16].try_into().expect("the value")).to_bits(),
        1.0_f64.to_bits()
    );
    let labels: Vec<_> = Records::new(&body[16..])
        .map(|rec| rec.expect("framed"))
        .collect();
    assert_eq!(labels.len(), 1, "one label: the server name");
    assert_eq!(labels[0].tag, tag::PAIR);
    assert_eq!(
        word_of(labels[0].body, 0),
        0,
        "a label value has no name of its own"
    );
    assert_eq!(
        &labels[0].body[8..],
        b"fs",
        "labelled by the server name alone"
    );
}
