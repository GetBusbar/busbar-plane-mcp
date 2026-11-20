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
    assert_eq!(
        by_id(id::METADATA).path,
        crate::tool_claims::DEFAULT_METADATA
    );
    assert_eq!(
        by_id(id::METADATA).caller,
        plane::CALLER_ANYONE,
        "the discovery document is open"
    );
}

/// WHO MAY CALL IS THE ROUTE'S CALLER CLASS, NOT AN AUTH WORD (D6, E01 phase 2): the plane states
/// `D_ROUTE_CALLER` and leaves `RouteRec.auth` 0, a word phase 2 retires. The discovery document alone
/// keeps its public word: core serves a route with no bound completion only under that word
/// (`listener_native_dispatch::admission_of`), so dropping it before core serves an ANYONE route
/// unbound would stop the RFC 9728 document being served.
#[test]
fn every_route_but_the_discovery_document_states_no_auth_word() {
    for route in ROUTES {
        let word = if route.id == id::METADATA {
            plane::AUTH_PUBLIC
        } else {
            0
        };
        assert_eq!(route.auth, word, "{}", route.path);
    }
}

/// THE CLASS MEANS WHAT THE OLD WORD MEANT (no route is opened or narrowed by the switch): core reads
/// a stated class as the word `route1::caller_mask` gives it, so the caller's MCP traffic stays a
/// principal's, the trust verbs stay an operator's, and the discovery document's kept public word is
/// one its class `CALLER_ANYONE` admits. Each class goes out as one `RouteCallerRec` per route.
#[test]
fn every_route_states_the_caller_class_its_old_word_meant() {
    for route in ROUTES {
        let (class, word) = match route.id {
            id::METADATA => (plane::CALLER_ANYONE, route1::WHO_OPTIONAL),
            id::ADMIN_CONNECT | id::ADMIN_CHANGES | id::ADMIN_HEALTH => {
                (plane::CALLER_HOLDER, route1::WHO_OPERATOR)
            }
            _ => (plane::CALLER_HOLDER, route1::WHO_PRINCIPAL),
        };
        assert_eq!(route.caller, class, "{}", route.path);
        assert_eq!(
            route1::caller_mask(route.caller, route.flags),
            word,
            "{}",
            route.path
        );
        let body = crate::describe::caller_item(route);
        assert_eq!(body.len(), 8, "{}", route.path);
        assert_eq!(&body[..4], &route.id.to_le_bytes());
        assert_eq!(&body[4..], &class.to_le_bytes());
    }
    let metadata = ROUTES.iter().find(|r| r.id == id::METADATA).unwrap();
    assert_eq!(
        metadata.auth & !(plane::AUTH_OPTIONAL | plane::AUTH_PUBLIC),
        0,
        "the kept word is one CALLER_ANYONE admits"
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
            route1::caller_mask(r.caller, r.flags),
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
        assert_eq!(row["plugin"], "busbar-plane-mcp");
        assert_eq!(row["code"], format!("BUSBAR-busbar-plane-mcp-{n:04}"));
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

/// EVERY ROUTE STATES ITS RECORD and it fits the route: the metadata document and the admin verbs
/// state scope none and money none; a caller's MCP traffic walks `mcp_server` with a unit, keeps
/// state per caller, and answers a 401 with the challenge the authorization specification
/// requires (RFC 9728 `resource_metadata`, at this instance's public URL).
#[test]
fn every_route_states_a_record_that_fits_it() {
    use crate::describe::{CHALLENGE, KIND_SERVER, ROUTES};
    use crate::route_record::{Callers, Money, Scope};
    use busbar_plugin_abi::plane;
    for route in ROUTES {
        let admission = route.admission;
        if route.caller == plane::CALLER_HOLDER && route.flags != plane::ROUTE_ADMIN {
            assert_eq!(admission.scope, Scope::Walk(KIND_SERVER), "{}", route.path);
            assert_eq!(admission.money, Money::Unit, "{}", route.path);
            assert_eq!(admission.callers, Callers::Distinct, "{}", route.path);
            assert_eq!(admission.challenge, Some(CHALLENGE), "{}", route.path);
        } else {
            assert_eq!(admission.scope, Scope::None, "{}", route.path);
            assert_eq!(admission.money, Money::None, "{}", route.path);
            assert_eq!(admission.callers, Callers::Shared, "{}", route.path);
            assert_eq!(admission.challenge, None, "{}", route.path);
        }
    }
    assert!(CHALLENGE.starts_with("Bearer resource_metadata=\"{public_url}"));
    assert!(CHALLENGE.ends_with(&format!("{}\"", crate::tool_claims::DEFAULT_METADATA)));
    assert!(CHALLENGE.bytes().all(|byte| (0x20..0x7f).contains(&byte)));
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
            Scope::Walk(kind) | Scope::WalkAndSelected(kind) => Some(kind),
            Scope::None | Scope::Selected => None,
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
