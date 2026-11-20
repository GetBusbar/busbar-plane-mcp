// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-X02, the plane half of CONNECT-URL: core owns a caller's upstream connection. Core mints the consent
//! address (`RF_CONNECT_URL`, after a REFUSAL `R_CONNECT_REQUIRED`) and serves it at its own `/auth/connect`, so
//! the plane states no `CONNECT` and carries none of the 1.5.5 `connections/*` verbs. The audience is core's
//! word too (CC-53): a current-shape block that still states `canonical_uri` is settled into core's
//! `routes.<id>.audience`, never left in the plane's bag for core to read by the plane's own word.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};

use crate::adapt::{session_method, SessionMethod};
use crate::migrate::settle;

/// The five caller-connection verbs of 1.5.5.
const CONNECTION_VERBS: [&str; 5] = [
    "connections/authorize",
    "connections/callback",
    "connections/refresh",
    "connections/revoke",
    "connections/discover",
];

const AUDIENCE: &str = "https://gateway.example.com/mcp";

/// No `connections/*` verb is a method of the plane: not in its vocabulary, not dispatched from a session.
#[test]
fn no_connections_verb_is_declared_any_more() {
    for row in crate::tool_ops::METHODS {
        assert!(
            !row.method.starts_with("connections/"),
            "{} is still a method of the plane",
            row.method
        );
    }
    for verb in CONNECTION_VERBS {
        assert_eq!(
            session_method(Some(verb), true),
            SessionMethod::NotFound,
            "{verb} is still dispatched from a session"
        );
    }
}

/// The normalized config a settled bag is written back as.
fn written(bag: &[u8]) -> Value {
    let settled =
        settle(bag).unwrap_or_else(|e| panic!("{}: {}", String::from_utf8_lossy(bag), e.text()));
    let config = settled
        .config
        .unwrap_or_else(|| panic!("{}: no normalized config", String::from_utf8_lossy(bag)));
    json::parse(&config).expect("the normalized config is JSON")
}

/// CC-53: a current-shape (`format` 2) block stating `canonical_uri`, beside the bag or inside its `resource`
/// block, is written back with the audience on every route a caller's credential is presented on, as core's
/// `routes.<id>.audience`, and nowhere else.
#[test]
fn settle_writes_a_current_shape_canonical_uri_under_routes_as_the_audience() {
    let beside = format!(
        r#"{{"format":2,"canonical_uri":"{AUDIENCE}","resource":{{"authorization_servers":["https://login.example.com"]}},"servers":{{}}}}"#
    );
    let inside = format!(
        r#"{{"format":2,"resource":{{"canonical_uri":"{AUDIENCE}","authorization_servers":["https://login.example.com"]}},"servers":{{}}}}"#
    );
    let restated = format!(
        r#"{{"format":2,"canonical_uri":"{AUDIENCE}","routes":{{"2":{{"audience":"{AUDIENCE}"}}}},"servers":{{}}}}"#
    );
    for bag in [&beside, &inside, &restated] {
        let doc = written(bag.as_bytes());
        assert!(
            doc.get("canonical_uri").is_none(),
            "{bag}: canonical_uri left beside the bag for core to read"
        );
        assert!(
            doc.get("resource")
                .and_then(|r| r.get("canonical_uri"))
                .is_none(),
            "{bag}: canonical_uri left in the resource block"
        );
        let routes = doc
            .get("routes")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{bag}: no routes written"));
        assert_eq!(
            routes.len(),
            crate::describe::AUDIENCE_ROUTES.len(),
            "{bag}"
        );
        for id in crate::describe::AUDIENCE_ROUTES {
            let key = id.to_string();
            assert_eq!(
                routes
                    .get(&key.as_str())
                    .and_then(|route| route.get("audience"))
                    .and_then(Value::as_str),
                Some(AUDIENCE),
                "{bag}: route {id}"
            );
        }
    }
}

/// An audience written twice and differently (a route's own and `canonical_uri`) is refused by name, never
/// guessed between.
#[test]
fn settle_refuses_a_canonical_uri_that_differs_from_a_route_audience() {
    let bag = format!(
        r#"{{"format":2,"canonical_uri":"{AUDIENCE}","routes":{{"2":{{"audience":"https://other.example.com/mcp"}}}},"servers":{{}}}}"#
    );
    let refused = settle(bag.as_bytes()).expect_err("two different audiences for one route");
    assert!(
        refused.text().contains("write the audience once"),
        "{}",
        refused.text()
    );
}
