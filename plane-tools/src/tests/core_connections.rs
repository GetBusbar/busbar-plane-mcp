// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{self, Value};
crate::use_json_traits!(JsonContainerTrait, JsonValueTrait);

use crate::migrate::settle;

const AUDIENCE: &str = "https://gateway.example.com/mcp";

fn written(bag: &[u8]) -> Value {
    let settled =
        settle(bag).unwrap_or_else(|e| panic!("{}: {}", String::from_utf8_lossy(bag), e.text()));
    let config = settled
        .config
        .unwrap_or_else(|| panic!("{}: no normalized config", String::from_utf8_lossy(bag)));
    json::parse(&config).expect("the normalized config is JSON")
}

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
                    .get(key.as_str())
                    .and_then(|route| route.get("audience"))
                    .and_then(Value::as_str),
                Some(AUDIENCE),
                "{bag}: route {id}"
            );
        }
    }
}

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

/// P1-3: the top-level `mcp:` block core copies into the bag is the endpoint's facts.
#[test]
fn settle_reads_the_mcp_block_under_either_name_core_gives_it() {
    for name in ["mcp", "endpoint"] {
        let bag = format!(
            r#"{{"format":2,"{name}":{{"canonical_uri":"{AUDIENCE}","authorization_servers":["https://login.example.com"]}},"servers":{{}}}}"#
        );
        let doc = written(bag.as_bytes());
        assert!(doc.get(name).is_none(), "{doc}");
        assert_eq!(
            doc["resource"]["authorization_servers"][0].as_str(),
            Some("https://login.example.com")
        );
        for id in crate::describe::AUDIENCE_ROUTES {
            let key = id.to_string();
            assert_eq!(
                doc["routes"][key.as_str()]["audience"].as_str(),
                Some(AUDIENCE)
            );
        }
        let missing = format!(r#"{{"format":2,"{name}":{{}},"servers":{{}}}}"#);
        assert!(settle(missing.as_bytes()).is_err(), "{name}");
    }
    let differing = format!(
        r#"{{"format":2,"mcp":{{"canonical_uri":"{AUDIENCE}"}},"resource":{{"canonical_uri":"https://other.example/mcp"}},"servers":{{}}}}"#
    );
    assert!(settle(differing.as_bytes()).is_err());
}

/// P2-7: an audience no token can carry, or that names another path, refuses boot.
#[test]
fn settle_refuses_an_audience_that_cannot_name_the_endpoint() {
    for (uri, why) in [
        ("", "is required"),
        ("gateway.example.com/mcp", "absolute http(s) URI"),
        ("https://gateway.example.com?x/mcp", "query or fragment"),
        ("https://gateway.example.com/mcp#part", "query or fragment"),
        ("https://gateway.example.com", "has no path"),
        ("https://gateway.example.com/tools", "served only at `/mcp`"),
    ] {
        let bag = format!(r#"{{"format":2,"canonical_uri":"{uri}","servers":{{}}}}"#);
        let Err(refused) = settle(bag.as_bytes()) else {
            panic!("`{uri}` boots");
        };
        assert!(refused.text().contains(why), "`{uri}`: {}", refused.text());
    }
}
