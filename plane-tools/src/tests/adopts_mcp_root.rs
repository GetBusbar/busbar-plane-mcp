// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ROOT TERM (D1, DESIGN-REVIEW M10): the plane owns `tools:` alone. The 1.5.5 `mcp:` root is
//! adopted into it (`D_ADOPTS_ROOT mcp → endpoint`); its `canonical_uri` is core's route audience
//! (`tools.routes.<id>.audience`, D6), never a key of the plane's own bag.

use busbar_contract::json::{self, json, JsonValueTrait as _, Value};

use crate::describe::{id, ADOPTED_ROOTS, AUDIENCE_ROUTES, ROOT_TERM};
use crate::migrate::{settle, ENDPOINT_KEY};

const URI: &str = "https://gateway.example.com/mcp";

fn config_of(bag: &[u8]) -> Value {
    let settled = settle(bag).expect("the adopted block settles");
    json::parse(&settled.config.expect("normalized CONFIG")).expect("JSON")
}

#[test]
fn the_plane_declares_one_root_and_adopts_the_mcp_root_into_it() {
    assert_eq!(ROOT_TERM, "tools");
    assert_eq!(ADOPTED_ROOTS, &[("mcp", "endpoint")]);
    assert_eq!(ENDPOINT_KEY, "endpoint");
    assert_eq!(AUDIENCE_ROUTES, &[id::MCP, id::TASK_RUN, id::LINE]);
}

#[test]
fn the_adopted_audience_becomes_cores_route_binding_not_the_planes_bag() {
    let bag = format!(
        r#"{{"endpoint":{{"canonical_uri":"{URI}","allowed_origins":["https://app.example.com"]}},"files":{{"url":"https://mcp.example/mcp","pin":{{"mechanism":"unpinned"}}}}}}"#
    );
    let settled = settle(bag.as_bytes()).expect("the adopted block settles");
    assert!(settled.section.servers.contains_key("files"));
    assert!(
        !settled.section.servers.contains_key("endpoint"),
        "the reserved key is no server"
    );
    assert_eq!(
        settled.resource.allowed_origins,
        vec!["https://app.example.com".to_owned()]
    );
    let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
    for route in AUDIENCE_ROUTES {
        assert_eq!(
            config["routes"][route.to_string().as_str()]["audience"],
            URI
        );
    }
    assert!(config.get("endpoint").is_none());
    assert!(config.get("canonical_uri").is_none());
    assert!(config["resource"].get("canonical_uri").is_none());
    // The migrated bag settles again on the next boot (format 2, `routes` left to core).
    let again = settle(&json::to_vec(&config).unwrap()).expect("the migrator's own output settles");
    assert!(again.section.servers.contains_key("files"));
}

#[test]
fn a_stamped_bag_with_the_adopted_block_moves_the_audience_too() {
    let config = config_of(
        format!(r#"{{"format":2,"endpoint":{{"canonical_uri":"{URI}"}},"servers":{{}}}}"#)
            .as_bytes(),
    );
    assert_eq!(config["routes"]["2"]["audience"], URI);
    assert!(config.get("endpoint").is_none());
}

#[test]
fn an_existing_route_binding_is_kept_and_a_second_audience_is_refused() {
    let config = config_of(
        format!(
            r#"{{"routes":{{"2":{{"auth_instances":["idp"]}}}},"endpoint":{{"canonical_uri":"{URI}"}}}}"#
        )
        .as_bytes(),
    );
    assert_eq!(config["routes"]["2"]["auth_instances"], json!(["idp"]));
    assert_eq!(config["routes"]["2"]["audience"], URI);
    let error = settle(
        format!(
            r#"{{"routes":{{"2":{{"audience":"https://other.example/mcp"}}}},"endpoint":{{"canonical_uri":"{URI}"}}}}"#
        )
        .as_bytes(),
    )
    .expect_err("two audiences");
    assert!(
        error.text().contains("write the audience once"),
        "{}",
        error.text()
    );
}

#[test]
fn the_block_written_twice_or_a_server_named_endpoint_is_refused() {
    let twice = format!(
        r#"{{"tools":{{"endpoint":{{"canonical_uri":"{URI}"}}}},"mcp":{{"canonical_uri":"{URI}"}}}}"#
    );
    assert!(settle(twice.as_bytes()).is_err());
    let server =
        br#"{"endpoint":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#;
    let error = settle(server).expect_err("reserved name");
    assert!(error.text().contains("reserved"), "{}", error.text());
}
