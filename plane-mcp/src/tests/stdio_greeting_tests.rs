// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stdio greeting a member's child is sent when its channel opens (`attach_channel` then the
//! child's answer): `initialize`, then `notifications/initialized`.

use crate::cold::{channel_initialize, channel_initialized};
use busbar_contract::json::JsonValueTrait as _;

fn written(value: &busbar_contract::json::Value) -> busbar_contract::json::Value {
    busbar_contract::json::parse(&crate::codec::json(value)).expect("the greeting is JSON")
}

/// The greeting is a request under the id the channel names it by, at the revision this plane speaks.
#[test]
fn the_stdio_greeting_is_a_request_under_its_own_id_at_the_planes_revision() {
    let init = written(&channel_initialize(
        "7.0".to_string(),
        crate::codec::PROTOCOL_VERSION,
        "1.6.0",
    ));
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], "7.0");
    assert_eq!(init["method"], crate::adapt::METHOD_INITIALIZE);
    assert_eq!(
        init["params"]["protocolVersion"],
        crate::codec::PROTOCOL_VERSION
    );
}

/// The greeting names busbar and its release, and offers the child no client capability.
#[test]
fn the_stdio_greeting_names_busbar_and_offers_no_capability() {
    let init = written(&channel_initialize(
        "1.0".to_string(),
        crate::codec::PROTOCOL_VERSION,
        "1.6.0",
    ));
    assert_eq!(init["params"]["clientInfo"]["name"], "busbar");
    assert_eq!(init["params"]["clientInfo"]["version"], "1.6.0");
    assert_eq!(
        init["params"]["capabilities"],
        busbar_contract::json::json!({}),
        "{init}"
    );
}

/// The acknowledgement is a notification: no `id`, so the child answers nothing.
#[test]
fn the_stdio_acknowledgement_is_a_notification() {
    let done = written(&channel_initialized(crate::adapt::METHOD_INITIALIZED));
    assert_eq!(done["jsonrpc"], "2.0");
    assert_eq!(done["method"], crate::adapt::METHOD_INITIALIZED);
    assert!(done.get("id").is_none(), "{done}");
    assert!(done.get("params").is_none(), "{done}");
}

#[test]
fn only_a_correlated_successful_initialize_can_open_a_channel() {
    use super::channel_greeting_ok;
    for body in [
        r#"{"jsonrpc":"2.0","id":"7.0","error":{"code":-32603,"message":"failed"}}"#,
        r#"{"jsonrpc":"2.0","id":"8.0","result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"child","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","id":"7.0","result":{}}"#,
        r#"{"jsonrpc":"2.0","id":"7.0","result":{"protocolVersion":"unknown","capabilities":{},"serverInfo":{"name":"child","version":"1"}}}"#,
    ] {
        assert!(!channel_greeting_ok(body.as_bytes(), 7), "{body}");
    }
    assert!(channel_greeting_ok(br#"{"jsonrpc":"2.0","id":"7.0","result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"child","version":"1"}}}"#, 7));
}

#[test]
fn handover_rebinds_both_final_and_input_required_answers() {
    for body in [
        br#"{"jsonrpc":"2.0","id":41,"result":{"content":[]}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":41,"result":{"resultType":"input_required","requestState":"next"}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":41,"error":{"code":-32603,"message":"failed"}}"#.as_slice(),
    ] {
        let old: busbar_contract::json::Value = busbar_contract::json::parse(body).unwrap();
        let rebound = super::channel_handover_body(body, &crate::raw::Raw::of(&42)).unwrap();
        let new: busbar_contract::json::Value = busbar_contract::json::parse(&rebound).unwrap();
        assert_eq!(new["id"], 42);
        assert_eq!(new.get("result"), old.get("result"));
        assert_eq!(new.get("error"), old.get("error"));
    }
}
