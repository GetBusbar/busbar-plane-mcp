// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stdio greeting a member's child is sent when its channel opens (`attach_channel` then the
//! child's answer): `initialize`, then `notifications/initialized`.

use crate::registry::{initialize, initialized};
use busbar_contract::json::JsonValueTrait as _;

fn written(value: &[u8]) -> busbar_contract::json::Value {
    busbar_contract::json::parse(value).expect("the greeting is JSON")
}

/// The greeting is a request under the id the channel names it by, at the revision this plane speaks.
#[test]
fn the_stdio_greeting_is_a_request_under_its_own_id_at_the_planes_revision() {
    let init = written(
        &initialize(
            crate::ladder::ASKED,
            br#""7.0""#,
            crate::ir::Json::EMPTY_OBJECT,
            "1.6.0",
        )
        .unwrap(),
    );
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], "7.0");
    assert_eq!(init["method"], crate::adapt::METHOD_INITIALIZE);
    assert_eq!(
        init["params"]["protocolVersion"],
        crate::ladder::ASKED.wire()
    );
}

/// The greeting names busbar and its release, and offers the child no client capability.
#[test]
fn the_stdio_greeting_names_busbar_and_offers_no_capability() {
    let init = written(
        &initialize(
            crate::ladder::ASKED,
            br#""1.0""#,
            crate::ir::Json::EMPTY_OBJECT,
            "1.6.0",
        )
        .unwrap(),
    );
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
    let done = written(&initialized(crate::ladder::ASKED).unwrap());
    assert_eq!(done["jsonrpc"], "2.0");
    assert_eq!(done["method"], crate::adapt::METHOD_INITIALIZED);
    assert!(done.get("id").is_none(), "{done}");
    assert!(done.get("params").is_none(), "{done}");
}
