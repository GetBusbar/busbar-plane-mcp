// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stdio greeting a member's child is sent when its channel opens (`attach_channel` then the
//! child's answer): `initialize`, then `notifications/initialized`.

use crate::registry::{initialize, initialized};
use busbar_plugin_sdk::json::JsonValueTrait as _;

fn written(value: &[u8]) -> busbar_plugin_sdk::json::Value {
    busbar_plugin_sdk::json::parse(value).expect("the greeting is JSON")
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
        busbar_plugin_sdk::json::json!({}),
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

use super::greeting::{self, Features, Greeting, Next};
const TOOLS: Features = Features {
    tools: true,
    resources: false,
};
use crate::raw::Raw;
use crate::revision::Revision;
use busbar_plugin_sdk::json::json;
use busbar_plugin_sdk::plane::{tag, ChanAttach};
use busbar_plugin_sdk::records::{tag as generic, Reply, Writer as _};

fn reply(id: &str, result: busbar_plugin_sdk::json::Value) -> Vec<u8> {
    crate::codec::json(&json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn session_result(revision: Revision) -> busbar_plugin_sdk::json::Value {
    json!({"capabilities":{"tools":{}},"protocolVersion":revision.wire(),
        "serverInfo":{"name":"calendar","version":"2"}})
}

#[test]
fn initialize_requires_its_own_response_and_a_session_result() {
    let id = Raw::of(&"2.0");
    for &revision in crate::revision::SESSION_REVISIONS {
        let body = reply("2.0", session_result(revision));
        assert_eq!(
            Greeting::Initialize.answer(&body, &id),
            Some(Next::Ready(revision, TOOLS))
        );
        assert_eq!(Greeting::Initialize.answer(&body, &Raw::of(&"3.0")), None);
    }
    assert_eq!(
        Greeting::Initialize.answer(&reply("2.0", session_result(Revision::R2026_07_28)), &id),
        None
    );
    assert_eq!(
        Greeting::Initialize.answer(
            &reply(
                "2.0",
                json!({"protocolVersion":"2025-11-25","capabilities":{}})
            ),
            &id
        ),
        None
    );
    let error =
        br#"{"jsonrpc":"2.0","id":"2.0","error":{"code":-32601,"message":"Unknown method"}}"#;
    assert_eq!(
        Greeting::Initialize.answer(error, &id),
        Some(Next::Discover)
    );
    assert_eq!(Greeting::Discover.answer(error, &id), None);
}

#[test]
fn discovery_requires_the_modern_revision_and_its_cache_hints() {
    let id = Greeting::Discover.id(2);
    let request = crate::client::jsonrpc::channel_discover(&Raw::of(&id));
    let parsed = crate::codec::wire_json::parse(&request).unwrap();
    assert_eq!(parsed["id"], id.as_str());
    assert_eq!(parsed["method"], "server/discover");
    assert_eq!(
        parsed["params"]["_meta"][crate::codec::META_PROTOCOL_VERSION],
        "2026-07-28"
    );
    for (version, ttl, expected) in [
        (
            "2026-07-28",
            0,
            Some(Next::Ready(Revision::R2026_07_28, Features::default())),
        ),
        ("2025-11-25", 0, None),
        ("2026-07-28", -1, None),
    ] {
        let body = reply(
            &id,
            json!({"cacheScope":"private","capabilities":{},"resultType":"complete",
            "supportedVersions":[version],"ttlMs":ttl}),
        );
        assert_eq!(Greeting::Discover.answer(&body, &Raw::of(&id)), expected);
    }
}

#[test]
fn discovery_accepts_deeply_nested_capability_values_and_refuses_non_object_capabilities() {
    let id = Greeting::Discover.id(2);
    let mut nested = json!(true);
    for _ in 0..40 {
        nested = json!({"a": nested});
    }
    let body = reply(
        &id,
        json!({
            "cacheScope": "private",
            "capabilities": {"experimental": {"deep": nested}},
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "ttlMs": 0
        }),
    );
    assert_eq!(
        Greeting::Discover.answer(&body, &Raw::of(&id)),
        Some(Next::Ready(Revision::R2026_07_28, Features::default()))
    );

    let bad = reply(
        &id,
        json!({
            "cacheScope": "private",
            "capabilities": {"experimental": {"bad": 1}},
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "ttlMs": 0
        }),
    );
    assert_eq!(Greeting::Discover.answer(&bad, &Raw::of(&id)), None);
}

#[test]
fn discovery_enforces_json_value_leaf_types_inside_modern_capabilities() {
    let id = Greeting::Discover.id(2);
    let discover = |capabilities: busbar_plugin_sdk::json::Value| {
        reply(
            &id,
            json!({
                "cacheScope": "private",
                "capabilities": capabilities,
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "ttlMs": 0
            }),
        )
    };
    let mut deep = json!([1, -7, "null", "1.5", true, false, {"k": [0, "ok"]}]);
    for _ in 0..40 {
        deep = json!({"a": deep});
    }
    let valid = discover(json!({
        "completions": {"items": [1, "a", true, false, {"nested": -42}]},
        "logging": {"enabled": true, "levels": ["info", "warn"]},
        "experimental": {"deep": deep},
        "extensions": {"io.example/ext": {"count": 3, "tags": ["v1"]}}
    }));
    assert_eq!(
        Greeting::Discover.answer(&valid, &Raw::of(&id)),
        Some(Next::Ready(Revision::R2026_07_28, Features::default()))
    );

    for rejected in [
        json!({"experimental": {"a": {"nested": null}}}),
        json!({"experimental": {"a": {"nested": [1, null]}}}),
        json!({"experimental": {"a": {"nested": 1.5}}}),
        json!({"extensions": {"io.example/ext": {"items": [1, 1.5]}}}),
        json!({"logging": {"level": null}}),
        json!({"completions": {"ratio": 1.5}}),
    ] {
        let body = discover(rejected);
        assert_eq!(Greeting::Discover.answer(&body, &Raw::of(&id)), None);
    }
}

#[test]
fn discovery_applies_last_key_wins_to_modern_capability_values() {
    let id = Greeting::Discover.id(2);
    let discover_raw = |capabilities: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":"{id}","result":{{"cacheScope":"private","capabilities":{capabilities},"resultType":"complete","supportedVersions":["2026-07-28"],"ttlMs":0}}}}"#
        )
        .into_bytes()
    };
    for accepted in [
        r#"{"logging":{"level":null,"level":1}}"#,
        r#"{"logging":{"\u006cevel":null,"level":1}}"#,
        r#"{"experimental":{"a":1,"a":{"ok":true}}}"#,
        r#"{"experimental":{"a":{"nested":1.5,"nested":2}}}"#,
    ] {
        let body = discover_raw(accepted);
        assert_eq!(
            Greeting::Discover.answer(&body, &Raw::of(&id)),
            Some(Next::Ready(Revision::R2026_07_28, Features::default())),
            "expected {accepted} to pass"
        );
    }
    for rejected in [
        r#"{"logging":{"level":1,"level":null}}"#,
        r#"{"logging":{"level":1,"\u006cevel":null}}"#,
        r#"{"experimental":{"a":{"ok":true},"a":1}}"#,
        r#"{"experimental":{"a":{"nested":2,"nested":1.5}}}"#,
    ] {
        let body = discover_raw(rejected);
        assert_eq!(
            Greeting::Discover.answer(&body, &Raw::of(&id)),
            None,
            "expected {rejected} to fail"
        );
    }
}

fn attach(greet: u32, nested: &[u8]) -> Reply {
    let mut attached = Reply::new();
    attached
        .put_pod_tail(
            tag::CH_ATTACH,
            &ChanAttach {
                generation: 9,
                slot: 5,
                greet,
                _r: 0,
            },
            nested,
        )
        .unwrap();
    attached
}

#[test]
fn attachment_recovers_its_revision_from_one_retained_text_record() {
    let empty = Raw::empty_object();
    let asks = Raw::of(&json!({"sampling":{}}));
    assert!(matches!(
        greeting::attachment(attach(1, &[]).as_bytes(), |_| asks.clone()),
        Some((_, None))
    ));
    assert!(greeting::attachment(attach(0, &[]).as_bytes(), |_| empty.clone()).is_none());
    for &revision in crate::revision::ALL {
        let mut current = Reply::new();
        current
            .put_text(generic::TEXT, &greeting::receipt(revision, &asks, TOOLS))
            .unwrap();
        let joined = attach(0, current.as_bytes());
        assert!(
            matches!(greeting::attachment(joined.as_bytes(), |_| asks.clone()), Some((_, Some((found, features)))) if found == revision && features == if revision.has_sessions() {TOOLS} else {Features::default()})
        );
        assert_eq!(
            greeting::attachment(joined.as_bytes(), |_| empty.clone()).is_some(),
            !revision.has_sessions()
        );
        assert!(
            greeting::attachment(attach(1, current.as_bytes()).as_bytes(), |_| asks.clone())
                .is_none()
        );
    }
    for old in [
        reply("3.0", session_result(Revision::R2025_06_18)),
        b"mcp-stdio/1 2025-06-18".to_vec(),
    ] {
        let mut nested = Reply::new();
        nested.put(generic::TEXT, &old).unwrap();
        assert!(
            greeting::attachment(attach(0, nested.as_bytes()).as_bytes(), |_| empty.clone())
                .is_none()
        );
    }
}

#[test]
fn session_lowering_preserves_call_data_and_refuses_unrepresentable_input() {
    let body = json!({"jsonrpc":"2.0","id":"2.1","method":"tools/call","params":{"name":"calendar",
        "arguments":{"year":2026},"_meta":{"progressToken":"busbar-2.1",
        "io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}});
    let modern = Revision::R2026_07_28;
    let bytes = crate::codec::json(&body);
    assert_eq!(
        greeting::request_body(modern, bytes.clone(), &Raw::empty_object()),
        Some(bytes)
    );
    for &revision in crate::revision::SESSION_REVISIONS {
        let lowered =
            greeting::request_body(revision, crate::codec::json(&body), &Raw::empty_object())
                .unwrap();
        let request = crate::codec::wire_json::parse(&lowered).unwrap();
        assert_eq!(request["id"], "2.1");
        assert_eq!(request["params"]["arguments"], body["params"]["arguments"]);
        assert_eq!(
            request["params"]["_meta"],
            json!({"progressToken":"busbar-2.1"})
        );
        let input = json!({"jsonrpc":"2.0","id":"2.1","method":"tools/call",
            "params":{"name":"calendar","inputResponses":{"answer":{}}}});
        assert!(
            greeting::request_body(revision, crate::codec::json(&input), &Raw::empty_object())
                .is_none()
        );
    }
}

#[test]
fn session_offers_no_standalone_asks_and_stateless_requests_offer_admitted_inputs() {
    let grants = crate::client::jsonrpc::AdvertisedCaps {
        roots: true,
        sampling: true,
        ..Default::default()
    };
    let source =
        Raw::of(&json!({"roots":{"listChanged":true}, "sampling":{"context":{}, "tools":{}}}));
    let caps = greeting::capabilities(&source, grants, crate::ladder::ASKED);
    let init = written(&crate::codec::json(&crate::cold::channel_initialize(
        "7.0".into(),
        crate::ladder::ASKED.wire(),
        "1",
        &caps,
    )));
    assert_eq!(init["params"]["capabilities"], json!({}));
    let caps = greeting::capabilities(&source, grants, Revision::R2026_07_28);
    assert_eq!(caps.at("/roots"), Some(Raw::empty_object()));
    assert!(caps.has("/sampling/tools") && caps.has("/sampling/context"));
    assert!(!caps.has("/roots/listChanged"));
}

#[test]
fn confirmation_requires_the_current_challenge() {
    let rev = crate::ladder::ASKED;
    let phase = Greeting::Confirm(rev, [11; 16]);
    let id = phase.id(3);
    let pong = reply(&id, json!({}));
    assert_eq!(
        phase.answer(&pong, &Raw::of(&id)),
        Some(Next::Confirmed(rev))
    );
    assert_eq!(
        phase.answer(&pong, &Raw::of(&Greeting::Confirm(rev, [12; 16]).id(3))),
        None
    );
}

#[test]
fn silent_greeting_observes_one_monotonic_deadline_and_caps_the_runner_wake() {
    let mut call = super::Call::new(false, String::new());
    call.channel = super::Channel::Greeting(Greeting::Initialize);
    call.child_deadline = Some(100);
    assert!(!call.greeting_expired(99));
    call.channel = super::Channel::Greeting(Greeting::Discover);
    assert_eq!(call.runner_wake(101), 100);
    assert_eq!(call.runner_wake(90), 90);
    assert!(call.greeting_expired(100));
    call.release_channel(super::Channel::Failed);
    assert!(call.child_deadline.is_none());
    assert!(call.child_revision.is_none());
    assert_eq!(call.runner_wake(101), 101);
}

#[test]
fn negotiated_submodes_apply_to_in_band_asks() {
    let grants = crate::client::jsonrpc::AdvertisedCaps {
        roots: true,
        sampling: true,
        elicitation: true,
        ..Default::default()
    };
    let source = Raw::of(
        &json!({"elicitation":{"url":{}}, "sampling":{"context":{}}, "roots":{"listChanged":true}}),
    );
    let caps = greeting::capabilities(&source, grants, Revision::R2026_07_28);
    assert_eq!(caps.at("/roots"), Some(Raw::empty_object()));
    let june = greeting::capabilities(&source, grants, Revision::R2025_06_18);
    assert!(!june.has("/elicitation"));
    for (method, params, allowed) in [
        ("elicitation/create", json!({"mode":"url"}), true),
        ("elicitation/create", json!({}), false),
        ("elicitation/create", json!({"mode":"form"}), false),
        (
            "sampling/createMessage",
            json!({"includeContext":"thisServer"}),
            true,
        ),
        ("sampling/createMessage", json!({"tools":[]}), false),
        ("sampling/createMessage", json!({"toolChoice":{}}), false),
    ] {
        let ask = json!({"method":method,"params":params});
        assert_eq!(greeting::allows(&caps, &crate::codec::json(&ask)), allowed);
        assert_eq!(
            greeting::allows_result(&caps, &Raw::of(&json!({"inputRequests":{"one":ask}}))),
            allowed
        );
    }
}

#[test]
fn live_greeting_ids_are_disjoint_from_operation_ids_on_the_same_slot() {
    let mut call = super::Call::new(false, String::new());
    call.slot = 7;
    let phases = [
        Greeting::Initialize,
        Greeting::Discover,
        Greeting::Confirm(crate::ladder::ASKED, [5; 16]),
    ];
    let greeting_ids = phases.map(|phase| Raw::of(&phase.id(call.slot)));
    for ordinal in [0, 1, u64::MAX - 1] {
        call.child_ordinal = ordinal;
        let operation_id = call.next_child_id().unwrap();
        assert!(!greeting_ids.contains(&operation_id));
    }
    assert!(call.next_child_id().is_err());
}
