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
        crate::ladder::ASKED.wire(),
        "1.6.0",
        &Raw::empty_object(),
    ));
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
    let init = written(&channel_initialize(
        "1.0".to_string(),
        crate::ladder::ASKED.wire(),
        "1.6.0",
        &Raw::empty_object(),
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

use super::greeting::{self, Features, Greeting, Next};
const TOOLS: Features = Features {
    tools: true,
    resources: false,
};
use crate::raw::Raw;
use crate::revision::Revision;
use busbar_contract::json::json;
use busbar_plugin_abi::plane::{tag, ChanAttach};
use busbar_plugin_abi::records::{tag as generic, Reply, Writer as _};

fn reply(id: &str, result: busbar_contract::json::Value) -> Vec<u8> {
    crate::codec::json(&json!({"jsonrpc":"2.0","id":id,"result":result}))
}

fn session_result(revision: Revision) -> busbar_contract::json::Value {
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
fn scoped_capabilities_cover_native_asks_and_the_apps_profile() {
    let mime = crate::apps::MIME;
    let declaration =
        Raw::of(&json!({"extensions":{"io.modelcontextprotocol/ui":{"mimeTypes":[mime]}}}));
    let apps = crate::apps::Profile::parse(Some(declaration.as_bytes())).unwrap();
    let grants = crate::client::jsonrpc::AdvertisedCaps {
        roots: true,
        sampling: true,
        ..Default::default()
    };
    let source =
        Raw::of(&json!({"roots":{"listChanged":true}, "sampling":{"context":{}, "tools":{}}}));
    let caps = greeting::capabilities(&source, grants, &apps, crate::ladder::ASKED);
    let init = written(&channel_initialize(
        "7.0".into(),
        crate::ladder::ASKED.wire(),
        "1",
        &caps,
    ));
    assert_eq!(
        init["params"]["capabilities"],
        json!({"roots":{}, "sampling":{"context":{},"tools":{}}, "extensions":{"io.modelcontextprotocol/ui":{"mimeTypes":[mime]}}})
    );
    let other = greeting::capabilities(
        &Raw::of(&json!({"roots":{}, "sampling":{}})),
        grants,
        &apps,
        crate::ladder::ASKED,
    );
    assert_ne!(
        greeting::receipt(crate::ladder::ASKED, &caps, TOOLS),
        greeting::receipt(crate::ladder::ASKED, &other, TOOLS)
    );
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
fn negotiated_submodes_apply_to_native_and_in_band_asks() {
    let grants = crate::client::jsonrpc::AdvertisedCaps {
        roots: true,
        sampling: true,
        elicitation: true,
        ..Default::default()
    };
    let source = Raw::of(
        &json!({"elicitation":{"url":{}}, "sampling":{"context":{}}, "roots":{"listChanged":true}}),
    );
    let caps = greeting::capabilities(&source, grants, &Default::default(), Revision::R2026_07_28);
    assert_eq!(caps.at("/roots"), Some(Raw::empty_object()));
    let june = greeting::capabilities(&source, grants, &Default::default(), Revision::R2025_06_18);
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
fn a_redeemed_handover_uses_the_continuation_rpc_id() {
    for body in [
        br#"{"jsonrpc":"2.0","id":17,"result":{"requestState":"next"}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":17,"error":{"code":-32000,"message":"closed"}}"#.as_slice(),
    ] {
        let old_id = Raw::of(&17);
        assert!(greeting::handoff_response(body, &old_id).is_some());
        let id = Raw::of(&"continuation");
        let rebound = greeting::handoff_response(body, &id).unwrap();
        assert!(greeting::strict_answer(&rebound, &id).is_some());
        let old = crate::codec::wire_json::parse(body).unwrap();
        let current = crate::codec::wire_json::parse(&rebound).unwrap();
        assert_eq!(old["result"], current["result"]);
        assert_eq!(old["error"], current["error"]);
    }
}

#[test]
fn native_issuance_uses_only_whole_seconds_remaining_on_its_original_owner() {
    let mut call = super::Call::new(false, String::new());
    call.owner_deadline_ns = 310_000_000_000;
    assert_eq!(call.owner_ttl(10_000_000_000), 300);
    assert_eq!(call.owner_ttl(307_500_000_000), 2);
    assert_eq!(call.owner_ttl(309_500_000_000), 0);
    assert_eq!(call.owner_ttl(311_000_000_000), 0);
}
