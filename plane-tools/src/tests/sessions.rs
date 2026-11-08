// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";
const ACCEPT_JSON: &str = "application/json";
const ACCEPT_STREAM: &str = "text/event-stream";
const SESSION_REVISION: Revision = Revision::R2025_06_18;

fn init(version: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}})
}

fn list() -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
}

#[test]
fn an_id_is_128_bits_as_hex_and_only_that_is_a_key() {
    assert_eq!(hex(&[0xab; 16]), "abababababababababababababababab");
    assert!(valid_id(ID));
    assert!(!valid_id("0123"));
    assert!(!valid_id("../../ses/0123456789abcdef01234567"));
    assert!(!valid_id("0123456789ABCDEF0123456789ABCDEF"));
}

#[test]
fn an_initialize_post_opens_a_session() {
    let body = init("2025-06-18");
    let arrival = arrive("POST", "", Some(ACCEPT_JSON), None, None, Some(&body));
    assert_eq!(
        arrival,
        Arrival::Open {
            id: Raw::of(&json!(1)),
            revision: SESSION_REVISION
        }
    );
}

#[test]
fn endpoint_handshakes_require_lifecycle_fields_and_negotiate_an_endpoint_revision() {
    let body = init("2024-11-05");
    assert!(matches!(
        arrive("POST", "", None, None, None, Some(&body)),
        Arrival::Rejected(Refusal { status: 400, .. })
    ));
    let body = init("unknown");
    assert!(matches!(
        arrive("POST", "", None, None, None, Some(&body)),
        Arrival::Open {
            revision: Revision::R2025_11_25,
            ..
        }
    ));
    assert!(matches!(
        arrive("POST", "", None, None, Some("unknown"), Some(&body)),
        Arrival::Rejected(Refusal { status: 400, .. })
    ));
    let notice = json!({"jsonrpc":"2.0","method":"initialize","params":{}});
    for message in [&body, &notice] {
        assert!(matches!(
            arrive(
                "POST",
                "",
                None,
                None,
                ["2025-11-25", "unknown"],
                Some(message)
            ),
            Arrival::Rejected(Refusal { status: 400, .. })
        ));
    }
    for (container, field) in [
        ("params", "protocolVersion"),
        ("params", "capabilities"),
        ("params", "clientInfo"),
        ("clientInfo", "name"),
        ("clientInfo", "version"),
    ] {
        let mut missing = init("2025-11-25");
        let target = if container == "params" {
            &mut missing["params"]
        } else {
            &mut missing["params"]["clientInfo"]
        };
        target.as_object_mut().expect("object").remove(field);
        assert!(matches!(
            arrive("POST", "", None, None, None, Some(&missing)),
            Arrival::Rejected(Refusal {
                code: crate::codec::CODE_INVALID_PARAMS,
                ..
            })
        ));
        assert!(matches!(
            step(Some(&Raw::of(&missing)), true, Revision::R2024_11_05),
            Step::Refuse(Refusal {
                code: crate::codec::CODE_INVALID_PARAMS,
                ..
            })
        ));
    }
}

#[test]
fn a_malformed_or_notified_initialize_opens_nothing() {
    let notified = json!({"jsonrpc": "2.0", "method": "initialize", "params": {}});
    assert_eq!(
        arrive("POST", "", None, None, None, Some(&notified)),
        Arrival::Notice
    );
    let bad = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": 5}});
    assert!(matches!(
        arrive("POST", "", None, None, None, Some(&bad)),
        Arrival::Rejected(_)
    ));
}

#[test]
fn a_post_naming_a_session_is_read_in_it_and_one_naming_none_is_stateless() {
    let body = list();
    assert_eq!(
        arrive("POST", "", None, Some(ID), Some("2025-06-18"), Some(&body)),
        Arrival::Session {
            id: SessionId::new(ID).expect("a valid id"),
            carriage: Carriage::Endpoint,
            header: VersionHeader::Names(Revision::R2025_06_18),
            then: Then::Message,
        }
    );
    assert_eq!(
        arrive("POST", "", None, None, None, Some(&body)),
        Arrival::Stateless
    );
}

#[test]
fn a_session_that_cannot_be_a_key_is_unknown() {
    let body = list();
    assert_eq!(
        arrive("POST", "", None, Some("nope"), None, Some(&body)),
        Arrival::Unknown
    );
    assert_eq!(
        arrive("DELETE", "", None, Some("a/b"), None, None),
        Arrival::Unknown
    );
}

#[test]
fn a_message_posted_to_the_address_is_read_in_the_session_its_query_names() {
    let body = init("2024-11-05");
    assert_eq!(
        arrive(
            "POST",
            &format!("sessionId={ID}"),
            None,
            None,
            None,
            Some(&body)
        ),
        Arrival::Session {
            id: SessionId::new(ID).expect("a valid id"),
            carriage: Carriage::Address,
            header: VersionHeader::Absent,
            then: Then::Message,
        }
    );
}

#[test]
fn delete_names_a_session_or_is_405() {
    assert_eq!(
        arrive("DELETE", "", None, Some(ID), None, None),
        Arrival::Session {
            id: SessionId::new(ID).expect("a valid id"),
            carriage: Carriage::Endpoint,
            header: VersionHeader::Absent,
            then: Then::Delete,
        }
    );
    assert_eq!(
        arrive("DELETE", "", None, None, None, None),
        Arrival::NotAllowed
    );
}

#[test]
fn a_get_is_the_legacy_stream_a_sessions_held_stream_or_405() {
    assert_eq!(
        arrive("GET", "", Some(ACCEPT_STREAM), None, None, None),
        Arrival::OpenStream
    );
    assert_eq!(
        arrive(
            "GET",
            "",
            Some(ACCEPT_STREAM),
            None,
            Some("2025-06-18"),
            None
        ),
        Arrival::NotAllowed
    );
    assert_eq!(
        arrive("GET", "", Some(ACCEPT_JSON), None, None, None),
        Arrival::NotAllowed
    );
    assert_eq!(
        arrive(
            "GET",
            "",
            Some(ACCEPT_STREAM),
            Some(ID),
            Some("2025-06-18"),
            None
        ),
        Arrival::Session {
            id: SessionId::new(ID).expect("a valid id"),
            carriage: Carriage::Endpoint,
            header: VersionHeader::Names(Revision::R2025_06_18),
            then: Then::Stream,
        }
    );
    assert_eq!(
        arrive(
            "GET",
            "",
            Some(ACCEPT_JSON),
            Some(ID),
            Some("2025-06-18"),
            None
        ),
        Arrival::NotAllowed
    );
    assert_eq!(
        arrive("PUT", "", None, None, None, None),
        Arrival::NotAllowed
    );
}

#[test]
fn a_get_requires_an_explicit_acceptable_event_stream_media_range() {
    for accept in [
        "Text/Event-Stream",
        "application/json;q=1, Text/Event-Stream; Q=0.001",
        " text/event-stream ; q=1.000 ",
        r#"application/example;profile="a,b;c",text/event-stream"#,
    ] {
        assert_eq!(
            arrive("GET", "", Some(accept), None, None, None),
            Arrival::OpenStream,
            "{accept}"
        );
    }
    for accept in [
        "text/event-stream;q=0",
        "text/*, text/event-stream;q=0.000",
        "text/event-stream;q=1.001",
        "text/event-stream;q=0.0001",
        "text/event-stream;profile=example",
        "text/event-stream;q=1;q=0",
        "text/event-stream-example",
        "*/*",
        r#"application/example;profile="a, text/event-stream, b""#,
    ] {
        assert_eq!(
            arrive("GET", "", Some(accept), Some(ID), None, None),
            Arrival::NotAllowed,
            "{accept}"
        );
    }
    assert_eq!(
        arrive(
            "GET",
            "",
            [ACCEPT_JSON, ACCEPT_STREAM],
            Some(ID),
            None,
            None
        ),
        Arrival::Session {
            id: SessionId::new(ID).expect("a valid id"),
            carriage: Carriage::Endpoint,
            header: VersionHeader::Absent,
            then: Then::Stream,
        }
    );
}

#[test]
fn a_session_is_served_on_its_own_carriage_and_revision() {
    let rec = SessionRec::new(Revision::R2025_06_18, false);
    assert_eq!(
        admits(
            &rec,
            Carriage::Endpoint,
            VersionHeader::of(Some("2025-06-18"))
        ),
        Ok(Revision::R2025_06_18)
    );
    assert_eq!(
        admits(&rec, Carriage::Endpoint, VersionHeader::Absent),
        Ok(Revision::R2025_06_18),
        "an absent header never disagrees"
    );
    assert_eq!(
        admits(
            &rec,
            Carriage::Endpoint,
            VersionHeader::of(Some("2025-11-25"))
        ),
        Err(STATUS_BAD_REQUEST)
    );
    assert_eq!(
        admits(&rec, Carriage::Address, VersionHeader::Absent),
        Err(STATUS_NOT_FOUND),
        "an endpoint session is not at the address"
    );
    let legacy = SessionRec::new(Revision::R2024_11_05, true);
    assert_eq!(
        admits(&legacy, Carriage::Address, VersionHeader::Absent),
        Ok(Revision::R2024_11_05)
    );
    assert_eq!(
        admits(&legacy, Carriage::Endpoint, VersionHeader::Absent),
        Err(STATUS_NOT_FOUND)
    );
}

#[test]
fn a_record_round_trips_and_a_foreign_one_is_nothing() {
    let mut rec = SessionRec::new(Revision::R2025_11_25, false);
    rec.subs.push("file:///a");
    rec.log = Some("debug".into());
    assert_eq!(SessionRec::decode(&rec.encode()), Some(rec));
    assert_eq!(SessionRec::decode(b"not json"), None);
    assert_eq!(SessionRec::decode(br#"["2025-11-25",false]"#), None);
    assert_eq!(
        SessionRec::decode(br#"{"v":"2025-11-25","subs":false}"#),
        None
    );
    let odd = SessionRec {
        v: "1999-01-01".into(),
        legacy: false,
        log: None,
        subs: Subs::default(),
        caps: None,
        apps_mime_types: None,
    };
    assert_eq!(odd.revision(), None);
    assert_eq!(
        admits(&odd, Carriage::Endpoint, VersionHeader::Absent),
        Err(STATUS_NOT_FOUND)
    );
}

#[test]
fn a_notification_and_a_client_response_are_accepted_and_ping_is_empty() {
    let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(
        step(Some(&Raw::of(&note)), false, SESSION_REVISION),
        Step::Accepted
    );
    let response = json!({"jsonrpc": "2.0", "id": 9, "result": {}});
    assert_eq!(
        step(Some(&Raw::of(&response)), false, SESSION_REVISION),
        Step::Accepted
    );
    let ping = json!({"jsonrpc": "2.0", "id": 4, "method": "ping"});
    assert_eq!(
        step(Some(&Raw::of(&ping)), false, SESSION_REVISION),
        Step::Ping(Raw::of(&json!(4)))
    );
}

#[test]
fn a_methodless_message_must_match_its_session_response_envelope() {
    for (revision, legacy) in [
        (Revision::R2024_11_05, true),
        (Revision::R2024_11_05, false),
        (Revision::R2025_06_18, false),
        (Revision::R2025_11_25, false),
    ] {
        for message in [
            json!({"jsonrpc":"2.0","id":"call","result":{"_meta":{},"extra":true}}),
            json!({"jsonrpc":"2.0","id":-9,"error":{"code":-32601,"message":"Unavailable","data":null}}),
        ] {
            assert_eq!(
                step(Some(&Raw::of(&message)), legacy, revision),
                Step::Accepted
            );
        }
        for (message, id) in [
            (json!(null), None),
            (json!({}), None),
            (json!([{"jsonrpc":"2.0","id":1,"result":{}}]), None),
            (json!({"jsonrpc":"1.0","id":1,"result":{}}), Some(json!(1))),
            (
                json!({"jsonrpc":"2.0","id":"call","params":{}}),
                Some(json!("call")),
            ),
            (json!({"jsonrpc":"2.0","result":{}}), None),
            (json!({"jsonrpc":"2.0","id":null,"result":{}}), None),
            (json!({"jsonrpc":"2.0","id":true,"result":{}}), None),
            (json!({"jsonrpc":"2.0","id":0.5,"result":{}}), None),
            (
                json!({"jsonrpc":"2.0","id":1,"result":null}),
                Some(json!(1)),
            ),
            (
                json!({"jsonrpc":"2.0","id":1,"result":{"_meta":[]}}),
                Some(json!(1)),
            ),
            (
                json!({"jsonrpc":"2.0","id":1,"result":{},"error":null}),
                Some(json!(1)),
            ),
            (
                json!({"jsonrpc":"2.0","id":1,"error":"Unavailable"}),
                Some(json!(1)),
            ),
            (
                json!({"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"Unavailable"}}),
                Some(json!(1)),
            ),
            (
                json!({"jsonrpc":"2.0","id":1,"error":{"code":1}}),
                Some(json!(1)),
            ),
        ] {
            let Step::Refuse(refusal) = step(Some(&Raw::of(&message)), legacy, revision) else {
                panic!("accepted malformed message {message} at {revision:?}");
            };
            assert_eq!(refusal.status, STATUS_BAD_REQUEST, "{message}");
            assert_eq!(
                refusal.code,
                crate::codec::CODE_INVALID_REQUEST,
                "{message}"
            );
            assert_eq!(refusal.id, id.as_ref().map(Raw::of), "{message}");
        }

        let idless_error =
            Raw::of(&json!({"jsonrpc":"2.0","error":{"code":-32700,"message":"Invalid JSON"}}));
        let step = step(Some(&idless_error), legacy, revision);
        if revision == Revision::R2025_11_25 {
            assert_eq!(step, Step::Accepted);
        } else {
            assert!(
                matches!(step, Step::Refuse(r) if r.code == crate::codec::CODE_INVALID_REQUEST)
            );
        }
    }
}

#[test]
fn only_well_formed_roots_notifications_move_the_epoch() {
    use crate::tool_arrival::{decide, Disposition};

    let method = crate::ask::NOTIFY_ROOTS_LIST_CHANGED;
    let plain = json!({"jsonrpc": "2.0", "method": method});
    let metadata = json!({"jsonrpc": "2.0", "method": method, "params": {"_meta": {}}});
    let invalid_params = json!({"jsonrpc": "2.0", "method": method, "params": []});
    let invalid_metadata = json!({"jsonrpc": "2.0", "method": method, "params": {"_meta": null}});
    let other = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});

    for (notice, rotates) in [
        (plain, true),
        (metadata, true),
        (invalid_params, false),
        (invalid_metadata, false),
        (other, false),
    ] {
        let notice = Raw::of(&notice);
        for legacy in [false, true] {
            let want = if rotates {
                Step::RootsChanged
            } else {
                Step::Accepted
            };
            assert_eq!(step(Some(&notice), legacy, SESSION_REVISION), want);
        }
        assert_eq!(
            decide(Some(&notice), |_| None),
            Disposition::Notice {
                announces_roots: rotates,
            }
        );
    }

    for invalid in [
        json!({"jsonrpc": "2.0", "method": method, "id": 1}),
        json!({"jsonrpc": "2.0", "method": method, "id": null}),
        json!({"jsonrpc": "1.0", "method": method}),
    ] {
        let invalid = Raw::of(&invalid);
        for legacy in [false, true] {
            assert!(matches!(
                step(Some(&invalid), legacy, SESSION_REVISION),
                Step::Refuse(_)
            ));
        }
        assert!(matches!(
            decide(Some(&invalid), |_| None),
            Disposition::Refused(_)
        ));
    }
}

#[test]
fn a_dispatched_message_is_raised_into_the_stateless_shape() {
    let Step::Dispatch(raised) = step(Some(&Raw::of(&list())), false, SESSION_REVISION) else {
        panic!("tools/list is dispatched");
    };
    let raised = raised.to_value();
    assert_eq!(
        busbar_plugin_sdk::json::pointer(
            &raised,
            "/params/_meta/io.modelcontextprotocol~1protocolVersion"
        ),
        Some(&json!("2026-07-28"))
    );
    assert_eq!(
        busbar_plugin_sdk::json::pointer(
            &raised,
            "/params/_meta/io.modelcontextprotocol~1clientCapabilities"
        ),
        Some(&json!({}))
    );
}

#[test]
fn a_session_request_reports_the_actual_invalid_parameters_field() {
    for (params, message) in [
        (json!([]), "`params` must be an object when present."),
        (
            json!({"_meta": "not an object"}),
            "`params._meta` must be an object when present.",
        ),
        (
            json!({"_meta": {"io.modelcontextprotocol/protocolVersion": 1}}),
            "`params._meta.io.modelcontextprotocol/protocolVersion` must be a string.",
        ),
    ] {
        let request = Raw::of(&json!({
            "jsonrpc": "2.0", "id": "read", "method": "prompts/list", "params": params
        }));
        let Step::Refuse(refusal) = step(Some(&request), false, SESSION_REVISION) else {
            panic!("the invalid field should be reported");
        };
        assert_eq!(refusal.id, Some(Raw::of(&json!("read"))));
        assert_eq!(refusal.code, crate::codec::CODE_INVALID_PARAMS);
        assert_eq!(refusal.message.as_ref(), message);
    }
}

#[test]
fn a_method_the_session_revisions_do_not_define_is_refused_and_legacy_initialize_is_the_handshake()
{
    let discover = json!({"jsonrpc": "2.0", "id": 3, "method": "server/discover"});
    let Step::Refuse(refusal) = step(Some(&Raw::of(&discover)), false, SESSION_REVISION) else {
        panic!("not a session method");
    };
    assert_eq!(refusal.code, crate::codec::CODE_METHOD_NOT_FOUND);
    assert!(matches!(
        step(Some(&Raw::of(&init("2025-06-18"))), false, SESSION_REVISION),
        Step::Refuse(_)
    ));
    assert_eq!(
        step(
            Some(&Raw::of(&init("2024-11-05"))),
            true,
            Revision::R2024_11_05
        ),
        Step::Initialize {
            id: Raw::of(&json!(1)),
            caps: Some(Raw::empty_object())
        }
    );
    assert!(
        matches!(step(None, false, SESSION_REVISION), Step::Refuse(r) if r.status == STATUS_BAD_REQUEST)
    );
}

#[test]
fn a_sessions_own_verbs_keep_its_state() {
    let mut rec = SessionRec::new(Revision::R2025_06_18, false);
    let id = Raw::of(&json!(5));
    let fields = state_verb(
        &mut rec,
        &id,
        "resources/subscribe",
        Some(&Raw::of(&json!({"uri": "file:///a"}))),
    )
    .expect("subscribed");
    assert_eq!(fields, &["subs"]);
    state_verb(
        &mut rec,
        &id,
        "resources/subscribe",
        Some(&Raw::of(&json!({"uri": "file:///a"}))),
    )
    .expect("again");
    assert_eq!(rec.subs.uris(), vec!["file:///a".to_owned()]);
    state_verb(
        &mut rec,
        &id,
        "resources/unsubscribe",
        Some(&Raw::of(&json!({"uri": "file:///a"}))),
    )
    .expect("unsubscribed");
    assert!(rec.subs.is_empty());
    state_verb(
        &mut rec,
        &id,
        "logging/setLevel",
        Some(&Raw::of(&json!({"level": "debug"}))),
    )
    .expect("level");
    assert_eq!(rec.log.as_deref(), Some("debug"));
    assert!(state_verb(
        &mut rec,
        &id,
        "logging/setLevel",
        Some(&Raw::of(&json!({})))
    )
    .is_err());
    assert!(state_verb(&mut rec, &id, "resources/subscribe", None).is_err());
}

#[test]
fn logging_set_level_accepts_protocol_levels_on_historical_rows() {
    let mut rec = SessionRec::decode(br#"{"v":"2025-11-25","log":"historical"}"#).unwrap();
    let id = Raw::of(&json!("logging"));
    for level in ["historical", "warn", "DEBUG", ""] {
        let err = state_verb(
            &mut rec,
            &id,
            "logging/setLevel",
            Some(&Raw::of(&json!({"level":level}))),
        )
        .unwrap_err();
        assert_eq!(err.code, crate::codec::CODE_INVALID_PARAMS);
        assert_eq!(rec.log.as_deref(), Some("historical"));
    }
    for level in [
        "debug",
        "info",
        "notice",
        "warning",
        "error",
        "critical",
        "alert",
        "emergency",
    ] {
        let params = Raw::of(&json!({"level":level}));
        assert_eq!(
            state_verb(&mut rec, &id, "logging/setLevel", Some(&params)).unwrap(),
            &["log"]
        );
        assert!(state_verb(&mut rec, &id, "logging/setLevel", Some(&params))
            .unwrap()
            .is_empty());
        assert_eq!(rec.log.as_deref(), Some(level));
    }
}

#[test]
fn the_subscriptions_of_one_session_are_bounded() {
    let mut rec = SessionRec::new(Revision::R2025_06_18, false);
    let one = Raw::of(&json!(1));
    for n in 0..MAX_SUBSCRIPTIONS {
        state_verb(
            &mut rec,
            &one,
            "resources/subscribe",
            Some(&Raw::of(&json!({"uri": format!("file:///{n}")}))),
        )
        .expect("within the bound");
    }
    assert!(state_verb(
        &mut rec,
        &one,
        "resources/subscribe",
        Some(&Raw::of(&json!({"uri": "file:///over"}))),
    )
    .is_err());
    state_verb(
        &mut rec,
        &one,
        "resources/subscribe",
        Some(&Raw::of(&json!({"uri":"file:///0"}))),
    )
    .expect("retrying a held URI needs no new slot");
    assert_eq!(rec.subs.len(), MAX_SUBSCRIPTIONS);
    let long = "u".repeat(MAX_URI_BYTES + 1);
    assert!(state_verb(
        &mut rec,
        &one,
        "resources/unsubscribe",
        Some(&Raw::of(&json!({"uri": long}))),
    )
    .is_err());
}

#[test]
fn initialize_answers_the_revision_asked_for_in_the_session_shape() {
    let discovery = crate::answer::discover(
        &crate::catalogue::Catalogue::build(0, &crate::tools_config::ToolsCfg::default()),
        &Value::default(),
        &crate::tests::everyone,
    );
    let answer = initialize_answer(
        &crate::raw::Raw::of(&json!(1)),
        &discovery,
        Revision::R2025_06_18,
        &Default::default(),
    )
    .expect("a result");
    let body: Value = busbar_plugin_sdk::json::parse(&answer).expect("json");
    assert_eq!(body["id"], json!(1));
    assert_eq!(body["result"]["protocolVersion"], json!("2025-06-18"));
    assert!(body["result"]["capabilities"]["tools"].is_object());
    assert!(body["result"].get("resultType").is_none());
    assert!(initialize_answer(
        &crate::raw::Raw::of(&json!(1)),
        b"{\"error\":{}}",
        Revision::R2025_06_18,
        &Default::default(),
    )
    .is_none());
}

#[test]
fn http_initialization_advertises_the_configured_mime_intersection() {
    use crate::apps::{AppsCfg, Profile, EXTENSION, MIME};
    use crate::apps_flow::Scope;

    let cfg = AppsCfg {
        enabled: true,
        ..AppsCfg::default()
    };
    let offered = json!({"sampling": {}, "extensions": {
        EXTENSION: {"mimeTypes": ["application/example", MIME]}
    }});
    let discovery = crate::answer::discover(
        &crate::catalogue::Catalogue::build(0, &crate::tools_config::ToolsCfg::default()),
        &Raw::null(),
        &crate::tests::everyone,
    );
    for (revision, carriage) in [
        (Revision::R2024_11_05, Carriage::Address),
        (Revision::R2024_11_05, Carriage::Endpoint),
        (Revision::R2025_06_18, Carriage::Endpoint),
        (Revision::R2025_11_25, Carriage::Endpoint),
    ] {
        let mut initialize = init(revision.wire());
        initialize["params"]["capabilities"] = offered.clone();
        let legacy = carriage == Carriage::Address;
        let caps = if legacy {
            let Step::Initialize { caps, .. } = step(Some(&Raw::of(&initialize)), legacy, revision)
            else {
                panic!("legacy initialize is a handshake");
            };
            caps
        } else {
            initialize_caps(&initialize)
        };
        assert_eq!(caps.as_ref(), Some(&Raw::of(&offered)));
        let mut rec = SessionRec::new(revision, legacy);
        assert!(rec
            .apps_session(SessionId::new(ID).expect("a valid id"))
            .is_none());
        let accepted = rec.initialize(caps, [&cfg].into_iter()).clone();
        let answer = initialize_answer(&Raw::of(&1), &discovery, revision, &accepted).unwrap();
        let answer: Value = busbar_plugin_sdk::json::parse(&answer).unwrap();
        assert_eq!(
            answer["result"]["capabilities"]["extensions"],
            json!({EXTENSION: {"mimeTypes": [MIME]}})
        );

        let rec = SessionRec::decode(&rec.encode()).unwrap();
        assert_eq!(admits(&rec, carriage, VersionHeader::Absent), Ok(revision));
        let session = rec.apps_session(SessionId::new(ID).expect("a valid id"));
        let scope = Scope {
            session: session.as_ref(),
            principal: "caller",
            generation: 1,
        };
        assert_eq!(scope.effective(&cfg), accepted);
        assert!(!scope.effective(&AppsCfg::default()).enabled());

        let Step::Dispatch(raised) = step(Some(&Raw::of(&list())), legacy, revision) else {
            panic!("dispatch");
        };
        assert_eq!(
            raised.to_value()["params"]["_meta"][crate::codec::META_CLIENT_CAPABILITIES],
            json!({})
        );
    }

    let unsupported =
        Raw::of(&json!({"extensions": {EXTENSION: {"mimeTypes": ["application/example"]}}}));
    for caps in [None, Some(&unsupported)] {
        let profile = Profile::negotiate(caps, [&cfg].into_iter());
        let answer =
            initialize_answer(&Raw::of(&1), &discovery, Revision::R2025_11_25, &profile).unwrap();
        let answer: Value = busbar_plugin_sdk::json::parse(&answer).unwrap();
        assert!(answer["result"]["capabilities"].get("extensions").is_none());
    }
}

#[test]
fn a_session_keeps_its_accepted_apps_mime_set_through_configuration_changes() {
    use crate::apps::{AppsCfg, Profile, EXTENSION, MIME};
    use crate::apps_flow::Scope;

    let disabled = AppsCfg::default();
    let enabled = AppsCfg {
        enabled: true,
        ..AppsCfg::default()
    };
    let offer = Raw::of(&json!({"extensions": {EXTENSION: {"mimeTypes": [MIME]}}}));
    for legacy in [false, true] {
        let revision = if legacy {
            Revision::R2024_11_05
        } else {
            Revision::R2025_11_25
        };
        let mut rec = SessionRec::new(revision, legacy);

        // Records predating the accepted MIME set remain usable with their original generic caps.
        rec.caps = Some(offer.clone());
        let mut old = SessionRec::decode(&rec.encode()).unwrap();
        assert_eq!(old.apps_mime_types, None);
        assert_eq!(old.caps.as_ref(), Some(&offer));
        assert!(old
            .apps_session(SessionId::new(ID).expect("a valid id"))
            .is_none());
        if legacy {
            assert!(old
                .initialize(Some(offer.clone()), [&enabled].into_iter())
                .enabled());
        }

        // A new handshake that agrees to no types records that outcome explicitly.
        let mut rec = SessionRec::new(revision, legacy);
        assert!(!rec
            .initialize(Some(offer.clone()), [&disabled].into_iter())
            .enabled());
        let mut rec = SessionRec::decode(&rec.encode()).unwrap();
        assert_eq!(rec.apps_mime_types, Some(Profile::default()));
        assert_eq!(rec.caps.as_ref(), Some(&offer));
        let session = rec.apps_session(SessionId::new(ID).expect("a valid id"));
        let scope = Scope {
            session: session.as_ref(),
            principal: "caller",
            generation: 2,
        };
        assert!(!scope.effective(&enabled).enabled());
        assert!(!rec
            .initialize(Some(Raw::empty_object()), [&enabled].into_iter())
            .enabled());
        assert_eq!(rec.caps.as_ref(), Some(&offer));
    }
}

#[test]
fn a_result_is_lowered_and_answered_at_200() {
    let body =
        br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[],"resultType":"complete","ttlMs":0}}"#;
    let (status, lowered) = lowered(202, body, None);
    assert_eq!(status, 200);
    let value: Value = busbar_plugin_sdk::json::parse(&lowered).expect("json");
    assert!(value["result"].get("resultType").is_none() && value["result"].get("ttlMs").is_none());
    assert_eq!(value["result"]["tools"], json!([]));
}

#[test]
fn a_result_no_session_revision_can_carry_becomes_an_error() {
    let body = br#"{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required"}}"#;
    let (status, lowered) = lowered(200, body, None);
    assert_eq!(status, 200);
    let value: Value = busbar_plugin_sdk::json::parse(&lowered).expect("json");
    assert_eq!(value["id"], json!(2));
    assert_eq!(value["error"]["code"], json!(crate::codec::CODE_INTERNAL));
}

#[test]
fn a_malformed_message_keeps_its_refusal_status_and_other_answers_are_200() {
    let malformed = crate::tool_arrival::Refusal {
        status: 400,
        id: Some(crate::raw::Raw::of(&json!(3))),
        code: crate::codec::CODE_INVALID_REQUEST,
        message: "bad".into(),
        data: None,
    };
    assert_eq!(lowered(400, &malformed.body(), None).0, 400);
    let missing = crate::tool_arrival::Refusal {
        status: 404,
        code: crate::codec::CODE_METHOD_NOT_FOUND,
        ..malformed
    };
    assert_eq!(lowered(404, &missing.body(), None).0, 200);
}

#[test]
fn the_legacy_stream_opens_with_the_endpoint_event_and_carries_answers_as_message_events() {
    assert_eq!(
        opening_event("/mcp", ID, |b| String::from_utf8_lossy(b).into_owned()),
        format!("event: endpoint\ndata: /mcp?sessionId={ID}\n\n")
    );
    assert_eq!(
        message_event(br#"{"id":7}"#, |b| String::from_utf8_lossy(b).into_owned()),
        "event: message\ndata: {\"id\":7}\n\n"
    );
}

#[test]
fn mailbox_keys_order_by_the_clock_then_the_sequence() {
    let key = |now_ns, seq| {
        MailboxKey {
            id: ID,
            now_ns,
            salt: "aa",
            seq,
        }
        .to_string()
    };
    let early = key(5, 0);
    let later = key(10, 0);
    let second = key(10, 1);
    assert!(early < later && later < second);
    assert!(
        early.starts_with(&MailboxPrefix(ID).to_string())
            && MailboxPrefix(ID).holds(early.as_bytes())
    );
}

#[test]
fn a_session_record_keeps_the_capabilities_its_initialize_declared() {
    let caps = busbar_plugin_sdk::json::json!({"elicitation": {}, "extensions": {"io.modelcontextprotocol/ui": {}}});
    let mut rec = SessionRec::new(Revision::R2025_11_25, false);
    rec.caps = Some(crate::raw::Raw::of(&caps));
    assert_eq!(SessionRec::decode(&rec.encode()), Some(rec.clone()));
    let older = br#"{"v":"2025-11-25"}"#;
    assert_eq!(SessionRec::decode(older).and_then(|r| r.caps), None);
}

#[test]
fn completion_context_is_checked_against_the_negotiated_session_revision() {
    let message = crate::raw::Raw::of(&json!({
        "jsonrpc":"2.0", "method":"completion/complete", "id":9,
        "params":{"argument":{"name":"name","value":"a"},"ref":{"type":"ref/prompt","name":"p"},
                  "context":{"arguments":{"language":"en"}}}
    }));
    let Step::Refuse(refusal) = step(Some(&message), true, Revision::R2024_11_05) else {
        panic!("2024 does not define argument context");
    };
    assert_eq!(refusal.code, crate::codec::CODE_INVALID_PARAMS);
    assert!(refusal.message.contains("params.context"));
    assert!(matches!(
        step(Some(&message), false, Revision::R2025_06_18),
        Step::Dispatch(_)
    ));
}

#[test]
fn an_unsubscribe_swaps_the_last_uri_into_place() {
    let mut subs = Subs::of(&["file:///a", "file:///bb", "file:///ccc"]);
    assert!(subs.swap_remove("file:///a"));
    assert_eq!(subs.uris(), ["file:///ccc", "file:///bb"]);
    assert_eq!(
        busbar_plugin_sdk::json::to_string(&subs).unwrap(),
        r#"["file:///ccc","file:///bb"]"#
    );
    assert!(subs.swap_remove("file:///bb"));
    assert_eq!(subs.uris(), ["file:///ccc"]);
    assert!(!subs.swap_remove("file:///zz"));
    assert!(subs.swap_remove("file:///ccc"));
    assert!(subs.is_empty());
    assert_eq!(busbar_plugin_sdk::json::to_string(&subs).unwrap(), "[]");
}

#[test]
fn session_log_level_populates_meta_unless_already_declared() {
    let mut call = Raw::of(
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fs_read"}}),
    );
    with_session_log_level(&mut call, "warning");
    assert_eq!(
        call.to_value()["params"]["_meta"][crate::codec::META_LOG_LEVEL],
        json!("warning")
    );

    let mut declared = Raw::of(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "fs_read", "_meta": {"io.modelcontextprotocol/logLevel": "error"}}
    }));
    with_session_log_level(&mut declared, "debug");
    assert_eq!(
        declared.to_value()["params"]["_meta"][crate::codec::META_LOG_LEVEL],
        json!("error")
    );
}

#[test]
fn step_routes_busbar_ask_reply_and_round_trips_pending_sse_ask() {
    let reply = Raw::of(&json!({
        "jsonrpc": "2.0",
        "id": "busbar-ask-0123456789abcdef0123456789abcdef",
        "result": {"action": "accept", "content": {"name": "Alice"}}
    }));
    let Step::AskReply { id, body } = step(Some(&reply), false, Revision::R2025_06_18) else {
        panic!("expected Step::AskReply");
    };
    assert_eq!(id, "0123456789abcdef0123456789abcdef");
    assert_eq!(body.text_at("/result/action").as_deref(), Some("accept"));

    let pending = PendingSseAsk {
        member: String::from("test"),
        session: Some(String::from("up-ses-1")),
        revision: Revision::R2025_06_18,
        up_id: Raw::of(&json!(7)),
        scope: Some(String::from("fs_read_file")),
    };
    let encoded = pending.encode();
    let decoded = PendingSseAsk::decode(&encoded).expect("decode");
    assert_eq!(decoded, pending);
    assert!(AskReplyKey("ses1", &id).names(format!("sse_ask/ses1/{id}").as_bytes()));
    assert!(!AskReplyKey("ses2", &id).names(format!("sse_ask/ses1/{id}").as_bytes()));
}

/// P2-28: the subscriptions of a session never outgrow the record that holds them.
#[test]
fn long_uris_are_refused_by_the_subscription_limit_before_the_record_is_full() {
    let mut rec = SessionRec::new(Revision::R2025_06_18, false);
    let one = Raw::of(&json!(1));
    let subscribe = |rec: &mut SessionRec, n: usize| {
        let uri = format!("file:///{n:04}/{}", "u".repeat(MAX_URI_BYTES - 13));
        let params = Raw::of(&json!({ "uri": uri }));
        state_verb(rec, &one, "resources/subscribe", Some(&params)).map(<[_]>::len)
    };
    let mut held = 0;
    let refused = loop {
        match subscribe(&mut rec, held) {
            Ok(_) => held += 1,
            Err(refusal) => break refusal,
        }
    };
    assert!((25..MAX_SUBSCRIPTIONS).contains(&held), "{held}");
    assert_eq!(refused.code, crate::codec::CODE_INVALID_PARAMS);
    assert_eq!(
        &*refused.message,
        "This session already holds the most subscriptions."
    );
    assert_eq!(rec.subs.len(), held, "the refused uri is not kept");
    assert!(rec.encode().len() <= RECORD_MAX);
}

/// P2-24: a 2024-11-05 stream carries no resource updates, so nothing says that it does.
#[test]
fn a_2024_session_is_neither_offered_nor_granted_subscriptions() {
    let discovery = br#"{"capabilities":{"resources":{}},"serverInfo":{"name":"b","version":"1"}}"#;
    for (revision, offered) in [
        (Revision::R2024_11_05, false),
        (Revision::R2025_06_18, true),
        (Revision::R2025_11_25, true),
    ] {
        let result =
            crate::adapt::initialize_result(discovery, revision, &Profile::default()).to_value();
        assert_eq!(
            result["capabilities"]["resources"]["subscribe"],
            json!(offered),
            "{revision:?}"
        );
    }
    let one = Raw::of(&json!(1));
    let params = Raw::of(&json!({"uri": "file:///a"}));
    let mut rec = SessionRec::new(Revision::R2024_11_05, true);
    let refused = state_verb(&mut rec, &one, "resources/subscribe", Some(&params)).unwrap_err();
    assert_eq!(refused.code, crate::codec::CODE_METHOD_NOT_FOUND);
    assert!(rec.subs.is_empty());
}

/// P1-21: an event too large for one record is announced with its number of parts.
#[test]
fn the_parts_of_a_large_event_are_kept_apart_from_the_mailbox() {
    let key = MailboxKey {
        id: ID,
        now_ns: 5,
        salt: "aa",
        seq: 1,
    };
    let prefix = PartsPrefix(&key).to_string();
    assert!(!MailboxPrefix(ID).holds(prefix.as_bytes()));
    assert_eq!(
        parts_prefix(key.to_string().as_bytes()).as_deref(),
        Some(prefix.as_str())
    );

    let lost = undelivered(br#"{"jsonrpc":"2.0","id":"call-1","result":{}}"#);
    assert!(lost.starts_with("event: message\ndata: "), "{lost}");
    assert!(
        lost.contains(r#""id":"call-1""#) && lost.contains("error"),
        "{lost}"
    );
    let notice = parts_notice(3, &lost);
    assert_eq!(
        read_parts_notice(notice.as_bytes()),
        Some((3, lost.as_str()))
    );
    message_event(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#, |event| {
        assert_eq!(read_parts_notice(event), None, "an ordinary event");
    });
    let note = undelivered(br#"{"jsonrpc":"2.0","method":"notifications/progress"}"#);
    assert!(note.is_empty(), "nobody waits on a notification");
}
