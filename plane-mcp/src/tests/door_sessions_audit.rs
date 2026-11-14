// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn a_json_hop_keeps_only_the_negotiators_body_copy() {
    let plane = McpDoor::default();
    let mut state = Negotiating::begin(
        &plane,
        "srv",
        "caller",
        OutboundRequest {
            url: "https://example.test/mcp".into(),
            headers: vec![],
            body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_vec(),
        },
    );
    state.stateless_known = true;
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#.to_vec();
    let Action::Finish(answer) = state.feed(Some((200, vec![], body.clone()))) else {
        panic!("known stateless hop finishes");
    };
    assert_eq!(answer.body, body);
    assert!(state.raw.0.is_empty());
    assert!(!state.raw.1);
}

#[test]
fn marker_object_ids_are_refused_at_session_arrival() {
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":{{"{key}":"27"}},"result":{{}}}}"#);
        let SessionArrived::Session(arrival) =
            arrive(None, "POST", "/mcp", body.as_bytes(), &|name| {
                (name == adapt::H_SESSION_ID).then(|| "session".to_string())
            })
        else {
            panic!("session arrival")
        };
        assert!(matches!(
            arrival.unit,
            SessionUnit::Message {
                kind: Kind::Refused(_),
                ..
            }
        ));
    }
    let SessionArrived::Session(arrival) = arrive(
        None,
        "POST",
        "/mcp",
        br#"{"jsonrpc":"2.0","id":27,"result":{}}"#,
        &|name| (name == adapt::H_SESSION_ID).then(|| "session".to_string()),
    ) else {
        panic!("session arrival")
    };
    assert!(matches!(
        arrival.unit,
        SessionUnit::Message {
            kind: Kind::Accept(_),
            ..
        }
    ));
}

#[test]
fn connection_operations_reach_dispatch_inside_a_validated_session() {
    for method in [
        "connections/authorize", "connections/callback", "connections/refresh",
        "connections/revoke", "connections/discover",
    ] {
        let body = serde_json::json!({"jsonrpc":"2.0","id":73,"method":method,"params":{"server":"fs"}});
        let SessionArrived::Session(arrival) = arrive(None, "POST", "/mcp", &crate::codec::json(&body), &|name| {
            (name == adapt::H_SESSION_ID).then(|| "session".to_string())
        }) else { panic!("session arrival for {method}"); };
        assert!(matches!(arrival.unit, SessionUnit::Message { kind: Kind::Dispatch, checked: None, .. }), "{method} still awaits session ownership validation");
        assert!(arrival.dispatch, "connection operation dispatch");
        let Document::Read(Some(raised)) = &arrival.document else { panic!("the raised {method}") };
        assert_eq!(raised["method"], method);
        assert_eq!(raised["params"]["server"], "fs");
        assert_eq!(raised["params"]["_meta"][crate::codec::META_PROTOCOL_VERSION], crate::codec::PROTOCOL_VERSION);
        assert!(crate::tool_ops::method_row_for(method).is_some());
    }
    assert_eq!(adapt::session_method(Some("connections/unknown"), true), SessionMethod::NotFound);
    assert_eq!(adapt::session_method(Some("connections/discover"), false), SessionMethod::Accept);
}

/// SP-P1: the caller's body is parsed once in Arrive, whatever the session machinery makes of it.
fn read_once(body: &[u8], session: Option<&str>) -> (u32, ArrivalRead) {
    let probe = crate::probe::Scope::open();
    let field = |name: &str| {
        session
            .filter(|_| name == adapt::H_SESSION_ID)
            .map(str::to_string)
    };
    let arrived = arrive(None, "POST", "/mcp", body, &field);
    let taken = read(arrived, None, body);
    (probe.count(crate::probe::Derive::CallerBody), taken)
}

#[test]
fn a_stateless_post_is_parsed_once_in_arrive() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"n":1.50}}}"#;
    let (parses, read) = read_once(body, None);
    assert_eq!(parses, 1, "SP-P1: the stateless body is parsed once");
    assert!(read.unit.is_none() && !read.local && read.mirror.is_empty());
    assert_eq!(read.value, crate::codec::wire_json::parse(body).ok());
}

#[test]
fn a_raised_session_message_is_parsed_once_in_arrive() {
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fs_read","arguments":{"n":1.50}}}"#;
    let (parses, read) = read_once(body, Some("session"));
    assert_eq!(parses, 1, "SP-P1: the raised message is not serialized and parsed again");
    assert!(read.unit.is_some() && !read.local);
    let mut raised = crate::codec::wire_json::parse(body).unwrap();
    adapt::raise(&mut raised).unwrap();
    assert_eq!(read.value, Some(raised), "the document decided on is the raised message");
    assert_eq!(read.value.as_ref().unwrap()["params"]["arguments"]["n"].to_string(), "1.50");
}

#[test]
fn a_session_local_message_is_parsed_once_in_arrive() {
    let body = br#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#;
    let (parses, read) = read_once(body, Some("session"));
    assert_eq!(parses, 1, "SP-P1: a message the session answers is parsed once");
    assert!(read.unit.is_some() && read.local);
    assert_eq!(read.value, crate::codec::wire_json::parse(body).ok());
}

#[test]
fn an_unparseable_post_is_read_as_no_document() {
    let (parses, read) = read_once(b"{not json", None);
    assert_eq!(parses, 1);
    assert!(read.value.is_none());
}
