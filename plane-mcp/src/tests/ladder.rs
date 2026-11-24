// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The upstream session ladder, as the old `an_upstream_that_requires_a_session_is_reached_by_negotiation`
//! and `a_stateless_upstream_sees_the_stateless_request_unchanged` assert it: a refused stateless attempt
//! opens a session (`initialize`, `initialized`), the call rides it lowered, and the session is closed.

use busbar_contract::json::{json, Value};

use super::*;

const SESSION: &str = "upstream-session-1";

fn template() -> OutboundCall {
    let body = json!({
        "jsonrpc": "2.0", "id": 0, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}
    });
    OutboundCall {
        verb: "POST",
        target: "/fs".into(),
        fields: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("mcp-protocol-version".to_owned(), "2026-07-28".to_owned()),
            ("mcp-method".to_owned(), "tools/call".to_owned()),
            ("mcp-name".to_owned(), "read_file".to_owned()),
        ],
        body: busbar_contract::json::to_vec(&body).expect("a request"),
    }
}

fn refused() -> Answer {
    Answer {
        status: 405,
        raw: br#"{"error":"method not allowed"}"#.to_vec(),
        sse: false,
    }
}

fn offer(version: &str) -> Answer {
    let body = json!({"jsonrpc": "2.0", "id": compat::INITIALIZE_ID,
        "result": {"protocolVersion": version, "capabilities": {}, "serverInfo": {"name": "up", "version": "1"}}});
    Answer {
        status: 200,
        raw: busbar_contract::json::to_vec(&body).expect("an answer"),
        sse: false,
    }
}

fn field<'a>(call: &'a OutboundCall, name: &str) -> Option<&'a str> {
    call.fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn body(call: &OutboundCall) -> Value {
    busbar_contract::json::parse(&call.body).expect("a JSON-RPC message")
}

#[test]
fn only_a_refusal_that_names_no_session_moves_the_ladder() {
    assert!(begins(405, br#"{"error":"nope"}"#));
    assert!(begins(404, b"not found"));
    assert!(begins(
        400,
        br#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"Bad Request: No valid session ID provided"},"id":null}"#
    ));
    assert!(!begins(200, br#"{"jsonrpc":"2.0","id":0,"result":{}}"#));
    assert!(!begins(401, b"unauthorized"));
    assert!(!begins(429, b"slow down"));
    assert!(!begins(503, b"down"));
}

#[test]
fn the_ladder_opens_with_initialize_without_the_stateless_mirror() {
    let (ladder, first) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    assert_eq!(ladder.rung(), Rung::Initializing);
    assert_eq!(first.exchange, exchange::INITIALIZE);
    assert_eq!(first.call.verb, "POST");
    assert_eq!(first.call.target, "/fs");
    let sent = body(&first.call);
    assert_eq!(sent["method"], json!("initialize"));
    assert_eq!(sent["id"], json!(compat::INITIALIZE_ID));
    assert_eq!(sent["params"]["protocolVersion"], json!("2025-11-25"));
    assert_eq!(field(&first.call, "mcp-method"), None);
    assert_eq!(field(&first.call, "mcp-name"), None);
    assert_eq!(field(&first.call, "mcp-protocol-version"), None);
    assert_eq!(field(&first.call, "content-type"), Some("application/json"));
}

#[test]
fn a_member_that_counters_with_a_session_revision_is_spoken_to_in_it() {
    let (mut ladder, _) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    let Next::Send(note) = ladder.initialized(&offer("2025-06-18"), Some(SESSION)) else {
        panic!("a session revision continues");
    };
    assert_eq!(ladder.rung(), Rung::Initialized);
    assert_eq!(note.exchange, exchange::INITIALIZED);
    assert_eq!(
        body(&note.call)["method"],
        json!("notifications/initialized")
    );
    assert_eq!(field(&note.call, "mcp-session-id"), Some(SESSION));
    assert_eq!(
        field(&note.call, "mcp-protocol-version"),
        Some("2025-06-18")
    );

    let call = ladder.notified().expect("the call is next");
    assert_eq!(ladder.rung(), Rung::Calling);
    assert_eq!(call.exchange, exchange::CALL);
    let sent = body(&call.call);
    assert_eq!(sent["method"], json!("tools/call"));
    assert_ne!(sent["id"], json!(0), "a fresh session request id");
    assert!(
        busbar_contract::json::pointer(
            &sent,
            "/params/_meta/io.modelcontextprotocol~1protocolVersion"
        )
        .is_none(),
        "lowered into the session revision: {sent}"
    );
    assert_eq!(field(&call.call, "mcp-session-id"), Some(SESSION));
    assert_eq!(field(&call.call, "mcp-method"), None);
}

#[test]
fn the_session_is_closed_before_the_answer_is_the_calls() {
    let (mut ladder, _) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    ladder.initialized(&offer("2025-11-25"), Some(SESSION));
    ladder.notified().expect("the call");
    let answer = Answer {
        status: 200,
        raw: br#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#.to_vec(),
        sse: false,
    };
    let Next::Send(close) = ladder.called(answer.clone()) else {
        panic!("the session is closed first");
    };
    assert_eq!(ladder.rung(), Rung::Closing);
    assert_eq!(close.exchange, exchange::CLOSE);
    assert_eq!(close.call.verb, "DELETE");
    assert!(close.call.body.is_empty());
    assert_eq!(field(&close.call, "mcp-session-id"), Some(SESSION));
    assert_eq!(ladder.closed(), Some(answer));
}

#[test]
fn a_member_that_issues_no_session_needs_no_delete() {
    let (mut ladder, _) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    ladder.initialized(&offer("2025-11-25"), None);
    let call = ladder.notified().expect("the call");
    assert_eq!(field(&call.call, "mcp-session-id"), None);
    let answer = offer("2025-11-25");
    assert_eq!(ladder.called(answer.clone()), Next::Settle(answer));
}

#[test]
fn a_member_that_cannot_be_spoken_to_leaves_the_stateless_answer_the_calls() {
    for answer in [
        offer("1999-01-01"),
        // The stateless revision has no handshake: offering it is not a session.
        offer("2026-07-28"),
        Answer {
            status: 500,
            raw: b"boom".to_vec(),
            sse: false,
        },
        Answer {
            status: 401,
            raw: b"unauthorized".to_vec(),
            sse: false,
        },
    ] {
        let (mut ladder, _) =
            Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
        assert_eq!(
            ladder.initialized(&answer, Some(SESSION)),
            Next::Settle(refused()),
            "{answer:?}"
        );
        assert_eq!(ladder.first(), refused());
    }
}

#[test]
fn an_initialize_answered_as_an_event_stream_is_read() {
    let framed = format!(
        "event: message\ndata: {}\n\n",
        String::from_utf8(offer("2025-06-18").raw).expect("utf8")
    );
    let (mut ladder, _) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    let answer = Answer {
        status: 200,
        raw: framed.into_bytes(),
        sse: true,
    };
    assert!(matches!(
        ladder.initialized(&answer, Some(SESSION)),
        Next::Send(_)
    ));
}

#[test]
fn an_initialize_the_member_refuses_as_not_found_tries_its_older_event_stream() {
    for status in [400, 404, 405] {
        let (mut ladder, _) =
            Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
        let answer = Answer {
            status,
            raw: b"{}".to_vec(),
            sse: false,
        };
        let Next::Link(open) = ladder.initialized(&answer, None) else {
            panic!("a refusal of {status} may be an HTTP+SSE server");
        };
        assert_eq!(open.exchange, crate::link::LINK);
        assert_eq!(open.call.verb, "GET");
        assert_eq!(ladder.into_link().first(), refused());
    }
}

fn answered() -> Answer {
    Answer {
        status: 200,
        raw: br#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#.to_vec(),
        sse: false,
    }
}

/// A KEPT SESSION: the climb that keeps its session does not close it; the answer is the call's at once and
/// the session (its revision and id) is what the caller's next call to the member goes out in.
#[test]
fn a_kept_session_is_not_closed_and_is_what_the_next_call_rides() {
    let (ladder, _) = Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    let mut ladder = ladder.keeping();
    assert_eq!(
        ladder.kept(),
        None,
        "nothing is kept before the member offered a session"
    );
    ladder.initialized(&offer("2025-11-25"), Some(SESSION));
    ladder.notified().expect("the call");
    assert_eq!(ladder.called(answered()), Next::Settle(answered()));
    assert_eq!(ladder.kept(), Some((Revision::R2025_11_25, SESSION)));

    let value = kept_value(Revision::R2025_11_25, SESSION);
    assert_eq!(
        kept_of(&value),
        Some((Revision::R2025_11_25, SESSION.to_owned()))
    );
    assert_eq!(kept_key("fs"), "ups/fs");
    // A member that issued no session has nothing to keep.
    let (ladder, _) = Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    let mut ladder = ladder.keeping();
    ladder.initialized(&offer("2025-11-25"), None);
    ladder.notified().expect("the call");
    ladder.called(answered());
    assert_eq!(ladder.kept(), None);
}

/// Only a record this plane wrote is a session to ride.
#[test]
fn a_kept_record_reads_back_only_as_written() {
    for foreign in [
        &b""[..],
        b"2025-11-25",
        b"2025-11-25 ",
        b"2026-07-28 s1",
        b"1999-01-01 s1",
        b"2025-11-25 two words",
        b"\xff\xfe",
    ] {
        assert_eq!(kept_of(foreign), None, "{foreign:?}");
    }
    let long = format!("2025-06-18 {}", "s".repeat(257));
    assert_eq!(kept_of(long.as_bytes()), None);
}

/// The next call goes out in the kept session at once (lowered, carrying its id); its answer is the call's
/// and the session stays kept. A member that no longer knows it (404) is climbed to afresh, and if the climb
/// cannot be made the 404 is the call's answer.
#[test]
fn a_resumed_call_rides_the_kept_session_or_climbs_afresh_when_it_is_gone() {
    let (mut ladder, call) = Ladder::resume(
        template(),
        Revision::R2025_06_18,
        SESSION.to_owned(),
        crate::raw::Raw::of(&"fresh-resumed"),
    );
    assert!(ladder.resumed());
    assert_eq!(ladder.rung(), Rung::Calling);
    assert_eq!(field(&call, "mcp-session-id"), Some(SESSION));
    assert_eq!(field(&call, "mcp-protocol-version"), Some("2025-06-18"));
    assert_eq!(body(&call)["method"], json!("tools/call"));
    assert_eq!(ladder.called(answered()), Next::Settle(answered()));
    assert!(!ladder.resumed());
    assert_eq!(ladder.kept(), Some((Revision::R2025_06_18, SESSION)));

    let gone = Answer {
        status: 404,
        raw: b"no such session".to_vec(),
        sse: false,
    };
    let (mut ladder, _) = Ladder::resume(
        template(),
        Revision::R2025_06_18,
        SESSION.to_owned(),
        crate::raw::Raw::of(&"fresh-resumed"),
    );
    let Next::Send(init) = ladder.called(gone.clone()) else {
        panic!("a gone session is climbed to afresh");
    };
    assert_eq!(init.exchange, exchange::INITIALIZE);
    assert_eq!(body(&init.call)["method"], json!("initialize"));
    assert_eq!(ladder.rung(), Rung::Initializing);
    assert_eq!(ladder.kept(), None, "the stale session is not kept");
    // The member now counters with no revision this plane speaks: the 404 is the call's answer.
    assert_eq!(
        ladder.initialized(&offer("1999-01-01"), None),
        Next::Settle(gone)
    );
}

#[test]
fn independent_calls_in_a_kept_session_have_distinct_ids() {
    let (_, first) = Ladder::resume(
        template(),
        Revision::R2025_11_25,
        SESSION.to_owned(),
        crate::raw::Raw::of(&"fresh-resumed"),
    );
    let (_, second) = Ladder::resume(
        template(),
        Revision::R2025_11_25,
        SESSION.to_owned(),
        crate::raw::Raw::of(&"another-resumed"),
    );
    assert_ne!(body(&first)["id"], body(&second)["id"]);
    let (mut ladder, _) =
        Ladder::start(template(), refused(), crate::raw::Raw::of(&"fresh-initial"));
    ladder.initialized(&offer("2025-11-25"), Some(SESSION));
    let initial = ladder.notified().expect("initialized call");
    assert_ne!(body(&initial.call)["id"], body(&second)["id"]);
}

#[test]
fn a_listing_is_negotiated_and_its_next_page_keeps_the_session() {
    let mut request = crate::client::jsonrpc::OutboundRequest::default();
    let id = crate::raw::Raw::of(&"listing-nonce.1");
    crate::client::jsonrpc::tools_list_id(&mut request, "/mcp", &id, None);
    let (mut ladder, _) = Ladder::start(posted(request), refused(), id);
    ladder = ladder.keeping();
    ladder.initialized(&offer("2025-11-25"), Some(SESSION));
    let first = ladder.notified().expect("listing after initialization");
    assert_eq!(body(&first.call)["method"], "tools/list");
    assert_eq!(body(&first.call)["id"], "listing-nonce.1");
    assert_eq!(field(&first.call, "mcp-session-id"), Some(SESSION));
    let mut request = crate::client::jsonrpc::OutboundRequest::default();
    crate::client::jsonrpc::tools_list_page(&mut request, "/mcp", &"listing-nonce.2", "page-two");
    let next = in_session(&posted(request), Revision::R2025_11_25, SESSION);
    assert_eq!(field(&next, "mcp-session-id"), Some(SESSION));
    assert_eq!(body(&next)["id"], "listing-nonce.2");
    assert_eq!(body(&next)["params"]["cursor"], "page-two");
    let close = ladder
        .finish_listing()
        .expect("discovery releases its session");
    assert_eq!(close.call.verb, "DELETE");
    assert_eq!(field(&close.call, "mcp-session-id"), Some(SESSION));
    assert!(ladder.finish_listing().is_none());
}

#[test]
fn negotiation_uses_the_initialize_response_even_if_a_notice_follows() {
    let (mut ladder, _) = Ladder::start(template(), refused(), crate::raw::Raw::of(&"call"));
    let mut answer = offer("2025-11-25");
    let message = String::from_utf8(answer.raw).unwrap();
    answer.sse = true;
    answer.raw = format!(
        "data: {message}\n\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}}\n\n"
    ).into_bytes();
    assert!(matches!(
        ladder.initialized(&answer, Some(SESSION)),
        Next::Send(_)
    ));
    assert_eq!(ladder.rung(), Rung::Initialized);
}
