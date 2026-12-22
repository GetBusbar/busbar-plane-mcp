// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};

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
        body: busbar_plugin_sdk::json::to_vec(&body).expect("a request"),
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
        raw: busbar_plugin_sdk::json::to_vec(&body).expect("an answer"),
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
    busbar_plugin_sdk::json::parse(&call.body).expect("a JSON-RPC message")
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
fn a_correlated_modern_refusal_is_terminal_in_both_http_encodings() {
    let error = json!({"jsonrpc":"2.0","id":41,"error":{"code":crate::codec::CODE_HEADER_MISMATCH,"message":"version mismatch"}});
    let body = error.to_string();
    let stream = format!(
        "data: {body}\n\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}}\n\n"
    );
    assert!(!begins_on(400, body.as_bytes(), false, &41));
    assert!(!begins_on(400, stream.as_bytes(), true, &41));
    assert!(begins_on(400, stream.as_bytes(), true, &42));
    assert!(begins_on(405, b"data: no session\n\n", true, &41));
    let text_id = crate::raw::Raw::of(&"41");
    let text_stream = stream.replace(r#""id":41"#, r#""id":"41""#);
    assert!(!begins_on(400, text_stream.as_bytes(), true, &text_id));
    assert!(begins_on(400, text_stream.as_bytes(), true, &41));
}

#[test]
fn a_successful_listing_is_preserved_when_session_discovery_is_refused() {
    let texts = crate::ladder::Texts::default();
    for tools in [
        json!([]),
        json!([{"name":"read_file","inputSchema":{"type":"object"}}]),
    ] {
        let mut request = crate::client::jsonrpc::OutboundRequest::default();
        crate::client::jsonrpc::tools_list(&mut request, "/fs", 1, None).unwrap();
        let template = OutboundCall {
            verb: "POST",
            target: request.url.into(),
            fields: request.headers.into_rows(),
            body: request.body,
        };
        let first = Answer {
            status: 200,
            raw: crate::codec::json(&json!({"jsonrpc":"2.0","id":1,"result":{"tools":tools}})),
            sse: false,
        };
        let (mut ladder, init) = Ladder::start(template, first.clone()).unwrap();
        assert_eq!(body(&init.call)["method"], json!("initialize"));
        assert_eq!(
            ladder.initialized(&refused(), None, &texts),
            Next::Settle(first)
        );
    }
}

#[test]
fn the_ladder_opens_with_initialize_without_the_stateless_mirror() {
    let (ladder, first) = Ladder::start(template(), refused()).unwrap();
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
    let mut texts = crate::ladder::Texts::default();
    let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
    let Next::Send(note) =
        ladder.initialized(&offer("2025-06-18"), Some(texts.hold(SESSION)), &texts)
    else {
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

    let call = ladder
        .notified(202, &[], &texts)
        .expect("the call is next")
        .expect("the call lowers");
    assert_eq!(ladder.rung(), Rung::Calling);
    assert_eq!(call.exchange, exchange::CALL);
    let sent = body(&call.call);
    assert_eq!(sent["method"], json!("tools/call"));
    assert_eq!(sent["id"], json!(0), "the round's own id");
    assert!(
        busbar_plugin_sdk::json::pointer(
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
fn an_initialize_event_is_used_when_a_notification_follows_it() {
    let mut texts = crate::ladder::Texts::default();
    let mut raw = b"data: ".to_vec();
    raw.extend_from_slice(&offer("2025-06-18").raw);
    raw.extend_from_slice(b"\n\ndata: ");
    raw.extend_from_slice(
        br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"Ready"}}"#,
    );
    raw.extend_from_slice(b"\n\n");
    let answer = Answer {
        status: 200,
        raw,
        sse: true,
    };
    let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
    let Next::Send(note) = ladder.initialized(&answer, Some(texts.hold(SESSION)), &texts) else {
        panic!("the initialize response carries a supported revision");
    };
    assert_eq!(note.exchange, exchange::INITIALIZED);
    assert_eq!(field(&note.call, "mcp-session-id"), Some(SESSION));
    assert_eq!(
        field(&note.call, "mcp-protocol-version"),
        Some("2025-06-18")
    );
}

#[test]
fn the_session_is_closed_before_the_answer_is_the_calls() {
    let mut texts = crate::ladder::Texts::default();
    let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
    ladder.initialized(&offer("2025-11-25"), Some(texts.hold(SESSION)), &texts);
    ladder
        .notified(202, &[], &texts)
        .expect("the call")
        .expect("the call lowers");
    let answer = Answer {
        status: 200,
        raw: br#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#.to_vec(),
        sse: false,
    };
    let Next::Send(close) = ladder.called(answer.clone(), &texts) else {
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
fn refused_or_missing_notification_acknowledgements_never_send_the_call_or_keep_the_session() {
    let mut texts = crate::ladder::Texts::default();
    for (status, body) in [
        (0, &[][..]),
        (200, &[]),
        (202, b"{}"),
        (302, &[]),
        (401, &[]),
        (404, &[]),
        (500, &[]),
    ] {
        let (ladder, _) = Ladder::start(template(), refused()).unwrap();
        let mut ladder = ladder.keeping();
        assert!(matches!(
            ladder.initialized(&offer("2025-11-25"), Some(texts.hold(SESSION)), &texts),
            Next::Send(_)
        ));
        assert!(ladder.notified(status, body, &texts).is_none());
        assert!(ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id)))
            .is_none());
        assert_eq!(ladder.rung(), Rung::Failed);
        assert!(
            ladder.notified(202, &[], &texts).is_none(),
            "a later end cannot send a call"
        );
        let failure = Answer::failure(status);
        let Next::Send(close) = ladder.close(failure.clone(), &texts) else {
            panic!("an issued session must be closed");
        };
        assert_eq!(close.exchange, exchange::CLOSE);
        assert_eq!(close.call.verb, "DELETE");
        assert_eq!(field(&close.call, "mcp-session-id"), Some(SESSION));
        assert_eq!(ladder.closed(), Some(failure));
        assert!(ladder.closed().is_none());
    }
}

#[test]
fn a_member_that_issues_no_session_needs_no_delete() {
    let texts = crate::ladder::Texts::default();
    let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
    ladder.initialized(&offer("2025-11-25"), None, &texts);
    let call = ladder
        .notified(202, &[], &texts)
        .expect("the call")
        .expect("the call lowers");
    assert_eq!(field(&call.call, "mcp-session-id"), None);
    let followup = ladder
        .lower_idless(&template())
        .expect("the verified dialect");
    assert_eq!(field(&followup, "mcp-session-id"), None);
    assert_eq!(field(&followup, "mcp-protocol-version"), Some("2025-11-25"));
    assert_eq!(field(&followup, "mcp-method"), None);
    let answer = offer("2025-11-25");
    assert_eq!(ladder.called(answer.clone(), &texts), Next::Settle(answer));
}

#[test]
fn a_member_that_cannot_be_spoken_to_leaves_the_stateless_answer_the_calls() {
    let mut texts = crate::ladder::Texts::default();
    for answer in [
        offer("1999-01-01"),
        // The stateless revision has no handshake: offering it is not a session.
        offer("2026-07-28"),
    ] {
        let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
        assert_eq!(
            ladder.initialized(&answer, Some(texts.hold(SESSION)), &texts),
            Next::Settle(refused()),
            "{answer:?}"
        );
        assert_eq!(ladder.first(), refused());
    }
}

#[test]
fn a_terminal_initialize_http_failure_keeps_its_status() {
    let texts = crate::ladder::Texts::default();
    for status in [401, 429, 503] {
        let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
        let answer = Answer {
            status,
            ..offer("2025-11-25")
        };
        assert_eq!(
            ladder.initialized(&answer, None, &texts),
            Next::Settle(Answer::failure(status))
        );
    }
}

#[test]
fn an_initialize_answered_as_an_event_stream_is_read() {
    let mut texts = crate::ladder::Texts::default();
    let framed = format!(
        "event: message\ndata: {}\n\n",
        String::from_utf8(offer("2025-06-18").raw).expect("utf8")
    );
    let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
    let answer = Answer {
        status: 200,
        raw: framed.into_bytes(),
        sse: true,
    };
    assert!(matches!(
        ladder.initialized(&answer, Some(texts.hold(SESSION)), &texts),
        Next::Send(_)
    ));
}

#[test]
fn an_initialize_the_member_refuses_as_not_found_tries_its_older_event_stream() {
    let texts = crate::ladder::Texts::default();
    for status in [400, 404, 405] {
        let (mut ladder, _) = Ladder::start(template(), refused()).unwrap();
        let answer = Answer {
            status,
            raw: b"{}".to_vec(),
            sse: false,
        };
        let Next::Link(open) = ladder.initialized(&answer, None, &texts) else {
            panic!("a refusal of {status} may be an HTTP+SSE server");
        };
        assert_eq!(open.exchange, crate::link::LINK);
        assert_eq!(open.call.verb, "GET");
        assert_eq!(ladder.link().first(), refused());
    }
}

fn answered() -> Answer {
    Answer {
        status: 200,
        raw: br#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#.to_vec(),
        sse: false,
    }
}

#[test]
fn a_kept_session_is_not_closed_and_is_what_the_next_call_rides() {
    let mut texts = crate::ladder::Texts::default();
    let (ladder, _) = Ladder::start(template(), refused()).unwrap();
    let mut ladder = ladder.keeping();
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        None,
        "nothing is kept before the member offered a session"
    );
    ladder.initialized(&offer("2025-11-25"), Some(texts.hold(SESSION)), &texts);
    ladder
        .notified(202, &[], &texts)
        .expect("the call")
        .expect("the call lowers");
    assert_eq!(ladder.called(answered(), &texts), Next::Settle(answered()));
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        Some((Revision::R2025_11_25, SESSION))
    );

    let value = kept_value(Revision::R2025_11_25, SESSION);
    assert_eq!(kept_of(&value), Some((Revision::R2025_11_25, SESSION)));
    assert_eq!(KeptKey("fs").to_string(), "ups/fs");
    assert!(KeptKey("fs").names(b"ups/fs") && !KeptKey("fs").names(b"ups/fsx"));
    // A member that issued no session has nothing to keep.
    let (ladder, _) = Ladder::start(template(), refused()).unwrap();
    let mut ladder = ladder.keeping();
    ladder.initialized(&offer("2025-11-25"), None, &texts);
    ladder
        .notified(202, &[], &texts)
        .expect("the call")
        .expect("the call lowers");
    ladder.called(answered(), &texts);
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        None
    );
}

#[test]
fn a_kept_record_reads_back_only_as_written() {
    let mut texts = crate::ladder::Texts::default();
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
    let revision = Revision::R2025_06_18;
    let max = KEPT_RECORD_MAX - revision.wire().len() - 1;
    for len in [256, 257, max] {
        let session = "s".repeat(len);
        let (ladder, _) = Ladder::start(template(), refused()).unwrap();
        let mut ladder = ladder.keeping();
        assert!(matches!(
            ladder.initialized(&offer(revision.wire()), Some(texts.hold(&session)), &texts),
            Next::Send(_)
        ));
        ladder.notified(202, &[], &texts).unwrap().unwrap();
        assert_eq!(
            ladder
                .kept()
                .map(|(revision, id)| (revision, texts.get(id))),
            Some((revision, session.as_str()))
        );
        assert_eq!(
            kept_of(&kept_value(revision, &session)),
            Some((revision, session.as_str()))
        );
    }
    let large = "s".repeat(max + 1);
    assert!(kept_of(&kept_value(revision, &large)).is_none());
    let (ladder, _) = Ladder::start(template(), refused()).unwrap();
    let mut ladder = ladder.keeping();
    let Next::Send(close) =
        ladder.initialized(&offer(revision.wire()), Some(texts.hold(&large)), &texts)
    else {
        panic!("close the session whose record exceeds the host bound");
    };
    assert_eq!(close.call.verb, "DELETE");
    assert_eq!(field(&close.call, "mcp-session-id"), Some(large.as_str()));
    assert_eq!(ladder.closed(), Some(Answer::failure(502)));
}

#[test]
fn a_kept_record_with_a_trailing_attribute_still_names_its_session() {
    assert_eq!(
        kept_of(b"2025-11-25 s1 logging"),
        Some((Revision::R2025_11_25, "s1"))
    );
    assert_eq!(kept_of(b"2025-11-25 two words"), None);
}

#[test]
fn a_kept_record_says_whether_its_member_declared_logging() {
    let revision = Revision::R2025_11_25;
    for logging in [false, true] {
        let value = kept_record(revision, SESSION, logging);
        assert_eq!(kept_of(&value), Some((revision, SESSION)));
        assert_eq!(kept_logging(&value), logging);
    }
    let named = b"2025-11-25 logging";
    assert_eq!(kept_of(named), Some((revision, "logging")));
    assert!(!kept_logging(named), "a session's own name is no marker");
}

#[test]
fn start_asked_settles_a_failure_when_initialize_answers_an_internal_error() {
    let texts = crate::ladder::Texts::default();
    let (mut ladder, _) = Ladder::start_asked(template(), Revision::R2025_06_18).unwrap();
    let error = json!({"jsonrpc": "2.0", "id": compat::INITIALIZE_ID,
        "error": {"code": -32603, "message": "internal error"}});
    let answer = Answer {
        status: 200,
        raw: busbar_plugin_sdk::json::to_vec(&error).expect("an answer"),
        sse: false,
    };
    assert_eq!(
        ladder.initialized(&answer, None, &texts),
        Next::Settle(Answer::failure(502)),
        "no member answer precedes this climb, so the placeholder is not the call's answer"
    );
}

#[test]
fn cache_mutations_compare_the_exact_selected_row_or_absence() {
    use busbar_plugin_sdk::records::{commit, tag, RecPredRec, Records};
    for previous in [None, Some(b"2025-11-25 old".to_vec())] {
        for next in [Some(&b"2025-11-25 new"[..]), None] {
            let cache = KeptCache {
                member: std::sync::Arc::from("fs"),
                previous: previous.clone(),
            };
            crate::commit_writer::with_writer(&mut Vec::new(), |w| {
                cache.change(w, next).unwrap();
                let mut ops = Records::new(w.tail());
                let pred = ops.next().unwrap().unwrap();
                assert_eq!(pred.tag, tag::REC_PRED);
                let (head, tail) = pred.pod_tail::<RecPredRec>().unwrap();
                let expected = previous.as_deref().unwrap_or_default();
                let flags = if previous.is_some() {
                    commit::PRED_EQUALS
                } else {
                    commit::PRED_ABSENT
                };
                assert_eq!(head.flags, flags | commit::REC_CALLER);
                assert_eq!(
                    tail.split_at(head.key_len as usize),
                    (&b"ups/fs"[..], expected)
                );
                assert_eq!(
                    ops.next().unwrap().unwrap().tag,
                    if next.is_some() {
                        tag::REC_PUT
                    } else {
                        tag::REC_DEL
                    }
                );
                assert!(ops.next().is_none());
            });
        }
    }
}

#[test]
fn a_resumed_call_rides_the_kept_session_or_climbs_afresh_when_it_is_gone() {
    let mut texts = crate::ladder::Texts::default();
    let (mut ladder, call) = Ladder::resume(
        template(),
        Revision::R2025_06_18,
        texts.hold(SESSION),
        &texts,
    )
    .unwrap();
    assert!(ladder.resumed());
    let mut accepted = Ladder::resume(
        template(),
        Revision::R2025_06_18,
        texts.hold(SESSION),
        &texts,
    )
    .unwrap()
    .0;
    accepted.accept_resumed();
    assert!(!accepted.resumed());
    assert!(matches!(
        accepted.called(
            Answer {
                status: 404,
                raw: Vec::new(),
                sse: false,
            },
            &texts,
        ),
        Next::Settle(_)
    ));
    assert_eq!(ladder.rung(), Rung::Calling);
    assert_eq!(field(&call, "mcp-session-id"), Some(SESSION));
    assert_eq!(field(&call, "mcp-protocol-version"), Some("2025-06-18"));
    assert_eq!(body(&call)["method"], json!("tools/call"));
    assert_eq!(ladder.called(answered(), &texts), Next::Settle(answered()));
    assert!(!ladder.resumed());
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        Some((Revision::R2025_06_18, SESSION))
    );

    let gone = Answer {
        status: 404,
        raw: b"no such session".to_vec(),
        sse: false,
    };
    let (mut ladder, _) = Ladder::resume(
        template(),
        Revision::R2025_06_18,
        texts.hold(SESSION),
        &texts,
    )
    .unwrap();
    let Next::Send(init) = ladder.called(gone.clone(), &texts) else {
        panic!("a gone session is climbed to afresh");
    };
    assert_eq!(init.exchange, exchange::INITIALIZE);
    assert_eq!(body(&init.call)["method"], json!("initialize"));
    assert_eq!(ladder.rung(), Rung::Initializing);
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        None,
        "the stale session is not kept"
    );
    // The member now counters with no revision this plane speaks: the 404 is the call's answer.
    assert_eq!(
        ladder.initialized(&offer("1999-01-01"), None, &texts),
        Next::Settle(gone)
    );
}

#[test]
fn an_unrepresentable_call_closes_the_new_session_and_returns_its_own_error() {
    let mut texts = crate::ladder::Texts::default();
    let mut call = template();
    call.body = br#"{"jsonrpc":"2.0","id":"caller","method":"tools/call","params":{"name":"read_file","requestState":"s"}}"#.to_vec();
    let (ladder, _) = Ladder::start(call, refused()).unwrap();
    let mut ladder = ladder.keeping();
    ladder.initialized(&offer("2025-11-25"), Some(texts.hold(SESSION)), &texts);
    let error = ladder.notified(202, &[], &texts).unwrap().unwrap_err();
    let Next::Send(close) = ladder.refused_operation(error, &texts) else {
        panic!("the new session must close");
    };
    assert_eq!(close.call.verb, "DELETE");
    assert_eq!(field(&close.call, "mcp-session-id"), Some(SESSION));
    assert!(ladder
        .kept()
        .map(|(revision, id)| (revision, texts.get(id)))
        .is_none());
    let answer = ladder.closed().unwrap();
    let body: Value = busbar_plugin_sdk::json::parse(&answer.raw).unwrap();
    assert_eq!(body["id"], json!("caller"));
    assert_eq!(
        body["error"]["code"],
        json!(crate::codec::CODE_INVALID_PARAMS)
    );
}

#[test]
fn a_kept_session_survives_its_climb_being_cleared_and_is_what_the_resume_rides() {
    let mut texts = crate::ladder::Texts::default();
    let value = kept_value(Revision::R2025_06_18, SESSION);
    let (revision, session) = kept_of(&value).expect("a record this plane wrote");
    let kept = (revision, texts.hold(session));
    let climb = Ladder::resume(template(), revision, kept.1, &texts).expect("the call lowers");
    drop(climb);
    let other = texts.hold("a-later-climb");
    assert_eq!(texts.get(other), "a-later-climb");
    let (ladder, call) =
        Ladder::resume(template(), kept.0, kept.1, &texts).expect("the call lowers");
    assert_eq!(field(&call, "mcp-session-id"), Some(SESSION));
    assert_eq!(
        ladder
            .kept()
            .map(|(revision, id)| (revision, texts.get(id))),
        Some((Revision::R2025_06_18, SESSION))
    );
}

#[test]
fn start_asked_negotiates_caller_revision_and_falls_back_on_stateless_400() {
    let texts = crate::ladder::Texts::default();
    let (mut ladder, init) = Ladder::start_asked(template(), Revision::R2025_06_18).unwrap();
    assert!(ladder.zero_init());
    assert_eq!(body(&init.call)["method"], json!("initialize"));
    assert_eq!(
        body(&init.call)["params"]["protocolVersion"],
        json!("2025-06-18")
    );
    let Next::Send(call) = ladder.initialized(
        &Answer {
            status: 400,
            raw: br#"{"error":{"code":-32600,"message":"stateless"}}"#.to_vec(),
            sse: false,
        },
        None,
        &texts,
    ) else {
        panic!("stateless 400 should fall back to original call template");
    };
    assert_eq!(call.exchange, crate::ladder::exchange::CALL);
    assert!(!ladder.zero_init());
    assert!(ladder.kept().is_none());
}

#[test]
fn start_asked_sends_logging_set_level_when_upstream_declares_logging() {
    let mut texts = crate::ladder::Texts::default();
    let (climb, _init) = Ladder::start_asked(template(), Revision::R2025_11_25).unwrap();
    let mut climb = climb.with_log_level(Some(crate::ir::Severity::Debug));
    let init_ok = json!({
        "jsonrpc": "2.0",
        "id": compat::INITIALIZE_ID,
        "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": { "logging": {} },
            "serverInfo": { "name": "up", "version": "1" }
        }
    });
    let session = texts.hold(SESSION);
    let Next::Send(notified) = climb.initialized(
        &Answer {
            status: 200,
            raw: busbar_plugin_sdk::json::to_vec(&init_ok).unwrap(),
            sse: false,
        },
        Some(session),
        &texts,
    ) else {
        panic!("expected initialized notification");
    };
    assert_eq!(notified.exchange, crate::ladder::exchange::INITIALIZED);
    let Some(Ok(log_ex)) = climb.notified(202, &[], &texts) else {
        panic!("expected logging/setLevel exchange");
    };
    assert_eq!(log_ex.exchange, crate::ladder::exchange::LOG_LEVEL);
    assert_eq!(body(&log_ex.call)["method"], json!("logging/setLevel"));
    assert_eq!(body(&log_ex.call)["params"]["level"], json!("debug"));
    let Some(Ok(call_ex)) = climb.log_level_set(&texts) else {
        panic!("expected lowered tools/call exchange");
    };
    assert_eq!(call_ex.exchange, crate::ladder::exchange::CALL);
    assert_eq!(body(&call_ex.call)["method"], json!("tools/call"));
}
