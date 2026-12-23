// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `render(RENDER_REFUSAL)` echoes the request ID per JSON-RPC 2.0 section 5, or `null` when unreadable.

use super::*;
use busbar_plugin_sdk::records::Reply;

fn arg(body: Option<&[u8]>) -> Vec<u8> {
    let mut arg = Reply::new();
    arg.put_pod_tail(
        tag::REFUSAL,
        &RefusalRec {
            status: 502,
            code: busbar_plugin_sdk::fail::failed::F_INTERNAL,
        },
        b"the request failed",
    )
    .unwrap();
    if let Some(body) = body {
        arg.put(tag::BODY, body).unwrap();
    }
    arg.as_bytes().to_vec()
}

fn rendered(body: Option<&[u8]>) -> (u32, String) {
    let (status, bytes) = core_refusal(&arg(body));
    (status, String::from_utf8(bytes).unwrap())
}

#[test]
fn a_refused_request_is_answered_by_its_own_id() {
    let (status, body) = rendered(Some(
        br#"{"jsonrpc":"2.0","id":401,"method":"tools/call","params":{"name":"t"}}"#,
    ));
    assert_eq!(status, 502);
    assert!(body.contains(r#""id":401"#), "{body}");
    assert!(body.contains(r#""message":"the request failed""#), "{body}");

    let (_, body) = rendered(Some(
        b"{ \"method\" : \"prompts/get\",\n \"id\" : \"r-7\", \"jsonrpc\":\"2.0\" }",
    ));
    assert!(body.contains(r#""id":"r-7""#), "{body}");
}

#[test]
fn the_id_is_null_only_where_it_cannot_be_read() {
    for body in [
        None,
        Some(&br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#[..]),
        Some(&br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#[..]),
        Some(&br#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#[..]),
        Some(&br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#[..]),
        Some(&b"not json"[..]),
    ] {
        let (_, rendered) = rendered(body);
        assert!(rendered.contains(r#""id":null"#), "{body:?}: {rendered}");
    }
}

#[test]
fn failed_sse_reconnect_404_never_reinitializes_or_replays_cached_tool_post() {
    use crate::ladder::{exchange, Answer, Ladder, Next, Rung};
    use crate::revision::Revision;

    static HOST: Host = Host::new(
        0,
        busbar_plugin_sdk::host::HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    let section = crate::statement::test_support::read_tools_section(
        br#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
            "tools_allow": {"write_file": {"schema_hash": "sha256:aa"}}}}"#,
    )
    .expect("section");
    let catalogue = crate::catalogue::Catalogue::build(1, &section);
    let entry = catalogue
        .tool_seen("fs_write_file", |_| false)
        .expect("tool entry");
    let admitted = std::sync::Arc::new(AdmittedCall {
        entry: entry.clone(),
        arguments: Raw::empty_object(),
        operator_answers: None,
        roots_epoch: None,
        id: Raw::of(&1),
        progress_token: None,
        capabilities: Raw::empty_object(),
        sent_digest: String::new(),
        initial_input_responses: None,
        relay: None,
    });

    let mut s = Call::new(false, String::from("caller"));
    s.admitted = Some(admitted);
    s.status = 200;
    s.sse = true;
    s.http_target = Some(s.texts.hold("/fs"));
    s.http_sent = Some(Raw::of(&"call-1"));
    let req = crate::client::jsonrpc::OutboundRequest {
        url: String::from("/fs"),
        body: br#"{"jsonrpc":"2.0","id":"call-1","method":"tools/call","params":{"name":"write_file","arguments":{}}}"#.to_vec(),
        ..Default::default()
    };
    let template = crate::ladder::posted(req);
    s.template = Some(template.clone());
    let session_id = s.texts.hold("ses-cached");
    let (ladder, _) =
        Ladder::resume(template, Revision::R2025_06_18, session_id, &s.texts).expect("resume");
    assert!(ladder.resumed());
    s.ladder = Some(ladder);
    s.kept = Some((Revision::R2025_06_18, session_id));

    // Original business POST returned HTTP 200 SSE with a priming event ID and closed before answering.
    let mut out = Reply::new();
    assert!(Mcp::maybe_resume_sse(
        &HOST,
        &mut s,
        (0, 60_000),
        b"id: evt-1\ndata: \n\n",
        &mut out
    )
    .unwrap());
    let resume = s.sse_resume.expect("scheduled SSE resume");
    assert_eq!(resume.exchange, exchange::SSE_RESUME_BASE);
    assert_eq!(resume.origin_exchange, 0);
    assert!(
        !s.ladder.as_ref().expect("ladder").resumed(),
        "accepted 200 SSE POST must disarm cached-session 404 re-climb"
    );
    assert!(
        s.template.is_none(),
        "accepted 200 SSE POST must clear template so stateless 4xx cannot re-POST"
    );

    // A subsequent reconnect GET returning 404 must settle without re-initializing or re-POSTing.
    let next = s.ladder.as_mut().expect("ladder").called(
        Answer {
            status: 404,
            raw: Vec::new(),
            sse: false,
        },
        &s.texts,
    );
    assert!(
        matches!(next, Next::Settle(Answer { status: 404, .. })),
        "failed SSE reconnect 404 must settle directly rather than re-climb"
    );
    assert_ne!(
        s.ladder.as_ref().map(Ladder::rung),
        Some(Rung::Initializing),
        "ladder must never re-enter Initializing on reconnect 404"
    );
}

#[test]
fn failed_sse_reconnect_downgrades_retryable_verdicts_to_hard() {
    assert_eq!(
        sse_resume_attempt_verdict(true, plane::ATT_RETRY),
        plane::ATT_HARD
    );
    assert_eq!(
        sse_resume_attempt_verdict(true, plane::ATT_HARD),
        plane::ATT_HARD
    );
    assert_eq!(
        sse_resume_attempt_verdict(false, plane::ATT_RETRY),
        plane::ATT_RETRY
    );
}

/// P2-50: one call reconnects at most three times, and waits the whole delay the member asks for or
/// does not reconnect at all.
#[test]
fn a_stream_that_never_answers_is_resumed_three_times_and_its_delay_kept() {
    static HOST: Host = Host::new(
        0,
        busbar_plugin_sdk::host::HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    let section = crate::statement::test_support::read_tools_section(
        br#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
            "tools_allow": {"write_file": {"schema_hash": "sha256:aa"}}}}"#,
    )
    .expect("section");
    let catalogue = crate::catalogue::Catalogue::build(1, &section);
    let entry = catalogue
        .tool_seen("fs_write_file", |_| false)
        .expect("tool entry");
    let call = || {
        let mut s = Call::new(false, String::from("caller"));
        s.admitted = Some(std::sync::Arc::new(AdmittedCall {
            entry: entry.clone(),
            arguments: Raw::empty_object(),
            operator_answers: None,
            roots_epoch: None,
            id: Raw::of(&1),
            progress_token: None,
            capabilities: Raw::empty_object(),
            sent_digest: String::new(),
            initial_input_responses: None,
            relay: None,
        }));
        s.status = 200;
        s.sse = true;
        s.http_target = Some(s.texts.hold("/fs"));
        s.http_sent = Some(Raw::of(&"call-1"));
        s
    };
    let resume = |s: &mut Call, stream: &[u8]| {
        Mcp::maybe_resume_sse(&HOST, s, (0, 60_000), stream, &mut Reply::new()).unwrap()
    };

    let mut s = call();
    for attempt in 1..=3 {
        assert!(resume(&mut s, b"id: evt-1\ndata: \n\n"));
        assert_eq!(s.sse_resume.expect("scheduled").attempts, attempt);
    }
    assert!(!resume(&mut s, b"id: evt-1\ndata: \n\n"), "the cap");

    let mut s = call();
    assert!(resume(&mut s, b"id: evt-1\nretry: 30000\ndata: \n\n"));
    assert_eq!(
        s.sse_resume.expect("scheduled").due_ns,
        30_000 * 1_000_000,
        "the whole delay"
    );
    assert!(
        !resume(&mut call(), b"id: evt-1\nretry: 999999999\ndata: \n\n"),
        "a delay past the call's own limit is never shortened to fit"
    );
}
