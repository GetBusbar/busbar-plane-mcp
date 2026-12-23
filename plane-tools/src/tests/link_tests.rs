// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};

use super::*;
use crate::client::compat::INITIALIZE_ID;

fn template() -> OutboundCall {
    let body = json!({
        "jsonrpc": "2.0", "id": 4_000_000_001u64, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}
    });
    OutboundCall {
        verb: "POST",
        target: "/sse".into(),
        fields: vec![
            ("authorization".to_owned(), "Bearer t".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("mcp-protocol-version".to_owned(), "2026-07-28".to_owned()),
            ("mcp-method".to_owned(), "tools/call".to_owned()),
        ],
        body: busbar_plugin_sdk::json::to_vec(&body).expect("a request"),
    }
}

fn refused() -> Answer {
    Answer {
        status: 405,
        raw: b"nope".to_vec(),
        sse: false,
    }
}

fn link() -> Link {
    Link::new(template(), refused())
}

fn event(name: &str, data: &str) -> Vec<u8> {
    format!("event: {name}\ndata: {data}").into_bytes()
}

fn message(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

fn sent(step: LinkStep<'_>) -> Exchange {
    match step {
        LinkStep::Send(exchange) => exchange,
        other => panic!("an exchange was due: {other:?}"),
    }
}

fn field<'a>(call: &'a OutboundCall, name: &str) -> Option<&'a str> {
    call.fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn offer() -> Value {
    json!({"jsonrpc": "2.0", "id": INITIALIZE_ID,
        "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "up", "version": "1"}}})
}

#[test]
fn only_a_refusal_that_names_no_session_tries_the_older_transport() {
    assert!(tries(405, b"nope"));
    assert!(tries(404, b"not found"));
    assert!(!tries(401, b"unauthorized"));
    assert!(!tries(503, b"down"));
    assert!(!tries(200, br#"{"jsonrpc":"2.0","id":1,"result":{}}"#));
}

#[test]
fn the_stream_is_opened_with_a_get_that_keeps_the_credential_and_asks_for_events() {
    let open = open_request(&template());
    assert_eq!(open.exchange, LINK);
    assert_eq!(open.call.verb, "GET");
    assert_eq!(open.call.target, "/sse");
    assert!(open.call.body.is_empty());
    assert_eq!(field(&open.call, "authorization"), Some("Bearer t"));
    assert_eq!(field(&open.call, "accept"), Some("text/event-stream"));
    assert_eq!(field(&open.call, "content-type"), None);
    assert_eq!(field(&open.call, "mcp-method"), None);
    assert_eq!(field(&open.call, "mcp-protocol-version"), None);
}

#[test]
fn the_climb_is_endpoint_initialize_initialized_call_and_the_answer_off_the_stream() {
    let mut link = link();

    let init = sent(link.message(&event("endpoint", "/messages?sessionId=abc")));
    assert_eq!(init.exchange, ladder::exchange::INITIALIZE);
    assert_eq!(init.call.verb, "POST");
    assert_eq!(init.call.target, "/messages?sessionId=abc");
    assert_eq!(field(&init.call, "authorization"), Some("Bearer t"));
    let body: Value = busbar_plugin_sdk::json::parse(&init.call.body).unwrap();
    assert_eq!(body["method"], "initialize");
    assert_eq!(body["params"]["protocolVersion"], "2024-11-05");
    assert_eq!(link.posted(init.exchange, 202), LinkStep::Wait);

    let initialized = sent(link.message(&message(&offer())));
    assert_eq!(initialized.exchange, ladder::exchange::INITIALIZED);
    assert_eq!(initialized.call.target, "/messages?sessionId=abc");
    let body: Value = busbar_plugin_sdk::json::parse(&initialized.call.body).unwrap();
    assert_eq!(body["method"], "notifications/initialized");

    let call = sent(link.posted(initialized.exchange, 202));
    assert_eq!(call.exchange, ladder::exchange::CALL);
    assert_eq!(call.call.target, "/messages?sessionId=abc");
    let body: Value = busbar_plugin_sdk::json::parse(&call.call.body).unwrap();
    assert_eq!(body["method"], "tools/call");
    assert_eq!(body["id"], 4_000_000_001u64);
    assert!(
        body["params"].get("_meta").is_none(),
        "the stateless mirror is lowered away"
    );
    assert_eq!(field(&call.call, "mcp-method"), None);
    assert_eq!(link.posted(call.exchange, 202), LinkStep::Wait);

    let result = json!({"jsonrpc": "2.0", "id": 4_000_000_001u64, "result": {"content": []}});
    let answered = message(&result);
    let LinkStep::Answered(raw) = link.message(&answered) else {
        panic!("the call's answer settles the link");
    };
    assert_eq!(busbar_plugin_sdk::json::parse_value(raw).unwrap(), result);
    assert!(link.over());
    assert_eq!(
        link.message(&message(&result)),
        LinkStep::Wait,
        "nothing more is read"
    );
}

#[test]
fn a_path_the_stream_names_is_posted_to_on_the_members_origin() {
    assert!(
        !open_request(&template()).origin,
        "the GET is the member's own url"
    );
    let mut direct = link();
    let init = sent(direct.message(&event("endpoint", "/messages?sessionId=abc")));
    assert!(init.origin && direct.origin_relative());
    let initialized = sent(direct.message(&message(&offer())));
    assert!(initialized.origin);
    let call = sent(direct.posted(initialized.exchange, 202));
    assert!(call.origin);

    let mut kept = Link::new(template(), refused()).keeping();
    sent(kept.message(&event("endpoint", "/messages?sessionId=abc")));
    let initialized = sent(kept.message(&message(&offer())));
    let first = sent(kept.posted(initialized.exchange, 202));
    let result = json!({"jsonrpc": "2.0", "id": 4_000_000_001u64, "result": {"content": []}});
    assert!(matches!(
        kept.message(&message(&result)),
        LinkStep::Answered(_)
    ));
    assert!(first.origin && kept.held());
    let carried = kept
        .carry(&template(), false, 9)
        .unwrap()
        .expect("a held link carries the next message");
    assert_eq!(carried.target, "/messages?sessionId=abc");
    assert!(
        kept.origin_relative(),
        "the carried message is origin-relative too"
    );

    // P2-37: a relative address replaces the last segment of the endpoint's own path.
    let mut relative = link();
    let init = sent(relative.message(&event("endpoint", "messages?sessionId=abc")));
    assert_eq!(init.call.target, "/messages?sessionId=abc");
    assert!(init.origin && relative.origin_relative());

    let mut refused_path = link();
    assert_eq!(
        refused_path.message(&event("endpoint", "/a//messages")),
        LinkStep::Abandon,
        "an address core would never send is never posted to"
    );
    assert_eq!(refused_path.first(), refused());
}

#[test]
fn unrelated_messages_are_read_in_order() {
    let mut link = link();
    assert_eq!(link.message(b"event: ping\ndata: 1"), LinkStep::Wait);
    sent(link.message(&event("endpoint", "/m?s=1")));
    let note = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}});
    assert_eq!(link.message(&message(&note)), LinkStep::Wait);
    sent(link.message(&message(&offer())));
}

/// P1-27: an absolute address gives its path and query. Core sends them to the registered origin, so
/// the credential goes nowhere else whichever origin the stream named.
#[test]
fn an_absolute_address_is_posted_to_on_the_members_own_origin() {
    for address in [
        "https://tools.example/messages?sessionId=1",
        "http://tools.example:8080/messages?sessionId=1",
        "https://elsewhere.example/messages?sessionId=1",
    ] {
        let mut link = link();
        let init = sent(link.message(&event("endpoint", address)));
        assert_eq!(init.call.target, "/messages?sessionId=1", "{address}");
        assert!(init.origin, "{address}");
    }
    for refused_address in [
        "",
        "//elsewhere.example/messages",
        "https://user:secret@tools.example/messages",
        "https://tools.example/messages#part",
        "ftp://tools.example/messages",
        "/messages\\up",
    ] {
        let mut link = link();
        assert_eq!(
            link.message(&event("endpoint", refused_address)),
            LinkStep::Abandon,
            "{refused_address}"
        );
        assert_eq!(link.first(), refused());
    }
}

/// P1-12: the member's own requests are owed a reply at every stage, each on an exchange of its own.
#[test]
fn a_request_of_the_members_is_answered_whatever_the_link_is_doing() {
    let ping = json!({"jsonrpc": "2.0", "id": 9, "method": "ping"});
    let note = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}});
    let mut link = link().keeping();
    assert!(link.reply(b"{}".to_vec()).is_none(), "no address yet");
    sent(link.message(&event("endpoint", "/m?s=1")));
    let owed = |link: &mut Link| {
        assert_eq!(link.message(&message(&note)), LinkStep::Wait);
        assert_eq!(link.message(&message(&ping)), LinkStep::Wait);
        let notices = link.take_notices();
        let asked = notices
            .iter()
            .filter(|n| crate::child::link_reply(n, "up", None).is_some())
            .count();
        assert_eq!(asked, 1, "{notices:?}");
        let reply = link.reply(b"{}".to_vec()).expect("an exchange");
        assert_eq!(reply.call.target, "/m?s=1");
        assert!(reply.origin);
        assert_eq!(link.posted(reply.exchange, 500), LinkStep::Wait);
        reply.exchange
    };
    let mut exchanges = vec![owed(&mut link)];
    let initialized = sent(link.message(&message(&offer())));
    exchanges.push(owed(&mut link));
    sent(link.posted(initialized.exchange, 202));
    exchanges.push(owed(&mut link));
    let result = json!({"jsonrpc": "2.0", "id": 4_000_000_001u64, "result": {"content": []}});
    assert!(matches!(
        link.message(&message(&result)),
        LinkStep::Answered(_)
    ));
    exchanges.push(owed(&mut link));
    exchanges.dedup();
    assert_eq!(exchanges.len(), 4, "{exchanges:?}");
}

/// P1-12: no interactive request can reach a caller over this link, so none is invited.
#[test]
fn the_link_declares_no_interactive_capability() {
    let mut asking = template();
    asking.body = busbar_plugin_sdk::json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_file", "_meta": {
            "io.modelcontextprotocol/clientCapabilities": {"sampling": {}, "elicitation": {}, "roots": {}}}}
    }))
    .expect("a request");
    let mut link = Link::new(asking, refused());
    let init = sent(link.message(&event("endpoint", "/m")));
    let body: Value = busbar_plugin_sdk::json::parse(&init.call.body).expect("initialize");
    assert_eq!(body["params"]["capabilities"], json!({}));
}

#[test]
fn a_failed_channel_or_bytes_that_are_no_text_abandon_the_link_and_a_failed_post_keeps_its_status()
{
    assert_eq!(link().broken(), LinkStep::Abandon);
    assert_eq!(link().message(&[0xff, 0xfe]), LinkStep::Abandon);
    let mut link = link();
    sent(link.message(&event("endpoint", "/m?s=1")));
    assert_eq!(
        link.posted(ladder::exchange::INITIALIZE, 500),
        LinkStep::Settle(Answer::failure(500))
    );
}

#[test]
fn each_post_uses_its_own_acknowledgement() {
    let mut link = link();
    sent(link.message(&event("endpoint", "/messages")));
    sent(link.message(&message(&offer())));
    link.post_head(ladder::exchange::INITIALIZED, 202);
    link.post_head(ladder::exchange::INITIALIZE, 503);
    assert_eq!(link.post_end(ladder::exchange::INITIALIZE), LinkStep::Wait);
    let call = sent(link.post_end(ladder::exchange::INITIALIZED));
    link.post_head(call.exchange, 429);
    assert_eq!(
        link.post_end(call.exchange),
        LinkStep::Settle(Answer::failure(429))
    );
    assert!(link.over());
}

#[test]
fn an_initialize_the_member_refuses_abandons_the_link() {
    let mut link = link();
    sent(link.message(&event("endpoint", "/m?s=1")));
    let refusal = json!({"jsonrpc": "2.0", "id": INITIALIZE_ID,
        "error": {"code": -32602, "message": "unsupported"}});
    assert_eq!(link.message(&message(&refusal)), LinkStep::Abandon);
}

#[test]
fn a_members_message_ahead_of_the_calls_answer_is_kept_for_the_call_to_relay() {
    let mut link = link();
    let init = sent(link.message(&event("endpoint", "/messages?sessionId=abc")));
    assert_eq!(link.posted(init.exchange, 202), LinkStep::Wait);
    let initialized = sent(link.message(&message(&offer())));
    assert!(link.take_notices().is_empty());
    let call = sent(link.posted(initialized.exchange, 202));
    assert_eq!(link.posted(call.exchange, 202), LinkStep::Wait);

    let progress = json!({"jsonrpc": "2.0", "method": "notifications/progress",
        "params": {"progressToken": "busbar-1", "progress": 1, "total": 2}});
    let result = json!({"jsonrpc": "2.0", "id": 4_000_000_001u64, "result": {"content": []}});
    assert_eq!(link.message(&message(&progress)), LinkStep::Wait);
    let LinkStep::Answered(_) = link.message(&message(&result)) else {
        panic!("the call's answer settles the link");
    };
    let notices = link.take_notices();
    assert_eq!(notices.len(), 1, "{notices:?}");
    let kept: Value = busbar_plugin_sdk::json::parse(notices.iter().next().unwrap()).unwrap();
    assert_eq!(kept, progress);
    assert!(link.take_notices().is_empty(), "taken once");
}
