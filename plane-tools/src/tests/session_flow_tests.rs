// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Whole steps of a session over the records they write: relayed asks and their replies, large
//! 2024-11-05 answers, list changes, and a cancelled task's child.

use super::*;
use busbar_plugin_sdk::records::Reply;
use busbar_plugin_sdk::types::Slice;

const NONCE: [u8; 16] = [9; 16];

fn plane() -> Mcp {
    let section = crate::statement::test_support::read_tools_section(
        br#"{
          "fs": {
            "url": "https://mcp.example/fs",
            "pin": {"mechanism": "unpinned"},
            "grants": {"sampling": true, "elicitation": true},
            "max_input_required_rounds": 2,
            "sampling_bounds": {"max_messages": 1},
            "tools_allow": {"write_file": {"schema_hash": "sha256:aa"}}
          },
          "git": {"url": "https://mcp.example/git", "pin": {"mechanism": "unpinned"}}
        }"#,
    )
    .expect("the section reads");
    let catalogue = crate::catalogue::Catalogue::build(1, &section);
    Mcp {
        announced: crate::held::Announced::of(section.servers.keys(), &catalogue),
        catalogue,
        section,
        resource: Default::default(),
        converted: None,
        ungoverned_stream_noted: Default::default(),
        carriers: Default::default(),
        streams: Default::default(),
        freshness: Default::default(),
    }
}

/// A call to `fs_write_file` in a 2025-11-25 session whose caller declares `caps`.
fn calling(mcp: &Mcp, caps: &str) -> Call {
    let entry = mcp
        .catalogue
        .tool_seen("fs_write_file", |_| false)
        .expect("listed");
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
    s.session_caps = Some(Raw::from_written(caps.as_bytes()));
    s.revision = Some(crate::revision::Revision::R2025_11_25);
    s.idless_revision = s.revision;
    s.ses = Some(flows::Ses::in_session());
    s
}

fn asks(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":"up-1","method":"{method}","params":{params}}}"#).into_bytes()
}

fn samples(messages: usize) -> Vec<u8> {
    let one = r#"{"role":"user","content":{"type":"text","text":"hi"}}"#;
    let params = format!(
        r#"{{"messages":[{}],"maxTokens":5}}"#,
        vec![one; messages].join(",")
    );
    asks("sampling/createMessage", &params)
}

fn count(out: &Reply, wanted: u16) -> usize {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == wanted)
        .count()
}

/// Every `BODY` of the answer, end to end.
fn body(out: &Reply) -> String {
    let mut body = Vec::new();
    for rec in Records::new(out.as_bytes()).flatten() {
        if rec.tag == tag::BODY {
            body.extend_from_slice(rec.body);
        }
    }
    String::from_utf8(body).expect("text")
}

fn holds(out: &Reply, wanted: u16, text: &str) -> bool {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == wanted)
        .any(|rec| rec.body.windows(text.len()).any(|at| at == text.as_bytes()))
}

/// P2-48: each gate refuses the call by name, audits it and cuts the member's stream.
#[test]
fn every_gate_on_a_servers_ask_refuses_the_call_and_cuts_the_stream() {
    let mcp = plane();
    let both = r#"{"sampling":{},"elicitation":{}}"#;
    for (why, caps, rounds, message) in [
        ("ask_ungranted", both, 0, asks("roots/list", "{}")),
        ("ask_malformed", r#"{"elicitation":{}}"#, 0, samples(1)),
        ("ask_round_cap", both, 2, samples(1)),
        ("sampling_bound_exceeded", both, 0, samples(2)),
        ("ask_malformed", both, 0, asks("tools/list", "{}")),
    ] {
        let mut s = calling(&mcp, caps);
        s.ask_rounds = rounds;
        let mut out = Reply::new();
        let relayed = mcp
            .relay_sse_ask(|| Some(NONCE), &mut s, false, &message, &mut out)
            .expect("judged");
        assert!(!relayed && s.failed, "{why}");
        assert!(body(&out).contains(why), "{why}: {}", body(&out));
        assert!(!body(&out).contains("busbar-ask-"), "{why}");
        assert_eq!(count(&out, tag::AUDIT), 1, "{why}");
        assert_eq!(count(&out, tag::UP_CUT), 1, "{why}");
        assert_eq!(count(&out, tag::COMMIT), 0, "{why}");
    }
}

/// P1-4: a caller may answer as fast as it is asked, so the ask is written only once its record is
/// stored, and an ask that could not be stored refuses the call.
#[test]
fn a_granted_ask_reaches_the_caller_once_its_record_is_stored() {
    let mcp = plane();
    let name = crate::sessions::hex(&NONCE);
    for stored in [true, false] {
        let mut s = calling(&mcp, r#"{"sampling":{}}"#);
        let mut out = Reply::new();
        assert!(mcp
            .relay_sse_ask(|| Some(NONCE), &mut s, false, &samples(1), &mut out)
            .expect("relayed"));
        assert_eq!(count(&out, tag::BODY), 0, "nothing before the record");
        assert!(holds(&out, tag::COMMIT, &name) && holds(&out, tag::COMMIT, "up-1"));

        let check = s.relayed_asks[0].check;
        let mut out = Reply::new();
        mcp.sse_asks_stored(&mut s, &BTreeMap::from([(check, stored)]), &mut out)
            .expect("written");
        let ask = format!(r#""id":"busbar-ask-{name}""#);
        assert_eq!(body(&out).contains(&ask), stored, "{}", body(&out));
        assert_eq!(s.failed, !stored);
        assert_eq!(count(&out, tag::UP_CUT), usize::from(!stored));
        assert!(s.relayed_asks.is_empty());
    }
}

/// P1-11: a `ping` neither ends the call nor reaches the caller.
#[test]
fn a_ping_on_the_calls_stream_is_no_reason_to_refuse_it() {
    let mcp = plane();
    let mut s = calling(&mcp, "{}");
    let mut out = Reply::new();
    let went_on = mcp
        .relay_sse_ask(|| None, &mut s, false, &asks("ping", "{}"), &mut out)
        .expect("read");
    assert!(went_on && !s.failed);
    assert!(out.as_bytes().is_empty());
}

fn target(member: &'static str) -> Target<'static> {
    Target {
        attempt: 1,
        flags: 0,
        protocol: Str::new("mcp"),
        member: Str::new(member),
        base_path: Str::EMPTY,
        upstream: Str::new(member),
        provider: Str::new("{}"),
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    }
}

/// P2-49: the caller's answer goes to the member that asked, under that member's id, and to no other.
#[test]
fn an_ask_reply_is_sent_only_to_the_member_that_asked() {
    let mcp = plane();
    for (member, sent) in [("fs", true), ("git", false)] {
        let mut s = calling(&mcp, "{}");
        s.sse_ask_reply = Some(SseAskReply {
            id: crate::sessions::SessionId::new(&crate::sessions::hex(&NONCE)).expect("an id"),
            body: Raw::from_written(
                br#"{"jsonrpc":"2.0","id":"busbar-ask-1","result":{"secret":"answer"}}"#,
            ),
            pending: Some(crate::sessions::PendingSseAsk {
                member: "fs".into(),
                session: Some("fs-session".into()),
                revision: crate::revision::Revision::R2025_11_25,
                up_id: Raw::of(&"up-1"),
                scope: None,
            }),
        });
        let mut out = Reply::new();
        mcp.sse_ask_reply_upstream(&mut s, &target(member), &mut out)
            .expect("decided");
        assert_eq!(count(&out, tag::UP_BODY), usize::from(sent), "{member}");
        assert_eq!(holds(&out, tag::UP_BODY, r#""id":"up-1""#), sent);
        let declined = Records::new(out.as_bytes())
            .flatten()
            .find(|rec| rec.tag == tag::ATTEMPT)
            .map(|rec| {
                rec.pod_tail::<plane::AttemptRec>()
                    .expect("attempt")
                    .0
                    .verdict
            });
        assert_eq!(declined, (!sent).then_some(plane::ATT_DECLINE), "{member}");
    }
}

/// P1-21: a large answer to a 2024-11-05 caller is stored whole, in records the host accepts, its
/// announcement last.
#[test]
fn a_large_answer_is_mailed_in_parts_that_join_to_the_event() {
    let mut ses = flows::Ses::in_legacy_session();
    let answer = format!(
        r#"{{"jsonrpc":"2.0","id":7,"result":{{"text":"{}"}}}}"#,
        "x".repeat(200_000)
    );
    let mut out = Reply::new();
    ses.post(&mut out, &mut Vec::new(), answer.as_bytes())
        .expect("mailed");
    let rows: Vec<(Vec<u8>, Vec<u8>)> = Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == tag::STORE)
        .map(|rec| {
            let (head, tail) = rec.pod_tail::<plane::StoreRec>().expect("a store");
            let (key, value) = tail.split_at(head.key_len as usize);
            (key.to_vec(), value.to_vec())
        })
        .collect();
    assert!(rows
        .iter()
        .all(|(_, value)| value.len() <= crate::sessions::RECORD_MAX));
    let ((key, notice), parts) = rows.split_last().expect("an announcement");
    let (parted, lost) = crate::sessions::read_parts_notice(notice).expect("in parts");
    assert_eq!(parted, parts.len());
    assert!(lost.contains(r#""id":7"#));
    let prefix = crate::sessions::parts_prefix(key).expect("a mailbox key");
    assert!(parts.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let mut joined = Vec::new();
    for (key, part) in parts {
        assert!(key.starts_with(prefix.as_bytes()));
        joined.extend_from_slice(part);
    }
    assert_eq!(
        joined,
        format!("event: message\ndata: {answer}\n\n").as_bytes()
    );

    let mut out = Reply::new();
    ses.post(
        &mut out,
        &mut Vec::new(),
        br#"{"jsonrpc":"2.0","id":8,"result":{}}"#,
    )
    .expect("mailed");
    assert_eq!(
        count(&out, tag::STORE),
        1,
        "an ordinary answer is one record"
    );
}

/// P2-51: each upstream list change becomes the notification of its own list.
#[test]
fn each_list_change_reaches_the_subscription_as_its_own_method() {
    let mcp = plane();
    let cat = &mcp.catalogue;
    let params = Raw::from_written(
        br#"{"notifications":{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}"#,
    );
    for method in [
        "notifications/tools/list_changed",
        "notifications/prompts/list_changed",
        "notifications/resources/list_changed",
    ] {
        let mut listen =
            crate::subscribe::Listen::open(Some(&params), &Raw::of(&"sub"), 0, |_| false)
                .expect("opens");
        let step = |listen: &mut crate::subscribe::Listen, now| {
            listen.step_visible(
                cat,
                &|_, _| true,
                &|_| false,
                &crate::subscribe::Standing::Live,
                &[],
                now,
            )
        };
        assert_eq!(step(&mut listen, 0), crate::subscribe::Step::Frames);
        let before = mcp.announced.last();
        demux_list_changed(method, &mcp.announced, "fs", &mut Reply::new()).expect("heard");
        for (slot, on) in mcp
            .announced
            .lists_since(before, |server| server == "fs")
            .into_iter()
            .enumerate()
        {
            if on {
                listen.hear_list_changed(slot);
            }
        }
        assert_eq!(step(&mut listen, 1), crate::subscribe::Step::Frames);
        let told: Vec<_> = listen
            .frames()
            .iter()
            .map(|frame| frame.text_at("/method").expect("a method").into_owned())
            .collect();
        assert_eq!(told, [method]);
    }
}

/// The message the plane writes to a stdio child when its task is cancelled.
pub(crate) fn cancelled_child_message() -> Vec<u8> {
    let mut s = Call::new(false, String::from("caller"));
    s.task = Some(crate::task_flow::TaskCall::live_for_test(1));
    s.channel = Channel::Calling;
    s.child_expected = Some(Raw::of(&"3.1"));
    let mut out = Reply::new();
    plane().stop_task_runner(&mut s, &mut out).expect("stopped");
    let mut told = Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == tag::EX_MSG)
        .map(|rec| rec.pod_tail::<ExMsg>().expect("a message").1.to_vec());
    let message = told.next().expect("the child is told");
    assert!(told.next().is_none());
    message
}

/// P2-52: a cancelled task's child is told to stop the call it is running.
#[test]
fn a_cancelled_tasks_child_is_told_which_call_to_stop() {
    let message = Raw::from_written(&cancelled_child_message());
    assert_eq!(
        message.text_at("/method").as_deref(),
        Some("notifications/cancelled")
    );
    assert_eq!(message.text_at("/params/requestId").as_deref(), Some("3.1"));
    assert!(!message.has("/id"));
}
