// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BYTES THE JSON-VALUE SWAP MUST KEEP (STATUS-o1 "O1b foundation"): what the plane writes
//! today where a `Value` tree is replaced by spans and typed structs. A built object is written
//! with its keys in byte order (the workspace's sonic `sort_keys`), and so is one the plane parsed
//! (`wire_json::parse` edits every object); a struct is written in declaration order. Each pin states today's bytes, so a
//! replacement that changes them fails here first.

use busbar_plugin_sdk::json::{json, JsonValueTrait as _, Map, Value};

use crate::ask::{AskState, ChildLeg, UpstreamLeg};
use crate::raw::Raw;

/// One ask state with every member present, as `RecordSeal::mint` writes it (`json::to_vec`).
fn full_state() -> AskState {
    let upstream_answers = json!({"b": 1, "a": "x"}).into_object().expect("an object");
    let answers = json!({"q": true}).into_object().expect("an object");
    AskState {
        principal: "alice".to_string(),
        method: "tools/call".to_string(),
        capability: "fs_read".to_string(),
        args_digest: "sha256:d".to_string(),
        generation: 3,
        round: 1,
        nonce: "n1".to_string(),
        issued_at: 1_700_000_000,
        ttl_secs: 300,
        roots_epoch: Some(2),
        issued: None,
        retained_roots: false,
        upstream: Some(UpstreamLeg {
            member: "fs".into(),
            state: Some(Raw::of(&json!("s1"))),
            round: 1,
            child: Some(ChildLeg {
                launch: Some((4, 5)),
                generation: 5,
                wait: Raw::of(&json!(7)),
                asks: vec![("k".to_string(), Raw::of(&json!("c-1")))],
                work: Some("w1".to_string()),
            }),
            answers: Some(Raw::of(&upstream_answers)),
        }),
        answers: Some(Raw::of(&answers)),
    }
}

/// The ask-state RECORD FORMAT (`ask/<id>`, written by `RecordSeal::mint`, read back by
/// `json::parse::<AskState>` on the retry): a stored format, so its bytes may not move. Members in
/// declaration order under their one-letter names; a sealed answers map in key order.
const FULL_STATE: &str = concat!(
    r#"{"p":"alice","m":"tools/call","c":"fs_read","d":"sha256:d","g":3,"r":1,"n":"n1","#,
    r#""i":1700000000,"t":300,"e":2,"#,
    r#""u":{"m":"fs","s":"s1","r":1,"c":{"l":[4,5],"g":5,"w":7,"i":[["k","c-1"]],"h":"w1"},"#,
    r#""a":{"a":"x","b":1}},"#,
    r#""a":{"q":true}}"#
);

#[test]
fn the_ask_state_record_is_written_as_these_bytes() {
    let written = busbar_plugin_sdk::json::to_vec(&full_state()).expect("an ask state is written");
    assert_eq!(String::from_utf8(written).unwrap(), FULL_STATE);
}

/// A record written by an earlier build reads back as the same state and is written again as the
/// same bytes: the retry of an exchange minted before an upgrade still opens.
#[test]
fn the_ask_state_record_reads_back_and_is_written_again_unchanged() {
    let read: AskState =
        busbar_plugin_sdk::json::parse(FULL_STATE.as_bytes()).expect("the record reads");
    assert_eq!(read, full_state());
    let again = busbar_plugin_sdk::json::to_vec(&read).expect("written");
    assert_eq!(String::from_utf8(again).unwrap(), FULL_STATE);
    // The minimal state: every optional member absent, none written as null.
    let minimal = AskState {
        roots_epoch: None,
        upstream: None,
        answers: None,
        ..full_state()
    };
    assert_eq!(
        String::from_utf8(busbar_plugin_sdk::json::to_vec(&minimal).unwrap()).unwrap(),
        r#"{"p":"alice","m":"tools/call","c":"fs_read","d":"sha256:d","g":3,"r":1,"n":"n1","i":1700000000,"t":300}"#
    );
}

/// KEY ORDER AND SPELLING ON THE WIRE: a caller's value the plane passes on (a call's
/// `arguments`) is written compact, a string with its escapes decoded, and WITH ITS MEMBERS IN KEY
/// ORDER, not the caller's: the plane reads a body through `wire_json::parse`, whose duplicate-key
/// pass edits every object (measured 2026-11-18). A span copied verbatim would change these bytes.
/// An object the plane builds (a refusal's `data`) is written in key order too.
#[test]
fn a_passed_on_value_and_a_built_one_are_both_written_compact_in_key_order() {
    let body = br#"{"name":"fs_read","arguments":{ "z" : 1, "a" : [ 2, "A" ] }}"#;
    let params = crate::codec::wire_json::parse(body).expect("the body is JSON");
    let arguments = params.get("arguments").expect("arguments");
    assert_eq!(
        crate::codec::json(arguments),
        br#"{"a":[2,"A"],"z":1}"#.to_vec()
    );
    let mut data = Map::new();
    data.insert("reason", "x");
    data.insert("allowed", json!(["a"]));
    assert_eq!(
        crate::codec::json(&Value::from(data)),
        br#"{"allowed":["a"],"reason":"x"}"#.to_vec()
    );
}

/// A refusal echoes the request's id as the plane writes it (an escaped string decoded) and its
/// `data` in key order, inside the contract's one error envelope.
#[test]
fn a_refusal_echoes_the_id_and_writes_its_data_in_key_order() {
    let body = br#"{"jsonrpc":"2.0","id":"rA","method":"tools/call","params":[]}"#;
    let value = crate::codec::wire_json::parse(body).expect("JSON");
    let Err(mut refusal) = crate::tool_arrival::request(&crate::raw::Raw::of(&value)) else {
        panic!("an array `params` is refused");
    };
    assert_eq!(refusal.id, Some(crate::raw::Raw::of(&json!("rA"))));
    refusal.data = Some(crate::raw::Raw::of(
        &json!({"reason": "x", "allowed": ["a"]}),
    ));
    assert_eq!(
        refusal.body(),
        busbar_plugin_sdk::jsonrpc::error_bytes(
            br#""rA""#,
            refusal.code,
            &refusal.message,
            Some(br#"{"allowed":["a"],"reason":"x"}"#),
        )
    );
}

/// The SESSION RECORD FORMAT (`session/<id>`, `SessionRec::encode`, read back by `decode` on every
/// message of the session): a stored format. Members in declaration order; the client's declared
/// capabilities in key order; empty members not written.
#[test]
fn the_session_record_is_written_as_these_bytes_and_reads_back_unchanged() {
    use crate::sessions::SessionRec;
    let mut rec = SessionRec::new(crate::revision::Revision::R2025_11_25, true);
    rec.log = Some("debug".into());
    rec.subs = crate::sessions::Subs::of(&["file:///a"]);
    rec.caps = Some(Raw::of(
        &json!({"sampling": {}, "elicitation": {"form": {}}}),
    ));
    const FULL: &str = r#"{"v":"2025-11-25","legacy":true,"log":"debug","subs":["file:///a"],"caps":{"elicitation":{"form":{}},"sampling":{}}}"#;
    assert_eq!(String::from_utf8(rec.encode()).unwrap(), FULL);
    let read = SessionRec::decode(FULL.as_bytes()).expect("the record reads");
    assert_eq!(read, rec);
    assert_eq!(String::from_utf8(read.encode()).unwrap(), FULL);
    let mut fresh = SessionRec::new(crate::revision::Revision::R2025_11_25, false);
    assert_eq!(
        String::from_utf8(fresh.encode()).unwrap(),
        r#"{"v":"2025-11-25","legacy":false}"#
    );
    fresh.initialize(None, std::iter::empty());
    assert_eq!(
        String::from_utf8(fresh.encode()).unwrap(),
        r#"{"v":"2025-11-25","legacy":false,"apps_mime_types":[]}"#
    );
}
