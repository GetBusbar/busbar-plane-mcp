// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORED TASK RECORDS MUST KEEP THEIR BYTES (the task document's move off `Value`, STATUS-o1c): the
//! records a task is kept in, as literal bytes, read back through `Rows::read` and written again. These
//! pins state the bytes of the build before the move and are never edited: a change that alters a
//! stored byte fails here first. They name only entry points whose callers do not depend on how a value
//! is held (`Rows::read`, `Park::records`, `answer_record`, `result_chunks`, `End::terminal`, JSON
//! written by `crate::codec::json`).

use busbar_plugin_sdk::json::json;

use super::*;

const T0: u64 = 1_700_000_000_000;

/// A relayed park with every member present (an upstream's asks, busbar's sealed state, the call its
/// resume runs), as `Park::records` writes it at generation 2.
const RELAYED_PARK: &str = r#"{"digest":"sha256:d","params":{"_meta":{"k":"v"},"arguments":{"a":1,"b":[true,null]},"name":"fs_read"},"relay":{"keys":["u","w"],"state":"sealed"},"requests":[["u",{"method":"elicitation/create","params":{"message":"m"}}],["w",{"method":"roots/list"}]],"round":0}"#;

/// The park of a task's own asks (no relay): the older, plainer shape.
const OWN_PARK: &str = r#"{"digest":"","params":{"arguments":{},"name":"fs_c"},"relay":null,"requests":[["k",{"method":"elicitation/create","params":{"x":1}}]],"round":1}"#;

fn read(hits: &[(String, Vec<u8>)]) -> Task {
    Rows::read("t1", hits.iter().map(|(k, v)| (k.as_bytes(), v.as_slice())))
        .task("t1")
        .expect("the records hold a task")
}

fn parked(status_gen: u64, doc: &str, extra: Vec<(String, Vec<u8>)>) -> Vec<(String, Vec<u8>)> {
    let state = State {
        status: Status::InputRequired,
        gen: status_gen,
        at_ms: T0,
        chunks: 0,
        active: None,
    };
    let mut hits = vec![
        ("task/t1".to_owned(), state.bytes()),
        (
            "task/t1/meta".to_owned(),
            Meta {
                created_ms: T0,
                digest: RunDigest::new("sha256:abc").expect("a digest"),
            }
            .bytes(),
        ),
        ("task/t1/lease".to_owned(), Vec::new()),
        (park_key("t1", status_gen, 0), doc.as_bytes().to_vec()),
    ];
    hits.extend(extra);
    hits
}

#[test]
fn the_state_and_meta_records_are_these_bytes() {
    let state = State {
        status: Status::InputRequired,
        gen: 2,
        at_ms: T0,
        chunks: 0,
        active: None,
    };
    assert_eq!(state.bytes(), b"input_required.2.1700000000000.0");
    assert_eq!(State::read(&state.bytes()), Some(state));
    let meta = Meta {
        created_ms: T0,
        digest: RunDigest::new("sha256:abc").expect("a digest"),
    };
    assert_eq!(meta.bytes(), b"m1|1700000000000|sha256:abc");
    assert_eq!(Meta::read(&meta.bytes()), Some(meta));
}

#[test]
fn a_stored_relayed_task_reads_back_and_its_park_is_written_again_unchanged() {
    let answer = (
        answer_key("t1", true, "u"),
        br#"["u",{"action":"accept"}]"#.to_vec(),
    );
    let task = read(&parked(2, RELAYED_PARK, vec![answer]));
    let park = task.park.as_ref().expect("the park is read");
    assert_eq!(
        park.records("t1", 2),
        Ok(vec![(
            "task/t1/q/2/0000".to_owned(),
            RELAYED_PARK.as_bytes().to_vec()
        )])
    );
    // `u` is answered on the upstream's side, `w` is still asked.
    let remaining: Vec<String> = task.remaining().into_iter().map(|(k, _)| k).collect();
    assert_eq!(remaining, ["w"]);
    assert_eq!(
        crate::codec::json(&task.detailed()),
        br#"{"createdAt":"2023-11-14T22:13:20.000Z","inputRequests":{"w":{"method":"roots/list"}},"lastUpdatedAt":"2023-11-14T22:13:20.000Z","pollIntervalMs":250,"status":"input_required","taskId":"t1","ttlMs":86400000}"#
    );
    assert_eq!(
        crate::codec::json(&task.created()),
        br#"{"content":[],"createdAt":"2023-11-14T22:13:20.000Z","lastUpdatedAt":"2023-11-14T22:13:20.000Z","pollIntervalMs":250,"status":"input_required","taskId":"t1","ttlMs":86400000}"#
    );
}

#[test]
fn an_older_own_ask_task_reads_back_and_is_written_again_unchanged() {
    let answer = (answer_key("t1", false, "other"), br#"["other",1]"#.to_vec());
    let task = read(&parked(1, OWN_PARK, vec![answer]));
    let park = task.park.as_ref().expect("the park is read");
    assert_eq!(
        park.records("t1", 1),
        Ok(vec![(
            "task/t1/q/1/0000".to_owned(),
            OWN_PARK.as_bytes().to_vec()
        )])
    );
    let remaining: Vec<String> = task.remaining().into_iter().map(|(k, _)| k).collect();
    assert_eq!(remaining, ["k"]);
}

#[test]
fn an_answer_record_is_the_key_and_the_value_as_the_facade_writes_them() {
    assert_eq!(
        answer_record("u", &json!({"b": 1, "a": {"y": [], "x": null}})),
        br#"["u",{"a":{"x":null,"y":[]},"b":1}]"#.to_vec()
    );
}

#[test]
fn a_terminal_value_is_chunked_in_these_bytes_and_read_back() {
    let terminal =
        json!({"result": {"isError": false, "content": [{"type": "text", "text": "hi"}]}});
    let chunks = result_chunks("t1", &terminal).expect("it fits");
    assert_eq!(
        chunks,
        vec![(
            "task/t1/r/0000".to_owned(),
            br#"{"result":{"content":[{"text":"hi","type":"text"}],"isError":false}}"#.to_vec()
        )]
    );
    // Only the atomic layout is read back: the signed count and the marker, one commit.
    let state_raw = format!("completed.1.{T0}.+1").into_bytes();
    let state = State::read(&state_raw).expect("an atomic terminal state");
    let layout = TerminalLayout::from_records(&state_raw, Some(b"r1".as_slice())).expect("marked");
    let mut hits = vec![
        ("task/t1".to_owned(), state_raw),
        (
            "task/t1/meta".to_owned(),
            Meta {
                created_ms: T0,
                digest: RunDigest::new("d").expect("a digest"),
            }
            .bytes(),
        ),
        ("task/t1/layout".to_owned(), b"r1".to_vec()),
    ];
    hits.extend(
        chunks
            .into_iter()
            .map(|(_, value)| ("task/t1/r/!0000".to_owned(), value)),
    );
    let document = layout
        .document(
            "t1",
            state,
            hits.iter()
                .map(|(key, value)| (key.as_bytes(), value.as_slice())),
        )
        .expect("the atomic result");
    assert_eq!(
        crate::codec::json(&read(&hits).with_terminal(document).detailed()),
        br#"{"createdAt":"2023-11-14T22:13:20.000Z","lastUpdatedAt":"2023-11-14T22:13:20.000Z","pollIntervalMs":250,"result":{"content":[{"text":"hi","type":"text"}],"isError":false},"status":"completed","taskId":"t1","ttlMs":300000}"#
    );
}

#[test]
fn a_failure_terminal_is_these_bytes() {
    assert_eq!(
        End::Failed("boom".into())
            .terminal()
            .expect("the failure document")
            .as_bytes(),
        br#"{"error":{"code":-32603,"message":"boom"}}"#
    );
}
