// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A session's held stream: it says an update of a subscribed uri the caller may read, only that, says it is
//! alive when quiet, ends when its permission lapses, and registers for each uri the
//! session subscribes to as it subscribes.

use std::sync::Arc;

use serde_json::json;

use super::*;
use crate::stream_quota::Streams;
use crate::subscribe::KEEPALIVE_NS;

fn held() -> Held {
    let streams = Arc::new(Streams::default());
    Held::new(streams.hold("alice").expect("a place"), 0)
}

fn watchable() -> BTreeMap<String, Option<String>> {
    BTreeMap::from([
        ("file:///a".to_owned(), Some("fs".to_owned())),
        ("file:///b".to_owned(), Some("fs".to_owned())),
        ("file:///both".to_owned(), None),
    ])
}

fn subs(uris: &[&str]) -> Vec<String> {
    uris.iter().map(|u| (*u).to_owned()).collect()
}

#[test]
fn an_update_of_a_subscribed_uri_is_said_and_one_of_another_is_not() {
    let mut stream = held();
    stream.hear("file:///a");
    stream.hear("file:///b");
    let tick = stream.step(1, &subs(&["file:///a"]), &watchable(), &Standing::Live);
    assert_eq!(tick.frames.len(), 1);
    assert_eq!(tick.frames[0]["method"], "notifications/resources/updated");
    assert_eq!(tick.frames[0]["params"], json!({"uri": "file:///a"}));
    assert!(!tick.end);
}

#[test]
fn an_update_of_a_uri_two_servers_publish_or_one_unreadable_is_never_said() {
    let mut stream = held();
    stream.hear("file:///both");
    stream.hear("file:///secret");
    let tick = stream.step(
        1,
        &subs(&["file:///both", "file:///secret"]),
        &watchable(),
        &Standing::Live,
    );
    assert!(tick.frames.is_empty());
    assert!(tick.register.is_empty(), "no key to listen under either");
}

#[test]
fn the_stream_registers_once_for_each_uri_as_it_is_subscribed() {
    let mut stream = held();
    let first = stream.step(1, &subs(&["file:///a"]), &watchable(), &Standing::Live);
    assert_eq!(first.register, vec!["fs\nfile:///a".to_owned()]);
    let later = stream.step(
        2,
        &subs(&["file:///a", "file:///b"]),
        &watchable(),
        &Standing::Live,
    );
    assert_eq!(later.register, vec!["fs\nfile:///b".to_owned()]);
}

#[test]
fn a_quiet_stream_says_it_is_alive_and_an_active_one_does_not() {
    let mut stream = held();
    assert!(!stream.step(1, &[], &watchable(), &Standing::Live).keepalive);
    assert!(
        stream
            .step(KEEPALIVE_NS + 1, &[], &watchable(), &Standing::Live)
            .keepalive
    );
    stream.hear("file:///a");
    let tick = stream.step(
        KEEPALIVE_NS * 2 + 2,
        &subs(&["file:///a"]),
        &watchable(),
        &Standing::Live,
    );
    assert!(!tick.keepalive, "a frame is its own sign of life");
}

#[test]
fn a_lapsed_permission_ends_the_stream() {
    let mut stream = held();
    let lapsed = Standing::Lapsed {
        message: "gone".to_owned(),
        reason: "identity_not_live".to_owned(),
    };
    assert!(stream.step(1, &[], &watchable(), &lapsed).end);
}

#[test]
fn a_principal_that_held_grants_and_holds_none_has_lapsed() {
    let mut stream = held();
    let live = BTreeMap::from([("mcp_tool:fs".to_owned(), true)]);
    stream.note_grants(&live);
    assert_eq!(stream.standing("alice", &live), Standing::Live);
    let none = BTreeMap::from([("mcp_tool:fs".to_owned(), false)]);
    let Standing::Lapsed { reason, .. } = stream.standing("alice", &none) else {
        panic!("a principal with no grants left is not live");
    };
    assert_eq!(reason, "identity_not_live");
    // A principal that never held one is not judged lapsed by an empty answer.
    let never = held();
    assert_eq!(never.standing("alice", &none), Standing::Live);
}

#[test]
fn held_announcements_are_bounded_and_deduplicated() {
    let mut stream = held();
    for n in 0..(MAX_PENDING_UPDATES + 10) {
        stream.hear(&format!("file:///{n}"));
        stream.hear(&format!("file:///{n}"));
    }
    assert_eq!(stream.updates.len(), MAX_PENDING_UPDATES);
}
