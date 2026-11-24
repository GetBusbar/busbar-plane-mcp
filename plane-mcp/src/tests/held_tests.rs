// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A session's held stream: it says an update of a subscribed uri the caller may read, only that, says it is
//! alive when quiet, ends when its permission lapses, and registers for each uri the
//! session subscribes to as it subscribes.

use std::sync::Arc;

use busbar_contract::json::json;

use super::*;
use crate::stream_quota::Streams;
use crate::subscribe::KEEPALIVE_NS;

fn held() -> Held {
    let streams = Arc::new(Streams::default());
    Held::new(streams.hold("alice").expect("a place"), 0)
}

fn watchable() -> BTreeMap<&'static str, Option<&'static str>> {
    BTreeMap::from([
        ("file:///a", Some("fs")),
        ("file:///b", Some("fs")),
        ("file:///both", None),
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
    assert_eq!(tick.updates, ["file:///a"]);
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
    assert!(tick.updates.is_empty());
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
    let live = BTreeMap::from([("mcp_tool", BTreeMap::from([("fs".to_owned(), true)]))]);
    stream.note_grants(&live);
    assert_eq!(stream.standing("alice", &live), Standing::Live);
    let none = BTreeMap::from([("mcp_tool", BTreeMap::from([("fs".to_owned(), false)]))]);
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

/// A held stream's events carry ids (`<nonce>-<n>`, numbered from 1, or from the event after the last a
/// reconnecting client saw), and the 65th event makes the first give way from the replay records.
#[test]
fn a_held_streams_events_are_numbered_and_the_oldest_gives_way() {
    let mut stream = held().numbered("ab12".to_owned(), 1);
    assert_eq!(stream.nonce(), "ab12");
    assert_eq!(stream.stamp(), (1, None));
    for n in 2..=REPLAY_MAX {
        assert_eq!(stream.stamp(), (n, None));
    }
    assert_eq!(stream.stamp(), (REPLAY_MAX + 1, Some(1)));
    let mut resumed = held().numbered("ab12".to_owned(), 8);
    assert_eq!(
        resumed.stamp().0,
        8,
        "a resumed stream numbers on after the last event seen"
    );
    assert_eq!(held().nonce(), "", "a stream not numbered carries no ids");
}

/// An event is written with its id ahead of its data, and kept under a key ordered by its number.
#[test]
fn an_event_carries_its_id_and_is_kept_under_an_ordered_key() {
    let frame = json!({"jsonrpc": "2.0", "method": "notifications/resources/updated", "params": {"uri": "file:///a"}});
    let record = event_record("file:///a", "ab12", 7, 300).unwrap();
    let expected = format!(
        "id: ab12-7\nevent: message\ndata: {}\n\n",
        String::from_utf8(crate::codec::json(&frame)).unwrap()
    );
    assert_eq!(&record[8..], expected.as_bytes());
    assert_eq!(&record[..8], &300_u64.to_be_bytes());
    let event = std::str::from_utf8(&record[8..]).unwrap();
    assert!(event.starts_with("id: ab12-7\nevent: message\ndata: {"));
    assert!(event.ends_with("\n\n"));
    assert_eq!(
        event_key("s1", "ab12", 7),
        "sev/s1/ab12/00000000000000000007"
    );
    assert!(event_key("s1", "ab12", 7) < event_key("s1", "ab12", 10));
    assert!(event_key("s1", "ab12", 7).starts_with(&replay_prefix("s1", "ab12")));
}

/// Only an id this plane wrote names a stream: anything else replays nothing.
#[test]
fn a_last_event_id_names_a_stream_only_when_this_plane_wrote_it() {
    assert_eq!(parse_event_id("ab12-7"), Some(("ab12".to_owned(), 7)));
    assert_eq!(parse_event_id(" ab12-7 "), Some(("ab12".to_owned(), 7)));
    for foreign in [
        "",
        "7",
        "ab12-",
        "-7",
        "AB12-7",
        "ab12-x",
        "../x-1",
        "ab12-7-",
        &format!("{}-1", "a".repeat(33)),
    ] {
        assert_eq!(parse_event_id(foreign), None, "{foreign:?}");
    }
}

/// A reconnection is replayed every kept event after the last it saw, in order, and nothing of another
/// stream or session.
#[test]
fn a_reconnection_is_replayed_what_followed_its_last_event_in_order() {
    let prefix = replay_prefix("s1", "ab12");
    let k = |n: u64| event_key("s1", "ab12", n).into_bytes();
    let other = event_key("s1", "ffff", 9).into_bytes();
    let elsewhere = event_key("s2", "ab12", 9).into_bytes();
    let (k5, k6, k9, k7) = (k(5), k(6), k(9), k(7));
    let hits: Vec<(&[u8], &[u8])> = vec![
        (&k9, b"nine"),
        (&k5, b"five"),
        (&other, b"other"),
        (&k7, b"seven"),
        (&elsewhere, b"elsewhere"),
        (&k6, b"six"),
    ];
    let replay = replay_records(hits, &prefix)
        .into_iter()
        .filter(|(n, _)| *n > 6)
        .map(|(_, value)| value);
    assert!(replay.eq([b"seven".as_slice(), b"nine".as_slice()]));
}

#[test]
fn a_long_subscribed_uri_has_a_routable_member_scoped_key() {
    let uri = format!("file:///{}", "a".repeat(240));
    let watchable = BTreeMap::from([(uri.as_str(), Some("fs"))]);
    let tick = held().step(1, &subs(&[&uri]), &watchable, &Standing::Live);
    assert_eq!(tick.register, vec![signal_key("fs", &uri)]);
    assert!(tick.register[0].len() <= 128);
    assert_ne!(tick.register[0], signal_key("other", &uri));
    assert_ne!(tick.register[0], signal_key("fs", &format!("{uri}b")));
}

#[test]
fn an_oversized_uri_does_not_displace_an_admissible_update() {
    let mut stream = held();
    stream.hear("file:///a");
    for i in 0..MAX_PENDING_UPDATES {
        stream.hear(&format!(
            "{i}{}",
            "x".repeat(crate::sessions::MAX_URI_BYTES)
        ));
    }
    assert_eq!(stream.updates.len(), 1);
    assert_eq!(
        stream.updates.front().map(String::as_str),
        Some("file:///a")
    );
}
