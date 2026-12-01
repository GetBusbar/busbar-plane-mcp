// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Retention, source custody and release of a held session stream.

use std::sync::Arc;

use super::*;
use crate::stream_quota::Streams;

const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn stream() -> Held {
    Held::new(
        Arc::new(Streams::default()).hold("alice").unwrap(),
        0,
        NONCE.into(),
    )
}

fn visible(server: Option<&str>) -> BTreeMap<String, Option<String>> {
    BTreeMap::from([("file:///a".into(), server.map(str::to_owned))])
}

#[test]
fn only_the_immutable_route_can_supply_a_pending_update() {
    let mut stream = stream();
    let subs = crate::sessions::Subs::of(&["file:///a", "file:///b"]);
    let grants = visible(Some("fs"));
    stream.hear("file:///a");
    assert_eq!(stream.pending(), None);
    assert_eq!(
        stream.register(&subs, &grants).as_deref(),
        Some("fs\nfile:///a")
    );
    stream.hear("file:///b");
    assert_eq!(stream.pending(), None);
    stream.hear("file:///a");
    stream.hear("file:///a");
    let update = stream.pending().unwrap();
    assert_eq!(stream.pending(), None);
    assert!(update.allowed(&subs, &grants));
    assert!(!update.allowed(&crate::sessions::Subs::default(), &grants));
    assert!(!update.allowed(&subs, &visible(Some("other"))));
    assert!(!update.allowed(&subs, &visible(None)));
    assert!(!update.allowed(&subs, &BTreeMap::new()));
    assert!(Resource::new("fs\nsub", "uri").is_none());
    assert!(Resource::new("fs", "sub\nuri").is_none());
    assert!(Resource::new("fs", &"x".repeat(126)).is_none());
}

#[test]
fn quiet_ticks_and_grant_lapse() {
    let mut stream = stream();
    assert!(!stream.keepalive_due(1));
    assert!(stream.keepalive_due(KEEPALIVE_NS));
    stream.wrote(KEEPALIVE_NS);
    assert!(!stream.keepalive_due(KEEPALIVE_NS + 1));
    assert_eq!(stream.standing("alice", &BTreeMap::new()), Standing::Live);
    let grants = BTreeMap::from([("mcp_server", BTreeMap::from([("fs".to_owned(), true)]))]);
    assert_eq!(stream.standing("alice", &grants), Standing::Live);
    assert!(matches!(
        stream.standing("alice", &BTreeMap::new()),
        Standing::Lapsed { .. }
    ));
}

#[test]
fn each_writer_prunes_only_its_own_window_and_never_wraps() {
    let mut stream = stream();
    for n in 1..=64 {
        assert_eq!(stream.stamp(), Some((n, None)));
    }
    assert_eq!(stream.stamp(), Some((65, Some(1))));
    stream.next_event = Some(u64::MAX);
    assert_eq!(stream.stamp(), Some((u64::MAX, Some(u64::MAX - 64))));
    assert_eq!(stream.stamp(), None);
}

#[test]
fn only_complete_modern_ids_select_a_retained_stream() {
    assert_eq!(
        parse_event_id(&format!(" {NONCE}-7 ")),
        Some((NONCE.into(), 7))
    );
    assert_eq!(
        parse_event_id(&format!("{NONCE}-{}", u64::MAX)),
        Some((NONCE.into(), u64::MAX))
    );
    for id in [
        "",
        "1234-1",
        "../-1",
        &format!("{NONCE}-0"),
        &format!("{NONCE}-7-"),
        &format!("{NONCE}-18446744073709551616"),
    ] {
        assert_eq!(parse_event_id(id), None);
    }
}

#[test]
fn replay_is_sorted_bounded_and_decodes_only_scoped_versioned_rows() {
    let prefix = replay_prefix("s1", NONCE);
    let key = |n| event_key("s1", NONCE, n);
    let source = Resource::new("fs", "file:///a").unwrap();
    let value = source.encode();
    let mut rows: Vec<_> = (4..=100).rev().map(|n| (key(n), value.clone())).collect();
    rows.extend([
        (key(1), value.clone()),
        (key(2), source.event_bytes(Some((NONCE, 2)))),
        (key(3), b"\x01fs\nuri\nmore".to_vec()),
        (event_key("s2", NONCE, 3), value.clone()),
        (format!("{prefix}3"), value.clone()),
        (event_key("s1", "foreign", 3), value),
    ]);
    let hits = || rows.iter().map(|(k, v)| (k.as_bytes(), v.as_slice()));
    let replay = replayed(hits(), &prefix, 1);
    assert_eq!(
        replay.keys().copied().collect::<Vec<_>>(),
        (4..68).collect::<Vec<_>>()
    );
    assert_eq!(replay[&4], source);
    assert!(replayed(hits(), &prefix, u64::MAX).is_empty());
}
