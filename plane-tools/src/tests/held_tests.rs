// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use super::*;
use crate::stream_quota::Streams;

const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn stream() -> Held {
    Held::new(
        Arc::new(Streams::default()).hold("alice").unwrap(),
        0,
        NONCE.into(),
        0,
    )
}

/// Servers `fs` and `git`, which publish `file:///a` to `file:///y` and `git:///a`.
fn announced() -> Announced {
    let mut book = Book::default();
    let uris = |scheme: &str| {
        ('a'..='y')
            .map(|name| (format!("{scheme}:///{name}"), 0))
            .collect()
    };
    for (server, scheme) in [("fs", "file"), ("git", "git")] {
        book.servers.insert(
            server.into(),
            ByServer {
                lists: [0; 3],
                uris: uris(scheme),
            },
        );
    }
    Announced {
        book: Mutex::new(book),
    }
}

fn visible(server: Option<&str>) -> BTreeMap<String, Option<String>> {
    ('a'..='y')
        .map(|name| (format!("file:///{name}"), server.map(str::to_owned)))
        .collect()
}

/// P1-25: every subscribed resource is watched, those subscribed after the stream opened included.
#[test]
fn a_stream_is_told_of_every_resource_its_session_subscribes_to() {
    let (mut stream, announced) = (stream(), announced());
    let grants = visible(Some("fs"));
    let one = crate::sessions::Subs::of(&["file:///a"]);
    announced.updated("fs", "file:///a");
    stream.gather(&announced, &one, &grants, announced.last());
    let first = stream.batch();
    assert_eq!(first, [Resource::new("fs", "file:///a").unwrap()]);
    assert!(stream.batch().is_empty(), "told once");

    let both = crate::sessions::Subs::of(&["file:///a", "file:///b"]);
    announced.updated("fs", "file:///b");
    announced.updated("fs", "file:///a");
    announced.updated("fs", "file:///a");
    announced.updated("fs", "file:///c");
    stream.gather(&announced, &both, &grants, announced.last());
    assert_eq!(
        stream.batch(),
        [
            Resource::new("fs", "file:///a").unwrap(),
            Resource::new("fs", "file:///b").unwrap(),
        ]
    );
    stream.gather(&announced, &both, &grants, announced.last());
    assert!(stream.batch().is_empty(), "nothing new was announced");
}

/// An update announced while permission was being asked is heard again by the next round.
#[test]
fn an_update_during_a_round_is_never_lost() {
    let (mut stream, announced) = (stream(), announced());
    let grants = visible(Some("fs"));
    let subs = crate::sessions::Subs::of(&["file:///a"]);
    let upto = announced.last();
    announced.updated("fs", "file:///a");
    stream.gather(&announced, &crate::sessions::Subs::default(), &grants, upto);
    assert!(stream.batch().is_empty());
    stream.gather(&announced, &subs, &grants, announced.last());
    assert_eq!(stream.batch().len(), 1);
}

#[test]
fn a_batch_is_bounded_and_the_rest_waits_its_turn() {
    let (mut stream, announced) = (stream(), announced());
    let names: Vec<String> = ('a'..='y').map(|name| format!("file:///{name}")).collect();
    let uris: Vec<&str> = names.iter().map(String::as_str).collect();
    let subs = crate::sessions::Subs::of(&uris);
    for uri in &uris {
        announced.updated("fs", uri);
    }
    stream.gather(&announced, &subs, &visible(Some("fs")), announced.last());
    let (first, second) = (stream.batch(), stream.batch());
    assert_eq!((first.len(), second.len()), (BATCH, uris.len() - BATCH));
    assert!(first.iter().all(|resource| !second.contains(resource)));
}

#[test]
fn only_the_one_visible_publisher_of_a_uri_can_update_it() {
    let subs = crate::sessions::Subs::of(&["file:///a"]);
    for (grants, told) in [
        (visible(Some("fs")), 1),
        (visible(Some("git")), 0),
        (visible(None), 0),
        (BTreeMap::new(), 0),
    ] {
        let (mut stream, announced) = (stream(), announced());
        announced.updated("fs", "file:///a");
        stream.gather(&announced, &subs, &grants, announced.last());
        assert_eq!(stream.batch().len(), told, "{grants:?}");
    }
    let resource = Resource::new("fs", "file:///a").unwrap();
    assert!(resource.allowed(&subs, &visible(Some("fs"))));
    assert!(!resource.allowed(&crate::sessions::Subs::default(), &visible(Some("fs"))));
    assert!(!resource.allowed(&subs, &visible(Some("other"))));
    assert!(!resource.allowed(&subs, &visible(None)));
    assert!(Resource::new("fs\nsub", "uri").is_none());
    assert!(Resource::new("fs", "sub\nuri").is_none());
}

/// P2-25: a uri a session may subscribe to is one its stream can be told of.
#[test]
fn a_uri_as_long_as_a_subscription_may_be_is_watched_and_replayed() {
    let uri = "u".repeat(crate::sessions::MAX_URI_BYTES);
    let resource = Resource::new("fs", &uri).expect("watched");
    assert_eq!(Resource::decode(&resource.encode()), Some(resource));
    assert!(Resource::new("fs", &"u".repeat(MAX_RESOURCE_BYTES)).is_none());
}

/// P2-4: a list change is heard only from a server the caller is granted.
#[test]
fn a_list_change_is_told_only_to_callers_granted_its_server() {
    let announced = announced();
    let before = announced.last();
    announced.list_changed("git", 0);
    announced.list_changed("fs", 2);
    assert_eq!(
        announced.lists_since(before, |server| server == "fs"),
        [false, false, true]
    );
    assert_eq!(announced.lists_since(before, |_| true), [true, false, true]);
    assert_eq!(
        announced.lists_since(announced.last(), |_| true),
        [false; 3]
    );
}

/// An upstream cannot grow the book: what the configuration does not name is dropped.
#[test]
fn an_announcement_of_anything_unpublished_is_not_kept() {
    let announced = announced();
    announced.updated("fs", "file:///zz");
    announced.updated("nobody", "file:///a");
    announced.list_changed("nobody", 0);
    announced.list_changed("fs", 3);
    assert_eq!(announced.last(), 0);
    assert!(!announced.updated_since(0, "fs", "file:///zz"));
    announced.book(|book| assert_eq!(book.servers.len(), 2));
}

/// P2-26: a resumed stream numbers on from the highest event its caller may hold.
#[test]
fn a_resumed_stream_continues_its_numbering() {
    let mut stream = stream();
    stream.resume(7);
    assert_eq!(stream.stamp(2), Some(8));
    assert_eq!(stream.stamp(1), Some(10));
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
        assert_eq!(stream.stamp(1), Some(n));
        assert_eq!(outlived(n), None);
    }
    assert_eq!((stream.stamp(1), outlived(65)), (Some(65), Some(1)));
    stream.next_event = Some(u64::MAX - 1);
    assert_eq!(stream.stamp(1), Some(u64::MAX - 1));
    assert_eq!(stream.stamp(1), None);
    assert_eq!(stream.stamp(1), None);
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
