// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[derive(Clone, Debug)]
struct Deferred(usize);

impl From<String> for Deferred {
    fn from(text: String) -> Self {
        Self(text.len())
    }
}

impl ReplayData for Deferred {
    fn encoded_len(&self) -> usize {
        self.0
    }
}

#[test]
fn deferred_events_have_the_same_replay_and_eviction_charge_as_their_encoded_bytes() {
    let bounds = Bounds {
        max_session_bytes: 256,
        ..Bounds::default()
    };
    let mut eager = SessionTable::new(bounds);
    let mut lazy = ReplayTable::<Deferred>::new(bounds);
    let who = owner("alice");
    let id = eager
        .open(entropy(900), who.clone(), Revision::R2025_06_18, 0)
        .unwrap();
    assert_eq!(
        lazy.open(entropy(900), who.clone(), Revision::R2025_06_18, 0)
            .unwrap(),
        id
    );
    let stream = eager.open_stream(&id, &who, 0).unwrap();
    assert_eq!(lazy.open_stream(&id, &who, 0), Some(stream));
    let cursor = format!("{stream}-0");
    for (caller, stream) in [(owner("mallory"), stream), (who.clone(), stream + 1)] {
        assert!(lazy
            .push_prepared(
                &id,
                &caller,
                stream,
                Deferred(10),
                |_, _| -> Result<Deferred, ()> {
                    panic!("unowned history cannot prepare output storage")
                },
                1
            )
            .unwrap()
            .is_none());
    }
    for length in [80, 120, 20, 400, 15] {
        assert_eq!(
            eager.push(&id, &who, stream, &"x".repeat(length), 1),
            lazy.push_data(&id, &who, stream, Deferred(length), 1)
        );
        assert_eq!(eager.total_bytes, lazy.total_bytes);
        assert_eq!(eager.owners, lazy.owners);
        let eager = eager.replay(&id, &who, &cursor, 1).unwrap();
        let lazy = lazy.replay(&id, &who, &cursor, 1).unwrap();
        assert_eq!(eager.complete, lazy.complete);
        assert_eq!(
            eager
                .events
                .iter()
                .map(|(id, text)| (id, text.len()))
                .collect::<Vec<_>>(),
            lazy.events
                .iter()
                .map(|(id, text)| (id, text.encoded_len()))
                .collect::<Vec<_>>()
        );
    }
}

fn owner(p: &str) -> Owner {
    Owner {
        principal: p.to_string(),
        credential: "key-1".to_string(),
    }
}

fn entropy(n: u64) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[..8].copy_from_slice(&n.to_be_bytes());
    e[8] = 0xa5;
    e
}

fn open(t: &mut SessionTable, n: u64, who: &str, now: u64) -> String {
    t.open(entropy(n), owner(who), Revision::R2025_11_25, now)
        .unwrap()
}

fn small(max_sessions: usize, per: usize, total: usize) -> SessionTable {
    SessionTable::new(Bounds {
        max_sessions,
        max_owner_sessions: usize::MAX,
        max_owner_bytes: usize::MAX,
        max_session_bytes: per,
        max_total_bytes: total,
        idle_ms: 1_000,
        stream_cap: 2,
    })
}

#[test]
fn an_id_is_128_bits_of_the_callers_entropy_in_hex() {
    let mut t = SessionTable::new(Bounds::default());
    let id = open(&mut t, 7, "alice", 0);
    assert_eq!(id.len(), 32);
    assert!(id
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(&id[..16], "0000000000000007");
}

#[test]
fn zero_entropy_is_refused_and_a_live_id_is_not_minted_twice() {
    let mut t = SessionTable::new(Bounds::default());
    let r = t.open([0; 16], owner("a"), Revision::R2025_06_18, 0);
    assert_eq!(r, Err(OpenRefused::NoEntropy));
    open(&mut t, 1, "a", 0);
    let again = t.open(entropy(1), owner("b"), Revision::R2025_06_18, 0);
    assert_eq!(again, Err(OpenRefused::Collision));
}

#[test]
fn red_a_session_is_unknown_to_every_other_principal_and_credential() {
    let mut t = SessionTable::new(Bounds::default());
    let id = open(&mut t, 1, "alice", 0);
    assert_eq!(
        t.revision(&id, &owner("alice"), 1),
        Some(Revision::R2025_11_25)
    );
    assert_eq!(t.revision(&id, &owner("mallory"), 1), None);
    let other_credential = Owner {
        principal: "alice".into(),
        credential: "key-2".to_owned(),
    };
    assert_eq!(t.revision(&id, &other_credential, 1), None);
    assert!(
        !t.close(&id, &owner("mallory"), 1),
        "a foreign DELETE ends nothing"
    );
    assert_eq!(t.open_stream(&id, &owner("mallory"), 1), None);
    let stream = t.open_stream(&id, &owner("alice"), 1).unwrap();
    assert_eq!(t.push(&id, &owner("mallory"), stream, "x", 1), None);
    t.push(&id, &owner("alice"), stream, "secret", 1).unwrap();
    assert_eq!(
        t.replay(&id, &owner("mallory"), "0-0", 1),
        None,
        "a foreign resume reads nothing"
    );

    assert!(t.close(&id, &owner("alice"), 2));
    assert_eq!(t.revision(&id, &owner("alice"), 3), None);
}

#[test]
fn red_the_session_count_is_bounded_and_evicts_least_recently_used() {
    let mut t = small(3, 1 << 20, 1 << 30);
    let a = open(&mut t, 1, "p", 0);
    let b = open(&mut t, 2, "p", 1);
    let c = open(&mut t, 3, "p", 2);

    assert!(t.revision(&a, &owner("p"), 3).is_some());
    let d = open(&mut t, 4, "p", 4);
    assert_eq!(t.sessions.len(), 3);
    assert!(
        t.revision(&b, &owner("p"), 5).is_none(),
        "b was LRU and is gone"
    );
    for id in [&a, &c, &d] {
        assert!(t.revision(id, &owner("p"), 5).is_some());
    }
    for n in 10..100 {
        open(&mut t, n, "p", 6);
        assert!(t.sessions.len() <= 3);
    }
}

#[test]
fn red_a_sessions_buffer_is_bounded_in_bytes_oldest_first() {
    let mut t = small(10, 400, 1 << 30);
    let id = open(&mut t, 1, "p", 0);
    let s = t.open_stream(&id, &owner("p"), 0).unwrap();
    let base = t.total_bytes;
    let mut ids = Vec::new();
    for i in 0..50 {
        ids.push(
            t.push(&id, &owner("p"), s, &format!("{i:0>60}"), 0)
                .unwrap(),
        );
        assert!(t.total_bytes - base <= 400, "session buffer over its bound");
    }

    let r = t.replay(&id, &owner("p"), &ids[0], 0).unwrap();
    assert!(!r.complete);
    assert_eq!(r.events.last().unwrap().0, *ids.last().unwrap());
    let tail = t.replay(&id, &owner("p"), &ids[47], 0).unwrap();
    assert!(tail.complete);
    assert_eq!(tail.events.len(), 2);
}

#[test]
fn red_the_whole_table_is_bounded_in_bytes() {
    let total = 4_000;
    let mut t = small(1_000, 1 << 20, total);
    for n in 1..200 {
        let id = open(&mut t, n, "p", n);
        let s = t.open_stream(&id, &owner("p"), n).unwrap();
        t.push(&id, &owner("p"), s, &"x".repeat(300), n).unwrap();
        assert!(t.total_bytes <= total, "table over its bound at {n}");
    }
    assert!(t.sessions.len() < 200, "sessions were evicted to fit");

    let mut t = small(10, 1 << 20, total);
    let id = open(&mut t, 1, "p", 0);
    let s = t.open_stream(&id, &owner("p"), 0).unwrap();
    for _ in 0..100 {
        t.push(&id, &owner("p"), s, &"y".repeat(500), 0).unwrap();
        assert!(t.total_bytes <= total);
    }
}

#[test]
fn red_the_byte_account_returns_to_zero() {
    let mut t = small(2, 1_000, 1 << 30);
    for n in 1..20 {
        let id = open(&mut t, n, "p", n);
        let s = t.open_stream(&id, &owner("p"), n).unwrap();
        t.push(&id, &owner("p"), s, "abc", n).unwrap();
        if n % 3 == 0 {
            t.close(&id, &owner("p"), n);
        }
    }
    t.sweep(u64::MAX);
    assert!(t.sessions.is_empty());
    assert_eq!(t.total_bytes, 0, "every byte charged was given back");
}

#[test]
fn an_idle_session_expires() {
    let mut t = small(10, 1_000, 1 << 20);
    let id = open(&mut t, 1, "p", 0);
    assert!(t.revision(&id, &owner("p"), 999).is_some());
    assert!(
        t.revision(&id, &owner("p"), 1_998).is_some(),
        "the lookup refreshed it"
    );
    assert!(t.revision(&id, &owner("p"), 2_998).is_none());
    assert_eq!(t.total_bytes, 0);
}

#[test]
fn the_stream_count_is_bounded_and_a_cursor_never_crosses_to_another_stream() {
    let mut t = small(10, 10_000, 1 << 20);
    let id = open(&mut t, 1, "p", 0);
    let s0 = t.open_stream(&id, &owner("p"), 0).unwrap();
    let s1 = t.open_stream(&id, &owner("p"), 0).unwrap();
    let e0 = t.push(&id, &owner("p"), s0, "zero", 0).unwrap();
    t.push(&id, &owner("p"), s1, "one", 0).unwrap();
    let r = t.replay(&id, &owner("p"), &format!("{s0}-0"), 0).unwrap();
    assert_eq!(r.events, vec![(e0.clone(), "zero".to_string())]);

    t.open_stream(&id, &owner("p"), 0).unwrap();
    assert!(t.replay(&id, &owner("p"), &e0, 0).is_none());
    assert!(t.replay(&id, &owner("p"), "garbage", 0).is_none());
    assert!(t
        .replay(&id, &owner("mallory"), &format!("{s1}-0"), 0)
        .is_none());
}

#[test]
fn red_the_upstream_memory_is_bounded() {
    let mut u = UpstreamTable::new(3, 2_000);
    let r = |s: &str| Remembered {
        revision: Revision::R2025_06_18,
        session: Some(s.to_string()),
    };
    u.put("a", r("1"));
    u.put("b", r("2"));
    u.put("c", r("3"));
    assert!(u.get("a").is_some());
    u.put("d", r("4"));
    assert_eq!(u.entries.len(), 3);
    assert!(u.get("b").is_none(), "b was least recently used");
    for n in 0..100 {
        u.put(&format!("k{n}"), r(&"s".repeat(300)));
        assert!(u.entries.len() <= 3 && u.bytes <= 2_000);
    }
    u.put("huge", r(&"s".repeat(5_000)));
    assert!(
        u.get("huge").is_none(),
        "an entry larger than the table is not held"
    );
    for k in ["k97", "k98", "k99"] {
        u.forget(k);
    }
    assert_eq!(u.bytes, 0);
}

fn quotas(
    max_sessions: usize,
    owner_sessions: usize,
    owner_bytes: usize,
    total: usize,
) -> SessionTable {
    SessionTable::new(Bounds {
        max_sessions,
        max_owner_sessions: owner_sessions,
        max_owner_bytes: owner_bytes,
        max_session_bytes: 1 << 20,
        max_total_bytes: total,
        idle_ms: 1_000_000,
        stream_cap: 4,
    })
}

#[test]
fn red_an_owner_filling_its_cap_never_evicts_another_owners_session() {
    let mut t = quotas(4, 2, usize::MAX, usize::MAX);
    let b = open(&mut t, 100, "bob", 0);
    let a1 = open(&mut t, 1, "alice", 1);
    let _a2 = open(&mut t, 2, "alice", 2);
    for n in 3..50 {
        open(&mut t, n, "alice", n);
        assert_eq!(
            t.owner_sessions(&owner("alice")),
            2,
            "alice is held to her own cap"
        );
    }
    assert!(
        t.revision(&a1, &owner("alice"), 60).is_none(),
        "alice's oldest gave way"
    );
    assert!(
        t.revision(&b, &owner("bob"), 60).is_some(),
        "bob's session is untouched"
    );

    open(&mut t, 200, "carol", 61);
    assert_eq!(t.sessions.len(), 4);
    let refused = t.open(entropy(300), owner("dave"), Revision::R2025_11_25, 62);
    assert_eq!(refused, Err(OpenRefused::Full));
    assert!(
        t.revision(&b, &owner("bob"), 63).is_some(),
        "bob survives the table filling up"
    );
}

#[test]
fn red_an_owners_byte_pressure_never_costs_another_owner_a_stream() {
    let mut t = quotas(100, 100, 3_000, 6_000);
    let b = open(&mut t, 100, "bob", 0);
    let bs = t.open_stream(&b, &owner("bob"), 0).unwrap();
    let first = t.push(&b, &owner("bob"), bs, &"b".repeat(500), 0).unwrap();
    for n in 1..40 {
        let a = open(&mut t, n, "alice", n);
        let s = t.open_stream(&a, &owner("alice"), n).unwrap();
        t.push(&a, &owner("alice"), s, &"a".repeat(900), n).unwrap();
        assert!(
            t.owner_bytes(&owner("alice")) <= 3_000,
            "alice over her share at {n}"
        );
        assert!(t.total_bytes <= 6_000);
    }
    let r = t
        .replay(&b, &owner("bob"), "0-0", 50)
        .expect("bob's stream survives");
    assert!(r.complete, "none of bob's events was trimmed for alice");
    assert_eq!(r.events[0].0, first);
}

/// a push whose trim frees more than the pushed event cost (one older large event
/// gives way to a small one) charges the owner the difference back, never a negative amount.
#[test]
fn red_a_trim_that_frees_more_than_the_push_cost_gives_the_difference_back() {
    let mut t = small(10, 100, 1 << 30);
    let id = open(&mut t, 1, "p", 0);
    let s = t.open_stream(&id, &owner("p"), 0).unwrap();
    let base = t.owner_bytes(&owner("p"));
    t.push(&id, &owner("p"), s, &"a".repeat(60), 0).unwrap();
    assert_eq!(t.owner_bytes(&owner("p")), base + 60 + EVENT_OVERHEAD);
    t.push(&id, &owner("p"), s, &"b".repeat(10), 0).unwrap();
    assert_eq!(
        t.owner_bytes(&owner("p")),
        base + 10 + EVENT_OVERHEAD,
        "the large event was trimmed and only the small one is charged"
    );
    assert_eq!(t.total_bytes, t.owner_bytes(&owner("p")));
}

fn in_session(s: &str) -> Remembered {
    Remembered {
        revision: Revision::R2025_06_18,
        session: Some(s.to_string()),
    }
}

#[test]
fn red_two_callers_of_one_member_never_share_a_session() {
    let mut u = UpstreamTable::new(16, 1 << 16);
    let (alice, bob, open) = (
        upstream_key("fs", "alice"),
        upstream_key("fs", "bob"),
        upstream_key("fs", ""),
    );
    assert!(alice != bob && alice != open && bob != open);
    u.put(&alice, in_session("alice-session"));
    assert_eq!(u.get(&alice), Some(in_session("alice-session")));
    assert_eq!(u.get(&bob), None, "bob read alice's session");
    assert_eq!(
        u.get(&open),
        None,
        "the ungoverned chain read alice's session"
    );
    assert_eq!(
        u.next_id(&bob),
        None,
        "bob numbered requests in alice's session"
    );

    assert_ne!(upstream_key("f", "s\u{1f}x"), upstream_key("fs", "x"));
}

/// Forgetting or renegotiating one caller's upstream conversation must not replace a
/// different caller's session, nor reset the request-id sequence. This protects the existing
/// conversation isolation; it does not claim distinct upstream authorization identities.
#[test]
fn per_user_conversation_forgetting_and_renewal_preserve_other_callers() {
    let mut table = UpstreamTable::new(16, 1 << 16);
    let bob = upstream_key("fs", "bob");
    let joe = upstream_key("fs", "joe");
    let bob_other_server = upstream_key("git", "bob");
    table.put(&bob, in_session("bob-old"));
    table.put(&joe, in_session("joe-session"));
    table.put(&bob_other_server, in_session("bob-git"));
    let old_id = table.next_id(&bob).expect("Bob's original session");
    let joe_id = table.next_id(&joe).expect("Joe's session");

    table.forget(&bob);
    assert_eq!(table.get(&bob), None);
    assert_eq!(table.next_id(&bob), None);
    assert_eq!(table.get(&joe), Some(in_session("joe-session")));
    assert_eq!(table.get(&bob_other_server), Some(in_session("bob-git")));

    table.put(&bob, in_session("bob-new"));
    assert_eq!(table.get(&bob), Some(in_session("bob-new")));
    let renewed_id = table.next_id(&bob).expect("Bob's replacement session");
    assert!(renewed_id > old_id && renewed_id > joe_id);
    assert_eq!(table.get(&joe), Some(in_session("joe-session")));
    let next_joe_id = table.next_id(&joe).expect("Joe's session still exists");
    assert!(next_joe_id > renewed_id);
    assert_eq!(table.get(&bob_other_server), Some(in_session("bob-git")));
    assert_eq!(table.get(&upstream_key("fs", "")), None);
}

/// EVERY REQUEST IN A SESSION TAKES ITS OWN ID: the numbering never repeats
/// while the session is remembered and survives the session being remembered again; a stateless
/// memory numbers nothing. a shared round id.
#[test]
fn red_every_request_in_a_session_takes_its_own_id() {
    let mut u = UpstreamTable::new(16, 1 << 16);
    let k = upstream_key("fs", "alice");
    u.put(&k, in_session("s1"));
    let ids: Vec<u64> = (0..50).map(|_| u.next_id(&k).unwrap()).collect();
    let distinct: std::collections::BTreeSet<u64> = ids.iter().copied().collect();
    assert_eq!(distinct.len(), ids.len(), "an id repeated in one session");
    assert!(ids.iter().all(|id| *id >= SESSION_FIRST_ID));

    u.put(&k, in_session("s1"));
    let next = u.next_id(&k).unwrap();
    assert!(
        !distinct.contains(&next),
        "the same session reissued id {next}"
    );

    u.put(&k, in_session("s2"));
    assert!(u.next_id(&k).is_some_and(|id| id > next));

    let s = upstream_key("st", "alice");
    u.put(
        &s,
        Remembered {
            revision: Revision::R2026_07_28,
            session: None,
        },
    );
    assert_eq!(u.next_id(&s), None);
    u.forget(&k);
    assert_eq!(u.next_id(&k), None);
}

/// NO ID IS ISSUED TWICE BY AN INSTANCE, whatever becomes of its memory: a remembered session
/// evicted and remembered again, one forgotten and opened anew, and the id a call carried into a
/// session the upstream then forgot (a `404` re-initialize keeps it for the new session) are all
/// numbered from one counter that only goes up. each session counted from the first id
/// again, so the re-put session and the re-initialized one reissued ids already in flight.
#[test]
fn red_no_id_is_issued_twice_whatever_becomes_of_the_memory() {
    let mut u = UpstreamTable::new(1, 1 << 16);
    let k = upstream_key("fs", "alice");
    let mut issued = std::collections::BTreeSet::new();
    let take = |u: &mut UpstreamTable, issued: &mut std::collections::BTreeSet<u64>, n: usize| {
        for _ in 0..n {
            let id = u.next_id(&k).expect("a session is remembered");
            assert!(issued.insert(id), "id {id} was issued twice");
        }
    };
    u.put(&k, in_session("s1"));
    take(&mut u, &mut issued, 3);

    u.put(&upstream_key("other", "bob"), in_session("o1"));
    assert_eq!(u.next_id(&k), None, "evicted");
    u.put(&k, in_session("s1"));
    take(&mut u, &mut issued, 3);

    let carried = u.next_id(&k).expect("an id");
    assert!(issued.insert(carried));
    u.forget(&k);
    u.put(&k, in_session("s2"));
    take(&mut u, &mut issued, 3);

    let drawn = u.take_id();
    assert!(issued.insert(drawn), "id {drawn} was issued twice");
}

/// LIVE WORK IS NEVER EVICTED. An owner at its session cap whose every session holds a live
/// stream is refused its next open ([`OpenRefused::OwnerFull`]) rather than losing one; with one of
/// them idle, that one gives way. A session at its cursor cap whose every cursor a live stream
/// reads refuses the next stream rather than dropping the oldest; a cursor no stream reads any
/// more gives way. the open evicted the least recently used session, live stream and all, and
/// the seventeenth stream dropped the first one's cursor.
#[test]
fn red_a_session_or_cursor_a_live_stream_reads_is_never_evicted() {
    let mut t = quotas(100, 2, usize::MAX, usize::MAX);
    let a = open(&mut t, 1, "alice", 0);
    let b = open(&mut t, 2, "alice", 1);
    let sa = t.open_stream(&a, &owner("alice"), 2).unwrap();
    let sb = t.open_stream(&b, &owner("alice"), 3).unwrap();
    assert!(t.hold_stream(&a, sa) && t.hold_stream(&b, sb));
    let refused = t.open(entropy(3), owner("alice"), Revision::R2025_11_25, 4);
    assert_eq!(refused, Err(OpenRefused::OwnerFull));
    assert!(
        t.revision(&a, &owner("alice"), 5).is_some(),
        "a's live stream survives"
    );
    assert!(
        t.revision(&b, &owner("alice"), 5).is_some(),
        "b's live stream survives"
    );

    t.release_stream(&b, sb);
    open(&mut t, 4, "alice", 6);
    assert!(
        t.revision(&a, &owner("alice"), 7).is_some(),
        "the live session stays"
    );
    assert!(
        t.revision(&b, &owner("alice"), 7).is_none(),
        "the idle one gave way"
    );

    let s = open(&mut t, 5, "bob", 8);
    let cursors: Vec<u32> = (0..4)
        .map(|_| t.open_stream(&s, &owner("bob"), 9).unwrap())
        .collect();
    for c in &cursors {
        assert!(t.hold_stream(&s, *c));
    }
    let first = t.push(&s, &owner("bob"), cursors[0], "kept", 10).unwrap();
    assert_eq!(
        t.open_stream(&s, &owner("bob"), 11),
        None,
        "refused at the cap"
    );
    let r = t.replay(&s, &owner("bob"), &format!("{}-0", cursors[0]), 12);
    assert_eq!(
        r.map(|r| r.events),
        Some(vec![(first, "kept".to_string())]),
        "the first stream's cursor survives"
    );

    t.release_stream(&s, cursors[0]);
    assert!(t.open_stream(&s, &owner("bob"), 13).is_some());
    assert!(t
        .replay(&s, &owner("bob"), &format!("{}-0", cursors[0]), 14)
        .is_none());
}

#[test]
fn held_stream_prevents_idle_expiration_until_released() {
    let mut table = SessionTable::new(Bounds {
        idle_ms: 10,
        ..Bounds::default()
    });
    let who = owner("alice");
    let id = table
        .open(entropy(901), who.clone(), Revision::R2025_06_18, 0)
        .unwrap();
    let stream = table.open_stream(&id, &who, 0).unwrap();
    assert!(table.hold_stream(&id, stream));
    assert_eq!(table.sweep(20), 0);
    assert_eq!(table.revision(&id, &who, 20), Some(Revision::R2025_06_18));
    table.release_stream(&id, stream);
    assert_eq!(table.sweep(30), 1);
}
