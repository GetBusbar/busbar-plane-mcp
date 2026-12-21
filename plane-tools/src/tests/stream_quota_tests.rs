// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use super::*;

#[test]
fn the_seventeenth_stream_of_an_owner_is_refused_and_evicts_no_other() {
    let streams = Arc::new(Streams::default());
    let held: Vec<Slot> = (0..MAX_STREAMS_PER_OWNER)
        .map(|_| streams.hold("alice").expect("within the quota"))
        .collect();
    assert_eq!(MAX_STREAMS_PER_OWNER, 16);
    assert!(streams.hold("alice").is_none(), "the next is refused");
    assert_eq!(streams.held_by("alice"), 16, "none was ended for it");
    drop(held);
}

#[test]
fn another_owner_is_unaffected_by_a_full_one() {
    let streams = Arc::new(Streams::default());
    let _full: Vec<Slot> = (0..MAX_STREAMS_PER_OWNER)
        .map(|_| streams.hold("alice").expect("within the quota"))
        .collect();
    let bob = streams.hold("bob");
    assert!(bob.is_some());
    assert_eq!(streams.held_by("bob"), 1);
}

#[test]
fn a_streams_place_is_released_when_it_ends() {
    let streams = Arc::new(Streams::default());
    let slots: Vec<Slot> = (0..MAX_STREAMS_PER_OWNER)
        .map(|_| streams.hold("alice").expect("within the quota"))
        .collect();
    drop(slots);
    assert_eq!(streams.held_by("alice"), 0);
    assert!(streams.hold("alice").is_some(), "a place is free again");
}

#[test]
fn the_refusal_is_a_429_that_names_the_quota() {
    let refusal = refusal(Some(crate::raw::Raw::of(&busbar_plugin_sdk::json::json!(
        7
    ))));
    assert_eq!(refusal.status, 429);
    assert_eq!(
        refusal.data.as_ref().unwrap().to_value()["reason"],
        "stream_quota"
    );
}

#[test]
fn the_instance_holds_at_most_its_cap_across_owners() {
    assert_eq!(MAX_STREAMS_PER_INSTANCE, 4_096);
    let streams = Arc::new(Streams::with_cap(3));
    let a = streams.hold("alice").expect("one");
    let _b = streams.hold("bob").expect("two");
    let _c = streams.hold("carol").expect("three");
    assert_eq!(streams.held(), 3);
    assert!(streams.hold("dave").is_none(), "the instance is full");
    assert!(
        streams.hold("alice").is_none(),
        "for an owner under its own quota too"
    );
    let refused = streams.refusal_for(
        "dave",
        Some(crate::raw::Raw::of(&busbar_plugin_sdk::json::json!(1))),
    );
    assert_eq!(refused.status, 503);
    assert_eq!(
        refused.data.as_ref().unwrap().to_value()["reason"],
        "stream_cap"
    );
    assert_eq!(streams.held(), 3, "none was ended for it");
    drop(a);
    assert_eq!(streams.held(), 2);
    assert!(streams.hold("dave").is_some(), "a place is free again");
}

#[test]
fn the_default_instance_admits_its_exact_aggregate_quota() {
    let streams = Arc::new(Streams::default());
    let slots: Vec<_> = (0..MAX_STREAMS_PER_INSTANCE)
        .map(|i| {
            streams
                .hold(&format!("owner-{}", i / MAX_STREAMS_PER_OWNER))
                .expect("within both limits")
        })
        .collect();
    assert!(streams.hold("new owner").is_none());
    drop(slots);
    assert!(streams.hold("new owner").is_some());
}

#[test]
fn an_owner_at_its_quota_is_refused_in_the_quotas_words() {
    let streams = Arc::new(Streams::default());
    let _held: Vec<Slot> = (0..MAX_STREAMS_PER_OWNER)
        .map(|_| streams.hold("alice").expect("within the quota"))
        .collect();
    let refused = streams.refusal_for("alice", None);
    assert_eq!(refused.status, 429);
    assert_eq!(
        refused.data.as_ref().unwrap().to_value()["reason"],
        "stream_quota"
    );
}

#[test]
fn the_quota_sentence_names_the_quota() {
    assert_eq!(
        super::QUOTA_MESSAGE,
        format!(
            "this caller holds {} open streams, the most one caller may hold; close one and open again",
            super::MAX_STREAMS_PER_OWNER
        )
    );
}

#[test]
fn an_owners_kept_name_is_released_with_its_last_stream() {
    let streams = std::sync::Arc::new(super::Streams::with_cap(8));
    let first = streams.hold("erin").expect("held");
    let second = streams.hold("erin").expect("held");
    assert_eq!(streams.owners(), 1);
    drop(first);
    assert_eq!(streams.owners(), 1, "one stream still held");
    drop(second);
    assert_eq!(streams.owners(), 0, "the name goes with the last stream");
    assert_eq!(streams.held(), 0);
}
