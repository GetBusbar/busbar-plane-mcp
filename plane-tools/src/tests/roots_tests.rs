// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The roots epoch as a record: a caller announcing its roots moved writes a fresh random epoch under its
//! own scope; every ask state is sealed under the epoch read when it was minted, so a roots answer sealed
//! under an older epoch is refused as stale (`ask`'s rule, `state_stale_roots`).

use busbar_plugin_sdk::plane::{tag, CommitRec};
use busbar_plugin_sdk::records::{commit, tag as generic, RecDelRec, RecPredRec, Records, Reply};

use crate::ask::Rejected;
use crate::roots::{announces, moved, Observed, Predicate, KEY, TTL_S};

#[test]
fn a_caller_that_never_moved_its_roots_is_at_epoch_zero() {
    assert_eq!(Observed::Missing.epoch(), Some(0));
    assert_eq!(
        Observed::Missing.predicate(Some(0)),
        Ok(Some(Predicate::Absent))
    );
    assert_eq!(
        Observed::Missing.predicate(Some(1)),
        Err(Rejected::StaleRoots)
    );
    let zero = 0u64.to_le_bytes();
    assert_eq!(
        Observed::read(&zero).predicate(Some(0)),
        Ok(Some(Predicate::Equals(zero)))
    );
}

#[test]
fn a_malformed_roots_hit_cannot_supply_a_bound_predicate() {
    for value in [&[][..], &[1, 2, 3][..], &[1; 9][..]] {
        let observed = Observed::read(value);
        assert_eq!(observed, Observed::Malformed);
        assert_eq!(observed.epoch(), None);
        assert_eq!(observed.predicate(Some(0)), Err(Rejected::Unavailable));
        assert_eq!(observed.predicate(Some(1)), Err(Rejected::Unavailable));
        assert_eq!(observed.predicate(None), Ok(None));
    }
}

#[test]
fn moving_the_roots_writes_a_nonzero_epoch_that_reads_back() {
    for random in [[0u8; 8], [7; 8], [0xff; 8]] {
        let written = moved(random);
        let observed = Observed::read(&written);
        let epoch = observed.epoch().unwrap();
        assert_ne!(epoch, 0, "zero is the epoch of a caller that never moved");
        assert_eq!(
            observed.predicate(Some(epoch)),
            Ok(Some(Predicate::Equals(written)))
        );
        assert_eq!(observed.predicate(Some(0)), Err(Rejected::StaleRoots));
    }
    assert_ne!(
        Observed::read(&moved([1; 8])),
        Observed::read(&moved([2; 8]))
    );
}

#[test]
fn ask_redemption_writes_ordered_caller_scoped_predicates_before_the_delete() {
    let epoch = moved([7; 8]);
    for (predicate, expected) in [
        (None, None),
        (
            Some(Predicate::Absent),
            Some((commit::PRED_ABSENT, &[][..])),
        ),
        (
            Some(Predicate::Equals(epoch)),
            Some((commit::PRED_EQUALS, epoch.as_slice())),
        ),
    ] {
        let mut answer = Reply::new();
        crate::wire::commit_redeem(&mut answer, 17, "ask/fixture", predicate).unwrap();
        let mut intents = Records::new(answer.as_bytes());
        let record = intents.next().unwrap().unwrap();
        assert_eq!(record.tag, tag::COMMIT);
        assert!(intents.next().is_none());
        let (head, tail) = record.pod_tail::<CommitRec>().unwrap();
        assert_eq!(head.check, 17);

        let mut ops = Records::new(tail);
        let present = ops.next().unwrap().unwrap();
        assert_eq!(present.tag, generic::REC_PRED);
        let (head, key) = present.pod_tail::<RecPredRec>().unwrap();
        assert_eq!(head.flags, commit::PRED_PRESENT | commit::REC_CALLER);
        assert_eq!(head.key_len, 11);
        assert_eq!(key, b"ask/fixture");
        if let Some((flags, bytes)) = expected {
            let roots = ops.next().unwrap().unwrap();
            assert_eq!(roots.tag, generic::REC_PRED);
            let (head, tail) = roots.pod_tail::<RecPredRec>().unwrap();
            assert_eq!(head.flags, flags | commit::REC_CALLER);
            assert_eq!(head.key_len, u32::try_from(KEY.len()).unwrap());
            let (key, value) = tail.split_at(KEY.len());
            assert_eq!(key, KEY.as_bytes());
            assert_eq!(value, bytes);
        }
        let delete = ops.next().unwrap().unwrap();
        assert_eq!(delete.tag, generic::REC_DEL);
        let (head, key) = delete.pod_tail::<RecDelRec>().unwrap();
        assert_eq!(head.flags, commit::REC_CALLER);
        assert_eq!(key, b"ask/fixture");
        assert!(ops.next().is_none());
    }
}

#[test]
fn only_the_roots_list_changed_notification_moves_the_epoch() {
    for (method, expected) in [
        ("notifications/roots/list_changed", true),
        ("notifications/initialized", false),
        ("roots/list", false),
    ] {
        let message = crate::raw::Raw::of(&busbar_plugin_sdk::json::json!({
            "jsonrpc":"2.0", "method":method
        }));
        assert_eq!(announces(method, &message), expected);
    }
}

#[test]
fn the_epoch_record_outlives_every_ask_state_sealed_under_the_one_before() {
    assert_eq!(KEY, "roots_epoch");
    const { assert!(TTL_S > crate::tool_tasks::TASK_RELAY_TTL_SECS) };
}

#[test]
fn dependent_asks_establish_and_refresh_the_same_positive_anchor() {
    let first = Observed::Missing.bind(None, || Some([0; 8])).unwrap();
    assert_eq!(first.expected, Predicate::Absent);
    assert_ne!(first.epoch, 0);
    let present = Observed::read(&first.epoch.to_le_bytes());
    let renewed = present.bind(Some(first.epoch), || None).unwrap();
    assert_eq!(
        renewed.expected,
        Predicate::Equals(first.epoch.to_le_bytes())
    );
    assert_eq!(renewed.epoch, first.epoch);
    assert_eq!(
        Observed::Missing.bind(Some(first.epoch), || None),
        Err(Rejected::StaleRoots)
    );
    assert_eq!(present.bind(Some(7), || None), Err(Rejected::StaleRoots));
    assert_eq!(
        Observed::Malformed.bind(None, || None),
        Err(Rejected::Unavailable)
    );
}
