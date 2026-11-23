// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The roots epoch as a record: a caller announcing its roots moved writes a fresh random epoch under its
//! own scope; every ask state is sealed under the epoch read when it was minted, so a roots answer sealed
//! under an older epoch is refused as stale (`ask`'s rule, `state_stale_roots`).

use crate::roots::{announces, epoch, moved, KEY, TTL_S};

#[test]
fn a_caller_that_never_moved_its_roots_is_at_epoch_zero() {
    assert_eq!(epoch(&[]), 0);
    assert_eq!(
        epoch(&[1, 2, 3]),
        0,
        "a record shorter than an epoch is none"
    );
}

#[test]
fn moving_the_roots_writes_a_nonzero_epoch_that_reads_back() {
    for random in [[0u8; 8], [7; 8], [0xff; 8]] {
        let written = moved(random);
        assert_ne!(
            epoch(&written),
            0,
            "zero is the epoch of a caller that never moved"
        );
    }
    assert_ne!(epoch(&moved([1; 8])), epoch(&moved([2; 8])));
}

#[test]
fn only_the_roots_list_changed_notification_moves_the_epoch() {
    for (method, expected) in [
        ("notifications/roots/list_changed", true),
        ("notifications/initialized", false),
        ("roots/list", false),
    ] {
        let message = crate::raw::Raw::of(&busbar_contract::json::json!({
            "jsonrpc":"2.0", "method":method
        }));
        assert_eq!(announces(method, &message), expected);
    }
}

#[test]
fn the_epoch_record_outlives_every_ask_state_sealed_under_the_one_before() {
    assert_eq!(KEY, "roots_epoch");
    const { assert!(TTL_S >= 2 * crate::ask::DEFAULT_TTL_SECS) };
}
