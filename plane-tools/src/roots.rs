// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ROOTS EPOCH, AS A RECORD. A caller announcing `notifications/roots/list_changed` moves its epoch; an
//! ask state that carries a roots answer is sealed under the epoch read when it was minted and stops
//! verifying once the epoch has moved (`ask`'s `state_stale_roots`). The plane keeps no counter of its own:
//! the epoch is one record in the caller's scope, a fresh random word each time the roots move (no
//! read-modify-write is needed to move it), and a caller with no record is at epoch 0.

/// The record key of a caller's roots epoch (the caller's scope, core adds it).
pub(crate) const KEY: &str = "roots_epoch";

/// How long the record stands: past every ask state sealed under the epoch before it.
pub(crate) const TTL_S: u64 = 2 * crate::ask::DEFAULT_TTL_SECS;

/// The epoch a record holds: its first eight bytes; a missing or short record is epoch 0.
pub(crate) fn epoch(record: &[u8]) -> u64 {
    record
        .first_chunk::<8>()
        .map_or(0, |word| u64::from_le_bytes(*word))
}

/// The record that moves the epoch, from eight random bytes (never zero: zero is "never moved").
pub(crate) fn moved(random: [u8; 8]) -> [u8; 8] {
    (u64::from_le_bytes(random) | 1).to_le_bytes()
}

/// Whether a notification with a validated envelope announces that the caller's roots moved.
pub(crate) fn announces(method: &str, message: &crate::raw::Raw) -> bool {
    if method != crate::ask::NOTIFY_ROOTS_LIST_CHANGED {
        return false;
    }
    let Some(params) = crate::checks::member(message.as_bytes(), "params") else {
        return true;
    };
    params.first() == Some(&b'{')
        && crate::checks::member(params, "_meta").is_none_or(|meta| meta.first() == Some(&b'{'))
}
