// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STREAM QUOTAS: how many held streams one caller keeps open at once on this instance, across every kind
//! the plane holds (a session's `GET` stream, the `2024-11-05` event stream, a `subscriptions/listen` on HTTP),
//! and how many the instance holds for all callers together. A caller at its bound, or any caller once the
//! instance is at its own, is refused its next one; no held stream is ever ended to make room. A held stream is
//! a core session the plane cannot enumerate, so the count is the plane instance's own, kept in memory and
//! released when the stream's session ends (the [`Slot`] drops with it).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::raw::Raw;

use crate::tool_arrival::Refusal;

/// The most streams one owner holds open at once.
pub(crate) const MAX_STREAMS_PER_OWNER: usize = 16;

/// The most streams the instance holds open at once, every owner together.
pub(crate) const MAX_STREAMS_PER_INSTANCE: usize = 4_096;

#[derive(Debug, Default)]
struct Table {
    /// Each owner's count, under the one copy of its name its slots share.
    by_owner: BTreeMap<Arc<str>, usize>,
    total: usize,
}

/// The streams held now, by owner and in all.
#[derive(Debug)]
pub(crate) struct Streams {
    held: Mutex<Table>,
    cap: usize,
}

impl Default for Streams {
    fn default() -> Self {
        Streams::with_cap(MAX_STREAMS_PER_INSTANCE)
    }
}

/// One held stream's place in the quotas: released when it drops.
#[derive(Debug)]
pub(crate) struct Slot {
    streams: Arc<Streams>,
    owner: Arc<str>,
}

impl Streams {
    /// A table whose instance-wide bound is `cap` (the instance's is [`MAX_STREAMS_PER_INSTANCE`]).
    pub(crate) fn with_cap(cap: usize) -> Self {
        Streams {
            held: Mutex::new(Table::default()),
            cap,
        }
    }

    /// Take a place for one more stream of `owner`, or `None` when it holds the most it may or the instance
    /// holds the most it may.
    pub(crate) fn hold(self: &Arc<Self>, owner: &str) -> Option<Slot> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.total >= self.cap {
            return None;
        }
        // The owner's name is copied once, when its first stream is held; its slots share that copy.
        let owner = match held.by_owner.get_key_value(owner) {
            Some((_, count)) if *count >= MAX_STREAMS_PER_OWNER => return None,
            Some((name, _)) => Arc::clone(name),
            None => Arc::from(owner),
        };
        *held.by_owner.entry(Arc::clone(&owner)).or_insert(0) += 1;
        held.total += 1;
        Some(Slot {
            streams: Arc::clone(self),
            owner,
        })
    }

    /// How many streams `owner` holds now.
    pub(crate) fn held_by(&self, owner: &str) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_owner
            .get(owner)
            .copied()
            .unwrap_or(0)
    }

    /// How many streams the instance holds now.
    /// How many owners the table keeps an entry for (each entry holds the owner's name).
    #[cfg(test)]
    pub(crate) fn owners(&self) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_owner
            .len()
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    /// The refusal of `owner`'s next stream, once [`Self::hold`] said no: its own quota when it is the one
    /// full, otherwise the instance's.
    pub(crate) fn refusal_for(&self, owner: &str, id: Option<Raw>) -> Refusal {
        if self.held_by(owner) >= MAX_STREAMS_PER_OWNER {
            refusal(id)
        } else {
            instance_refusal(id)
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.streams.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.by_owner.get_mut(&self.owner) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.by_owner.remove(&self.owner);
            }
            held.total = held.total.saturating_sub(1);
        }
    }
}

/// The `data` of a stream refusal: why, in the audit's word.
#[derive(serde::Serialize)]
struct Reason {
    reason: &'static str,
}

/// The sentence of a stream past its owner's quota, [`MAX_STREAMS_PER_OWNER`] spelled out (a test holds the two together).
pub(crate) const QUOTA_MESSAGE: &str =
    "this caller holds 16 open streams, the most one caller may hold; close one and open again";

/// The refusal of a stream past its owner's quota.
pub(crate) fn refusal(id: Option<Raw>) -> Refusal {
    Refusal {
        status: 429,
        id,
        code: crate::codec::CODE_REFUSED,
        message: QUOTA_MESSAGE.into(),
        data: Some(Raw::of(&Reason {
            reason: "stream_quota",
        })),
    }
}

/// The refusal of a stream while the instance holds the most it may: no caller's is ended for it, so this
/// one is told to come back later.
pub(crate) fn instance_refusal(id: Option<Raw>) -> Refusal {
    Refusal {
        status: 503,
        id,
        code: crate::codec::CODE_REFUSED,
        message: "this deployment holds the most open streams it keeps; try again later".into(),
        data: Some(Raw::of(&Reason {
            reason: "stream_cap",
        })),
    }
}

#[cfg(test)]
#[path = "tests/stream_quota_tests.rs"]
mod tests;
