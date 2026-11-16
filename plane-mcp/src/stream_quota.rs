// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PER-OWNER STREAM QUOTA: how many held streams one caller keeps open at once on this instance, across
//! every kind the plane holds (a session's `GET` stream, the `2024-11-05` event stream, a `subscriptions/listen`
//! on HTTP). A caller at the bound is refused its next one; no held stream is ever ended to make room. A held
//! stream is a core session the plane cannot enumerate, so the count is the plane instance's own, kept in
//! memory and released when the stream's session ends (the [`Slot`] drops with it).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::tool_arrival::Refusal;

/// The most streams one owner holds open at once.
pub(crate) const MAX_STREAMS_PER_OWNER: usize = 16;

/// The streams held now, by owner.
#[derive(Debug, Default)]
pub(crate) struct Streams {
    held: Mutex<BTreeMap<String, usize>>,
}

/// One held stream's place in the quota: released when it drops.
#[derive(Debug)]
pub(crate) struct Slot {
    streams: Arc<Streams>,
    owner: String,
}

impl Streams {
    /// Take a place for one more stream of `owner`, or `None` when it holds the most it may.
    pub(crate) fn hold(self: &Arc<Self>, owner: &str) -> Option<Slot> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let count = held.entry(owner.to_owned()).or_insert(0);
        if *count >= MAX_STREAMS_PER_OWNER {
            return None;
        }
        *count += 1;
        Some(Slot {
            streams: Arc::clone(self),
            owner: owner.to_owned(),
        })
    }

    /// How many streams `owner` holds now.
    pub(crate) fn held_by(&self, owner: &str) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(owner)
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self.streams.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.owner) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.owner);
            }
        }
    }
}

/// The refusal of a stream past its owner's quota.
pub(crate) fn refusal(id: Option<serde_json::Value>) -> Refusal {
    Refusal {
        status: 429,
        id,
        code: crate::codec::CODE_REFUSED,
        message: format!(
            "this caller holds {MAX_STREAMS_PER_OWNER} open streams, the most one caller may hold; \
             close one and open again"
        ),
        data: Some(json!({ "reason": "stream_quota" })),
    }
}

#[cfg(test)]
#[path = "tests/stream_quota_tests.rs"]
mod tests;
