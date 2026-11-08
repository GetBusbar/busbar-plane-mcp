// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory per-owner and per-instance open-stream quotas; held streams are never evicted
//! to make room, and slots release on drop.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::raw::Raw;

use crate::tool_arrival::Refusal;

pub(crate) const MAX_STREAMS_PER_OWNER: usize = 16;
pub(crate) const MAX_STREAMS_PER_INSTANCE: usize = 4_096;

#[derive(Debug, Default)]
struct Table {
    by_owner: BTreeMap<Arc<str>, usize>,
    total: usize,
}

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

#[derive(Debug)]
pub(crate) struct Slot {
    streams: Arc<Streams>,
    owner: Arc<str>,
}

impl Streams {
    pub(crate) fn with_cap(cap: usize) -> Self {
        Streams {
            held: Mutex::new(Table::default()),
            cap,
        }
    }

    pub(crate) fn hold(self: &Arc<Self>, owner: &str) -> Option<Slot> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.total >= self.cap {
            return None;
        }
        // Share one `Arc<str>` across all active slots for this owner.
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

    pub(crate) fn held_by(&self, owner: &str) -> usize {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_owner
            .get(owner)
            .copied()
            .unwrap_or(0)
    }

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

#[derive(serde::Serialize)]
struct Reason {
    reason: &'static str,
}

pub(crate) const QUOTA_MESSAGE: &str =
    "this caller holds 16 open streams, the most one caller may hold; close one and open again";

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
