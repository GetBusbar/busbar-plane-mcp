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
pub(crate) const TTL_S: u64 = crate::tool_tasks::TASK_RELAY_TTL_SECS + crate::ask::DEFAULT_TTL_SECS;

/// The caller-scoped roots row as observed during admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observed {
    Missing,
    Present([u8; 8]),
    Malformed,
}

impl Observed {
    pub(crate) fn read(record: &[u8]) -> Self {
        record.try_into().map_or(Self::Malformed, Self::Present)
    }

    /// A lookup miss can stand for epoch zero, subject to the commit's absence check.
    pub(crate) fn epoch(self) -> Option<u64> {
        match self {
            Self::Missing => Some(0),
            Self::Present(bytes) => Some(u64::from_le_bytes(bytes)),
            Self::Malformed => None,
        }
    }

    /// Establish a fresh positive anchor on absence, or compare an inherited answer exactly.
    pub(crate) fn bind(
        self,
        inherited: Option<u64>,
        fresh: impl FnOnce() -> Option<[u8; 8]>,
    ) -> Result<Binding, crate::ask::Rejected> {
        use crate::ask::Rejected;
        match self {
            Self::Missing if inherited.is_none() => {
                let epoch = u64::from_le_bytes(moved(fresh().ok_or(Rejected::Unavailable)?));
                Ok(Binding {
                    expected: Predicate::Absent,
                    epoch,
                })
            }
            Self::Present(bytes) => {
                let epoch = u64::from_le_bytes(bytes);
                if epoch == 0 || inherited.is_some_and(|old| old != epoch) {
                    return Err(Rejected::StaleRoots);
                }
                Ok(Binding {
                    expected: Predicate::Equals(bytes),
                    epoch,
                })
            }
            Self::Malformed => Err(Rejected::Unavailable),
            Self::Missing => Err(Rejected::StaleRoots),
        }
    }

    /// The predicate that pins the observed epoch through redemption.
    pub(crate) fn predicate(
        self,
        sealed: Option<u64>,
    ) -> Result<Option<Predicate>, crate::ask::Rejected> {
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        match self {
            Self::Missing if sealed == 0 => Ok(Some(Predicate::Absent)),
            Self::Present(bytes) if sealed == u64::from_le_bytes(bytes) => {
                Ok(Some(Predicate::Equals(bytes)))
            }
            Self::Malformed => Err(crate::ask::Rejected::Unavailable),
            _ => Err(crate::ask::Rejected::StaleRoots),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Predicate {
    Absent,
    Equals([u8; 8]),
}

/// Compare and renew this caller's marker in the same transaction as the dependent state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) expected: Predicate,
    pub(crate) epoch: u64,
}

impl Binding {
    pub(crate) fn check(
        self,
        ops: &mut impl crate::tool_tasks::Ops,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        match self.expected {
            Predicate::Absent => ops.pred_absent(format_args!("{KEY}")),
            Predicate::Equals(bytes) => ops.pred_equals(format_args!("{KEY}"), &bytes),
        }
    }

    pub(crate) fn renew(
        self,
        ops: &mut impl crate::tool_tasks::Ops,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        ops.put(format_args!("{KEY}"), &self.epoch.to_le_bytes(), TTL_S)
    }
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
