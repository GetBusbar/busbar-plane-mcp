// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Caller-scoped roots epoch record. `notifications/roots/list_changed` writes a fresh non-zero
//! random word (no RMW needed), invalidating ask states sealed under older epochs; absence is epoch 0.

pub(crate) const KEY: &str = "roots_epoch";

/// Must outlive every ask state sealed under a prior epoch.
pub(crate) const TTL_S: u64 = crate::tool_tasks::TASK_RELAY_TTL_SECS + crate::ask::DEFAULT_TTL_SECS;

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

    pub(crate) fn epoch(self) -> Option<u64> {
        match self {
            Self::Missing => Some(0),
            Self::Present(bytes) => Some(u64::from_le_bytes(bytes)),
            Self::Malformed => None,
        }
    }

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) expected: Predicate,
    pub(crate) epoch: u64,
}

impl Binding {
    pub(crate) fn check(
        self,
        ops: &mut impl crate::tool_tasks::Ops,
    ) -> Result<(), busbar_plugin_sdk::fail::Fail> {
        match self.expected {
            Predicate::Absent => ops.pred_absent(format_args!("{KEY}")),
            Predicate::Equals(bytes) => ops.pred_equals(format_args!("{KEY}"), &bytes),
        }
    }

    pub(crate) fn renew(
        self,
        ops: &mut impl crate::tool_tasks::Ops,
    ) -> Result<(), busbar_plugin_sdk::fail::Fail> {
        ops.put(format_args!("{KEY}"), &self.epoch.to_le_bytes(), TTL_S)
    }
}

/// Produces a non-zero epoch token (0 is reserved for an unmoved caller).
pub(crate) fn moved(random: [u8; 8]) -> [u8; 8] {
    (u64::from_le_bytes(random) | 1).to_le_bytes()
}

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
