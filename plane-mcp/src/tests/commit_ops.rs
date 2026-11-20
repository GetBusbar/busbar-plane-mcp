// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operation lists a COMMIT was once written from (`wire::commit_ops`' input, deleted with it): the tests'
//! oracle input and the record of what a task step asked for.

/// A predicate of an [`Op::Pred`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pred {
    /// The key holds nothing.
    Absent,
    /// The key holds exactly these bytes.
    Equals(Vec<u8>),
}

/// One operation of a `COMMIT`, every key in the caller's scope. Predicates come first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Hold only if the key satisfies the predicate.
    Pred(String, Pred),
    /// Write `value` under the key, expiring after `ttl_s` seconds.
    Put(String, Vec<u8>, u64),
    /// Delete the key.
    Del(String),
}
