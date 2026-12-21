// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Recorded commit operations and predicates for task store tests.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pred {
    Absent,
    Equals(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Pred(String, Pred),
    Put(String, Vec<u8>, u64),
    Del(String),
}
