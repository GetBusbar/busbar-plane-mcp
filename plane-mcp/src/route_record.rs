// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The record every route states (plane kind, route record): what the key is judged against,
//! whether money moves, whether the route keeps state per caller, and the challenge its
//! protocol's specification requires on a 401. Every field is stated for every route; nothing is
//! a default. Core refuses a plane whose route leaves one out, so a route cannot be declared
//! without its admission. Who may call is the route's `D_ROUTE` caller class; what admits a
//! caller is core's binding of the route, never the plane's.
//!
//! This file is the same in every plane: it is the wire layout, not the plane's choices. The
//! choices are the plane's route table.

/// `D_ROUTE_ADMISSION`: four little-endian words (route, scope, money, callers), then the walk
/// kind as text (empty when the scope has no walk).
pub(crate) const D_ROUTE_ADMISSION: u16 = 0x019A;
/// `D_ROUTE_CHALLENGE`: two words (route, zero), then the challenge text.
pub(crate) const D_ROUTE_CHALLENGE: u16 = 0x019B;

const SCOPE_NONE: u32 = 1;
const SCOPE_WALK: u32 = 2;
const SCOPE_SELECTED: u32 = 4;
const MONEY_NONE: u32 = 1;
const MONEY_UNIT: u32 = 2;
const CALLERS_SHARED: u32 = 1;
const CALLERS_DISTINCT: u32 = 2;

/// What the key is judged against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Nothing, said outright.
    None,
    /// The name the plane hands core's walk is judged under this kind.
    Walk(&'static str),
    /// The plane selects finer resources from the request (the route's `D_ROUTE_RESOURCES`
    /// kinds) and core judges each.
    Selected,
    /// Both.
    WalkAndSelected(&'static str),
}

/// Whether money moves on the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Money {
    None,
    /// A unit: limits and money run, and a 2xx before money was admitted is this plane's fault.
    Unit,
}

/// Whether the route keeps state per caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Callers {
    Shared,
    /// Served under every chain: for the anonymous caller core keys its state by the handle the
    /// session states (HANDLE: the session id), never by the subject every anonymous caller shares.
    Distinct,
}

/// One route's admission, as its plane states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub scope: Scope,
    pub money: Money,
    pub callers: Callers,
    /// The fixed `WWW-Authenticate` text of this route's 401. `{public_url}` is replaced by core,
    /// once, at mount, with this instance's configured public URL.
    pub challenge: Option<&'static str>,
}

impl Admission {
    /// A principal's request that core's walk judges under `kind` and that opens a unit.
    pub(crate) const fn walk(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::Unit,
            callers: Callers::Shared,
            challenge: None,
        }
    }

    /// A listing core builds from what the key may see under `kind`; no money.
    pub(crate) const fn listing(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::None,
            callers: Callers::Shared,
            challenge: None,
        }
    }

    /// A principal's request judged against nothing, with a unit.
    pub(crate) const fn principal() -> Self {
        Self {
            scope: Scope::None,
            money: Money::Unit,
            callers: Callers::Shared,
            challenge: None,
        }
    }

    /// Scope none and money none: a public, optional, signed or operator route, and a
    /// principal's route that moves no money.
    pub(crate) const fn free() -> Self {
        Self {
            scope: Scope::None,
            money: Money::None,
            callers: Callers::Shared,
            challenge: None,
        }
    }

    pub(crate) const fn distinct(mut self) -> Self {
        self.callers = Callers::Distinct;
        self
    }

    pub(crate) const fn challenged(mut self, challenge: &'static str) -> Self {
        self.challenge = Some(challenge);
        self
    }

    /// The body of this route's `D_ROUTE_ADMISSION` item.
    pub(crate) fn item(&self, route: u32) -> Vec<u8> {
        let (scope, kind) = match self.scope {
            Scope::None => (SCOPE_NONE, ""),
            Scope::Walk(kind) => (SCOPE_WALK, kind),
            Scope::Selected => (SCOPE_SELECTED, ""),
            Scope::WalkAndSelected(kind) => (SCOPE_WALK | SCOPE_SELECTED, kind),
        };
        let money = match self.money {
            Money::None => MONEY_NONE,
            Money::Unit => MONEY_UNIT,
        };
        let callers = match self.callers {
            Callers::Shared => CALLERS_SHARED,
            Callers::Distinct => CALLERS_DISTINCT,
        };
        let mut body = Vec::with_capacity(16 + kind.len());
        for word in [route, scope, money, callers] {
            body.extend_from_slice(&word.to_le_bytes());
        }
        body.extend_from_slice(kind.as_bytes());
        body
    }

    /// The body of this route's `D_ROUTE_CHALLENGE` item, when it declares one.
    pub(crate) fn challenge_item(&self, route: u32) -> Option<Vec<u8>> {
        let challenge = self.challenge?;
        let mut body = Vec::with_capacity(8 + challenge.len());
        body.extend_from_slice(&route.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(challenge.as_bytes());
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_admission_item_is_four_words_and_the_walk_kind() {
        let body = Admission::walk("pool").item(7);
        assert_eq!(&body[..4], &7u32.to_le_bytes());
        assert_eq!(&body[4..8], &SCOPE_WALK.to_le_bytes());
        assert_eq!(&body[8..12], &MONEY_UNIT.to_le_bytes());
        assert_eq!(&body[12..16], &CALLERS_SHARED.to_le_bytes());
        assert_eq!(&body[16..], b"pool");
        let free = Admission::free().item(1);
        assert_eq!(free.len(), 16);
        assert_eq!(&free[4..8], &SCOPE_NONE.to_le_bytes());
        assert_eq!(&free[8..12], &MONEY_NONE.to_le_bytes());
        let stateful = Admission::walk("mcp_server").distinct().item(2);
        assert_eq!(&stateful[12..16], &CALLERS_DISTINCT.to_le_bytes());
    }

    #[test]
    fn a_challenge_item_only_where_one_is_declared() {
        assert_eq!(Admission::principal().challenge_item(3), None);
        let body = Admission::principal()
            .challenged("Bearer")
            .challenge_item(3)
            .unwrap();
        assert_eq!(&body[..4], &3u32.to_le_bytes());
        assert_eq!(&body[4..8], &[0; 4]);
        assert_eq!(&body[8..], b"Bearer");
    }
}
