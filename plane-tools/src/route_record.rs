// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The record every route states (plane kind, route record): what the key is judged against,
//! whether money moves, whether the route keeps state per caller, and the challenge its
//! protocol's specification requires on a 401. Every field is stated for every route; nothing is
//! a default. Core refuses a plane whose route leaves one out, so a route cannot be declared
//! without its admission. Who may call is the route's `D_ROUTE_CALLER` class; what admits a
//! caller is core's binding of the route, never the plane's. The SDK's `route1::write_route`
//! writes the route, this record and the class together (`describe::route_records`).
//!
//! This file is the same in every plane: it is the wire layout, not the plane's choices. The
//! choices are the plane's route table.

use busbar_plugin_abi::vocab::route1::{
    RouteAdmissionRec, CALLERS_DISTINCT, CALLERS_SHARED, MONEY_NONE, MONEY_UNIT, SCOPE_NONE,
    SCOPE_WALK,
};

/// `D_ROUTE_CHALLENGE`: two words (route, zero), then the challenge text.
pub(crate) const D_ROUTE_CHALLENGE: u16 = 0x019B;
/// What the key is judged against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Nothing, said outright.
    None,
    /// The name the plane hands core's walk is judged under this kind.
    Walk(&'static str),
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

    /// The fixed record of this route's `D_ROUTE_ADMISSION` item (its tail is [`Self::walk_kind`]).
    pub(crate) const fn rec(&self, route: u32) -> RouteAdmissionRec {
        RouteAdmissionRec {
            route,
            scope: match self.scope {
                Scope::None => SCOPE_NONE,
                Scope::Walk(_) => SCOPE_WALK,
            },
            money: match self.money {
                Money::None => MONEY_NONE,
                Money::Unit => MONEY_UNIT,
            },
            callers: match self.callers {
                Callers::Shared => CALLERS_SHARED,
                Callers::Distinct => CALLERS_DISTINCT,
            },
        }
    }

    /// The kind the walk is judged under: the `D_ROUTE_ADMISSION` tail, empty when the scope has no walk.
    pub(crate) const fn walk_kind(&self) -> &'static str {
        match self.scope {
            Scope::None => "",
            Scope::Walk(kind) => kind,
        }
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
    fn the_admission_record_is_four_words_and_the_walk_kind() {
        let walk = Admission::walk("pool");
        assert_eq!(
            walk.rec(7),
            RouteAdmissionRec {
                route: 7,
                scope: SCOPE_WALK,
                money: MONEY_UNIT,
                callers: CALLERS_SHARED,
            }
        );
        assert_eq!(walk.walk_kind(), "pool");
        let free = Admission::free();
        assert_eq!(
            free.rec(1),
            RouteAdmissionRec {
                route: 1,
                scope: SCOPE_NONE,
                money: MONEY_NONE,
                callers: CALLERS_SHARED,
            }
        );
        assert_eq!(free.walk_kind(), "");
        let stateful = Admission::walk("mcp_server").distinct().rec(2);
        assert_eq!(stateful.callers, CALLERS_DISTINCT);
    }

    #[test]
    fn a_challenge_item_only_where_one_is_declared() {
        assert_eq!(Admission::free().challenge_item(3), None);
        let body = Admission::free()
            .challenged("Bearer")
            .challenge_item(3)
            .unwrap();
        assert_eq!(&body[..4], &3u32.to_le_bytes());
        assert_eq!(&body[4..8], &[0; 4]);
        assert_eq!(&body[8..], b"Bearer");
    }
}
