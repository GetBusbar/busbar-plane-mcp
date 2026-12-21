// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Route admission wire records; every field is stated explicitly because core rejects omitted fields.

use busbar_plugin_sdk::vocab::route1::{
    RouteAdmissionRec, CALLERS_DISTINCT, CALLERS_SHARED, MONEY_NONE, MONEY_UNIT, SCOPE_NONE,
    SCOPE_WALK,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    None,
    Walk(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Money {
    None,
    /// Requires unit/limit admission before returning 2xx.
    Unit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Callers {
    Shared,
    /// For anonymous callers, core keys state by session handle rather than the shared subject.
    Distinct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub scope: Scope,
    pub money: Money,
    pub callers: Callers,
}

impl Admission {
    pub(crate) const fn walk(kind: &'static str) -> Self {
        Self {
            scope: Scope::Walk(kind),
            money: Money::Unit,
            callers: Callers::Shared,
        }
    }

    pub(crate) const fn free() -> Self {
        Self {
            scope: Scope::None,
            money: Money::None,
            callers: Callers::Shared,
        }
    }

    pub(crate) const fn distinct(mut self) -> Self {
        self.callers = Callers::Distinct;
        self
    }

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

    pub(crate) const fn walk_kind(&self) -> &'static str {
        match self.scope {
            Scope::None => "",
            Scope::Walk(kind) => kind,
        }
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
}
