// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! COUNT PROBES FOR THE PLANE'S OWN SINGLE-PATH REPEATS (SINGLE-PATH §2.9, §8).
//!
//! The plane derives each input of a step once and carries it forward. A site that derives one
//! of those inputs calls [`tick`] with its [`Derive`] id; a test opens a [`Scope`] on its thread,
//! drives the step, and reads how often each input was derived. The shape is core's
//! `busbar_contract::stage_probe`, kept crate-local: outside `cfg(test)` [`tick`] is an empty
//! inline function and no counter, thread-local or scope type exists in the build.

/// One derivation the plane owns. Counted where it is computed, never where a carried answer is
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Derive {
    /// The caller's arrival body parsed into a document (SP-P1).
    CallerBody,
    /// A call's arguments serialized and digested (SP-P2).
    ArgumentsDigest,
    /// A per-user connection's discovery key derived for a step (SP-P4).
    DiscoveryKey,
    /// The host's clock crossed for a reading (SP-P10).
    HostClock,
}

#[cfg(test)]
impl Derive {
    /// Every id, in counter order (declaration order).
    const ALL: [Derive; 4] = [
        Derive::CallerBody,
        Derive::ArgumentsDigest,
        Derive::DiscoveryKey,
        Derive::HostClock,
    ];

    const fn slot(self) -> usize {
        self as usize
    }
}

/// Count one derivation in the current thread's [`Scope`], if one is open. Outside `cfg(test)`
/// this compiles to nothing.
#[inline(always)]
pub(crate) fn tick(derive: Derive) {
    #[cfg(test)]
    counting::tick(derive);
    #[cfg(not(test))]
    let _ = derive;
}

#[cfg(test)]
pub(crate) use counting::Scope;

#[cfg(test)]
mod counting {
    use super::Derive;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Row = [std::cell::Cell<u32>; Derive::ALL.len()];

    thread_local! {
        static CURRENT: RefCell<Option<Rc<Row>>> = const { RefCell::new(None) };
    }

    pub(super) fn tick(derive: Derive) {
        CURRENT.with(|current| {
            if let Some(row) = current.borrow().as_ref() {
                let cell = &row[derive.slot()];
                cell.set(cell.get().saturating_add(1));
            }
        });
    }

    /// One step's counters. Opening a scope makes it current on this thread until it drops.
    pub(crate) struct Scope {
        row: Rc<Row>,
        previous: Option<Rc<Row>>,
    }

    impl Scope {
        /// Open a fresh, zeroed scope and make it current on this thread.
        #[must_use]
        pub(crate) fn open() -> Self {
            let row: Rc<Row> = Rc::new(std::array::from_fn(|_| std::cell::Cell::new(0)));
            let previous = CURRENT.with(|current| current.replace(Some(Rc::clone(&row))));
            Self { row, previous }
        }

        /// How often `derive` was counted in this scope so far.
        #[must_use]
        pub(crate) fn count(&self, derive: Derive) -> u32 {
            self.row[derive.slot()].get()
        }
    }

    impl Drop for Scope {
        fn drop(&mut self) {
            let previous = self.previous.take();
            CURRENT.with(|current| *current.borrow_mut() = previous);
        }
    }
}
