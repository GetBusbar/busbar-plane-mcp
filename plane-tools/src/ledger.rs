// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic ledger record (SDK rc.2, owner rulings X3/M2): a plugin states `{thing, count}` in any answer,
//! additive per answer; core sums per request and posts once at request end. Money is not in the plane ABI:
//! the plane names what it counted, core's rate card prices it. The words are the engine's
//! (`busbar_plugin_abi::records::{tag, ledger}`, `Writer::put_ledger`, `Describe::ledger`); this module adds
//! only the plugin's own policy: a zero count states no row, and a running total is stated as its growth.

#![allow(dead_code, unused_imports)]

pub(crate) use busbar_plugin_abi::records::ledger::{
    valid_thing, LD_PRICE_OPTIONAL, LU_TRUNCATED, LU_UNREADABLE, THING_MAX,
};
pub(crate) use busbar_plugin_abi::records::tag::{D_LEDGER, D_LEDGER_SUM, LEDGER, LEDGER_UNREAD};
use busbar_plugin_abi::records::{Full, Writer};

/// One `LEDGER` row: `count` more of `thing` in this answer. A zero count adds nothing, so it states nothing (a
/// gap is `LEDGER_UNREAD`, never a zero row).
pub(crate) fn put<W: Writer + ?Sized>(out: &mut W, thing: &str, count: u64) -> Result<(), Full> {
    debug_assert!(valid_thing(thing), "{thing:?}");
    if count == 0 {
        return Ok(());
    }
    out.put_ledger(thing, count)
}

/// The answer's one `LEDGER_UNREAD` mark.
pub(crate) fn put_unread<W: Writer + ?Sized>(out: &mut W, reason: u8) -> Result<(), Full> {
    out.put_ledger_unread(reason)
}

/// A running total the plugin keeps, stated as ledger deltas: the first statement carries the whole total, a
/// later one only what grew since the last statement, and a total that did not grow states nothing. The stated
/// mark moves only once the row is written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stated(Option<u64>);

impl Stated {
    /// State `total` of `thing` as its growth since the last statement.
    pub(crate) fn put<W: Writer + ?Sized>(
        &mut self,
        out: &mut W,
        thing: &str,
        total: u64,
    ) -> Result<(), Full> {
        let delta = match self.0 {
            None => total,
            Some(stated) if total > stated => total - stated,
            Some(_) => return Ok(()),
        };
        put(out, thing, delta)?;
        self.0 = Some(total);
        Ok(())
    }
}

/// A `LEDGER` row body read back as (thing, count); `None` when it is not one.
#[cfg(test)]
pub(crate) fn row(body: &[u8]) -> Option<(&str, u64)> {
    let count = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
    if body.get(8..16)? != [0u8; 8] {
        return None;
    }
    let thing = core::str::from_utf8(&body[16..]).ok()?;
    valid_thing(thing).then_some((thing, count))
}

/// A `D_LEDGER` body read back as (thing, flags).
#[cfg(test)]
pub(crate) fn decl(body: &[u8]) -> Option<(&str, u32)> {
    let flags = u32::from_le_bytes(body.get(..4)?.try_into().ok()?);
    if body.get(4..8)? != [0u8; 4] {
        return None;
    }
    let thing = core::str::from_utf8(&body[8..]).ok()?;
    valid_thing(thing).then_some((thing, flags))
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_abi::records::{Fixed, Records, Reply};

    fn rows(bytes: &[u8]) -> Vec<(String, u64)> {
        Records::new(bytes)
            .map(|r| r.expect("framed"))
            .filter(|r| r.tag == LEDGER)
            .map(|r| {
                let (thing, count) = row(r.body).expect("a LEDGER row");
                (thing.to_owned(), count)
            })
            .collect()
    }

    /// The engine's numbers and layouts (mr/sdk-ledger), as this plugin reads them back.
    #[test]
    fn the_rows_are_the_engine_layout() {
        assert_eq!(
            (D_LEDGER, D_LEDGER_SUM, LEDGER, LEDGER_UNREAD),
            (0x0050, 0x0051, 0x0061, 0x0062)
        );
        assert_eq!((LD_PRICE_OPTIONAL, LU_UNREADABLE, LU_TRUNCATED), (1, 1, 2));
        let mut out = Reply::new();
        put(&mut out, "tokens.out", 7).expect("room");
        put(&mut out, "tokens.in", 0).expect("room");
        assert_eq!(rows(out.as_bytes()), [("tokens.out".to_owned(), 7)]);
        let long = "a".repeat(THING_MAX + 1);
        for bad in ["", "Tokens", "a b", long.as_str()] {
            assert!(!valid_thing(bad), "{bad:?}");
        }
    }

    /// A running total is stated as its growth: the whole total first, then only what grew, nothing when it
    /// did not grow, and no zero row.
    #[test]
    fn a_running_total_is_stated_as_deltas() {
        let mut stated = Stated::default();
        let mut out = Reply::new();
        stated.put(&mut out, "bytes", 0).expect("room");
        assert!(
            rows(out.as_bytes()).is_empty(),
            "a zero total states no row"
        );
        for total in [5, 5, 12, 12, 13] {
            stated.put(&mut out, "bytes", total).expect("room");
        }
        assert_eq!(
            rows(out.as_bytes()),
            [
                ("bytes".to_owned(), 5),
                ("bytes".to_owned(), 7),
                ("bytes".to_owned(), 1)
            ]
        );
    }

    /// Each total's mark moves with its own row: an answer that takes one row and fills leaves the other
    /// total unstated, and the next answer states only it.
    #[test]
    fn a_partly_filled_answer_leaves_only_the_rest_to_state() {
        let mut one = Reply::new();
        put(&mut one, "sent", 5).expect("room");
        let mut room = vec![0u8; one.as_bytes().len()];
        let (mut sent, mut received) = (Stated::default(), Stated::default());
        let mut partial = Fixed::new(&mut room);
        sent.put(&mut partial, "sent", 5).expect("room");
        assert!(received.put(&mut partial, "received", 9).is_err());
        let taken = partial.len();
        let mut next = Reply::new();
        sent.put(&mut next, "sent", 5).expect("room");
        received.put(&mut next, "received", 9).expect("room");
        let mut all = rows(&room[..taken]);
        all.extend(rows(next.as_bytes()));
        assert_eq!(all, [("sent".to_owned(), 5), ("received".to_owned(), 9)]);
    }
}
