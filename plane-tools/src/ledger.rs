// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic ledger record (SDK rc.2, owner rulings X3/M2): a plugin states `{thing, count}` in any answer,
//! additive per answer; core sums per request and posts once at request end. Money is not in the plane ABI:
//! the plane names what it counted, core's rate card prices it.
//!
//! LOCAL ADAPTER. The pinned `busbar-plugin-abi` does not carry the ledger names yet. At the re-pin this file
//! goes and its users name `busbar_plugin_abi::records::{tag::{D_LEDGER, D_LEDGER_SUM, LEDGER, LEDGER_UNREAD},
//! ledger::{LD_PRICE_OPTIONAL, LU_UNREADABLE, LU_TRUNCATED}}` and `Writer::put_ledger` / `put_ledger_unread`.
//! Numbers and layouts here are the engine's (`LedgerRec { count: u64, _r: u64 }` + thing,
//! `LedgerDeclRec { flags: u32, _r: u32 }` + thing).

#![allow(dead_code)]

use busbar_plugin_abi::records::{Full, Writer};

/// Describe: one ledger thing this plugin may state (`LedgerDeclRec` + thing).
pub(crate) const D_LEDGER: u16 = 0x0050;
/// Describe: a named sum of declared things (the old `D_UNIT_SUM` body grammar).
pub(crate) const D_LEDGER_SUM: u16 = 0x0051;
/// Answer: one ledger row (`LedgerRec` + thing), additive.
pub(crate) const LEDGER: u16 = 0x0061;
/// Answer: one reason byte, at most once per answer.
pub(crate) const LEDGER_UNREAD: u16 = 0x0062;
/// `LedgerDeclRec.flags`: a present rate card may leave this thing unpriced (else price-required).
pub(crate) const LD_PRICE_OPTIONAL: u32 = 1;
/// `LEDGER_UNREAD` reasons.
pub(crate) const LU_UNREADABLE: u8 = 1;
pub(crate) const LU_TRUNCATED: u8 = 2;
/// The longest thing.
pub(crate) const THING_MAX: usize = 64;

/// A thing in the engine's grammar: `[a-z0-9_.:]{1,64}`.
pub(crate) fn valid_thing(thing: &str) -> bool {
    (1..=THING_MAX).contains(&thing.len())
        && thing
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b':'))
}

/// One `D_LEDGER` item body. Describe runs once per load, so the body is an owned buffer.
pub(crate) fn decl_body(thing: &str, flags: u32) -> Vec<u8> {
    debug_assert!(valid_thing(thing), "{thing:?}");
    let mut body = Vec::with_capacity(8 + thing.len());
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(thing.as_bytes());
    body
}

/// One `LEDGER` row: `count` more of `thing` in this answer. Written from a stack buffer (no allocation). A zero
/// count adds nothing, so it states nothing (a gap is `LEDGER_UNREAD`, never a zero row).
pub(crate) fn put<W: Writer + ?Sized>(out: &mut W, thing: &str, count: u64) -> Result<(), Full> {
    debug_assert!(valid_thing(thing), "{thing:?}");
    if count == 0 {
        return Ok(());
    }
    let len = thing.len().min(THING_MAX);
    let mut body = [0u8; 16 + THING_MAX];
    body[..8].copy_from_slice(&count.to_le_bytes());
    body[16..16 + len].copy_from_slice(&thing.as_bytes()[..len]);
    out.put(LEDGER, &body[..16 + len])
}

/// The answer's one `LEDGER_UNREAD` mark.
pub(crate) fn put_unread<W: Writer + ?Sized>(out: &mut W, reason: u8) -> Result<(), Full> {
    out.put(LEDGER_UNREAD, &[reason])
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
    use busbar_plugin_abi::records::{Records, Reply};

    fn rows(out: &Reply) -> Vec<(String, u64)> {
        Records::new(out.as_bytes())
            .map(|r| r.expect("framed"))
            .filter(|r| r.tag == LEDGER)
            .map(|r| {
                let (thing, count) = row(r.body).expect("a LEDGER row");
                (thing.to_owned(), count)
            })
            .collect()
    }

    /// The engine's numbers and layouts (mr/sdk-ledger `ledger_items.rs`).
    #[test]
    fn the_adapter_states_the_engine_numbers() {
        assert_eq!(
            (D_LEDGER, D_LEDGER_SUM, LEDGER, LEDGER_UNREAD),
            (0x0050, 0x0051, 0x0061, 0x0062)
        );
        assert_eq!((LD_PRICE_OPTIONAL, LU_UNREADABLE, LU_TRUNCATED), (1, 1, 2));
        let mut out = Reply::new();
        put(&mut out, "tokens.out", 7).expect("room");
        let rec = Records::new(out.as_bytes())
            .next()
            .expect("one")
            .expect("framed");
        assert_eq!(rec.tag, LEDGER);
        assert_eq!(&rec.body[..8], &7u64.to_le_bytes());
        assert_eq!(&rec.body[8..16], &[0u8; 8]);
        assert_eq!(&rec.body[16..], b"tokens.out");
        assert_eq!(
            decl(&decl_body("tasks", LD_PRICE_OPTIONAL)),
            Some(("tasks", 1))
        );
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
        assert!(rows(&out).is_empty(), "a zero total states no row");
        for total in [5, 5, 12, 12, 13] {
            stated.put(&mut out, "bytes", total).expect("room");
        }
        assert_eq!(
            rows(&out),
            [
                ("bytes".to_owned(), 5),
                ("bytes".to_owned(), 7),
                ("bytes".to_owned(), 1)
            ]
        );
        let sum: u64 = rows(&out).iter().map(|(_, n)| n).sum();
        assert_eq!(sum, 13, "the rows add up to the total");
    }
}
