// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic ledger record (SDK rc.2, owner final): each `LEDGER` row is this request's total so far for one
//! thing, in millionths (1 call, 1 byte = 1_000_000). Core keeps the latest row per (request, thing)
//! and bills the last one, so a correction is a lower total and stating a total twice changes nothing. The
//! words are the engine's (`busbar_plugin_abi::records::{tag, ledger}`, `Writer::put_ledger`,
//! `Describe::ledger`); this module adds only the plane's whole-count scaling, and the tests read rows back
//! with the engine's layout.

use busbar_plugin_abi::records::ledger::MICROS;
use busbar_plugin_abi::records::{Full, Writer};

#[cfg(test)]
pub(crate) use busbar_plugin_abi::records::ledger::valid_thing;
#[cfg(test)]
pub(crate) use busbar_plugin_abi::records::tag::{D_LEDGER, LEDGER};

/// One `LEDGER` row: the request's total so far of `thing`, `count` whole units.
pub(crate) fn put<W: Writer + ?Sized>(out: &mut W, thing: &str, count: u64) -> Result<(), Full> {
    out.put_ledger(thing, count.saturating_mul(MICROS))
}

/// A `LEDGER` row body read back as (thing, whole units); `None` when it is not a whole count.
#[cfg(test)]
pub(crate) fn row(body: &[u8]) -> Option<(&str, u64)> {
    let total = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
    let thing = core::str::from_utf8(&body[8..]).ok()?;
    (valid_thing(thing) && total % MICROS == 0).then_some((thing, total / MICROS))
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

    /// The engine's number and layout (mr/sdk-ledger), as this plane reads them back: a row is its whole count in
    /// millionths, stated as it is, zero included (a lower total is a correction).
    #[test]
    fn a_row_is_the_total_in_millionths() {
        assert_eq!(LEDGER, 0x0061);
        let mut out = Reply::new();
        put(&mut out, "bytes", 7).expect("room");
        put(&mut out, "tool_calls", 0).expect("room");
        let rows: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("framed"))
            .filter(|r| r.tag == LEDGER)
            .map(|r| {
                (
                    row(r.body).expect("a LEDGER row").0.to_owned(),
                    r.body[..8].to_vec(),
                )
            })
            .collect();
        assert_eq!(rows[0].1, 7_000_000u64.to_le_bytes());
        assert_eq!(rows[1].1, 0u64.to_le_bytes());
        assert!(!valid_thing("Bytes"));
    }
}
