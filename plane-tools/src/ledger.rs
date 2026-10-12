// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Whole-count scaling wrapper over `Writer::put_ledger` (1 unit = 1_000_000 micros).
//! Core keeps the latest total per `(request, thing)`, so lower totals act as corrections.

use busbar_plugin_sdk::records::ledger::MICROS;
use busbar_plugin_sdk::records::{Full, Writer};

#[cfg(test)]
pub(crate) use busbar_plugin_sdk::records::ledger::valid_thing;
#[cfg(test)]
pub(crate) use busbar_plugin_sdk::records::tag::LEDGER;

pub(crate) fn put<W: Writer + ?Sized>(out: &mut W, thing: &str, count: u64) -> Result<(), Full> {
    out.put_ledger(thing, count.saturating_mul(MICROS))
}

#[cfg(test)]
pub(crate) fn row(body: &[u8]) -> Option<(&str, u64)> {
    let total = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
    let thing = core::str::from_utf8(&body[8..]).ok()?;
    (valid_thing(thing) && total % MICROS == 0).then_some((thing, total / MICROS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Records, Reply};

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
