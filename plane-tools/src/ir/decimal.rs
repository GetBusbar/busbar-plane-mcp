// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// A JSON number read as `sign * digits * 10^exponent`, its digits without leading or trailing
/// zeros (zero has none).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Decimal<'a> {
    negative: bool,
    whole: &'a [u8],
    fraction: &'a [u8],
    /// Zeros trimmed off the end of the digits.
    trailing: usize,
    /// Digits (leading zeros dropped) in `whole` then `fraction`, trailing zeros included.
    significant: usize,
    exponent: Exponent<'a>,
}

/// The exponent as written: its sign and its digits without leading zeros.
#[derive(Clone, Copy, Debug)]
struct Exponent<'a> {
    negative: bool,
    digits: &'a [u8],
}

impl<'a> Decimal<'a> {
    pub(crate) fn of(lexeme: &'a [u8]) -> Self {
        let (negative, rest) = match lexeme.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, lexeme),
        };
        let (mantissa, exponent) = match rest.iter().position(|b| matches!(b, b'e' | b'E')) {
            Some(at) => (
                rest.get(..at).unwrap_or_default(),
                rest.get(at + 1..).unwrap_or_default(),
            ),
            None => (rest, &b""[..]),
        };
        let (whole, fraction) = match mantissa.iter().position(|b| *b == b'.') {
            Some(at) => (
                mantissa.get(..at).unwrap_or_default(),
                mantissa.get(at + 1..).unwrap_or_default(),
            ),
            None => (mantissa, &b""[..]),
        };
        let (exponent_negative, exponent_digits) = match exponent.split_first() {
            Some((b'-', digits)) => (true, digits),
            Some((b'+', digits)) => (false, digits),
            _ => (false, exponent),
        };
        let leading = whole
            .iter()
            .chain(fraction)
            .take_while(|b| **b == b'0')
            .count();
        let all = whole.len() + fraction.len();
        let significant = all - leading;
        let trailing = if significant == 0 {
            0
        } else {
            fraction
                .iter()
                .rev()
                .chain(whole.iter().rev())
                .take_while(|b| **b == b'0')
                .count()
        };
        Self {
            negative,
            whole,
            fraction,
            trailing,
            significant,
            exponent: Exponent {
                negative: exponent_negative,
                digits: trim_zeros(exponent_digits),
            },
        }
    }

    pub(crate) fn is_integer(&self) -> bool {
        self.is_zero()
            || self
                .power()
                .map_or(!self.exponent.negative, |power| power >= 0)
    }

    pub(crate) fn is_unit_interval(&self) -> bool {
        if self.is_zero() {
            return true;
        }
        if self.negative {
            return false;
        }
        let Some(power) = self.power() else {
            return self.exponent.negative;
        };
        let digits = (self.significant - self.trailing) as i128;
        power + digits <= 0 || (power == 0 && self.digits().copied().eq([b'1']))
    }

    fn is_zero(&self) -> bool {
        self.significant == 0
    }

    /// The digits that count: after the leading zeros, before the trailing ones.
    fn digits(&self) -> impl Iterator<Item = &u8> {
        self.whole
            .iter()
            .chain(self.fraction)
            .skip_while(|b| **b == b'0')
            .take(self.significant - self.trailing)
    }

    /// The power of ten the digits are multiplied by, when it fits (`None`: 37 digits or more).
    fn power(&self) -> Option<i128> {
        if self.exponent.digits.len() > 36 {
            return None;
        }
        let magnitude = match self.exponent.digits {
            [] => 0,
            digits => std::str::from_utf8(digits).ok()?.parse::<i128>().ok()?,
        };
        let exponent = if self.exponent.negative {
            -magnitude
        } else {
            magnitude
        };
        let trailing = i128::try_from(self.trailing).ok()?;
        let fraction = i128::try_from(self.fraction.len()).ok()?;
        exponent.checked_add(trailing)?.checked_sub(fraction)
    }
}

impl PartialEq for Decimal<'_> {
    fn eq(&self, other: &Self) -> bool {
        if self.is_zero() || other.is_zero() {
            return self.is_zero() && other.is_zero();
        }
        if self.negative != other.negative || !self.digits().eq(other.digits()) {
            return false;
        }
        match (self.power(), other.power()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => {
                self.exponent.negative == other.exponent.negative
                    && self.exponent.digits == other.exponent.digits
                    && (self.trailing + other.fraction.len())
                        == (other.trailing + self.fraction.len())
            }
            _ => false,
        }
    }
}

fn trim_zeros(digits: &[u8]) -> &[u8] {
    let zeros = digits.iter().take_while(|b| **b == b'0').count();
    digits.get(zeros..).unwrap_or_default()
}
