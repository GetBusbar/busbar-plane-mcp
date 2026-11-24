// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exact JSON at MCP wire boundaries, before envelope validation and correlation.
//!
//! A document is READ WHERE IT LIES, never into a tree: [`valid`] is the contract's reader's verdict
//! (the `MAX_JSON_DEPTH` bound, exact numeric lexemes, trailing bytes refused), [`at`] finds a member
//! by pointer over the bytes (the last of a duplicate key winning), [`text`] and [`int`] read one
//! member, and [`canonical`] writes a value as the facade writes a parsed one (compact, numbers'
//! lexemes kept, escapes decoded and written again, an object's keys in byte order with a duplicate
//! key's last member kept): the bytes a value held as `Raw` is.

use std::borrow::Cow;
use std::collections::BTreeMap;

use busbar_contract::json::{self, Value};
use busbar_contract::spans::{self, Resolved, Span};

/// TRANSITIONAL (STATUS-o1 "O1b lanes": the last merge deletes it with `Raw::to_value`): the tree of
/// one wire document, for the files not yet converted. This crate's own readers use [`valid`], [`at`]
/// and [`canonical`] and build no tree.
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, json::Error> {
    json::parse_value(bytes)
}

/// Whether `bytes` is one document the contract's reader (`json::parse_value`) accepts, read
/// without building anything.
pub(crate) fn valid(bytes: &[u8]) -> bool {
    json::parse::<Anything>(bytes).is_ok()
}

/// A document read for nothing but its being well formed: every string decoded (so an escape the
/// reader refuses is refused here too), every container walked, nothing kept.
struct Anything;

impl<'de> serde::Deserialize<'de> for Anything {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Walk)
    }
}

struct Walk;

impl<'de> serde::de::Visitor<'de> for Walk {
    type Value = Anything;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_str<E>(self, _: &str) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_unit<E>(self) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_none<E>(self) -> Result<Anything, E> {
        Ok(Anything)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Anything, A::Error> {
        while seq.next_element::<Anything>()?.is_some() {}
        Ok(Anything)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Anything, A::Error> {
        while map.next_entry::<Anything, Anything>()?.is_some() {}
        Ok(Anything)
    }
}

/// Where the value at `pointer` (RFC 6901; the last of a duplicate key) lies in `doc`, which must
/// be a document [`valid`] accepted.
pub(crate) fn at(doc: &[u8], pointer: &str) -> Option<Span> {
    match spans::resolve_pointer(doc, pointer) {
        Resolved::Found(span) => Some(span),
        _ => None,
    }
}

/// The raw bytes at one pointer of a body (moved from the contract's old plane SDK, `abi::sdk::body`).
pub(crate) fn read_raw<'u>(body: &'u [u8], pointer: &str) -> Option<&'u [u8]> {
    match spans::resolve_pointer(body, pointer) {
        Resolved::Found(span) => body.get(span.start..span.end),
        _ => None,
    }
}

/// The JSON string at `span` of `doc`, escapes decoded (borrowed when it has none); `None` when the
/// value there is not a string.
pub(crate) fn text(doc: &[u8], span: Span) -> Option<Cow<'_, str>> {
    let raw = span.of(doc);
    if raw.first() != Some(&b'"') {
        return None;
    }
    if raw.contains(&b'\\') {
        return json::parse::<String>(raw).ok().map(Cow::Owned);
    }
    let inner = raw.get(1..raw.len().checked_sub(1)?)?;
    std::str::from_utf8(inner).ok().map(Cow::Borrowed)
}

/// The integer at `span` of `doc`: a number written as an integer that fits `i64` (`1e2` and
/// `100.0` are not integers here, as a `Value` reads them).
pub(crate) fn int(doc: &[u8], span: Span) -> Option<i64> {
    std::str::from_utf8(span.of(doc))
        .ok()
        .filter(|lexeme| *lexeme != "-0" && lexeme.bytes().all(|b| b == b'-' || b.is_ascii_digit()))
        .and_then(|lexeme| lexeme.parse().ok())
}

/// Whether the value at `span` is JSON `null`.
pub(crate) fn is_null(doc: &[u8], span: Span) -> bool {
    span.of(doc) == b"null"
}

/// Whether the value at `span` is an object.
pub(crate) fn is_object(doc: &[u8], span: Span) -> bool {
    span.of(doc).first() == Some(&b'{')
}

/// Whether the object at `at` of `doc` has a member `key`, and where its last one lies.
pub(crate) fn member(doc: &[u8], at: usize, key: &str) -> Option<Span> {
    let mut found = None;
    spans::scan(doc, at, |m| {
        if m.is(key) {
            found = Some(m.value());
        }
    })?;
    found
}

/// Write the document `src` as [`Raw`](crate::raw::Raw) holds a value: see the module text. The
/// result is appended to `out`.
///
/// # Errors
/// What [`valid`] refuses.
pub(crate) fn canonical(src: &[u8], out: &mut Vec<u8>) -> Result<(), json::Error> {
    json::parse::<Anything>(src)?;
    let start = skip_ws(src, 0);
    write_value(src, start, out)
}

/// [`canonical`] for the value at `span` of a document that was already accepted.
pub(crate) fn canonical_at(doc: &[u8], span: Span, out: &mut Vec<u8>) -> Result<(), json::Error> {
    write_value(doc, span.start, out)
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

fn refused() -> json::Error {
    <json::Error as serde::de::Error>::custom("JSON document is not well formed")
}

fn write_value(src: &[u8], at: usize, out: &mut Vec<u8>) -> Result<(), json::Error> {
    let end = spans::value_end(src, at).ok_or_else(refused)?;
    match src.get(at) {
        Some(b'{') => write_object(src, at, out),
        Some(b'[') => write_array(src, at, end, out),
        Some(b'"') => write_string(src, Span::new(at, end), out),
        _ => {
            out.extend_from_slice(src.get(at..end).ok_or_else(refused)?);
            Ok(())
        }
    }
}

fn write_string(src: &[u8], span: Span, out: &mut Vec<u8>) -> Result<(), json::Error> {
    let decoded = text(src, span).ok_or_else(refused)?;
    json::to_writer(&mut *out, &*decoded)
}

fn write_array(src: &[u8], at: usize, end: usize, out: &mut Vec<u8>) -> Result<(), json::Error> {
    out.push(b'[');
    let mut i = skip_ws(src, at + 1);
    let mut first = true;
    while i < end && src.get(i) != Some(&b']') {
        if !first {
            out.push(b',');
        }
        first = false;
        write_value(src, i, out)?;
        i = skip_ws(src, spans::value_end(src, i).ok_or_else(refused)?);
        if src.get(i) == Some(&b',') {
            i = skip_ws(src, i + 1);
        }
    }
    out.push(b']');
    Ok(())
}

fn write_object(src: &[u8], at: usize, out: &mut Vec<u8>) -> Result<(), json::Error> {
    // By decoded key, a later member of one name replacing an earlier: the order the facade writes
    // an object in, and the member a last-wins reader reads.
    let mut members: BTreeMap<Cow<'_, str>, Span> = BTreeMap::new();
    let mut readable = true;
    spans::scan(src, at, |m| {
        match text(src, Span::new(m.key_start, m.key_start + m.raw_key.len())) {
            Some(key) => {
                members.insert(key, m.value());
            }
            None => readable = false,
        }
    })
    .filter(|_| readable)
    .ok_or_else(refused)?;
    out.push(b'{');
    let mut first = true;
    for (key, value) in &members {
        if !first {
            out.push(b',');
        }
        first = false;
        json::to_writer(&mut *out, &**key)?;
        out.push(b':');
        write_value(src, value.start, out)?;
    }
    out.push(b'}');
    Ok(())
}

/// Whether two ids, each one JSON value as the facade wrote it, are the same id: two strings of the
/// same text, or two numbers of the same decimal value (`1`, `1.0`, `10e-1` are one id).
///
/// The contract's `read_response` judges the same; an exponent of 37 digits or more is compared as
/// written, so two such ids that differ in spelling but name one value are not one id here (an id
/// this plane sends is an integer or a string, so the difference cannot arise from a peer's answer).
pub(crate) fn same_id(got: &[u8], sent: &[u8]) -> bool {
    match (got.first(), sent.first()) {
        (Some(b'"'), Some(b'"')) => {
            let (a, b) = (Span::new(0, got.len()), Span::new(0, sent.len()));
            text(got, a).zip(text(sent, b)).is_some_and(|(a, b)| a == b)
        }
        (Some(a), Some(b)) if is_number_start(*a) && is_number_start(*b) => {
            Decimal::of(got) == Decimal::of(sent)
        }
        _ => false,
    }
}

fn is_number_start(b: u8) -> bool {
    b == b'-' || b.is_ascii_digit()
}

/// The input is a span of already validated JSON. Test the numeric wire type without rounding.
pub(crate) fn is_number(value: &[u8]) -> bool {
    value.first().copied().is_some_and(is_number_start)
}

/// The protocol allows progress tokens that are strings or integral JSON numbers.
pub(crate) fn is_progress_token(value: &[u8]) -> bool {
    if value.starts_with(b"\"") {
        return true;
    }
    if !is_number(value) {
        return false;
    }
    let number = Decimal::of(value);
    number.is_zero()
        || number
            .power()
            .map_or(!number.exponent.negative, |power| power >= 0)
}

/// A JSON number read as `sign * digits * 10^exponent`, its digits without leading or trailing
/// zeros (zero has none).
#[derive(Clone, Copy, Debug)]
struct Decimal<'a> {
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
    fn of(lexeme: &'a [u8]) -> Self {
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

/// The value at `span` of the accepted document `doc`, as [`Raw`](crate::raw::Raw) holds it.
pub(crate) fn raw_at(doc: &[u8], span: Span) -> Option<crate::raw::Raw> {
    crate::raw::Raw::built(|out| canonical_at(doc, span, out)).ok()
}

/// The document `doc` as [`Raw`](crate::raw::Raw) holds a value; `None` when [`valid`] refuses it.
pub(crate) fn raw_of(doc: &[u8]) -> Option<crate::raw::Raw> {
    crate::raw::Raw::built(|out| canonical(doc, out)).ok()
}

/// Each element of the array at `array` of `doc`, where it lies; `None` where that is no array.
pub(crate) fn each_element(doc: &[u8], array: Span, mut each: impl FnMut(Span)) -> Option<()> {
    let end = array.end.min(doc.len());
    if doc.get(array.start) != Some(&b'[') {
        return None;
    }
    let mut i = skip_ws(doc, array.start + 1);
    while i < end && doc.get(i) != Some(&b']') {
        let stop = spans::value_end(doc, i)?;
        each(Span::new(i, stop));
        i = skip_ws(doc, stop);
        if doc.get(i) == Some(&b',') {
            i = skip_ws(doc, i + 1);
        }
    }
    Some(())
}

/// Element `index` of the array at `array` of `doc`; `None` where it is no array or is shorter.
pub(crate) fn nth_element(doc: &[u8], array: Span, index: usize) -> Option<Span> {
    let mut seen = 0;
    let mut found = None;
    each_element(doc, array, |element| {
        if seen == index {
            found = Some(element);
        }
        seen += 1;
    })?;
    found
}

/// Each member of the object at `object` of `doc`, its key decoded and its value where it lies (a
/// duplicate key is met as often as it is written); `None` where that is no readable object.
pub(crate) fn each_member<'d>(
    doc: &'d [u8],
    object: Span,
    mut each: impl FnMut(Cow<'d, str>, Span),
) -> Option<()> {
    let mut readable = true;
    spans::scan(doc, object.start, |m| {
        match text(doc, Span::new(m.key_start, m.key_start + m.raw_key.len())) {
            Some(key) => each(key, m.value()),
            None => readable = false,
        }
    })?;
    readable.then_some(())
}

/// Whether the value at `span` of `doc` is the JSON literal `true`.
pub(crate) fn is_true(doc: &[u8], span: Span) -> bool {
    span.of(doc) == b"true"
}

/// Whether the value at `span` of `doc` is `true` or `false`.
pub(crate) fn is_bool(doc: &[u8], span: Span) -> bool {
    matches!(span.of(doc), b"true" | b"false")
}

/// One value being written: bytes the facade already wrote, a string, or an object whose members
/// are edited before it is written (its keys in byte order, as the facade writes an object).
pub(crate) enum Part<'a> {
    /// A value as written.
    Written(&'a [u8]),
    /// A string.
    Text(&'a str),
    /// An object, member by member.
    Object(BTreeMap<Cow<'a, str>, Part<'a>>),
}

impl<'a> Part<'a> {
    /// `{}`.
    pub(crate) fn empty() -> Self {
        Part::Object(BTreeMap::new())
    }

    /// The object `doc` is (its members as written, the last of a duplicate key kept); `None` where
    /// it is no readable object.
    pub(crate) fn object_of(doc: &'a [u8]) -> Option<BTreeMap<Cow<'a, str>, Part<'a>>> {
        let mut members = BTreeMap::new();
        each_member(doc, Span::new(0, doc.len()), |key, value| {
            members.insert(key, Part::Written(value.of(doc)));
        })?;
        Some(members)
    }
}

impl serde::Serialize for Part<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Part::Written(bytes) => {
                let lazy: json::LazyValue<'_> =
                    json::parse(bytes).map_err(serde::ser::Error::custom)?;
                serde::Serialize::serialize(&lazy, serializer)
            }
            Part::Text(text) => serializer.serialize_str(text),
            Part::Object(members) => serializer.collect_map(members),
        }
    }
}

/// [`parse`] for one event's text, for the tests.
#[cfg(test)]
pub(crate) fn parse_str(text: &str) -> Result<Value, json::Error> {
    parse(text.as_bytes())
}
