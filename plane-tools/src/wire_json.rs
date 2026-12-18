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

use crate::ir::decimal::Decimal;
use std::borrow::Cow;
use std::collections::BTreeMap;

use busbar_plugin_sdk::json::{self, Value};
use busbar_plugin_sdk::spans::{self, Resolved, Span};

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
    write_value(src, start, out, &mut Members::new())
}

/// [`canonical`] for the value at `span` of a document that was already accepted.
pub(crate) fn canonical_at(doc: &[u8], span: Span, out: &mut Vec<u8>) -> Result<(), json::Error> {
    write_value(doc, span.start, out, &mut Members::new())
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

const INLINE_MEMBERS: usize = 16;

/// The members of the objects being written, kept on one stack across the nesting: inline on
/// the stack for up to `INLINE_MEMBERS` total stacked entries (zero heap allocations for normal
/// requests), spilling to `overflow` only when deeper or wider objects exceed `INLINE_MEMBERS`.
struct Members<'s> {
    inline: [(Cow<'s, str>, Span); INLINE_MEMBERS],
    inline_len: usize,
    overflow: Vec<(Cow<'s, str>, Span)>,
}

impl<'s> Members<'s> {
    fn new() -> Self {
        Self {
            inline: [const { (Cow::Borrowed(""), Span::new(0, 0)) }; INLINE_MEMBERS],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        if self.overflow.is_empty() {
            self.inline_len
        } else {
            self.overflow.len()
        }
    }

    fn insert_sorted(&mut self, base: usize, key: Cow<'s, str>, value: Span) {
        if !self.overflow.is_empty() {
            match self.overflow[base..].binary_search_by(|(k, _)| k.as_ref().cmp(key.as_ref())) {
                Ok(pos) => self.overflow[base + pos].1 = value,
                Err(pos) => self.overflow.insert(base + pos, (key, value)),
            }
            return;
        }
        match self.inline[base..self.inline_len]
            .binary_search_by(|(k, _)| k.as_ref().cmp(key.as_ref()))
        {
            Ok(pos) => self.inline[base + pos].1 = value,
            Err(pos) if self.inline_len < INLINE_MEMBERS => {
                let at = base + pos;
                self.inline[self.inline_len] = (key, value);
                self.inline[at..=self.inline_len].rotate_right(1);
                self.inline_len += 1;
            }
            Err(pos) => {
                self.overflow.reserve(INLINE_MEMBERS + 1);
                for slot in &mut self.inline[..self.inline_len] {
                    self.overflow.push(std::mem::take(slot));
                }
                self.inline_len = 0;
                self.overflow.insert(base + pos, (key, value));
            }
        }
    }

    fn take_entry(&mut self, index: usize) -> (Cow<'s, str>, Span) {
        if !self.overflow.is_empty() {
            std::mem::take(&mut self.overflow[index])
        } else {
            std::mem::take(&mut self.inline[index])
        }
    }

    fn truncate(&mut self, base: usize) {
        if !self.overflow.is_empty() {
            self.overflow.truncate(base);
        } else {
            for slot in &mut self.inline[base..self.inline_len] {
                *slot = (Cow::Borrowed(""), Span::new(0, 0));
            }
            self.inline_len = base;
        }
    }
}

fn write_value<'s>(
    src: &'s [u8],
    at: usize,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    let end = spans::value_end(src, at).ok_or_else(refused)?;
    match src.get(at) {
        Some(b'{') => write_object(src, at, out, members),
        Some(b'[') => write_array(src, at, end, out, members),
        Some(b'"') => write_string(src, Span::new(at, end), out),
        _ => {
            out.extend_from_slice(src.get(at..end).ok_or_else(refused)?);
            Ok(())
        }
    }
}

fn write_json_escape_byte(b: u8, out: &mut Vec<u8>) {
    match b {
        b'"' => out.extend_from_slice(br#"\""#),
        b'\\' => out.extend_from_slice(br"\\"),
        0x08 => out.extend_from_slice(br"\b"),
        0x0c => out.extend_from_slice(br"\f"),
        b'\n' => out.extend_from_slice(br"\n"),
        b'\r' => out.extend_from_slice(br"\r"),
        b'\t' => out.extend_from_slice(br"\t"),
        _ => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(b >> 4) as usize],
                HEX[(b & 0x0f) as usize],
            ]);
        }
    }
}

fn write_json_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if start < i {
                out.extend_from_slice(&bytes[start..i]);
            }
            write_json_escape_byte(b, out);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
    out.push(b'"');
}

fn hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        val = (val << 4) | u16::from(d);
    }
    Some(val)
}

fn write_string(src: &[u8], span: Span, out: &mut Vec<u8>) -> Result<(), json::Error> {
    let raw = span.of(src);
    let inner = raw
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
        .ok_or_else(refused)?;
    if !inner.contains(&b'\\')
        && std::str::from_utf8(inner).is_ok_and(|s| !s.bytes().any(|b| b < 0x20))
    {
        out.extend_from_slice(raw);
        return Ok(());
    }
    let inner_str = std::str::from_utf8(inner).map_err(|_| refused())?;
    let bytes = inner_str.as_bytes();
    out.push(b'"');
    let mut i = 0;
    let mut plain_start = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 {
            return Err(refused());
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        if plain_start < i {
            out.extend_from_slice(&bytes[plain_start..i]);
        }
        i += 1;
        let esc = *bytes.get(i).ok_or_else(refused)?;
        match esc {
            b'"' => write_json_escape_byte(b'"', out),
            b'\\' => write_json_escape_byte(b'\\', out),
            b'/' => out.push(b'/'),
            b'b' => write_json_escape_byte(0x08, out),
            b'f' => write_json_escape_byte(0x0c, out),
            b'n' => write_json_escape_byte(b'\n', out),
            b'r' => write_json_escape_byte(b'\r', out),
            b't' => write_json_escape_byte(b'\t', out),
            b'u' => {
                let code = hex4(bytes.get(i + 1..).ok_or_else(refused)?).ok_or_else(refused)?;
                i += 5;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if bytes.get(i..i + 2) != Some(b"\\u") {
                        return Err(refused());
                    }
                    let low = hex4(bytes.get(i + 2..).ok_or_else(refused)?).ok_or_else(refused)?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(refused());
                    }
                    i += 6;
                    let cp =
                        0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    char::from_u32(cp).ok_or_else(refused)?
                } else {
                    if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(refused());
                    }
                    char::from_u32(u32::from(code)).ok_or_else(refused)?
                };
                let mut buf = [0_u8; 4];
                let s = ch.encode_utf8(&mut buf);
                if s.len() == 1
                    && (s.as_bytes()[0] < 0x20 || matches!(s.as_bytes()[0], b'"' | b'\\'))
                {
                    write_json_escape_byte(s.as_bytes()[0], out);
                } else {
                    out.extend_from_slice(s.as_bytes());
                }
            }
            _ => return Err(refused()),
        }
        if esc != b'u' {
            i += 1;
        }
        plain_start = i;
    }
    if plain_start < bytes.len() {
        out.extend_from_slice(&bytes[plain_start..]);
    }
    out.push(b'"');
    Ok(())
}

fn write_array<'s>(
    src: &'s [u8],
    at: usize,
    end: usize,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    out.push(b'[');
    let mut i = skip_ws(src, at + 1);
    let mut first = true;
    while i < end && src.get(i) != Some(&b']') {
        if !first {
            out.push(b',');
        }
        first = false;
        write_value(src, i, out, members)?;
        i = skip_ws(src, spans::value_end(src, i).ok_or_else(refused)?);
        if src.get(i) == Some(&b',') {
            i = skip_ws(src, i + 1);
        }
    }
    out.push(b']');
    Ok(())
}

fn write_object<'s>(
    src: &'s [u8],
    at: usize,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    // By decoded key, a later member of one name replacing an earlier: the order the facade writes
    // an object in, and the member a last-wins reader reads. Binary-search insertion keeps the
    // slice sorted by key, and an equal key overwrites the earlier member's value span in place.
    let base = members.len();
    let mut readable = true;
    spans::scan(src, at, |m| {
        match text(src, Span::new(m.key_start, m.key_start + m.raw_key.len())) {
            Some(key) => members.insert_sorted(base, key, m.value()),
            None => readable = false,
        }
    })
    .filter(|_| readable)
    .ok_or_else(refused)?;
    let end = members.len();
    out.push(b'{');
    let mut first = true;
    for i in base..end {
        if !first {
            out.push(b',');
        }
        first = false;
        let (key, value_span) = members.take_entry(i);
        write_json_str(&key, out);
        out.push(b':');
        write_value(src, value_span.start, out, members)?;
    }
    members.truncate(base);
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

/// JSON Schema integer semantics for a validated number, retaining arbitrary precision.
pub(crate) fn is_integer(value: &[u8]) -> bool {
    is_number(value) && Decimal::of(value).is_integer()
}

/// The protocol uses strings or integral JSON numbers for progress tokens and request IDs.
pub(crate) fn is_string_or_integer(value: &[u8]) -> bool {
    value.starts_with(b"\"") || is_integer(value)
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
    /// An object, member by member.
    Object(BTreeMap<Cow<'a, str>, Part<'a>>),
}

impl<'a> Part<'a> {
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
            Part::Object(members) => serializer.collect_map(members),
        }
    }
}

/// [`parse`] for one event's text, for the tests.
#[cfg(test)]
pub(crate) fn parse_str(text: &str) -> Result<Value, json::Error> {
    parse(text.as_bytes())
}
