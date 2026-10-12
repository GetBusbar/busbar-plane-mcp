// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Zero-tree JSON inspection and canonical serialization at MCP wire boundaries.
//! Duplicate object keys use last-write-wins; object keys are serialized in byte order.

use crate::ir::decimal::Decimal;
use std::borrow::Cow;
use std::collections::BTreeMap;

use busbar_plugin_sdk::json;
#[cfg(test)]
use busbar_plugin_sdk::json::Value;
use busbar_plugin_sdk::spans::{self, Resolved, Span};

#[cfg(test)]
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, json::Error> {
    json::parse_value(bytes)
}

pub(crate) fn valid(bytes: &[u8]) -> bool {
    validate_json(bytes).is_ok()
}

/// The document's deepest container nesting, when it is well formed.
fn validate_json(bytes: &[u8]) -> Result<usize, json::Error> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(refused());
    }
    let mut stack = [0_u8; spans::MAX_JSON_DEPTH];
    let mut depth = 0_usize;
    let mut deepest = 0_usize;
    let mut i = skip_ws(bytes, 0);

    loop {
        match bytes.get(i) {
            Some(b'n') => {
                if !bytes[i..].starts_with(b"null") {
                    return Err(refused());
                }
                i += 4;
            }
            Some(b't') => {
                if !bytes[i..].starts_with(b"true") {
                    return Err(refused());
                }
                i += 4;
            }
            Some(b'f') => {
                if !bytes[i..].starts_with(b"false") {
                    return Err(refused());
                }
                i += 5;
            }
            Some(b'"') => {
                i = scan_valid_string(bytes, i)?;
            }
            Some(b'-' | b'0'..=b'9') => {
                i = scan_valid_number(bytes, i)?;
            }
            Some(b'[') => {
                if depth >= spans::MAX_JSON_DEPTH {
                    return Err(refused());
                }
                i = skip_ws(bytes, i + 1);
                if bytes.get(i) == Some(&b']') {
                    i += 1;
                } else {
                    stack[depth] = b'[';
                    depth += 1;
                    deepest = deepest.max(depth);
                    continue;
                }
            }
            Some(b'{') => {
                if depth >= spans::MAX_JSON_DEPTH {
                    return Err(refused());
                }
                i = skip_ws(bytes, i + 1);
                if bytes.get(i) == Some(&b'}') {
                    i += 1;
                } else {
                    if bytes.get(i) != Some(&b'"') {
                        return Err(refused());
                    }
                    i = scan_valid_string(bytes, i)?;
                    i = skip_ws(bytes, i);
                    if bytes.get(i) != Some(&b':') {
                        return Err(refused());
                    }
                    i = skip_ws(bytes, i + 1);
                    stack[depth] = b'{';
                    depth += 1;
                    deepest = deepest.max(depth);
                    continue;
                }
            }
            _ => return Err(refused()),
        }

        loop {
            i = skip_ws(bytes, i);
            if depth == 0 {
                return if i == bytes.len() {
                    Ok(deepest)
                } else {
                    Err(refused())
                };
            }
            let frame = stack[depth - 1];
            match bytes.get(i) {
                Some(b',') => {
                    i = skip_ws(bytes, i + 1);
                    if frame == b'{' {
                        if bytes.get(i) != Some(&b'"') {
                            return Err(refused());
                        }
                        i = scan_valid_string(bytes, i)?;
                        i = skip_ws(bytes, i);
                        if bytes.get(i) != Some(&b':') {
                            return Err(refused());
                        }
                        i = skip_ws(bytes, i + 1);
                    }
                    break;
                }
                Some(b']') if frame == b'[' => {
                    depth -= 1;
                    i += 1;
                }
                Some(b'}') if frame == b'{' => {
                    depth -= 1;
                    i += 1;
                }
                _ => return Err(refused()),
            }
        }
    }
}

fn scan_valid_string(bytes: &[u8], start: usize) -> Result<usize, json::Error> {
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok(i + 1);
        }
        if b < 0x20 {
            return Err(refused());
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i).ok_or_else(refused)?;
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                b'u' => {
                    let code = hex4(bytes.get(i + 1..).ok_or_else(refused)?).ok_or_else(refused)?;
                    i += 5;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if bytes.get(i..i + 2) != Some(b"\\u") {
                            return Err(refused());
                        }
                        let low =
                            hex4(bytes.get(i + 2..).ok_or_else(refused)?).ok_or_else(refused)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(refused());
                        }
                        i += 6;
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(refused());
                    }
                }
                _ => return Err(refused()),
            }
        } else {
            i += 1;
        }
    }
    Err(refused())
}

fn scan_valid_number(bytes: &[u8], start: usize) -> Result<usize, json::Error> {
    let mut i = start;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'0') => {
            i += 1;
            if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                return Err(refused());
            }
        }
        Some(b'1'..=b'9') => {
            i += 1;
            while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return Err(refused()),
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return Err(refused());
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return Err(refused());
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    Ok(i)
}

pub(crate) fn at(doc: &[u8], pointer: &str) -> Option<Span> {
    match spans::resolve_pointer(doc, pointer) {
        Resolved::Found(span) => Some(span),
        _ => None,
    }
}

pub(crate) fn read_raw<'u>(body: &'u [u8], pointer: &str) -> Option<&'u [u8]> {
    match spans::resolve_pointer(body, pointer) {
        Resolved::Found(span) => body.get(span.start..span.end),
        _ => None,
    }
}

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

/// Strict integer lexeme fitting `i64` (rejects floats like `100.0` and exponents like `1e2`).
pub(crate) fn int(doc: &[u8], span: Span) -> Option<i64> {
    std::str::from_utf8(span.of(doc))
        .ok()
        .filter(|lexeme| lexeme.bytes().all(|b| b == b'-' || b.is_ascii_digit()))
        .and_then(|lexeme| lexeme.parse().ok())
}

pub(crate) fn is_null(doc: &[u8], span: Span) -> bool {
    span.of(doc) == b"null"
}

pub(crate) fn is_object(doc: &[u8], span: Span) -> bool {
    span.of(doc).first() == Some(&b'{')
}

pub(crate) fn member(doc: &[u8], at: usize, key: &str) -> Option<Span> {
    let mut found = None;
    spans::scan(doc, at, |m| {
        if m.is(key) {
            found = Some(m.value());
        }
    })?;
    found
}

pub(crate) fn canonical(src: &[u8], out: &mut Vec<u8>) -> Result<(), json::Error> {
    let deepest = validate_json(src)?;
    let start = skip_ws(src, 0);
    let ends = Ends::of(src, start, deepest);
    write_document(src, start, &ends, out)
}

pub(crate) fn canonical_at(doc: &[u8], span: Span, out: &mut Vec<u8>) -> Result<(), json::Error> {
    let ends = Ends::of(doc, span.start, nesting(doc, span.start));
    write_document(doc, span.start, &ends, out)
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

/// Nesting up to which a container's end is found by scanning it: the scans cost one pass per level.
const SCANNED_DEPTH: usize = 8;

/// Containers no longer than this are scanned at any depth, which keeps the index small.
const SCANNED_BYTES: usize = 32;

/// Where the long containers of a deeply nested value end, by where they start. Without it every
/// level scans its whole subtree again, and the peer chooses the depth.
struct Ends(Vec<(usize, usize)>);

impl Ends {
    fn of(src: &[u8], start: usize, deepest: usize) -> Self {
        let mut ends = Vec::new();
        if deepest > SCANNED_DEPTH {
            let mut open = Vec::with_capacity(deepest);
            let read = containers(src, start, |event| match event {
                Container::Open(at) => {
                    open.push(ends.len());
                    ends.push((at, at));
                }
                Container::Close(end) => {
                    let Some(index) = open.pop() else { return };
                    let begun: usize = ends[index].0;
                    if end - begun > SCANNED_BYTES {
                        ends[index].1 = end;
                    } else {
                        // Everything inside is shorter still, so this entry is the last one.
                        ends.truncate(index);
                    }
                }
            });
            if read.is_none() {
                ends.clear();
            }
        }
        Self(ends)
    }

    /// One past the value that starts at `at`.
    fn end_of(&self, src: &[u8], at: usize) -> Option<usize> {
        if matches!(src.get(at), Some(b'{' | b'[')) {
            if let Ok(index) = self.0.binary_search_by_key(&at, |(start, _)| *start) {
                return Some(self.0[index].1);
            }
        }
        spans::value_end(src, at)
    }
}

enum Container {
    Open(usize),
    Close(usize),
}

/// Meet each container of the value at `start` as it opens and closes, in one pass.
fn containers(src: &[u8], start: usize, mut meet: impl FnMut(Container)) -> Option<()> {
    let mut i = skip_ws(src, start);
    let mut depth = 0_usize;
    loop {
        match src.get(i)? {
            b'"' => i = spans::string_end(src, i)?,
            b'{' | b'[' => {
                meet(Container::Open(i));
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                i += 1;
                meet(Container::Close(i));
            }
            _ => i += 1,
        }
        if depth == 0 {
            return Some(());
        }
    }
}

fn nesting(src: &[u8], start: usize) -> usize {
    let mut depth = 0_usize;
    let mut deepest = 0_usize;
    let read = containers(src, start, |event| match event {
        Container::Open(_) => {
            depth += 1;
            deepest = deepest.max(depth);
        }
        Container::Close(_) => depth -= 1,
    });
    // A value that does not close is refused by the writer, which finds that out by scanning.
    read.map_or(0, |()| deepest)
}

fn write_document(
    src: &[u8],
    start: usize,
    ends: &Ends,
    out: &mut Vec<u8>,
) -> Result<(), json::Error> {
    let end = ends.end_of(src, start).ok_or_else(refused)?;
    write_value(src, Span::new(start, end), ends, out, &mut Members::new())
}

const INLINE_MEMBERS: usize = 16;

/// Members one object may hold in [`Members`] before it moves to a tree: sorted insertion shifts
/// every later entry, so an unbounded run of descending keys would cost quadratic moves.
const WIDE_MEMBERS: usize = 64;

/// Reusable member stack: keeps up to `INLINE_MEMBERS` inline on the stack before spilling to heap.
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
    value: Span,
    ends: &Ends,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    match src.get(value.start) {
        Some(b'{') => write_object(src, value, ends, out, members),
        Some(b'[') => write_array(src, value, ends, out, members),
        Some(b'"') => write_string(src, value, out),
        _ => {
            out.extend_from_slice(src.get(value.start..value.end).ok_or_else(refused)?);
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
    array: Span,
    ends: &Ends,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    out.push(b'[');
    let mut i = skip_ws(src, array.start + 1);
    let mut first = true;
    while i < array.end && src.get(i) != Some(&b']') {
        if !first {
            out.push(b',');
        }
        first = false;
        let end = ends.end_of(src, i).ok_or_else(refused)?;
        write_value(src, Span::new(i, end), ends, out, members)?;
        i = skip_ws(src, end);
        if src.get(i) == Some(&b',') {
            i = skip_ws(src, i + 1);
        }
    }
    out.push(b']');
    Ok(())
}

/// [`spans::scan`] with the values' ends taken from `ends`; `None` when a key cannot be read.
fn scan_object<'s>(
    src: &'s [u8],
    open: usize,
    ends: &Ends,
    mut each: impl FnMut(Cow<'s, str>, Span),
) -> Option<()> {
    let mut i = skip_ws(src, open + 1);
    if src.get(i) == Some(&b'}') {
        return Some(());
    }
    loop {
        let key_end = spans::string_end(src, i)?;
        let key = text(src, Span::new(i, key_end))?;
        i = skip_ws(src, key_end);
        if src.get(i) != Some(&b':') {
            return None;
        }
        let start = skip_ws(src, i + 1);
        let end = ends.end_of(src, start)?;
        each(key, Span::new(start, end));
        i = skip_ws(src, end);
        match src.get(i) {
            Some(b',') => i = skip_ws(src, i + 1),
            Some(b'}') => return Some(()),
            _ => return None,
        }
    }
}

fn write_object<'s>(
    src: &'s [u8],
    object: Span,
    ends: &Ends,
    out: &mut Vec<u8>,
    members: &mut Members<'s>,
) -> Result<(), json::Error> {
    // Sorted insertion by decoded key; duplicate keys overwrite the earlier value span in place.
    let base = members.len();
    let mut wide: BTreeMap<Cow<'s, str>, Span> = BTreeMap::new();
    scan_object(src, object.start, ends, |key, value| {
        if !wide.is_empty() {
            wide.insert(key, value);
            return;
        }
        members.insert_sorted(base, key, value);
        let end = members.len();
        if end - base > WIDE_MEMBERS {
            for i in base..end {
                let (key, value) = members.take_entry(i);
                wide.insert(key, value);
            }
            members.truncate(base);
        }
    })
    .ok_or_else(refused)?;
    let end = members.len();
    out.push(b'{');
    let mut first = true;
    // At most one of the two holds this object's members.
    for (key, value_span) in &wide {
        if !first {
            out.push(b',');
        }
        first = false;
        write_json_str(key, out);
        out.push(b':');
        write_value(src, *value_span, ends, out, members)?;
    }
    for i in base..end {
        if !first {
            out.push(b',');
        }
        first = false;
        let (key, value_span) = members.take_entry(i);
        write_json_str(&key, out);
        out.push(b':');
        write_value(src, value_span, ends, out, members)?;
    }
    members.truncate(base);
    out.push(b'}');
    Ok(())
}

/// JSON-RPC id equality: strings by decoded text, numbers by decimal value (`1 == 1.0 == 10e-1`).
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

pub(crate) fn is_number(value: &[u8]) -> bool {
    value.first().copied().is_some_and(is_number_start)
}

/// JSON Schema integer check using arbitrary-precision decimal semantics.
pub(crate) fn is_integer(value: &[u8]) -> bool {
    is_number(value) && Decimal::of(value).is_integer()
}

pub(crate) fn is_string_or_integer(value: &[u8]) -> bool {
    value.starts_with(b"\"") || is_integer(value)
}

pub(crate) fn raw_at(doc: &[u8], span: Span) -> Option<crate::raw::Raw> {
    crate::raw::Raw::built(|out| canonical_at(doc, span, out)).ok()
}

pub(crate) fn raw_of(doc: &[u8]) -> Option<crate::raw::Raw> {
    crate::raw::Raw::built(|out| canonical(doc, out)).ok()
}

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

pub(crate) fn is_true(doc: &[u8], span: Span) -> bool {
    span.of(doc) == b"true"
}

pub(crate) fn is_bool(doc: &[u8], span: Span) -> bool {
    matches!(span.of(doc), b"true" | b"false")
}

pub(crate) enum Part<'a> {
    Written(&'a [u8]),
    Object(BTreeMap<Cow<'a, str>, Part<'a>>),
}

impl<'a> Part<'a> {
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
                serde::Serialize::serialize(&crate::raw::RawJson(bytes), serializer)
            }
            Part::Object(members) => serializer.collect_map(members),
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_str(text: &str) -> Result<Value, json::Error> {
    parse(text.as_bytes())
}
