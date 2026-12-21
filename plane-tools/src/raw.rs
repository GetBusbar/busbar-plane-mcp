// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Canonical compact JSON value stored as written UTF-8 bytes and serialized directly.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Raw(Vec<u8>);

impl Raw {
    #[must_use]
    pub fn of(value: &impl Serialize) -> Self {
        Self(crate::codec::json(value))
    }

    pub(crate) fn built<E>(write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>) -> Result<Self, E> {
        let mut bytes = Vec::new();
        write(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Caller guarantees `bytes` are already canonical JSON written by the facade.
    #[must_use]
    pub fn from_written(bytes: &[u8]) -> Self {
        Self(Vec::from(bytes))
    }

    #[must_use]
    pub fn empty_object() -> Self {
        Self::of(&std::collections::BTreeMap::<&str, ()>::new())
    }

    #[must_use]
    pub fn null() -> Self {
        Self::of(&())
    }

    #[must_use]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn as_text(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("null")
    }

    /// Look up an RFC 6901 pointer in place without building a `Value` tree.
    #[must_use]
    pub fn at(&self, pointer: &str) -> Option<Self> {
        let span = crate::codec::wire_json::at(&self.0, pointer)?;
        crate::codec::wire_json::raw_at(&self.0, span)
    }

    #[must_use]
    pub fn has(&self, pointer: &str) -> bool {
        crate::codec::wire_json::at(&self.0, pointer).is_some()
    }

    #[must_use]
    pub fn text_at(&self, pointer: &str) -> Option<std::borrow::Cow<'_, str>> {
        let span = crate::codec::wire_json::at(&self.0, pointer)?;
        crate::codec::wire_json::text(&self.0, span)
    }

    #[cfg(test)]
    #[must_use]
    pub fn to_value(&self) -> busbar_plugin_sdk::json::Value {
        crate::codec::wire_json::parse(&self.0).unwrap_or_default()
    }
}

impl Default for Raw {
    fn default() -> Self {
        Self::null()
    }
}

impl fmt::Debug for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Raw({})", self.as_text())
    }
}

impl fmt::Display for Raw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_text())
    }
}

/// Borrowed validated JSON bytes serialized directly into any `serde::Serializer`
/// without `LazyValue`, `RawValue`, or a DOM tree.
#[derive(Clone, Copy)]
pub(crate) struct RawJson<'a>(pub(crate) &'a [u8]);

impl Serialize for RawJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_raw_json(self.0, serializer, 0)
    }
}

struct NestedRawJson<'a>(&'a [u8], usize);

impl Serialize for NestedRawJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_raw_json(self.0, serializer, self.1)
    }
}

fn serialize_raw_json<S: Serializer>(
    bytes: &[u8],
    serializer: S,
    depth: usize,
) -> Result<S::Ok, S::Error> {
    use serde::ser::{Error as _, SerializeMap as _, SerializeSeq as _};

    if depth > busbar_plugin_sdk::json::MAX_JSON_DEPTH {
        return Err(S::Error::custom("JSON nesting exceeds maximum depth"));
    }
    let bytes = bytes.trim_ascii();
    let Some(&first) = bytes.first() else {
        return Err(S::Error::custom("empty JSON value"));
    };
    match first {
        b'n' if bytes == b"null" => serializer.serialize_unit(),
        b't' if bytes == b"true" => serializer.serialize_bool(true),
        b'f' if bytes == b"false" => serializer.serialize_bool(false),
        b'"' => {
            if busbar_plugin_sdk::spans::value_end(bytes, 0) != Some(bytes.len()) {
                return Err(S::Error::custom("invalid JSON string"));
            }
            let inner = &bytes[1..bytes.len() - 1];
            if !inner.contains(&b'\\') && inner.iter().all(|&b| b >= 0x20) {
                let text = std::str::from_utf8(inner).map_err(S::Error::custom)?;
                serializer.serialize_str(text)
            } else {
                let text: String =
                    busbar_plugin_sdk::json::parse(bytes).map_err(S::Error::custom)?;
                serializer.serialize_str(&text)
            }
        }
        b'[' => {
            let mut at = 1;
            let skip_ws = |at: &mut usize| {
                while bytes.get(*at).is_some_and(u8::is_ascii_whitespace) {
                    *at += 1;
                }
            };
            skip_ws(&mut at);
            let mut seq = serializer.serialize_seq(None)?;
            if bytes.get(at) != Some(&b']') {
                loop {
                    let end = busbar_plugin_sdk::spans::value_end(bytes, at)
                        .ok_or_else(|| S::Error::custom("invalid JSON array element"))?;
                    seq.serialize_element(&NestedRawJson(&bytes[at..end], depth + 1))?;
                    at = end;
                    skip_ws(&mut at);
                    match bytes.get(at) {
                        Some(b',') => {
                            at += 1;
                            skip_ws(&mut at);
                        }
                        Some(b']') => break,
                        _ => return Err(S::Error::custom("invalid JSON array")),
                    }
                }
            }
            at += 1;
            skip_ws(&mut at);
            if at != bytes.len() {
                return Err(S::Error::custom("trailing bytes after JSON array"));
            }
            seq.end()
        }
        b'{' => {
            let mut at = 1;
            let skip_ws = |at: &mut usize| {
                while bytes.get(*at).is_some_and(u8::is_ascii_whitespace) {
                    *at += 1;
                }
            };
            skip_ws(&mut at);
            let mut map = serializer.serialize_map(None)?;
            if bytes.get(at) != Some(&b'}') {
                loop {
                    if bytes.get(at) != Some(&b'"') {
                        return Err(S::Error::custom("expected JSON object key"));
                    }
                    let key_end = busbar_plugin_sdk::spans::value_end(bytes, at)
                        .ok_or_else(|| S::Error::custom("invalid JSON object key"))?;
                    let raw_key = &bytes[at..key_end];
                    let inner = &raw_key[1..raw_key.len() - 1];
                    let key: std::borrow::Cow<'_, str> =
                        if !inner.contains(&b'\\') && inner.iter().all(|&b| b >= 0x20) {
                            std::borrow::Cow::Borrowed(
                                std::str::from_utf8(inner).map_err(S::Error::custom)?,
                            )
                        } else {
                            std::borrow::Cow::Owned(
                                busbar_plugin_sdk::json::parse::<String>(raw_key)
                                    .map_err(S::Error::custom)?,
                            )
                        };
                    at = key_end;
                    skip_ws(&mut at);
                    if bytes.get(at) != Some(&b':') {
                        return Err(S::Error::custom("expected ':' after JSON object key"));
                    }
                    at += 1;
                    skip_ws(&mut at);
                    let val_end = busbar_plugin_sdk::spans::value_end(bytes, at)
                        .ok_or_else(|| S::Error::custom("invalid JSON object value"))?;
                    map.serialize_entry(&*key, &NestedRawJson(&bytes[at..val_end], depth + 1))?;
                    at = val_end;
                    skip_ws(&mut at);
                    match bytes.get(at) {
                        Some(b',') => {
                            at += 1;
                            skip_ws(&mut at);
                        }
                        Some(b'}') => break,
                        _ => return Err(S::Error::custom("invalid JSON object")),
                    }
                }
            }
            at += 1;
            skip_ws(&mut at);
            if at != bytes.len() {
                return Err(S::Error::custom("trailing bytes after JSON object"));
            }
            map.end()
        }
        b'-' | b'0'..=b'9' => {
            if busbar_plugin_sdk::spans::value_end(bytes, 0) != Some(bytes.len()) {
                return Err(S::Error::custom("invalid JSON number"));
            }
            if bytes.iter().all(u8::is_ascii_digit) && (bytes.len() == 1 || bytes[0] != b'0') {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    if let Ok(n) = text.parse::<u64>() {
                        return serializer.serialize_u64(n);
                    }
                }
            } else if bytes.len() >= 2
                && bytes[0] == b'-'
                && bytes[1] != b'0'
                && bytes[1..].iter().all(u8::is_ascii_digit)
            {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    if let Ok(n) = text.parse::<i64>() {
                        return serializer.serialize_i64(n);
                    }
                }
            }
            crate::cold::serialize_number(bytes, serializer)
        }
        _ => Err(S::Error::custom("invalid JSON value")),
    }
}

impl Serialize for Raw {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawJson(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Raw {
    /// Re-canonicalizes the raw token so deserialized bytes match `Raw::of`.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = crate::cold::deserialize_value_bytes(deserializer)?;
        Self::built(|out| {
            out.reserve(bytes.len());
            crate::codec::wire_json::canonical(&bytes, out)
        })
        .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[path = "tests/raw_tests.rs"]
mod raw_tests;
