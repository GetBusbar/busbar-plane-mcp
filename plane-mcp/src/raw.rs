// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE JSON VALUE AS ITS WRITTEN BYTES (the JSON-value swap's foundation, STATUS-o1 "O1b
//! foundation"): a value the plane keeps across its request path (an id it echoes, a call's
//! arguments, a refusal's data, an ask state's sealed member) held as the bytes it is written as,
//! never as a `Value` tree. It is written back verbatim, compared by its bytes, and serialized into
//! a record or a body as those bytes (sonic's raw-value token), so a struct that carries it writes
//! exactly what it wrote when the member was a `Value`.
//!
//! The bytes are always ones the facade wrote ([`Raw::of`], or read back and written once more by
//! [`Raw`]'s `Deserialize`): what a `Value` of the same document would have been written as
//! (compact, numbers' lexemes kept, a parsed object in key order; see `tests/wire_format_pins.rs`).

use std::fmt;

use busbar_contract::json::LazyValue;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// One JSON value, as its written bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Raw(Vec<u8>);

impl Raw {
    /// `value` as the facade writes it: the bytes a `Value` of it is written as.
    #[must_use]
    pub fn of(value: &impl Serialize) -> Self {
        Self(crate::codec::json(value))
    }

    /// A value written by `write` into a fresh buffer: `wire_json::canonical` and `canonical_at` write
    /// a document the way the facade writes a parsed one (added by lane O1e; the one place a `Raw` is
    /// made from a document).
    pub(crate) fn built<E>(write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>) -> Result<Self, E> {
        let mut bytes = Vec::new();
        write(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// A value held as bytes the caller knows the facade wrote: a member's span copied out of
    /// another `Raw`'s own bytes (read in place with `busbar_contract::spans`). Nothing is parsed or
    /// written again; bytes that are not facade-written do not belong here ([`Raw::of`] writes them).
    #[must_use]
    pub fn from_written(bytes: &[u8]) -> Self {
        Self(Vec::from(bytes))
    }

    /// The empty object, `{}`.
    #[must_use]
    pub fn empty_object() -> Self {
        Self::of(&std::collections::BTreeMap::<&str, ()>::new())
    }

    /// JSON `null`.
    #[must_use]
    pub fn null() -> Self {
        Self::of(&())
    }

    /// The written bytes, moved out.
    #[must_use]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// The written bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The written bytes as text (they are UTF-8: the facade wrote or checked them).
    #[must_use]
    pub fn as_text(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("null")
    }

    /// The member at `pointer` (RFC 6901: `/params/uri`), as written; `None` when there is none. Read
    /// in place (the bytes are a document the facade wrote), the member copied out.
    #[must_use]
    pub fn at(&self, pointer: &str) -> Option<Self> {
        let span = crate::codec::wire_json::at(&self.0, pointer)?;
        crate::codec::wire_json::raw_at(&self.0, span)
    }

    /// Whether there is a member at `pointer`.
    #[must_use]
    pub fn has(&self, pointer: &str) -> bool {
        crate::codec::wire_json::at(&self.0, pointer).is_some()
    }

    /// The string at `pointer`, its escapes decoded (borrowed when it has none); `None` when there is
    /// no member there or it is not a string.
    #[must_use]
    pub fn text_at(&self, pointer: &str) -> Option<std::borrow::Cow<'_, str>> {
        let span = crate::codec::wire_json::at(&self.0, pointer)?;
        crate::codec::wire_json::text(&self.0, span)
    }

    /// The boolean at `pointer`; `None` when there is no member there or it is not `true`/`false`.
    #[must_use]
    pub fn bool_at(&self, pointer: &str) -> Option<bool> {
        let span = crate::codec::wire_json::at(&self.0, pointer)?;
        match span.of(&self.0) {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        }
    }

    /// TRANSITIONAL (the swap's lanes remove every caller): the tree of these bytes, for code not
    /// yet converted. Reads what [`crate::codec::wire_json::parse`] reads.
    #[must_use]
    pub fn to_value(&self) -> busbar_contract::json::Value {
        crate::codec::wire_json::parse(&self.0).unwrap_or_default()
    }
}

impl Default for Raw {
    /// JSON `null`.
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

impl Serialize for Raw {
    /// The bytes verbatim, through sonic's raw-value token (`LazyValue`'s own serializer).
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let lazy: LazyValue<'_> =
            busbar_contract::json::parse(&self.0).map_err(serde::ser::Error::custom)?;
        lazy.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Raw {
    /// One value's text as the document holds it (sonic's raw-value token), then written once more
    /// by the facade so the bytes are the ones a `Value` member would have been written as.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let lazy = LazyValue::deserialize(deserializer)?;
        let value = crate::codec::wire_json::parse(lazy.as_raw_str().as_bytes())
            .map_err(serde::de::Error::custom)?;
        Ok(Self::of(&value))
    }
}

#[cfg(test)]
#[path = "tests/raw_tests.rs"]
mod raw_tests;
