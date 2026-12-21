// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Canonical compact JSON value stored as written UTF-8 bytes and serialized verbatim via `LazyValue`.

use std::fmt;

use busbar_plugin_sdk::json::LazyValue;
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

impl Serialize for Raw {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let lazy: LazyValue<'_> =
            busbar_plugin_sdk::json::parse(&self.0).map_err(serde::ser::Error::custom)?;
        lazy.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Raw {
    /// Re-canonicalizes the raw token so deserialized bytes match `Raw::of`.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let lazy = LazyValue::deserialize(deserializer)?;
        Self::built(|out| crate::codec::wire_json::canonical(lazy.as_raw_str().as_bytes(), out))
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[path = "tests/raw_tests.rs"]
mod raw_tests;
