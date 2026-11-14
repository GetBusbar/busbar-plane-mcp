// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exact JSON values at MCP wire boundaries, before envelope validation and correlation.
//!
//! [`parse`] has the contract's `spans::parse_value` semantics (the [`MAX_JSON_DEPTH`] bound,
//! exact numeric lexemes, literal object keys including serde_json's private number marker, the
//! last duplicate key winning, trailing bytes refused) in ONE pass. The contract's reader
//! re-reads every nested container from its raw text (each byte is scanned once per enclosing
//! container); every request and answer this plane relays is read through here several times.
//! A document nested [`SERDE_RECURSION_LIMIT`] deep or more (serde_json's own limit refuses it,
//! the contract's bound admits it) and an over-deep one take the contract's reader itself, so
//! every answer, accepted or refused, is the contract's.

use busbar_contract::spans::MAX_JSON_DEPTH;
use serde_json::Value;

/// Parse one wire document exactly (see the module text).
pub(crate) fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    match nesting_within(bytes, MAX_JSON_DEPTH) {
        Some(depth) if depth < SERDE_RECURSION_LIMIT => exact::parse(bytes),
        _ => busbar_contract::spans::parse_value(bytes),
    }
}

/// Parse one event's text with the same type and number guarantees as [`parse`].
pub(crate) fn parse_str(text: &str) -> Result<serde_json::Value, serde_json::Error> {
    parse(text.as_bytes())
}

/// The nesting at which serde_json's default recursion limit refuses a document.
const SERDE_RECURSION_LIMIT: usize = 128;

/// The deepest container nesting of `bytes`, or `None` past `max`: the contract's depth scan
/// (`spans::exceeds_max_depth`: strings and their escapes skipped, a stray close saturating at
/// zero), answering the depth reached as well.
fn nesting_within(bytes: &[u8], max: usize) -> Option<usize> {
    let (mut depth, mut deepest, mut i) = (0_usize, 0_usize, 0_usize);
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // Skip the string: to its closing quote, a backslash taking the next byte.
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'"' => break,
                        b'\\' => i += 2,
                        _ => i += 1,
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return None;
                }
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    Some(deepest)
}

/// The exact-value reader in one pass.
mod exact {
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Number, Value};
    use std::fmt;

    pub(super) fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let value = ExactSeed.deserialize(&mut de)?;
        de.end()?;
        Ok(value)
    }

    struct ExactSeed;

    impl<'de> DeserializeSeed<'de> for ExactSeed {
        type Value = Value;
        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
            d.deserialize_any(ExactVisitor)
        }
    }

    struct ExactVisitor;

    impl<'de> Visitor<'de> for ExactVisitor {
        type Value = Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any valid JSON value")
        }
        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
            Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_none<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_some<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
            ExactSeed.deserialize(d)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(item) = seq.next_element_seed(ExactSeed)? {
                items.push(item);
            }
            Ok(Value::Array(items))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut object = Map::new();
            match map.next_key_seed(KeySeed)? {
                None => return Ok(Value::Object(object)),
                // serde_json hands an arbitrary-precision number over as a one-entry map whose
                // key is its own marker; a document's key never arrives that way.
                Some(Key::NumberToken) => {
                    let lexeme: String = map.next_value()?;
                    return lexeme
                        .parse::<Number>()
                        .map(Value::Number)
                        .map_err(de::Error::custom);
                }
                Some(Key::Literal(key)) => {
                    let value = map.next_value_seed(ExactSeed)?;
                    object.insert(key, value);
                }
            }
            while let Some(key) = map.next_key_seed(LiteralKeySeed)? {
                let value = map.next_value_seed(ExactSeed)?;
                object.insert(key, value);
            }
            Ok(Value::Object(object))
        }
    }

    /// serde_json's arbitrary-precision number marker.
    const NUMBER_TOKEN: &str = "$serde_json::private::Number";

    enum Key {
        /// A member name read from the document.
        Literal(String),
        /// serde_json's arbitrary-precision number marker (never a document's own key).
        NumberToken,
    }

    /// The first key of a map. A document's member name is read through the key
    /// deserializer's newtype hook (serde_json's `MapKey` calls `visit_newtype_struct`); the
    /// number marker's deserializer has no such hook and answers the marker as a plain string.
    struct KeySeed;

    impl<'de> DeserializeSeed<'de> for KeySeed {
        type Value = Key;
        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> {
            d.deserialize_newtype_struct("busbar::plane_mcp::wire_json::Key", KeyVisitor)
        }
    }

    struct KeyVisitor;

    impl<'de> Visitor<'de> for KeyVisitor {
        type Value = Key;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object key")
        }
        fn visit_newtype_struct<D: de::Deserializer<'de>>(self, d: D) -> Result<Key, D::Error> {
            LiteralKeySeed.deserialize(d).map(Key::Literal)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Key, E> {
            Ok(if v == NUMBER_TOKEN {
                Key::NumberToken
            } else {
                Key::Literal(v.to_owned())
            })
        }
    }

    /// A member name, owned (a `Map` key).
    struct LiteralKeySeed;

    impl<'de> DeserializeSeed<'de> for LiteralKeySeed {
        type Value = String;
        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
            <String as de::Deserialize>::deserialize(d)
        }
    }
}
