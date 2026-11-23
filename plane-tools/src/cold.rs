// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: text and documents the request path needs only when it refuses, answers a
//! handshake, publishes a discovery document, or builds a once-per-session message. A sibling of the
//! request-path modules and outside their marker, as the fleet rules ask (clippy.toml): every fn here is
//! `#[cold]`, none loops, and none sweeps request data. The hot path calls in, and the allocation (a message,
//! a JSON tree) is paid on the path that is already leaving the fast lane.

use busbar_contract::json::{self, Map, Value};
use serde::Serialize;
use std::fmt;

/// An owned copy of fixed or refusal text.
#[cold]
#[inline(never)]
pub(crate) fn text(s: &str) -> String {
    String::from(s)
}

/// `format_args!` rendered into an owned String (a refusal message, an id, a header value).
#[cold]
#[inline(never)]
pub(crate) fn fmt(args: fmt::Arguments<'_>) -> String {
    fmt::format(args)
}

/// An owned string as a JSON value.
#[cold]
#[inline(never)]
pub(crate) fn string(s: &str) -> Value {
    Value::from(s)
}

/// The JSON value of any serializable (a number, a list, a set); `null` when it has no JSON form.
#[cold]
#[inline(never)]
pub(crate) fn value_of<T: Serialize + ?Sized>(x: &T) -> Value {
    json::to_value(x).unwrap_or_default()
}

/// `{}`.
#[cfg(test)]
#[cold]
#[inline(never)]
pub(crate) fn empty_object() -> Value {
    Value::new_object()
}

/// A one-key object: `{ key: value }`.
#[cold]
#[inline(never)]
pub(crate) fn object1(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key, value);
    Value::from(map)
}

/// A two-key object: `{ k1: v1, k2: v2 }`.
#[cold]
#[inline(never)]
pub(crate) fn object2(k1: &str, v1: Value, k2: &str, v2: Value) -> Value {
    let mut map = Map::new();
    map.insert(k1, v1);
    map.insert(k2, v2);
    Value::from(map)
}

/// The `notifications/resources/updated` frame for `uri`.
#[cold]
#[inline(never)]
pub(crate) fn resource_updated(uri: &str) -> Value {
    let mut map = Map::new();
    map.insert("jsonrpc", string("2.0"));
    map.insert("method", string("notifications/resources/updated"));
    map.insert("params", object1("uri", string(uri)));
    Value::from(map)
}

/// `format!`, routed through [`fmt`]: the text is built in this module's cold fn from `format_args!`, so
/// no `alloc::format` expansion is named at the call site.
macro_rules! owned {
    ($($arg:tt)*) => {
        $crate::cold::fmt(format_args!($($arg)*))
    };
}
pub(crate) use owned;

/// An ASCII-lower-cased owned copy (a stored header name or content type).
#[cold]
#[inline(never)]
pub(crate) fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// The body of a `404`/`503` the plane answers for a route it does not serve.
#[cold]
#[inline(never)]
pub(crate) fn unserved_body(status: u32, description: &str) -> Vec<u8> {
    let error = if status == 404 {
        "not_found"
    } else {
        "not_served"
    };
    let doc = object2(
        "error",
        string(error),
        "error_description",
        string(description),
    );
    json::to_vec(&doc).unwrap_or_default()
}
