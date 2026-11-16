// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: text and documents the request path needs only when it refuses, answers a
//! handshake, publishes a discovery document, or builds a once-per-session message. A sibling of the
//! request-path modules and outside their marker, as the fleet rules ask (clippy.toml): every fn here is
//! `#[cold]`, none loops, and none sweeps request data. The hot path calls in, and the allocation (a message,
//! a JSON tree) is paid on the path that is already leaving the fast lane.

use serde::Serialize;
use serde_json::{Map, Value};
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
    Value::String(String::from(s))
}

/// The JSON value of any serializable (a number, a list, a set); `null` when it has no JSON form.
#[cold]
#[inline(never)]
pub(crate) fn value_of<T: Serialize + ?Sized>(x: &T) -> Value {
    serde_json::to_value(x).unwrap_or(Value::Null)
}

/// `{}`.
#[cold]
#[inline(never)]
pub(crate) fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// A one-key object: `{ key: value }`.
#[cold]
#[inline(never)]
pub(crate) fn object1(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(String::from(key), value);
    Value::Object(map)
}

/// A two-key object: `{ k1: v1, k2: v2 }`.
#[cold]
#[inline(never)]
pub(crate) fn object2(k1: &str, v1: Value, k2: &str, v2: Value) -> Value {
    let mut map = Map::new();
    map.insert(String::from(k1), v1);
    map.insert(String::from(k2), v2);
    Value::Object(map)
}

/// The Apps capability a session advertises: `{"extensions": {EXTENSION: {"mimeTypes": [...]}}}`.
#[cold]
#[inline(never)]
pub(crate) fn apps_capabilities(mime_types: &std::collections::BTreeSet<String>) -> Value {
    let types = object1("mimeTypes", value_of(mime_types));
    let extension = object1(crate::apps::EXTENSION, types);
    object1("extensions", extension)
}

/// `["model", "app"]`: a tool UI's visibility when its metadata names none.
#[cold]
#[inline(never)]
pub(crate) fn default_visibility() -> Value {
    value_of(&["model", "app"])
}

/// The body an Apps tool approval digest is taken over.
#[cold]
#[inline(never)]
pub(crate) fn apps_digest_body(
    name: &str,
    description: &str,
    schema: &Value,
    ui: &Value,
    meta: &Value,
) -> Value {
    let mut map = Map::new();
    map.insert(String::from("version"), string("busbar-mcp-apps-v1"));
    map.insert(String::from("name"), string(name));
    map.insert(String::from("description"), string(description));
    map.insert(String::from("inputSchema"), schema.clone());
    map.insert(String::from("ui"), ui.clone());
    map.insert(String::from("meta"), meta.clone());
    Value::Object(map)
}

/// An `input_required` result document: the asks keyed as the operator keyed them and the sealed state.
#[cold]
#[inline(never)]
pub(crate) fn input_required_doc(requests: Map<String, Value>, request_state: &str) -> Value {
    let mut map = Map::new();
    map.insert(
        String::from("resultType"),
        string(crate::codec::RESULT_TYPE_INPUT_REQUIRED),
    );
    map.insert(String::from("inputRequests"), Value::Object(requests));
    map.insert(String::from("requestState"), string(request_state));
    Value::Object(map)
}

/// The `notifications/resources/updated` frame for `uri`.
#[cold]
#[inline(never)]
pub(crate) fn resource_updated(uri: &str) -> Value {
    let mut map = Map::new();
    map.insert(String::from("jsonrpc"), string("2.0"));
    map.insert(
        String::from("method"),
        string("notifications/resources/updated"),
    );
    map.insert(String::from("params"), object1("uri", string(uri)));
    Value::Object(map)
}

/// A request's `_meta`: the protocol version and the capabilities this side declares.
#[cold]
#[inline(never)]
pub(crate) fn request_meta(capabilities: Value) -> Value {
    let mut map = Map::new();
    map.insert(
        String::from(crate::codec::META_PROTOCOL_VERSION),
        string(crate::codec::PROTOCOL_VERSION),
    );
    map.insert(
        String::from(crate::codec::META_CLIENT_CAPABILITIES),
        capabilities,
    );
    Value::Object(map)
}

/// The params of a `tools/list` page: its `_meta`, and the member's own `cursor` for a page after the first.
#[cold]
#[inline(never)]
pub(crate) fn list_params(cursor: Option<&str>) -> Value {
    let mut map = Map::new();
    if let Some(cursor) = cursor {
        map.insert(String::from("cursor"), string(cursor));
    }
    map.insert(String::from("_meta"), request_meta(empty_object()));
    Value::Object(map)
}

/// The params of an `initialize` request.
#[cold]
#[inline(never)]
pub(crate) fn initialize_params(
    protocol_version: &str,
    capabilities: Value,
    client_version: &str,
) -> Value {
    let mut info = Map::new();
    info.insert(String::from("name"), string("busbar"));
    info.insert(String::from("version"), string(client_version));
    let mut map = Map::new();
    map.insert(String::from("protocolVersion"), string(protocol_version));
    map.insert(String::from("capabilities"), capabilities);
    map.insert(String::from("clientInfo"), Value::Object(info));
    Value::Object(map)
}

/// The `{ "jsonrpc": "2.0", "id": id, "result": {} }` a child's ping is answered with.
#[cold]
#[inline(never)]
pub(crate) fn empty_result(id: &Value) -> Value {
    let mut map = Map::new();
    map.insert(String::from("jsonrpc"), string("2.0"));
    map.insert(String::from("id"), id.clone());
    map.insert(String::from("result"), empty_object());
    Value::Object(map)
}

/// `format!`, routed through [`fmt`]: the text is built in this module's cold fn from `format_args!`, so
/// no `alloc::format` expansion is named at the call site.
macro_rules! owned {
    ($($arg:tt)*) => {
        $crate::cold::fmt(format_args!($($arg)*))
    };
}
pub(crate) use owned;

/// The refusal data for a task verb whose caller did not declare the tasks extension.
#[cold]
#[inline(never)]
pub(crate) fn tasks_not_declared(extension_id: &str) -> Value {
    let required = object1("extensions", object1(extension_id, empty_object()));
    object2(
        "reason",
        string("tasks_extension_not_declared"),
        "requiredCapabilities",
        required,
    )
}

/// A tool-execution-error result: `isError: true` and one text block.
#[cold]
#[inline(never)]
pub(crate) fn tool_failure_result(result_type: &str, text: &str) -> Value {
    let mut block = Map::new();
    block.insert(String::from("type"), string("text"));
    block.insert(String::from("text"), string(text));
    let mut map = Map::new();
    map.insert(String::from("resultType"), string(result_type));
    map.insert(String::from("isError"), Value::Bool(true));
    map.insert(
        String::from("content"),
        Value::Array(vec![Value::Object(block)]),
    );
    Value::Object(map)
}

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
    serde_json::to_vec(&doc).unwrap_or_default()
}

/// The RFC 9728 protected-resource document.
#[cold]
#[inline(never)]
pub(crate) fn protected_resource_body<A, B>(
    resource: Option<&str>,
    authorization_servers: &A,
    scopes_supported: &B,
) -> Vec<u8>
where
    A: Serialize + ?Sized,
    B: Serialize + ?Sized,
{
    let mut map = Map::new();
    map.insert(
        String::from("resource"),
        resource.map_or(Value::Null, string),
    );
    map.insert(
        String::from("authorization_servers"),
        value_of(authorization_servers),
    );
    map.insert(String::from("scopes_supported"), value_of(scopes_supported));
    map.insert(
        String::from("bearer_methods_supported"),
        value_of(&["header"]),
    );
    serde_json::to_vec(&Value::Object(map)).unwrap_or_default()
}

/// The `initialize` request busbar sends a stdio child on attach.
#[cold]
#[inline(never)]
pub(crate) fn channel_initialize(id: String, protocol_version: &str, version: &str) -> Value {
    let mut info = Map::new();
    info.insert(String::from("name"), string("busbar"));
    info.insert(String::from("version"), string(version));
    let mut params = Map::new();
    params.insert(String::from("protocolVersion"), string(protocol_version));
    params.insert(String::from("capabilities"), empty_object());
    params.insert(String::from("clientInfo"), Value::Object(info));
    let mut map = Map::new();
    map.insert(String::from("jsonrpc"), string("2.0"));
    map.insert(String::from("id"), Value::String(id));
    map.insert(String::from("method"), string("initialize"));
    map.insert(String::from("params"), Value::Object(params));
    Value::Object(map)
}

/// The `notifications/initialized` notification busbar sends a stdio child once it answered.
#[cold]
#[inline(never)]
pub(crate) fn channel_initialized(method: &str) -> Value {
    object2("jsonrpc", string("2.0"), "method", string(method))
}
