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

/// The params of an `initialize` request (members in key order).
#[derive(Serialize)]
struct InitializeParams<'a> {
    capabilities: &'a crate::raw::Raw,
    #[serde(rename = "clientInfo")]
    client_info: ClientInfo<'a>,
    #[serde(rename = "protocolVersion")]
    protocol_version: &'a str,
}

/// The sender of an `initialize` request.
#[derive(Serialize)]
struct ClientInfo<'a> {
    name: &'static str,
    version: &'a str,
}

/// The params of an `initialize` request, as the bytes written: the capabilities this side declares
/// are the Apps extension the stateless request (`declared`, its `clientCapabilities` as written)
/// carried, when it carried one this plane can carry.
#[cold]
#[inline(never)]
pub(crate) fn initialize_params(
    out: &mut Vec<u8>,
    protocol_version: &str,
    declared: Option<&[u8]>,
    client_version: &str,
) {
    let apps = crate::apps::Profile::parse(declared).unwrap_or_default();
    json::to_writer(
        out,
        &InitializeParams {
            capabilities: &apps.capabilities(),
            client_info: ClientInfo {
                name: "busbar",
                version: client_version,
            },
            protocol_version,
        },
    )
    .ok();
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
    map.insert("resource", resource.map_or_else(Value::new, string));
    map.insert("authorization_servers", value_of(authorization_servers));
    map.insert("scopes_supported", value_of(scopes_supported));
    map.insert("bearer_methods_supported", value_of(&["header"]));
    json::to_vec(&Value::from(map)).unwrap_or_default()
}

/// The `initialize` request busbar sends a stdio child on attach.
#[cold]
#[inline(never)]
pub(crate) fn channel_initialize(id: String, protocol_version: &str, version: &str) -> Value {
    let mut info = Map::new();
    info.insert("name", string("busbar"));
    info.insert("version", string(version));
    let mut params = Map::new();
    params.insert("protocolVersion", string(protocol_version));
    params.insert("capabilities", empty_object());
    params.insert("clientInfo", Value::from(info));
    let mut map = Map::new();
    map.insert("jsonrpc", string("2.0"));
    map.insert("id", id.as_str());
    map.insert("method", string("initialize"));
    map.insert("params", Value::from(params));
    Value::from(map)
}

/// The `notifications/initialized` notification busbar sends a stdio child once it answered.
#[cold]
#[inline(never)]
pub(crate) fn channel_initialized(method: &str) -> Value {
    object2("jsonrpc", string("2.0"), "method", string(method))
}

/// A fresh ask state for `bind`'s request over `args_digest`, round `round`, standing `ttl_secs`
/// (the bound request's names are copied in here: once per round of an exchange).
#[cold]
#[inline(never)]
pub(crate) fn ask_state(
    bind: crate::ask::Bind<'_>,
    args_digest: &str,
    round: u32,
    nonce: String,
    ttl_secs: u64,
) -> crate::ask::AskState {
    crate::ask::AskState {
        principal: text(bind.principal),
        method: text(bind.method),
        capability: text(bind.capability),
        args_digest: text(args_digest),
        generation: bind.generation,
        round,
        nonce,
        issued_at: bind.now,
        ttl_secs,
        roots_epoch: None,
        upstream: None,
        answers: None,
    }
}

/// Request state or answers presented where `capability` asked nothing.
#[cold]
#[inline(never)]
pub(crate) fn ask_unsolicited(capability: &str) -> crate::ask::AskRefusal {
    crate::ask::AskRefusal::Unsolicited {
        capability: text(capability),
    }
}

/// `capability` asks for input and the deployment has no seal for its state.
#[cold]
#[inline(never)]
pub(crate) fn ask_no_sealer(capability: &str) -> crate::ask::AskRefusal {
    crate::ask::AskRefusal::NoSealer {
        capability: text(capability),
    }
}

/// The exchange with `capability` used its `cap` rounds.
#[cold]
#[inline(never)]
pub(crate) fn ask_round_cap(capability: &str, cap: u32) -> crate::ask::AskRefusal {
    crate::ask::AskRefusal::RoundCapExceeded {
        capability: text(capability),
        cap,
    }
}

/// A retry of `capability` answered none of what was asked (`missing`).
#[cold]
#[inline(never)]
pub(crate) fn ask_unanswered(capability: &str, missing: String) -> crate::ask::AskRefusal {
    crate::ask::AskRefusal::Unanswered {
        capability: text(capability),
        missing,
    }
}

/// The caller declares none of the capabilities round `round` of `capability`'s exchange needs.
#[cold]
#[inline(never)]
pub(crate) fn ask_no_declared_capability(
    capability: &str,
    round: u32,
    required: [Option<&'static str>; 3],
) -> crate::ask::AskRefusal {
    crate::ask::AskRefusal::NoDeclaredCapability {
        capability: text(capability),
        round,
        required,
    }
}

/// An ask's parts as the exchange holds them: the entry's key and method as owned text, its `params` as
/// the bytes the operator's value is written as (`{}` when it wrote none). Made once per ask of a
/// round, on the path that is already asking the caller.
#[cold]
#[inline(never)]
pub(crate) fn ask_entry(
    key: &str,
    cfg: &crate::tools_config::AskEntryCfg,
) -> (String, String, crate::raw::Raw) {
    let params = match &cfg.params {
        Some(params) => crate::raw::Raw::of(params),
        None => crate::raw::Raw::empty_object(),
    };
    (text(key), text(&cfg.method), params)
}

/// An empty buffer with room for `n` items, for a collection the asking path builds once per round.
#[cold]
#[inline(never)]
pub(crate) fn vec_with_capacity<T>(n: usize) -> Vec<T> {
    Vec::with_capacity(n)
}

/// One observed capability: the tool's name (as owned text) and its digest, kept in the sighting.
#[cold]
#[inline(never)]
pub(crate) fn note_capability(
    capabilities: &mut std::collections::BTreeMap<String, String>,
    name: &str,
    digest: String,
) {
    capabilities.insert(text(name), digest);
}
