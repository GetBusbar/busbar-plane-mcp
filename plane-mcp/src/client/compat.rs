// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT HALF OF THE SESSION REVISIONS: how busbar, calling an upstream that does not speak
//! the stateless `2026-07-28` revision, speaks `2025-11-25`, `2025-06-18` or `2024-11-05`. A request
//! is built once, stateless, and LOWERED here ([`lower_request`]); the answers are read back for
//! the ladder. Pure: no I/O, no clock, no randomness.

use serde_json::Value;

use super::jsonrpc::OutboundRequest;
use crate::adapt::H_SESSION_ID;
use crate::codec::json;
use crate::codec::{
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_METHOD_NOT_FOUND,
    CODE_MISSING_CLIENT_CAPABILITY, CODE_REFUSED, CODE_UNSUPPORTED_PROTOCOL_VERSION, H_MCP_METHOD,
    H_MCP_NAME, H_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION,
};
use crate::revision::{Revision, StepOutcome};

/// The id busbar's own `initialize` carries: `2^53 - 1`, the largest integer a JavaScript peer
/// reads back exactly, above every other id busbar sends.
pub const INITIALIZE_ID: u64 = (1 << 53) - 1;

/// A recognized modern protocol error, independent of the transport status. These codes
/// establish the peer's era; they must never trigger an initialization fallback.
fn modern_error(body: &[u8]) -> Option<i64> {
    let value: Value = crate::codec::wire_json::parse(body).ok()?;
    let code = response_error(&value)?;
    matches!(
        code,
        CODE_HEADER_MISMATCH | CODE_MISSING_CLIENT_CAPABILITY | CODE_UNSUPPORTED_PROTOCOL_VERSION
    )
    .then_some(code)
}

fn response_error(value: &Value) -> Option<i64> {
    if value.get("jsonrpc")?.as_str()? != "2.0" || value.get("result").is_some() {
        return None;
    }
    let error = value.get("error")?;
    error.get("message")?.as_str()?;
    error.get("code")?.as_i64()
}

/// Classifies a stateless request's response without discarding modern protocol errors.
/// A recognized modern error establishes the peer's era and is handed back for correction,
/// including HTTP 404/-32601. Only an unrecognized 400/404/405, or a known missing-session
/// response from an older implementation, permits initialization. Authentication, rate-limit
/// and other application refusals are terminal; 5xx or no answer is not a revision signal.
#[must_use]
pub fn stateless_outcome(status: u16, body: &[u8]) -> StepOutcome {
    if (500..600).contains(&status) {
        return StepOutcome::Unreachable;
    }
    let value = crate::codec::wire_json::parse(body).ok();
    if modern_error(body).is_some()
        || (status == 404 && value.as_ref().and_then(response_error) == Some(CODE_METHOD_NOT_FOUND))
    {
        return StepOutcome::Answered;
    }
    if matches!(status, 400 | 404 | 405) {
        return StepOutcome::Refused4xx;
    }
    if (400..500).contains(&status) {
        return StepOutcome::Answered;
    }
    let error = value
        .and_then(|mut v| v.get_mut("error").map(Value::take))
        .filter(Value::is_object);
    let Some(error) = error else {
        return StepOutcome::Answered;
    };
    let code = error.get("code").and_then(Value::as_i64);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('.');
    let names_session = matches!(
        code,
        Some(CODE_INVALID_REQUEST | CODE_INVALID_PARAMS | CODE_REFUSED)
    ) && [
        "server not initialized",
        "server is not initialized",
        "not initialized",
        "bad request: no valid session id provided",
        "no valid session id provided",
        "missing session id",
        "session id is required",
        "invalid session id",
    ]
    .into_iter()
    .any(|known| message.eq_ignore_ascii_case(known));
    if names_session {
        StepOutcome::Refused4xx
    } else {
        StepOutcome::Answered
    }
}

/// The `initialize` request (id [`INITIALIZE_ID`]), sent to `url` with the credential `template`
/// carries. `client_version` is the caller's own version string.
#[must_use]
pub fn initialize_request(
    template: &OutboundRequest,
    url: &str,
    asked: Revision,
    client_version: &str,
) -> OutboundRequest {
    let capabilities = crate::codec::wire_json::parse(&template.body)
        .ok()
        .and_then(|v| {
            v.pointer("/params/_meta/io.modelcontextprotocol~1clientCapabilities")
                .cloned()
        });
    let apps = crate::apps::Profile::parse(capabilities.as_ref()).unwrap_or_default();
    let params = serde_json::json!({
        "protocolVersion": asked.wire(),
        "capabilities": apps.capabilities(),
        "clientInfo": { "name": "busbar", "version": client_version },
    });
    let body = busbar_contract::jsonrpc::request_bytes(
        &json(&INITIALIZE_ID),
        crate::adapt::METHOD_INITIALIZE,
        Some(&json(&params)),
    );
    session_envelope(template, url, body, None, None)
}

/// `notifications/initialized`, completing the opening of `revision`'s session.
#[must_use]
pub fn initialized_notification(
    template: &OutboundRequest,
    url: &str,
    revision: Revision,
    session: Option<&str>,
) -> OutboundRequest {
    let body = busbar_contract::jsonrpc::notification_bytes(crate::adapt::METHOD_INITIALIZED, None);
    session_envelope(template, url, body, Some(revision), session)
}

/// The revision an `initialize` answer names, when this plane can carry it. `None` is an upstream
/// busbar must not continue with: the spec's rule for a client offered a revision it cannot speak.
#[must_use]
pub fn offered_revision(body: &[u8]) -> Option<Revision> {
    let v: Value = crate::codec::wire_json::parse(body).ok()?;
    let busbar_contract::jsonrpc::Reply::Result(result) =
        busbar_contract::jsonrpc::read_response(&v, &Value::from(INITIALIZE_ID)).ok()?
    else {
        return None;
    };
    crate::revision::accept_offered(result.get("protocolVersion")?.as_str()?)
}

/// LOWERS a stateless request into `revision`: the stateless `_meta` members go (a session
/// revision states them once, in `initialize`), the stateless mirror headers go, the version
/// header names `revision` (where the revision has one) and the session header names `session`.
/// The URL is `url` (the endpoint, or a `2024-11-05` message address). The credential and every
/// other header `req` carries are kept. `id`, when given, replaces the request's own (a session's
/// own next id: a session revision forbids reusing one).
#[must_use]
pub fn lower_request(
    req: &OutboundRequest,
    url: &str,
    revision: Revision,
    session: Option<&str>,
    id: Option<u64>,
) -> OutboundRequest {
    let mut body: Value = crate::codec::wire_json::parse(&req.body).unwrap_or(Value::Null);
    if let (Some(id), Some(obj)) = (id, body.as_object_mut()) {
        obj.insert("id".to_string(), Value::from(id));

        if let Some(token) = obj
            .get_mut("params")
            .and_then(|p| p.get_mut("_meta"))
            .and_then(|m| m.get_mut("progressToken"))
            .filter(|t| !t.is_null())
        {
            *token = Value::from(super::jsonrpc::progress_token(&Value::from(id)));
        }
    }
    if let Some(params) = body.get_mut("params").and_then(Value::as_object_mut) {
        let empty = params
            .get_mut("_meta")
            .and_then(Value::as_object_mut)
            .map(|meta| {
                meta.remove(META_PROTOCOL_VERSION);
                meta.remove(META_CLIENT_CAPABILITIES);
                meta.is_empty()
            })
            .unwrap_or(false);
        if empty {
            params.remove("_meta");
        }
    }
    session_envelope(req, url, json(&body), Some(revision), session)
}

/// The shared session-revision envelope: `template`'s headers without the stateless mirror, plus
/// the version and session headers `revision` and `session` call for.
fn session_envelope(
    template: &OutboundRequest,
    url: &str,
    body: Vec<u8>,
    revision: Option<Revision>,
    session: Option<&str>,
) -> OutboundRequest {
    let mut headers: Vec<(String, String)> = template
        .headers
        .iter()
        .filter(|(k, _)| {
            k != H_PROTOCOL_VERSION
                && k != H_MCP_METHOD
                && k != H_MCP_NAME
                && k != H_SESSION_ID
                && !k.starts_with("mcp-param-")
        })
        .cloned()
        .collect();
    if let Some(r) = revision.filter(|r| r.requires_version_header()) {
        headers.push((H_PROTOCOL_VERSION.to_string(), r.wire().to_string()));
    }
    if let Some(s) = session {
        headers.push((H_SESSION_ID.to_string(), s.to_string()));
    }
    OutboundRequest {
        url: url.to_string(),
        headers,
        body,
    }
}

#[cfg(test)]
#[path = "tests/compat_tests.rs"]
pub(super) mod tests;
