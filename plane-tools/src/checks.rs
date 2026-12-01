// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATELESS REVISION'S ENVELOPE CHECKS: `params._meta` and its required members, the mirrored
//! request fields, and the revision the request names.
use std::borrow::Cow;

use serde::Serialize;

use crate::codec::{
    name_source_of, CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_UNSUPPORTED_PROTOCOL_VERSION,
    H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
};
use crate::raw::Raw;

/// The revisions the STATELESS dispatch serves, as `data.supported` names them: the revision a
/// request's own `_meta` may name.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[PROTOCOL_VERSION];

/// The status every refusal here is answered with.
pub const STATUS: u32 = 400;

/// One refusal: its code, its sentence and its `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The JSON-RPC error code.
    pub code: i64,
    /// The sentence.
    pub message: &'static str,
    /// The `data` member, where the refusal carries one.
    pub data: Option<Raw>,
}

/// The member `key` of the JSON object `object` (the bytes a body is written as), as the bytes of
/// its value: read in place by the span scanner, never a tree. `None` where `object` is not an
/// object or names no such member.
#[must_use]
pub(crate) fn member<'a>(object: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let mut found = None;
    busbar_plugin_sdk::spans::scan(object, 0, |m| {
        if m.is(key) {
            found = Some(m.value());
        }
    })?;
    let span = found?;
    object.get(span.start..span.end)
}

/// The text of a JSON string value `value` (its bytes as written): borrowed when it holds no escape.
#[must_use]
pub(crate) fn text_of(value: &[u8]) -> Option<Cow<'_, str>> {
    let inner = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if inner.contains(&b'\\') {
        busbar_plugin_sdk::json::parse::<String>(value)
            .ok()
            .map(Cow::Owned)
    } else {
        std::str::from_utf8(inner).ok().map(Cow::Borrowed)
    }
}

/// The string member `key` of `object`.
#[must_use]
pub(crate) fn text_member<'a>(object: &'a [u8], key: &str) -> Option<Cow<'a, str>> {
    text_of(member(object, key)?)
}

/// The elements of a JSON array, each as the bytes of its value: read in place, never a tree.
#[derive(Clone)]
pub(crate) struct Elements<'a> {
    array: &'a [u8],
    at: usize,
}

/// The elements of the JSON array `array` (its bytes as written); `None` where it is not an array.
#[must_use]
pub(crate) fn elements(array: &[u8]) -> Option<Elements<'_>> {
    (array.first() == Some(&b'[')).then_some(Elements { array, at: 1 })
}

impl Elements<'_> {
    /// The next element's range relative to the array.
    pub(crate) fn next_span(&mut self) -> Option<busbar_plugin_sdk::spans::Span> {
        let blank = |at: usize| {
            self.array[at.min(self.array.len())..]
                .iter()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                .count()
        };
        let start = self.at + blank(self.at);
        if *self.array.get(start)? == b']' {
            self.at = self.array.len();
            return None;
        }
        let end = busbar_plugin_sdk::spans::value_end(self.array, start)?;
        self.array.get(start..end)?;
        let after = end + blank(end);
        match self.array.get(after) {
            Some(b',') => self.at = after + 1,
            Some(b']') => self.at = after,
            _ => self.at = self.array.len(),
        }
        Some(busbar_plugin_sdk::spans::Span::new(start, end))
    }
}

impl<'a> Iterator for Elements<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        self.next_span().map(|span| span.of(self.array))
    }
}

/// The `data` of a refusal for a protocol version this server does not serve. Members in byte order.
#[derive(Serialize)]
struct UnsupportedVersion<'a> {
    requested: &'a str,
    supported: &'static [&'static str],
}

impl Refused {
    fn invalid_params(message: &'static str) -> Self {
        Refused {
            code: CODE_INVALID_PARAMS,
            message,
            data: None,
        }
    }

    fn header_mismatch(message: &'static str) -> Self {
        Refused {
            code: CODE_HEADER_MISMATCH,
            message,
            data: None,
        }
    }
}

/// A `Mcp-Name` (or `Mcp-Param-*`) value with this revision's `=?base64?…?=` sentinel decoded, or the
/// value as it stands when it carries none.
#[must_use]
pub fn decode_sentinel(value: &str) -> Option<std::borrow::Cow<'_, str>> {
    use base64::Engine as _;
    let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    else {
        return Some(std::borrow::Cow::Borrowed(value));
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(inner)
        .ok()?;
    String::from_utf8(bytes).ok().map(std::borrow::Cow::Owned)
}

/// THE CHECKS, in the served order. `field` reads one request head field by its lower-case name.
///
/// # Errors
///
/// The first refusal the request earns.
pub fn check_request<'a>(
    body: &Raw,
    method: &str,
    field: impl Fn(&str) -> Option<&'a str>,
) -> Result<(), Refused> {
    let body = body.as_bytes();
    let params = member(body, "params");
    let Some(meta) = params.and_then(|p| member(p, "_meta")) else {
        return Err(Refused::invalid_params(
            "`params._meta` is required on every request. This revision has no handshake, so each \
             request states its own protocol version and client capabilities there.",
        ));
    };
    let Some(body_version) = text_member(meta, META_PROTOCOL_VERSION).filter(|v| !v.is_empty())
    else {
        return Err(Refused::invalid_params(
            "`params._meta` must carry `io.modelcontextprotocol/protocolVersion`; this revision \
             negotiates per request, so the version cannot be inferred.",
        ));
    };
    let Some(capabilities) = member(meta, META_CLIENT_CAPABILITIES) else {
        return Err(Refused::invalid_params(
            "`params._meta` must carry `io.modelcontextprotocol/clientCapabilities`. With no \
             handshake there is no earlier message it could have been declared in, and this server \
             will not decide on a client's behalf what that client can do; send `{}` to declare \
             none.",
        ));
    };
    if capabilities.first() != Some(&b'{') {
        return Err(Refused::invalid_params(
            "`params._meta.io.modelcontextprotocol/clientCapabilities` must be an object.",
        ));
    }

    let Some(header_version) = field(H_PROTOCOL_VERSION) else {
        return Err(Refused::header_mismatch(
            "Every POST to the MCP endpoint must carry an `MCP-Protocol-Version` header.",
        ));
    };
    if header_version != body_version {
        return Err(Refused::header_mismatch(
            "The `MCP-Protocol-Version` header does not match the body's \
             `_meta.io.modelcontextprotocol/protocolVersion`.",
        ));
    }
    let Some(header_method) = field(H_MCP_METHOD) else {
        return Err(Refused::header_mismatch(
            "The `Mcp-Method` header is required on every request.",
        ));
    };
    if decode_sentinel(header_method).as_deref() != Some(method) {
        return Err(Refused::header_mismatch(
            "The `Mcp-Method` header does not match the body's `method`.",
        ));
    }
    if let Some(source) = name_source_of(method) {
        let body_name = params.and_then(|p| text_member(p, source));
        let Some(header_name) = field(H_MCP_NAME) else {
            return Err(Refused::header_mismatch(
                "The `Mcp-Name` header is required on this method.",
            ));
        };
        let Some(decoded) = decode_sentinel(header_name) else {
            return Err(Refused::header_mismatch(
                "The `Mcp-Name` header carries a `=?base64?…?=` sentinel that is not valid Base64.",
            ));
        };
        if body_name.as_deref() != Some(&*decoded) {
            return Err(Refused::header_mismatch(
                "The `Mcp-Name` header does not match the body's target name.",
            ));
        }
    }

    if !SUPPORTED_PROTOCOL_VERSIONS.contains(&&*body_version) {
        let data = Raw::of(&UnsupportedVersion {
            requested: &body_version,
            supported: SUPPORTED_PROTOCOL_VERSIONS,
        });
        return Err(Refused {
            code: CODE_UNSUPPORTED_PROTOCOL_VERSION,
            message: "This server does not implement the requested MCP protocol version.",
            data: Some(data),
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/checks.rs"]
mod tests;
