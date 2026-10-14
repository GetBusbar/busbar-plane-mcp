// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Stateless MCP envelope checks (`params._meta`, mirrored headers, and protocol version).
use std::borrow::Cow;

use serde::Serialize;

use crate::codec::{
    name_source_of, CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_UNSUPPORTED_PROTOCOL_VERSION,
    H_MCP_METHOD, H_MCP_NAME, H_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION,
    PROTOCOL_VERSION,
};
use crate::raw::Raw;

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[PROTOCOL_VERSION];

pub const STATUS: u32 = 400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: i64,
    pub message: &'static str,
    pub data: Option<Raw>,
}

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

#[must_use]
pub(crate) fn text_member<'a>(object: &'a [u8], key: &str) -> Option<Cow<'a, str>> {
    text_of(member(object, key)?)
}

#[derive(Clone)]
pub(crate) struct Elements<'a> {
    array: &'a [u8],
    at: usize,
}

#[must_use]
pub(crate) fn elements(array: &[u8]) -> Option<Elements<'_>> {
    (array.first() == Some(&b'[')).then_some(Elements { array, at: 1 })
}

impl Elements<'_> {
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

/// Members stay in alphabetical order to match canonical wire output.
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

/// Decode a `=?base64?...?=` header sentinel if present, otherwise return `value` unchanged.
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
