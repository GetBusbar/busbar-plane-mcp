// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Client-side lowering from stateless `2026-07-28` into session revisions (`2025-11-25`, `2025-06-18`, `2024-11-05`).

use busbar_plugin_sdk::spans;

use super::jsonrpc::{OutboundRequest, Template};
use crate::codec::wire_json::{at, int, is_object, member, raw_of, text, valid};
use crate::codec::{
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_METHOD_NOT_FOUND,
    CODE_MISSING_CLIENT_CAPABILITY, CODE_REFUSED, CODE_UNSUPPORTED_PROTOCOL_VERSION, H_MCP_METHOD,
    H_MCP_NAME, H_PROTOCOL_VERSION,
};
#[cfg(test)]
use crate::codec::{META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION};
use crate::raw::Raw;
use crate::registry::H_SESSION_ID;
use crate::revision::{Revision, StepOutcome};

/// `2^53 - 1`: largest exact JavaScript integer, above every other id busbar sends.
pub const INITIALIZE_ID: u64 = (1 << 53) - 1;

/// Only transport-detection statuses (400/404/405) or unrecognized init refusals fall back to HTTP+SSE.
#[must_use]
pub fn probe_outcome(status: u16, body: &[u8]) -> StepOutcome {
    if (500..600).contains(&status) {
        return StepOutcome::Unreachable;
    }
    if modern_error(body).is_some()
        || (status == 404 && response_error(body) == Some(CODE_METHOD_NOT_FOUND))
    {
        return StepOutcome::Answered;
    }
    if matches!(status, 400 | 404 | 405) {
        return StepOutcome::Refused4xx;
    }
    if (400..500).contains(&status) {
        return StepOutcome::Answered;
    }
    let code = valid(body)
        .then(|| at(body, "/error/code").and_then(|code| int(body, code)))
        .flatten();
    match code {
        Some(c)
            if c == CODE_METHOD_NOT_FOUND
                || c == CODE_INVALID_REQUEST
                || c == CODE_INVALID_PARAMS =>
        {
            StepOutcome::Refused4xx
        }
        _ => StepOutcome::Answered,
    }
}

/// Modern protocol errors prove the peer's era and must never trigger initialization fallback.
fn modern_error(body: &[u8]) -> Option<i64> {
    let code = response_error(body)?;
    matches!(
        code,
        CODE_HEADER_MISMATCH | CODE_MISSING_CLIENT_CAPABILITY | CODE_UNSUPPORTED_PROTOCOL_VERSION
    )
    .then_some(code)
}

fn response_error(body: &[u8]) -> Option<i64> {
    if !valid(body) {
        return None;
    }
    let (mut jsonrpc, mut result, mut error) = (None, false, None);
    spans::scan(body, 0, |m| {
        if m.is("jsonrpc") {
            jsonrpc = Some(m.value());
        } else if m.is("result") {
            result = true;
        } else if m.is("error") {
            error = Some(m.value());
        }
    })?;
    if text(body, jsonrpc?)? != "2.0" || result {
        return None;
    }
    let error = error?;
    text(body, member(body, error.start, "message")?)?;
    int(body, member(body, error.start, "code")?)
}

/// Classifies a stateless response: only unrecognized 400/404/405 or known missing-session
/// errors trigger initialization; modern protocol errors and auth/rate-limit refusals are terminal.
#[must_use]
pub fn stateless_outcome(status: u16, body: &[u8]) -> StepOutcome {
    if (500..600).contains(&status) {
        return StepOutcome::Unreachable;
    }
    if modern_error(body).is_some()
        || (status == 404 && response_error(body) == Some(CODE_METHOD_NOT_FOUND))
    {
        return StepOutcome::Answered;
    }
    if matches!(status, 400 | 404 | 405) {
        return StepOutcome::Refused4xx;
    }
    if (400..500).contains(&status) {
        return StepOutcome::Answered;
    }
    let error = valid(body)
        .then(|| at(body, "/error"))
        .flatten()
        .filter(|error| is_object(body, *error));
    let Some(error) = error else {
        return StepOutcome::Answered;
    };
    let code = member(body, error.start, "code").and_then(|code| int(body, code));
    let message = member(body, error.start, "message").and_then(|m| text(body, m));
    let message = message
        .as_deref()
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

fn advertised_capabilities(capabilities: Option<&[u8]>, buf: &mut Vec<u8>) {
    let profile = crate::apps::Profile::parse(capabilities).unwrap_or_default();
    let extensions = profile.extensions();
    let caps_doc = capabilities.and_then(|raw| crate::ir::Json::read(raw).ok());
    buf.clear();
    buf.push(b'{');
    let mut first = true;
    for key in ["elicitation", "roots", "sampling"] {
        if let Some(val) = caps_doc
            .and_then(|doc| doc.member(key))
            .filter(|val| val.bytes() != b"null")
        {
            if !first {
                buf.push(b',');
            }
            first = false;
            buf.push(b'"');
            buf.extend_from_slice(key.as_bytes());
            buf.extend_from_slice(b"\":");
            buf.extend_from_slice(val.bytes());
        }
    }
    if let Some(ext) = extensions {
        if !first {
            buf.push(b',');
        }
        buf.extend_from_slice(b"\"extensions\":");
        buf.extend_from_slice(ext.as_bytes());
    }
    buf.push(b'}');
    if crate::ir::Json::read(buf).is_err() {
        buf.clear();
        buf.extend_from_slice(profile.capabilities().as_bytes());
    }
}

#[cfg(test)]
pub fn initialize_request(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    asked: Revision,
    client_version: &str,
) -> Result<(), crate::ir::Error> {
    let body = template.body();
    let capabilities = valid(body)
        .then(|| {
            at(
                body,
                "/params/_meta/io.modelcontextprotocol~1clientCapabilities",
            )
        })
        .flatten()
        .map(|span| span.of(body));
    let capabilities = crate::apps::Profile::parse(capabilities)
        .unwrap_or_default()
        .capabilities();
    let capabilities = crate::ir::Json::read(capabilities.as_bytes())
        .map_err(|_| crate::ir::Error("capabilities"))?;
    let body = crate::registry::initialize(
        asked,
        Raw::of(&INITIALIZE_ID).as_bytes(),
        capabilities,
        client_version,
    )?;
    session_envelope(out, template, url, body, None, None);
    Ok(())
}

pub(crate) fn initialize_session_request(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    asked: Revision,
    client_version: &str,
) -> Result<(), crate::ir::Error> {
    let body = template.body();
    let capabilities = valid(body)
        .then(|| {
            at(
                body,
                "/params/_meta/io.modelcontextprotocol~1clientCapabilities",
            )
        })
        .flatten()
        .map(|span| span.of(body));
    advertised_capabilities(capabilities, &mut out.body);
    let body = {
        let capabilities =
            crate::ir::Json::read(&out.body).map_err(|_| crate::ir::Error("capabilities"))?;
        crate::registry::initialize(
            asked,
            Raw::of(&INITIALIZE_ID).as_bytes(),
            capabilities,
            client_version,
        )?
    };
    out.body.clear();
    session_envelope(out, template, url, body, None, None);
    Ok(())
}

pub(crate) fn logging_set_level_request(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    revision: Revision,
    session: Option<&str>,
    level: crate::ir::Severity,
) {
    out.body.clear();
    out.body.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":"busbar-log-0","method":"logging/setLevel","params":{"level":""#,
    );
    out.body.extend_from_slice(level.wire().as_bytes());
    out.body.extend_from_slice(br#""}}"#);
    let body = std::mem::take(&mut out.body);
    session_envelope(out, template, url, body, Some(revision), session);
}

pub fn initialized_notification(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    revision: Revision,
    session: Option<&str>,
) -> Result<(), crate::ir::Error> {
    let body = crate::registry::initialized(revision)?;
    session_envelope(out, template, url, body, Some(revision), session);
    Ok(())
}

/// Returns the negotiated session revision, or `None` if unsupported (client must disconnect).
#[must_use]
pub fn offered_revision(body: &[u8]) -> Option<Revision> {
    let super::jsonrpc::Answer::Result(result) =
        super::jsonrpc::read_answer(body, &Raw::of(&INITIALIZE_ID)).ok()?
    else {
        return None;
    };
    let version = member(body, result.start, "protocolVersion")?;
    crate::revision::accept_offered(&text(body, version)?)
}

/// Lowers a stateless request into `revision`, stripping stateless `_meta`/mirror headers
/// and optionally rebinding `id` (session revisions forbid reusing ids).
pub fn lower_request(
    out: &mut OutboundRequest,
    req: &impl Template,
    url: &str,
    revision: Revision,
    session: Option<&str>,
    id: Option<u64>,
) -> Result<(), crate::ir::Error> {
    let body = match crate::registry::read_request(Revision::R2026_07_28, req.body()) {
        Ok(mut request) => {
            if revision.has_sessions() {
                if let Some(crate::ir::Metadata::Fields(meta)) = &mut request.metadata {
                    meta.log_level = None;
                }
            }
            let mut bytes = Vec::new();
            crate::registry::write_request(revision, &request, id, &mut bytes)?;
            raw_of(&bytes).ok_or(crate::ir::Error("request"))?
        }
        // Pass through non-request JSON documents unchanged.
        Err(crate::ir::Error("request" | "method"))
            if crate::ir::Json::read(req.body())
                .ok()
                .and_then(|v| v.member("method"))
                .and_then(crate::ir::Json::text)
                .is_none() =>
        {
            raw_of(req.body()).unwrap_or_default()
        }
        Err(error) => return Err(error),
    };
    session_envelope(out, req, url, body.into_bytes(), Some(revision), session);
    Ok(())
}

pub(crate) fn lowering_refusal(body: &[u8], error: crate::ir::Error) -> Vec<u8> {
    let id = crate::ir::Json::read(body)
        .ok()
        .and_then(|request| request.member("id"))
        .map_or(b"null".as_slice(), crate::ir::Json::bytes);
    busbar_plugin_sdk::jsonrpc::error_bytes(id, CODE_INVALID_PARAMS, error.0, None)
}

pub(crate) fn session_envelope(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    body: Vec<u8>,
    revision: Option<Revision>,
    session: Option<&str>,
) {
    out.url.clear();
    out.url.push_str(url);
    out.body = body;
    out.headers.clear();
    for (name, value) in template.rows() {
        if name != H_PROTOCOL_VERSION
            && name != H_MCP_METHOD
            && name != H_MCP_NAME
            && name != H_SESSION_ID
            && !name.starts_with("mcp-param-")
        {
            out.headers.push(name, value);
        }
    }
    if let Some(r) = revision.filter(|r| r.requires_version_header()) {
        out.headers.push(H_PROTOCOL_VERSION, r.wire());
    }
    if let Some(s) = session {
        out.headers.push(H_SESSION_ID, s);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressRefused {
    /// Rejects cross-origin redirects so credentials are never POSTed to an unregistered host.
    CrossOrigin,
    Malformed,
}

/// Resolves a `2024-11-05` `endpoint` event URL against `base`, requiring an exact origin match.
pub fn message_address(base: &str, event_data: &str) -> Result<String, AddressRefused> {
    let data = event_data.trim();
    if data.is_empty()
        || data
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || data.starts_with("//")
    {
        return Err(AddressRefused::Malformed);
    }
    let base = url::Url::parse(base).map_err(|_| AddressRefused::Malformed)?;
    let address = base.join(data).map_err(|_| AddressRefused::Malformed)?;
    if !matches!(address.scheme(), "http" | "https")
        || !address.username().is_empty()
        || address.password().is_some()
        || address.fragment().is_some()
    {
        return Err(AddressRefused::Malformed);
    }
    if base.origin() != address.origin() {
        return Err(AddressRefused::CrossOrigin);
    }
    Ok(address.into())
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Bounded incremental SSE reader; terminates on CR immediately so `\r\r` dispatches without waiting.
#[derive(Debug)]
#[cfg(test)]
pub struct EventReader {
    line: Vec<u8>,
    event: Option<String>,
    data: String,
    has_data: bool,
    first_line: bool,
    held: usize,
    after_cr: bool,
    max_pending: usize,
    overflowed: bool,
}

#[cfg(test)]
impl EventReader {
    #[must_use]
    pub fn new(max_pending: usize) -> Self {
        Self {
            line: Vec::new(),
            event: None,
            data: String::new(),
            has_data: false,
            first_line: true,
            held: 0,
            after_cr: false,
            max_pending,
            overflowed: false,
        }
    }

    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    pub fn feed_into(&mut self, chunk: &[u8], out: &mut Vec<StreamEvent>) {
        if self.overflowed {
            return;
        }
        for &b in chunk {
            if std::mem::take(&mut self.after_cr) && b == b'\n' {
                continue;
            }
            self.held = self.held.saturating_add(1);
            if self.held > self.max_pending {
                self.line.clear();
                self.event = None;
                self.data.clear();
                self.has_data = false;
                self.held = 0;
                self.overflowed = true;
                break;
            }
            match b {
                b'\r' => {
                    self.after_cr = true;
                    self.end_line(out);
                }
                b'\n' => self.end_line(out),
                _ => self.line.push(b),
            }
        }
    }

    #[cfg(test)]
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<StreamEvent> {
        let mut out = Vec::new();
        self.feed_into(chunk, &mut out);
        out
    }

    fn end_line(&mut self, out: &mut Vec<StreamEvent>) {
        if std::mem::take(&mut self.first_line) && self.line.starts_with(&[0xef, 0xbb, 0xbf]) {
            drop(self.line.drain(..3));
        }
        if self.line.is_empty() {
            let event = self.event.take();
            let mut data = std::mem::take(&mut self.data);
            let has_data = std::mem::take(&mut self.has_data);
            if has_data {
                data.pop();
            }
            if has_data {
                out.push(StreamEvent { event, data });
            }
            self.held = 0;
            return;
        }
        let bytes = std::mem::take(&mut self.line);
        let line = String::from_utf8_lossy(&bytes);
        if !line.starts_with(':') {
            let (field, value) = line.split_once(':').unwrap_or((&line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" if value.is_empty() => self.event = None,
                "event" => {
                    let name = self.event.get_or_insert_with(String::new);
                    name.clear();
                    name.push_str(value);
                }
                "data" => {
                    self.data.push_str(value);
                    self.data.push('\n');
                    self.has_data = true;
                }
                _ => {}
            }
        }
        drop(line);
        self.line = bytes;
        self.line.clear();
        self.held = self.data.len() + self.event.as_ref().map_or(0, String::len);
    }
}

#[cfg(test)]
#[path = "tests/compat_tests.rs"]
pub(super) mod tests;
