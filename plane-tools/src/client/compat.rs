// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT HALF OF THE SESSION REVISIONS: how busbar, calling an upstream that does not speak
//! the stateless `2026-07-28` revision, speaks `2025-11-25`, `2025-06-18` or `2024-11-05`. A request
//! is built once, stateless, and LOWERED here ([`lower_request`]); the answers are read back for
//! the ladder. Pure: no I/O, no clock, no randomness. A body is read where it lies and a lowered
//! one passes through request IR and its destination writer.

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

/// The id busbar's own `initialize` carries: `2^53 - 1`, the largest integer a JavaScript peer
/// reads back exactly, above every other id busbar sends.
pub const INITIALIZE_ID: u64 = (1 << 53) - 1;

/// Reads whether an initialize response permits trying the older HTTP+SSE transport.
/// Only the transport detection statuses (400, 404, 405) or an unrecognized initialization
/// refusal move the ladder. Recognized modern errors and other HTTP refusals do not.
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

/// A recognized modern protocol error, independent of the transport status. These codes
/// establish the peer's era; they must never trigger an initialization fallback.
fn modern_error(body: &[u8]) -> Option<i64> {
    let code = response_error(body)?;
    matches!(
        code,
        CODE_HEADER_MISMATCH | CODE_MISSING_CLIENT_CAPABILITY | CODE_UNSUPPORTED_PROTOCOL_VERSION
    )
    .then_some(code)
}

/// The `code` of a JSON-RPC error response (`jsonrpc` `2.0`, no `result`, an `error` with a
/// string `message` and an integer `code`).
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

/// The `initialize` request (id [`INITIALIZE_ID`]), sent to `url` with the credential `template`
/// carries. `client_version` is the caller's own version string.
///
/// The interactive capabilities are declared only where `asks` can reach the caller: a `2024-11-05`
/// event stream has no way to put one, so busbar declares none there.
fn advertised_capabilities(capabilities: Option<&[u8]>, asks: bool, buf: &mut Vec<u8>) {
    let profile = crate::apps::Profile::parse(capabilities).unwrap_or_default();
    let extensions = profile.extensions();
    let caps_doc = capabilities
        .filter(|_| asks)
        .and_then(|raw| crate::ir::Json::read(raw).ok());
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
    advertised_capabilities(capabilities, asked != Revision::R2024_11_05, &mut out.body);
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

/// `logging/setLevel` under `id` (as written), which the session must not have seen before.
pub(crate) fn logging_set_level_request(
    out: &mut OutboundRequest,
    template: &impl Template,
    url: &str,
    (revision, session): (Revision, Option<&str>),
    id: &[u8],
    level: crate::ir::Severity,
) {
    out.body.clear();
    out.body.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    out.body.extend_from_slice(id);
    out.body
        .extend_from_slice(br#","method":"logging/setLevel","params":{"level":""#);
    out.body.extend_from_slice(level.wire().as_bytes());
    out.body.extend_from_slice(br#""}}"#);
    let body = std::mem::take(&mut out.body);
    session_envelope(out, template, url, body, Some(revision), session);
}

/// `notifications/initialized`, completing the opening of `revision`'s session.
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

/// The revision an `initialize` answer names, when this plane can carry it. `None` is an upstream
/// busbar must not continue with: the spec's rule for a client offered a revision it cannot speak.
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

/// LOWERS a stateless request into `revision`: the stateless `_meta` members go (a session
/// revision states them once, in `initialize`), the stateless mirror headers go, the version
/// header names `revision` (where the revision has one) and the session header names `session`.
/// The URL is `url` (the endpoint, or a `2024-11-05` message address). The credential and every
/// other header `req` carries are kept. `id`, when given, replaces the request's own (a session's
/// own next id: a session revision forbids reusing one).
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
        // Preserve the facade's historical handling of non-request documents.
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

/// Correlate a destination codec's refusal to the original request.
pub(crate) fn lowering_refusal(body: &[u8], error: crate::ir::Error) -> Vec<u8> {
    let id = crate::ir::Json::read(body)
        .ok()
        .and_then(|request| request.member("id"))
        .map_or(b"null".as_slice(), crate::ir::Json::bytes);
    busbar_plugin_sdk::jsonrpc::error_bytes(id, CODE_INVALID_PARAMS, error.0, None)
}

/// The shared session-revision envelope: `template`'s headers without the stateless mirror, plus
/// the version and session headers `revision` and `session` call for.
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

/// Why a `2024-11-05` stream's message address was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressRefused {
    /// The address names another origin than the registered endpoint's. Following it would let
    /// the upstream point busbar's POSTs, credential and all, at a host the operator never
    /// registered.
    CrossOrigin,
    /// The address is not a path or an absolute address busbar can read.
    Malformed,
}

/// THE MESSAGE ADDRESS a `2024-11-05` stream's `endpoint` event names, resolved against the
/// registered endpoint `base`. A path is joined to `base`'s origin; an absolute address must have
/// exactly `base`'s origin. Anything else is refused.
///
/// # Errors
/// [`AddressRefused`] for another origin or an unreadable address.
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

/// One event read off an event stream.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamEvent {
    /// The `event:` name, when the event named one.
    pub event: Option<String>,
    /// The `data:` lines, joined with `\n`.
    pub data: String,
}

/// AN INCREMENTAL EVENT-STREAM READER: bytes in, whole events out, the unfinished tail kept.
///
/// Lines end as the event-stream grammar ends them: CRLF, a lone LF or a lone CR. A CR ends its
/// line as it arrives (an LF right after it, in this chunk or the next, is the rest of that one
/// terminator), so an event whose blank line is `\r\r` is handed on at once, never held for a byte
/// the far end may not send.
///
/// Bounded: retained fields plus the unfinished line may hold at most `max_pending` bytes.
/// Completed comments and ignored fields release their budget. An oversized retained event or
/// unfinished line is dropped and [`Self::overflowed`] says so.
#[derive(Debug)]
#[cfg(test)]
pub struct EventReader {
    /// The current line, its terminator not yet seen.
    line: Vec<u8>,
    /// The unfinished event's `event:` name.
    event: Option<String>,
    /// The unfinished event's joined `data:` lines, with their trailing newline until dispatch.
    data: String,
    has_data: bool,
    first_line: bool,
    /// Retained event fields plus the current unfinished line.
    held: usize,
    /// The last byte ended a line with a CR: an LF next is the rest of that CRLF.
    after_cr: bool,
    max_pending: usize,
    overflowed: bool,
}

#[cfg(test)]
impl EventReader {
    /// A reader holding at most `max_pending` bytes of an unfinished event.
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

    /// Whether an unfinished event was ever dropped for exceeding the bound.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Feeds `chunk` and appends every event it completed to `out`, in order. Comment lines and
    /// events with neither a name nor data are skipped.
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

    /// [`Self::feed_into`] into a fresh list.
    #[cfg(test)]
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<StreamEvent> {
        let mut out = Vec::new();
        self.feed_into(chunk, &mut out);
        out
    }

    /// A blank line dispatches an event only if at least one data field was read; other lines
    /// update retained fields or are ignored.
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
        // The line is read where it lies and its buffer handed back for the next one.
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
