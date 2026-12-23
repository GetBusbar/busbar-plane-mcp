// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Negotiation of one stdio generation. The host retains only the versioned receipt.

use std::sync::OnceLock;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane::{tag, ChanAttach};
use busbar_plugin_sdk::records::{tag as generic, Records};
use busbar_plugin_sdk::spans;

use crate::client::jsonrpc::{read_answer, Answer};
use crate::codec::wire_json::{
    canonical_at, each_element, int, is_integer, is_object, member, text,
};
use crate::raw::Raw;
use crate::revision::{accept_offered, Revision};

const RECEIPT_PREFIX: &str = "mcp-stdio/3 ";
const MODERN: Revision = Revision::R2026_07_28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Greeting {
    Initialize,
    Discover,
    Confirm(Revision, [u8; 16]),
}

impl Greeting {
    pub(super) fn id(self, slot: u64) -> String {
        match self {
            Self::Initialize => crate::cold::owned!("{slot}.0"),
            // Disjoint from the numeric rounds and listing pages on this attachment.
            Self::Discover => crate::cold::owned!("{slot}.discover"),
            Self::Confirm(_, challenge) => {
                crate::cold::owned!("{slot}.ping.{}", crate::ask::Hex(&challenge))
            }
        }
    }

    pub(super) fn answer(self, body: &[u8], id: &Raw) -> Option<Next> {
        match strict_answer(body, id)? {
            Answer::Error(error) if self == Self::Initialize => {
                int(body, member(body, error.start, "code")?)?;
                text(body, member(body, error.start, "message")?)?;
                Some(Next::Discover)
            }
            Answer::Error(_) => None,
            Answer::Result(result) => {
                let revision = match self {
                    Self::Initialize => accept_offered(&text(
                        body,
                        member(body, result.start, "protocolVersion")?,
                    )?)?,
                    Self::Discover => MODERN,
                    Self::Confirm(revision, _) => {
                        if !is_object(body, result)
                            || member(body, result.start, "_meta")
                                .is_some_and(|m| !is_object(body, m))
                        {
                            return None;
                        }
                        return Some(Next::Confirmed(revision));
                    }
                };
                let validator = result_schema(revision)?;
                if !validator.is_valid(result.of(body)) {
                    return None;
                }
                let capabilities = member(body, result.start, "capabilities");
                if self == Self::Discover {
                    if !capabilities.is_some_and(|c| valid_modern_capabilities(body, c)) {
                        return None;
                    }
                    let complete = member(body, result.start, "resultType")
                        .and_then(|m| text(body, m))
                        .as_deref()
                        == Some(crate::codec::RESULT_TYPE_COMPLETE);
                    let mut supports_modern = false;
                    each_element(
                        body,
                        member(body, result.start, "supportedVersions")?,
                        |v| {
                            if text(body, v).as_deref() == Some(MODERN.wire()) {
                                supports_modern = true;
                            }
                        },
                    )?;
                    if !complete || !supports_modern {
                        return None;
                    }
                }
                let has_capability = |name| {
                    capabilities
                        .and_then(|c| member(body, c.start, name))
                        .is_some_and(|m| is_object(body, m))
                };
                Some(Next::Ready(
                    revision,
                    Features {
                        tools: has_capability("tools"),
                        resources: has_capability("resources"),
                    },
                ))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Next {
    Discover,
    Ready(Revision, Features),
    Confirmed(Revision),
}

pub(super) fn strict_answer(body: &[u8], id: &Raw) -> Option<Answer> {
    // A peer request cannot double as a response. Reject ambiguous envelope members even
    // where the normal response reader accepts a last-wins or null error for compatibility.
    let mut fields = 0;
    let mut ambiguous = false;
    spans::scan(body, 0, |m| {
        let field = if m.is("jsonrpc") {
            1
        } else if m.is("id") {
            2
        } else if m.is("result") || m.is("error") {
            4
        } else {
            0
        };
        ambiguous |= m.is("method") || m.is("params") || fields & field != 0;
        fields |= field;
    })?;
    if ambiguous {
        return None;
    }
    read_answer(body, id).ok()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Features {
    pub(super) tools: bool,
    pub(super) resources: bool,
}

// Normalized JSON Schema 2020-12 slices from `vendor_spec/schema-<revision>.json` (license:
// `vendor_spec/MCP-LICENSE.txt`). `2026-07-28` uses non-recursive `JSONObject` for O(1) schema
// depth, paired with `valid_modern_capabilities` to enforce no-null and integer-only leaves.
fn result_schema(revision: Revision) -> Option<&'static json::SchemaCheck> {
    type Validator = OnceLock<Option<json::SchemaCheck>>;
    static SCHEMAS: [Validator; crate::revision::ALL.len()] =
        [const { OnceLock::new() }; crate::revision::ALL.len()];
    SCHEMAS[revision as usize]
        .get_or_init(|| {
            let schemas = include_bytes!("child-greeting.schema.json");
            let part = member(schemas, 0, revision.wire())?;
            json::SchemaCheck::new(part.of(schemas)).ok()
        })
        .as_ref()
}

const CAPABILITIES_STAGE_KEEP: usize = 64 * 1024;

thread_local! {
    static CAPABILITIES_STAGE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    /// How many bytes the last guard dropped on this thread wiped; `None` where one was left as it was.
    static STAGE_WIPED: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Overwrites every byte with zero. `black_box` keeps the write, though nothing reads it back.
fn wipe(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Zeroizes and clears `CAPABILITIES_STAGE` on drop (including unwind), dropping buffers over `CAPABILITIES_STAGE_KEEP`.
struct CapabilitiesStageGuard(Vec<u8>);

impl Drop for CapabilitiesStageGuard {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.0);
        wipe(&mut buf);
        #[cfg(test)]
        STAGE_WIPED.set(buf.iter().all(|b| *b == 0).then_some(buf.len()));
        buf.clear();
        if buf.capacity() <= CAPABILITIES_STAGE_KEEP {
            CAPABILITIES_STAGE.set(buf);
        }
    }
}

/// Enforces `2026-07-28` `JSONObject`/`JSONValue` leaf rules (rejecting `null` and fractional
/// numbers) over canonicalized (last-key-wins) capability objects.
fn valid_modern_capabilities(body: &[u8], capabilities: spans::Span) -> bool {
    if !is_object(body, capabilities) {
        return false;
    }
    let mut canonical = CapabilitiesStageGuard(CAPABILITIES_STAGE.take());
    canonical.0.clear();
    // Reserve while empty so `canonical_at` does not reallocate and free an unwiped prefix.
    let needed = capabilities.end.saturating_sub(capabilities.start);
    if canonical.0.capacity() < needed {
        canonical.0.reserve(needed);
    }
    canonical_at(body, capabilities, &mut canonical.0).is_ok()
        && valid_canonical_capabilities(&canonical.0)
}

fn valid_canonical_capabilities(canonical: &[u8]) -> bool {
    for name in ["completions", "logging"] {
        if member(canonical, 0, name).is_some_and(|span| !is_json_object_values(span.of(canonical)))
        {
            return false;
        }
    }
    for name in ["experimental", "extensions"] {
        let Some(group) = member(canonical, 0, name) else {
            continue;
        };
        let mut valid = true;
        if !is_object(canonical, group)
            || spans::scan(canonical, group.start, |m| {
                valid &= is_json_object_values(m.value().of(canonical));
            })
            .is_none()
            || !valid
        {
            return false;
        }
    }
    true
}

fn is_json_object_values(raw: &[u8]) -> bool {
    if raw.first() != Some(&b'{') {
        return false;
    }
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'{' | b'}' | b'[' | b']' | b':' | b',' | b' ' | b'\t' | b'\n' | b'\r' => i += 1,
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < raw.len() {
                    match raw[i] {
                        b'\\' => i = i.saturating_add(2),
                        b'"' => {
                            i += 1;
                            closed = true;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                if !closed {
                    return false;
                }
            }
            b't' => {
                if !raw[i..].starts_with(b"true") {
                    return false;
                }
                i += 4;
            }
            b'f' => {
                if !raw[i..].starts_with(b"false") {
                    return false;
                }
                i += 5;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < raw.len()
                    && matches!(raw[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                if !is_integer(&raw[start..i]) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// A session can be reused only with precisely its original client capability declaration.
pub(super) fn receipt(revision: Revision, capabilities: &Raw, features: Features) -> String {
    if revision.has_sessions() {
        let digest = crate::digest::sha256(capabilities.as_bytes());
        crate::cold::owned!(
            "{RECEIPT_PREFIX}{} {}{} {}",
            revision.wire(),
            u8::from(features.tools),
            u8::from(features.resources),
            crate::ask::Hex(digest.as_ref())
        )
    } else {
        crate::cold::owned!("{RECEIPT_PREFIX}{}", revision.wire())
    }
}

fn retained(
    tail: &[u8],
    capabilities: impl FnOnce(Revision) -> Raw,
) -> Option<(Revision, Features)> {
    // Prefix, version, optional SHA-256, and the nested record header and padding.
    if tail.len() > 128 {
        return None;
    }
    let mut records = Records::new(tail);
    let record = records.next()?.ok()?;
    if record.tag != generic::TEXT || records.next().is_some() {
        return None;
    }
    let contents = record.text().ok()?;
    // Older session receipts lack the negotiated feature bits, the full declaration, or confirmation.
    // A retained modern dialect can be re-discovered under the new admission.
    if matches!(
        contents,
        "mcp-stdio/1 2026-07-28" | "mcp-stdio/2 2026-07-28"
    ) {
        return Some((MODERN, Features::default()));
    }
    let revision = Revision::parse(contents.strip_prefix(RECEIPT_PREFIX)?.split(' ').next()?)?;
    let features = if revision.has_sessions() {
        let [tools, resources] = contents.split(' ').nth(2)?.as_bytes() else {
            return None;
        };
        Features {
            tools: *tools == b'1',
            resources: *resources == b'1',
        }
    } else {
        Features::default()
    };
    (contents == receipt(revision, &capabilities(revision), features))
        .then_some((revision, features))
}

pub(super) fn attachment(
    bytes: &[u8],
    capabilities: impl FnOnce(Revision) -> Raw,
) -> Option<(ChanAttach, Option<(Revision, Features)>)> {
    let mut records = Records::new(bytes);
    let record = records.next()?.ok()?;
    if record.tag != tag::CH_ATTACH || records.next().is_some() {
        return None;
    }
    let (head, tail) = record.pod_tail::<ChanAttach>().ok()?;
    if head._r != 0 || head.slot == 0 || head.generation == 0 {
        return None;
    }
    let mode = match head.greet {
        1 if tail.is_empty() => None,
        0 => Some(retained(tail, capabilities)?),
        _ => return None,
    };
    Some((head, mode))
}

/// Intersect the caller's actual declaration with the registration and the selected dialect.
pub(super) fn capabilities(
    source: &Raw,
    grants: crate::client::jsonrpc::AdvertisedCaps,
    revision: Revision,
) -> Raw {
    use std::collections::BTreeMap;
    let mut caps = BTreeMap::new();
    // Only the stateless dialect returns interactive asks in-band. A session would
    // use standalone requests that require a transfer of the original child owner.
    if revision.has_sessions() {
        return Raw::of(&caps);
    }
    let object = |path: &str| {
        source
            .at(path)
            .filter(|v| v.as_bytes().first() == Some(&b'{'))
    };
    let subfields = |fields: &[(&'static str, &str)]| {
        let mut selected = BTreeMap::new();
        for &(key, pointer) in fields {
            if let Some(value) = object(pointer) {
                selected.insert(key, value);
            }
        }
        Raw::of(&selected)
    };
    if grants.roots && object("/roots").is_some() {
        // The member can request roots in-band. Change notifications require a live session.
        caps.insert("roots", Raw::empty_object());
    }
    if grants.sampling && object("/sampling").is_some() {
        caps.insert(
            "sampling",
            subfields(&[
                ("context", "/sampling/context"),
                ("tools", "/sampling/tools"),
            ]),
        );
    }
    if grants.elicitation {
        if let Some(elicitation) = object("/elicitation") {
            if object("/elicitation/form").is_some()
                || object("/elicitation/url").is_some()
                || elicitation.as_bytes() == b"{}"
            {
                caps.insert(
                    "elicitation",
                    subfields(&[("form", "/elicitation/form"), ("url", "/elicitation/url")]),
                );
            }
        }
    }
    Raw::of(&caps)
}

/// Check an in-band input request against the declaration on this admission.
pub(super) fn allows(caps: &Raw, request: &[u8]) -> bool {
    use crate::codec::wire_json::{at, text};
    let Some(method) = at(request, "/method").and_then(|s| text(request, s)) else {
        return false;
    };
    let param = |key| at(request, key);
    match &*method {
        crate::tools_config::ASK_ROOTS => caps.has("/roots"),
        crate::tools_config::ASK_ELICITATION => {
            let Some(elicitation) = caps.at("/elicitation") else {
                return false;
            };
            let mode = param("/params/mode");
            match mode.and_then(|s| text(request, s)).as_deref() {
                Some("url") => elicitation.has("/url"),
                Some("form") => {
                    param("/params/url").is_none()
                        && (elicitation.has("/form") || elicitation.as_bytes() == b"{}")
                }
                None if mode.is_none() => {
                    param("/params/url").is_none()
                        && (elicitation.has("/form") || elicitation.as_bytes() == b"{}")
                }
                _ => false,
            }
        }
        crate::tools_config::ASK_SAMPLING => {
            if !caps.has("/sampling") {
                return false;
            }
            if !caps.has("/sampling/tools") {
                if param("/params/tools").is_some() || param("/params/toolChoice").is_some() {
                    return false;
                }
                if let Some(messages) = param("/params/messages") {
                    let tool = |block: &[u8]| {
                        matches!(
                            at(block, "/type").and_then(|s| text(block, s)).as_deref(),
                            Some("tool_use" | "tool_result")
                        )
                    };
                    let mut needs_tools = false;
                    let count = crate::ask::read::elements(messages.of(request), |message| {
                        if let Some(content) = at(message, "/content") {
                            let content = content.of(message);
                            needs_tools |= tool(content);
                            let _ = crate::ask::read::elements(content, |block| {
                                needs_tools |= tool(block)
                            });
                        }
                    });
                    if needs_tools || count.is_none() {
                        return false;
                    }
                }
            }
            match param("/params/includeContext") {
                None => true,
                Some(span) => match text(request, span).as_deref() {
                    Some("none") => true,
                    Some("thisServer" | "allServers") => caps.has("/sampling/context"),
                    _ => false,
                },
            }
        }
        _ => false,
    }
}

pub(super) fn allows_result(caps: &Raw, result: &Raw) -> bool {
    // State alone asks for nothing, so it needs no capability.
    let state_only = result.text_at("/requestState").is_some();
    let Some(requests) = result.at("/inputRequests") else {
        return state_only;
    };
    let bytes = requests.as_bytes();
    spans::members(bytes, 0).is_some_and(|object| {
        (state_only || !object.members.is_empty())
            && object.members.iter().all(|m| {
                bytes
                    .get(m.value_start..m.value_end)
                    .is_some_and(|request| allows(caps, request))
            })
    })
}

/// Replace just the declaration in a builder-written modern request, retaining opaque arguments.
pub(super) fn declare(body: Vec<u8>, capabilities: &Raw) -> Option<Vec<u8>> {
    let span = crate::codec::wire_json::at(
        &body,
        "/params/_meta/io.modelcontextprotocol~1clientCapabilities",
    )?;
    let mut body = body;
    body.splice(
        span.start..span.end,
        capabilities.as_bytes().iter().copied(),
    );
    Some(body)
}

/// Session requests retain the original operation id, progress token and application metadata.
/// Per-call in-band input has no session encoding. Dropping it would dispatch a different call.
pub(super) fn request_body(revision: Revision, body: Vec<u8>, caps: &Raw) -> Option<Vec<u8>> {
    if !revision.has_sessions() {
        return declare(body, caps);
    }
    let request = crate::registry::read_request(MODERN, &body).ok()?;
    if matches!(
        &request.operation,
        crate::ir::Operation::CallTool(call)
            if call.input_responses.is_some() || call.request_state.is_some()
    ) {
        return None;
    }
    let mut lowered = Vec::new();
    crate::registry::write_request(revision, &request, None, &mut lowered).ok()?;
    Some(lowered)
}

#[cfg(test)]
mod capabilities_stage_tests {
    use super::*;

    #[test]
    fn capabilities_stage_is_wiped_and_cleared_after_validation() {
        let body = br#"{"extensions":{"org.example/cap":{"token":"canary-secret-capability"}}}"#;
        let span = spans::Span::new(0, body.len());
        STAGE_WIPED.set(None);
        assert!(valid_modern_capabilities(body, span));
        assert!(
            STAGE_WIPED.get().is_some_and(|wiped| wiped > 0),
            "the staged capability bytes must be zero before the buffer is cleared"
        );
        let retained = CAPABILITIES_STAGE.take();
        assert!(
            retained.is_empty(),
            "CAPABILITIES_STAGE must not retain capability bytes after validation"
        );
    }

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut buf = *b"canary-secret-capability";
        wipe(&mut buf);
        assert_eq!(buf, [0; 24]);
    }
}
