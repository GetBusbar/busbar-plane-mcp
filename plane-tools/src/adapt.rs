// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Adapts session-based MCP revisions (`2024-11-05` through `2025-11-25`) to and from the
//! stateless `2026-07-28` dispatch (`raise`, `lower_answer`) and `2024-11-05` SSE framing.

use std::borrow::Cow;
use std::ops::ControlFlow;

use busbar_plugin_sdk::spans::{members, Span};
use serde::Serialize;

use crate::codec::wire_json::{each_member, member, Part};
#[cfg(test)]
use crate::codec::META_CLIENT_CAPABILITIES;
use crate::codec::META_PROTOCOL_VERSION;
use crate::raw::Raw;
use crate::revision::Revision;

pub use crate::registry::METHOD_INITIALIZE;
pub use crate::registry::METHOD_INITIALIZED;
pub const METHOD_PING: &str = "ping";
pub use crate::registry::H_SESSION_ID;
pub(crate) const QUERY_SESSION_ID: &str = "sessionId";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostKind {
    Stateless,
    Initialize,
    InSession,
    EventStreamMessage,
}

/// Stateless `_meta` protocolVersion marker wins; bare requests also default to stateless.
#[must_use]
pub fn classify_post(
    body: &[u8],
    session_header: Option<&str>,
    message_session: Option<&str>,
) -> PostKind {
    if message_session.is_some() {
        return PostKind::EventStreamMessage;
    }
    let stateless_marker = crate::codec::wire_json::at(body, "/params/_meta")
        .and_then(|meta| member(body, meta.start, META_PROTOCOL_VERSION))
        .is_some();
    if stateless_marker {
        return PostKind::Stateless;
    }
    if session_header.is_some() {
        return PostKind::InSession;
    }
    let method = crate::codec::wire_json::at(body, "/method")
        .and_then(|method| crate::codec::wire_json::text(body, method));
    if method.as_deref() == Some(METHOD_INITIALIZE) {
        return PostKind::Initialize;
    }
    PostKind::Stateless
}

#[must_use]
pub fn message_session_of(query: Option<&str>) -> Option<&str> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == QUERY_SESSION_ID)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMethod {
    Dispatch,
    Ping,
    Session,
    Accept,
    NotFound,
}

const SESSION_DISPATCHED: &[&str] = &[
    "tools/list",
    "tools/call",
    "prompts/list",
    "prompts/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "completion/complete",
];

const SESSION_STATE_VERBS: &[&str] = &[
    "resources/subscribe",
    "resources/unsubscribe",
    "logging/setLevel",
];

#[must_use]
pub fn session_method(method: Option<&str>, has_id: bool) -> SessionMethod {
    match method {
        None => SessionMethod::Accept,
        Some(_) if !has_id => SessionMethod::Accept,
        Some(METHOD_PING) => SessionMethod::Ping,
        Some(m) if SESSION_DISPATCHED.contains(&m) => SessionMethod::Dispatch,
        Some(m) if SESSION_STATE_VERBS.contains(&m) => SessionMethod::Session,
        Some(_) => SessionMethod::NotFound,
    }
}

/// Raise a session request to stateless shape with empty client capabilities (session clients
/// cannot receive `input_required`).
pub fn raise(message: &Raw, revision: Revision) -> Result<Raw, crate::ir::Error> {
    Raw::built(|out| crate::registry::raise_session_request(revision, message.as_bytes(), out))
}

/// Stack-safety depth bound for `properties` walks on operator-pinned schemas.
const MAX_PARAM_DEPTH: usize = 16;

#[derive(Clone, Copy)]
pub struct ParamPath<'p> {
    parent: Option<&'p ParamPath<'p>>,
    key: &'p str,
}

impl std::fmt::Display for ParamPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(parent) = self.parent {
            write!(f, "{parent}.")?;
        }
        f.write_str(self.key)
    }
}

/// Walk `x-mcp-header` annotations in schema order; `include_absent` diagnoses unmatched headers.
pub(crate) fn for_each_annotation<B>(
    input_schema: Option<&Raw>,
    arguments: &Raw,
    include_absent: bool,
    mut each: impl FnMut(&ParamPath<'_>, &str, Option<Cow<'_, str>>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    let Some(schema) = input_schema else {
        return ControlFlow::Continue(());
    };
    let doc = schema.as_bytes();
    annotations(
        doc,
        Span::new(0, doc.len()),
        Some(arguments.as_bytes()),
        None,
        0,
        include_absent,
        &mut each,
    )
}

pub(crate) fn param_suffix_valid(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

pub(crate) fn validate_param_annotations(schema: Option<&Raw>) -> Result<(), &'static str> {
    fn visit<'a>(
        doc: &'a [u8],
        schema: Span,
        depth: usize,
        seen: &mut std::collections::BTreeSet<Folded<'a>>,
    ) -> Result<(), &'static str> {
        let Some(properties) =
            member(doc, schema.start, "properties").filter(|p| is_object_at(doc, *p))
        else {
            return Ok(());
        };
        if depth >= MAX_PARAM_DEPTH {
            // Plain properties may be deeper than the mirror. Only a header declaration
            // beyond its reach makes the configured header contract incomplete.
            let mut pending = vec![properties];
            while let Some(properties) = pending.pop() {
                let mut annotated = false;
                each_member(doc, properties, |_, definition| {
                    if member(doc, definition.start, "x-mcp-header").is_some() {
                        annotated = true;
                    } else if let Some(children) = member(doc, definition.start, "properties")
                        .filter(|span| is_object_at(doc, *span))
                    {
                        pending.push(children);
                    }
                });
                if annotated {
                    return Err(
                        "The tool's header annotations exceed the supported property depth.",
                    );
                }
            }
            return Ok(());
        }
        let mut failed = None;
        each_member(doc, properties, |_, definition| {
            if failed.is_some() {
                return;
            }
            failed = if let Some(raw) = member(doc, definition.start, "x-mcp-header") {
                match crate::codec::wire_json::text(doc, raw).filter(|s| param_suffix_valid(s)) {
                    None => Some("The tool's `x-mcp-header` annotation is not a nonempty HTTP field-name token."),
                    Some(suffix) => (!seen.insert(Folded(suffix))).then_some(
                        "The tool's `x-mcp-header` annotations repeat a header name after case folding.",
                    ),
                }
            } else {
                visit(doc, definition, depth + 1, seen).err()
            };
        });
        failed.map_or(Ok(()), Err)
    }
    if let Some(schema) = schema {
        let doc = schema.as_bytes();
        visit(
            doc,
            Span::new(0, doc.len()),
            0,
            &mut std::collections::BTreeSet::new(),
        )?;
    }
    Ok(())
}

fn is_object_at(doc: &[u8], span: Span) -> bool {
    crate::codec::wire_json::is_object(doc, span)
}

/// ASCII case-folded header suffix comparison without allocating.
#[derive(Clone)]
struct Folded<'a>(Cow<'a, str>);

impl Folded<'_> {
    fn folded(&self) -> impl Iterator<Item = u8> + '_ {
        self.0.bytes().map(|b| b.to_ascii_lowercase())
    }
}

impl PartialEq for Folded<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Folded<'_> {}

impl PartialOrd for Folded<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Folded<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.folded().cmp(other.folded())
    }
}

fn annotations<B>(
    doc: &[u8],
    schema: Span,
    arguments: Option<&[u8]>,
    path: Option<&ParamPath<'_>>,
    depth: usize,
    include_absent: bool,
    each: &mut impl FnMut(&ParamPath<'_>, &str, Option<Cow<'_, str>>) -> ControlFlow<B>,
) -> ControlFlow<B> {
    if depth >= MAX_PARAM_DEPTH {
        return ControlFlow::Continue(());
    }
    let Some(props) = member(doc, schema.start, "properties").filter(|p| is_object_at(doc, *p))
    else {
        return ControlFlow::Continue(());
    };
    // Index only names requested by the schema, even for very wide caller input. Keep
    // declaration order for diagnostics and the last decoded occurrence for argument values.
    let mut fields = Vec::new();
    each_member(doc, props, |key, definition| {
        let suffix = member(doc, definition.start, "x-mcp-header")
            .and_then(|s| crate::codec::wire_json::text(doc, s));
        if suffix.is_some() || member(doc, definition.start, "properties").is_some() {
            fields.push((key, definition, suffix));
        }
    });
    if fields.is_empty() {
        return ControlFlow::Continue(());
    }
    let mut values = std::collections::BTreeMap::<&str, _>::new();
    if let Some(args) = arguments {
        values.extend(fields.iter().map(|(key, _, _)| (key.as_ref(), None)));
        if each_member(args, Span::new(0, args.len()), |key, span| {
            if let Some(slot) = values.get_mut(key.as_ref()) {
                *slot = Some(span.of(args));
            }
        })
        .is_none()
        {
            values.clear();
        }
    }
    for (key, definition, suffix) in &fields {
        let here = ParamPath { parent: path, key };
        let argument = values.get(key.as_ref()).copied().flatten();
        if argument.is_none() && !include_absent {
            continue;
        }
        match suffix {
            Some(suffix) => each(&here, suffix, argument.and_then(param_text))?,
            None => annotations(
                doc,
                *definition,
                argument,
                Some(&here),
                depth + 1,
                include_absent,
                each,
            )?,
        }
    }
    ControlFlow::Continue(())
}

/// Encode string, integer, or boolean arguments for `Mcp-Param-*` headers; other types are omitted.
fn param_text(value: &[u8]) -> Option<Cow<'_, str>> {
    match value.first()? {
        b'"' => crate::checks::text_of(value),
        b't' | b'f' => match value {
            b"true" => Some(Cow::Borrowed("true")),
            b"false" => Some(Cow::Borrowed("false")),
            _ => None,
        },
        b'-' | b'0'..=b'9' => {
            let text = std::str::from_utf8(value).ok()?;
            (text.parse::<i64>().is_ok() || text.parse::<u64>().is_ok())
                .then_some(Cow::Borrowed(text))
        }
        _ => None,
    }
}

pub fn param_mirror(
    input_schema: Option<&Raw>,
    arguments: Option<&Raw>,
    mut each: impl FnMut(&str, &str),
) {
    if let Some(arguments) = arguments {
        let _: ControlFlow<()> =
            for_each_annotation(input_schema, arguments, false, |_, suffix, value| {
                if let Some(text) = value.filter(|_| param_suffix_valid(suffix)) {
                    each(suffix, &text);
                }
                ControlFlow::Continue(())
            });
    }
}

const STATELESS_ONLY_MEMBERS: &[&str] = &["resultType", "cacheScope", "ttlMs"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lowered {
    Unchanged,
    Spliced,
    Inexpressible,
}

/// Lower a JSON-RPC answer by splicing stateless-only `result` members directly out of the wire
/// bytes, preserving member order, whitespace, and number spelling.
#[must_use]
pub fn lower_answer(
    answer: &[u8],
    tool_revision: Option<Revision>,
    out: &mut Vec<u8>,
) -> Option<Lowered> {
    let text = std::str::from_utf8(answer).ok()?;
    if !crate::codec::wire_json::valid(answer) {
        return None;
    }
    let mut result = None;
    let mut repeated = false;
    let _ = busbar_plugin_sdk::spans::scan(answer, 0, |m| {
        if m.is("result") {
            repeated |= result.replace(m.value()).is_some();
        }
    });
    if repeated && tool_revision.is_some() {
        return Some(Lowered::Inexpressible);
    }
    let Some(result) = result else {
        return Some(Lowered::Unchanged);
    };
    if tool_revision.is_some_and(|revision| {
        crate::registry::validate_complete(revision, result.of(answer)).is_err()
    }) {
        return Some(Lowered::Inexpressible);
    }
    if !is_object_at(answer, result) {
        return Some(Lowered::Unchanged);
    }
    let result_type = member(answer, result.start, "resultType")
        .and_then(|t| crate::codec::wire_json::text(answer, t));
    match result_type.as_deref() {
        None | Some(crate::codec::RESULT_TYPE_COMPLETE) => {}
        Some(_) => return Some(Lowered::Inexpressible),
    }
    if !STATELESS_ONLY_MEMBERS
        .iter()
        .any(|key| member(answer, result.start, key).is_some())
    {
        return Some(Lowered::Unchanged);
    }
    out.clear();
    if splice_result(text, out).is_none() {
        out.clear();
        let mut top = Part::object_of(answer)?;
        let mut cut = Part::object_of(result.of(answer))?;
        for key in STATELESS_ONLY_MEMBERS {
            cut.remove(*key);
        }
        top.insert(Cow::Borrowed("result"), Part::Object(cut));
        busbar_plugin_sdk::json::to_writer(&mut *out, &Part::Object(top)).ok()?;
    }
    Some(Lowered::Spliced)
}

fn splice_result(text: &str, out: &mut Vec<u8>) -> Option<()> {
    let top = members(text.as_bytes(), 0)?;
    if !text
        .get(top.close + 1..)?
        .trim_start_matches([' ', '\t', '\n', '\r'])
        .is_empty()
    {
        return None;
    }

    let inner = members(text.as_bytes(), top.last("result")?.value_start)?.members;
    let removed = |i: usize| STATELESS_ONLY_MEMBERS.contains(&inner[i].key.as_str());
    let last_kept = (0..inner.len()).rev().find(|&i| !removed(i));
    // The cuts come out in text order: before the last kept member each runs from its own key to
    // the next key, after it each runs from the last kept value's end to its own, and with nothing
    // kept each runs from the first key; so they are applied as they are made.
    let cuts =
        inner
            .iter()
            .enumerate()
            .filter(|&(i, _)| removed(i))
            .map(|(i, m)| match last_kept {
                Some(k) if i < k => (m.key_start, inner[i + 1].key_start),

                Some(k) => (inner[k].value_end, m.value_end),

                None => (inner[0].key_start, m.value_end),
            });
    let mut at = 0;
    for (from, to) in cuts {
        if from > at {
            out.extend_from_slice(&text.as_bytes()[at..from]);
        }
        at = at.max(to);
    }
    out.extend_from_slice(&text.as_bytes()[at..]);
    Some(())
}

#[derive(Serialize)]
struct Group {
    #[serde(rename = "listChanged")]
    list_changed: bool,
}

#[derive(Serialize)]
struct ResourcesGroup {
    #[serde(rename = "listChanged")]
    list_changed: bool,
    subscribe: bool,
}

#[derive(Serialize)]
struct Declared {}

#[derive(Serialize)]
struct Capabilities {
    #[serde(skip_serializing_if = "Option::is_none")]
    completions: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extensions: Option<Raw>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logging: Option<Declared>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prompts: Option<Group>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<ResourcesGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Group>,
}

#[derive(Serialize)]
struct Busbar {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct InitializeResult<'a> {
    capabilities: Capabilities,
    #[serde(rename = "protocolVersion")]
    protocol_version: &'a str,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ServerInfo<'a> {
    Declared(Raw),
    Busbar(&'a Busbar),
}

/// Build an `initialize` result for `revision` from the stateless discovery document, exposing
/// only session-revision capabilities (plus negotiated HTTP Apps) with `listChanged: false`.
#[must_use]
pub(crate) fn initialize_result(
    discovery: &[u8],
    revision: Revision,
    apps: &crate::apps::Profile,
) -> Raw {
    let has = |group: &str| {
        crate::codec::wire_json::at(discovery, "/capabilities")
            .and_then(|caps| member(discovery, caps.start, group))
            .is_some()
    };
    let group = |name: &str| {
        has(name).then_some(Group {
            list_changed: false,
        })
    };
    let declared = |name: &str| has(name).then_some(Declared {});
    let capabilities = Capabilities {
        completions: declared("completions").filter(|_| revision != Revision::R2024_11_05),
        extensions: apps.extensions(),
        logging: declared("logging"),
        prompts: group("prompts"),
        resources: has("resources").then_some(ResourcesGroup {
            list_changed: false,
            subscribe: revision != Revision::R2024_11_05,
        }),
        tools: group("tools"),
    };
    let own = Busbar {
        name: "busbar",
        version: "",
    };
    let info = crate::codec::wire_json::at(discovery, "/serverInfo")
        .and_then(|span| crate::codec::wire_json::raw_at(discovery, span))
        .map_or(ServerInfo::Busbar(&own), ServerInfo::Declared);
    Raw::of(&InitializeResult {
        capabilities,
        protocol_version: revision.wire(),
        server_info: info,
    })
}

/// Format one SSE event, splitting `data` on CR/LF/CRLF into separate `data:` lines.
fn frame_into(out: &mut Vec<u8>, id: Option<&str>, event: Option<&str>, data: &str) {
    if let Some(e) = event {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(e.as_bytes());
        out.push(b'\n');
    }
    if let Some(i) = id {
        out.extend_from_slice(b"id: ");
        out.extend_from_slice(i.as_bytes());
        out.push(b'\n');
    }
    let mut lines = data.split(['\r', '\n']).peekable();
    let mut start = 0;
    while let Some(line) = lines.next() {
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
        let end = start + line.len();
        if data.as_bytes().get(end..end.saturating_add(2)) == Some(b"\r\n") {
            lines.next();
            start = end + 2;
        } else {
            start = end.saturating_add(1);
        }
    }
    out.push(b'\n');
}

pub fn with_frame<R>(
    id: Option<&str>,
    event: Option<&str>,
    data: &str,
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    let mut out = Vec::with_capacity(data.len() + 64);
    frame_into(&mut out, id, event, data);
    f(&out)
}

#[cfg(test)]
#[must_use]
pub fn frame(id: Option<&str>, event: Option<&str>, data: &str) -> String {
    with_frame(id, event, data, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

pub fn with_endpoint_event<R>(mount_path: &str, session: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    let mut address =
        String::with_capacity(mount_path.len() + QUERY_SESSION_ID.len() + session.len() + 2);
    address.push_str(mount_path);
    address.push('?');
    address.push_str(QUERY_SESSION_ID);
    address.push('=');
    address.push_str(session);
    with_frame(None, Some("endpoint"), &address, f)
}

#[cfg(test)]
#[must_use]
pub fn endpoint_event(mount_path: &str, session: &str) -> String {
    with_endpoint_event(mount_path, session, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

pub const EVENT_MESSAGE: &str = "message";

#[cfg(test)]
#[path = "tests/adapt_tests.rs"]
mod tests;
