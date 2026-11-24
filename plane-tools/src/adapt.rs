// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION REVISIONS, READ INTO AND WRITTEN OUT OF THE ONE DISPATCH.
//!
//! The plane has one method dispatch, written against the stateless `2026-07-28` shape: every
//! request carries its revision and the client's capabilities in `params._meta`, and mirrors its
//! method (and target name) into request headers. A session revision states those facts once, in
//! `initialize`, and then relies on the session. So a session request is RAISED into the stateless
//! shape before dispatch ([`raise`]), and the answer is LOWERED back into the session revision after
//! it ([`lower_answer`]). There is no second dispatch table.
//!
//! What a session client is allowed to reach is decided here too ([`session_method`]): the methods
//! the session revisions define. The stateless revision's own methods (`server/discover`,
//! `subscriptions/listen`, the tasks extension) are never offered to a session client, whether it
//! asks for them by name or reads the capabilities `initialize` answered with. The session's own
//! verbs (`resources/subscribe`, `resources/unsubscribe`, `logging/setLevel`) stay for the old
//! revisions and are answered from the session's state.
//!
//! The `2024-11-05` event-stream framing is written here ([`with_frame`], [`with_endpoint_event`]);
//! writing them to a connection is the caller's.

use std::borrow::Cow;
use std::ops::ControlFlow;

use busbar_contract::spans::{members, Span};
use serde::Serialize;

use crate::codec::wire_json::{each_member, member, Part};
#[cfg(test)]
use crate::codec::META_CLIENT_CAPABILITIES;
use crate::codec::META_PROTOCOL_VERSION;
use crate::raw::Raw;
use crate::revision::Revision;

/// The method that opens a session.
pub use crate::registry::METHOD_INITIALIZE;
/// The notification that completes the opening.
pub use crate::registry::METHOD_INITIALIZED;
/// The liveness request every session revision defines.
pub const METHOD_PING: &str = "ping";
/// The response header that names a session, and the request header that carries it back.
pub use crate::registry::H_SESSION_ID;
/// The query member the `2024-11-05` message address carries the session in.
pub(crate) const QUERY_SESSION_ID: &str = "sessionId";

/// How a POST to the endpoint is to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostKind {
    /// The stateless revision's request, carried exactly as it was before sessions existed.
    Stateless,
    /// `initialize`, opening a session.
    Initialize,
    /// A message inside a session named by the session header.
    InSession,
    /// A `2024-11-05` message POSTed to the address an event stream named.
    EventStreamMessage,
}

/// Classifies a POST. The stateless revision is recognised by its own marker (`_meta` carrying the
/// protocol version) and wins over everything else, and a request with neither a session nor an
/// `initialize` keeps the stateless reading too, so the stateless path's answers are unchanged.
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

/// Reads the session a `2024-11-05` message address carries, from a raw query string.
#[must_use]
pub fn message_session_of(query: Option<&str>) -> Option<&str> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == QUERY_SESSION_ID)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

/// What a session message is, for the dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMethod {
    /// A method the one dispatch answers, after [`raise`].
    Dispatch,
    /// `ping`, answered here with an empty result.
    Ping,
    /// A verb of the session's own state: answered from it, never dispatched.
    Session,
    /// A notification or a response from the client: accepted (202) and not answered.
    Accept,
    /// Not a method of the session revisions: `-32601`.
    NotFound,
}

/// The methods a session client reaches through the dispatch.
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

/// The verbs a session's own state answers (subscribe stays for the old revisions).
const SESSION_STATE_VERBS: &[&str] = &[
    "resources/subscribe",
    "resources/unsubscribe",
    "logging/setLevel",
];

/// Classifies one session message. `method` is `None` for a client's response to a request.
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

/// RAISES a session request (`message`, the bytes it is written as) into the stateless shape:
/// `params._meta` gains the stateless revision and an EMPTY client-capability declaration (a session
/// client's own capabilities would read as consent to an input-required answer it cannot receive).
/// `None` for a message with no string `method` or a `params` (or `_meta`) that is no object.
#[must_use]
pub fn raise(message: &Raw) -> Option<Raw> {
    Raw::built(|out| crate::registry::raise_session_request(message.as_bytes(), out)).ok()
}

/// How deep a chain of `properties` the annotation walk follows. A pinned schema is the operator's,
/// so this bounds stack use, not an attack.
const MAX_PARAM_DEPTH: usize = 16;

/// The chain of `properties` keys that reaches an annotated property, outermost first.
#[derive(Clone, Copy)]
pub struct ParamPath<'p> {
    parent: Option<&'p ParamPath<'p>>,
    key: &'p str,
}

impl<'p> ParamPath<'p> {
    fn child(parent: Option<&'p ParamPath<'p>>, key: &'p str) -> Self {
        Self { parent, key }
    }

    /// The text of the argument this path names in `arguments` (the bytes they are written as),
    /// read in place ([`param_text`]).
    #[must_use]
    pub fn argument_text<'v>(&self, arguments: &'v [u8]) -> Option<Cow<'v, str>> {
        param_text(self.argument(arguments)?)
    }

    fn argument<'v>(&self, arguments: &'v [u8]) -> Option<&'v [u8]> {
        let within = match self.parent {
            Some(parent) => parent.argument(arguments)?,
            None => arguments,
        };
        crate::checks::member(within, self.key)
    }
}

impl std::fmt::Display for ParamPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(parent) = self.parent {
            write!(f, "{parent}.")?;
        }
        f.write_str(self.key)
    }
}

/// THE `x-mcp-header` ANNOTATIONS of a tool's `inputSchema` (the bytes it is written as): each
/// annotated property's path and its header suffix, in schema order, until `each` breaks.
pub fn for_each_annotation<B>(
    input_schema: Option<&Raw>,
    mut each: impl FnMut(&ParamPath<'_>, &str) -> ControlFlow<B>,
) -> ControlFlow<B> {
    match input_schema {
        Some(schema) => annotations(
            schema.as_bytes(),
            Span::new(0, schema.as_bytes().len()),
            None,
            &mut each,
        ),
        None => ControlFlow::Continue(()),
    }
}

/// A header suffix is a nonempty HTTP token, since it becomes part of a field name.
pub(crate) fn param_suffix_valid(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Validate annotation grammar before treating the schema as a complete header contract.
///
/// # Errors
///
/// The sentence naming the first defect.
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

/// Whether the value at `span` of `doc` is an object.
fn is_object_at(doc: &[u8], span: Span) -> bool {
    crate::codec::wire_json::is_object(doc, span)
}

/// A header suffix compared as its ASCII case-folded spelling, without folding a copy.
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
    path: Option<&ParamPath<'_>>,
    each: &mut dyn FnMut(&ParamPath<'_>, &str) -> ControlFlow<B>,
) -> ControlFlow<B> {
    if path.map_or(0, depth_of) >= MAX_PARAM_DEPTH {
        return ControlFlow::Continue(());
    }
    let Some(props) = member(doc, schema.start, "properties").filter(|p| is_object_at(doc, *p))
    else {
        return ControlFlow::Continue(());
    };
    let mut flow = ControlFlow::Continue(());
    each_member(doc, props, |property, definition| {
        if flow.is_break() {
            return;
        }
        let here = ParamPath::child(path, &property);
        let suffix = member(doc, definition.start, "x-mcp-header")
            .and_then(|s| crate::codec::wire_json::text(doc, s));
        flow = match suffix {
            Some(suffix) => each(&here, &suffix),
            None => annotations(doc, definition, Some(&here), each),
        };
    });
    flow
}

/// How many keys the path holds.
fn depth_of(path: &ParamPath<'_>) -> usize {
    1 + path.parent.map_or(0, depth_of)
}

/// THE TEXT AN `Mcp-Param-*` HEADER CARRIES for one argument value (its bytes as written): a string
/// as it is, an integer in decimal, a boolean as `true` or `false`; `None` for any other value (no
/// header mirrors it). Borrowed from the bytes where the value is written as the text it carries.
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

/// THE CUSTOM PARAMETER MIRROR a raised or relayed `tools/call` must carry (a session client's
/// revision has none): for every `x-mcp-header` annotation whose argument is a string, an integer
/// or a boolean ([`param_text`]), `each` is handed the annotation's suffix and the argument's text
/// (the header is `mcp-param-<suffix>`, lower-cased, the value in the name sentinel where it needs
/// one: [`crate::client::jsonrpc::Headers::push_param`]).
pub fn param_mirror(
    input_schema: Option<&Raw>,
    arguments: Option<&Raw>,
    mut each: impl FnMut(&str, &str),
) {
    if let (Some(schema), Some(arguments)) = (input_schema, arguments) {
        let doc = schema.as_bytes();
        mirror_into(
            doc,
            Span::new(0, doc.len()),
            arguments.as_bytes(),
            0,
            &mut each,
        );
    }
}

/// The mirror's walk: the schema's `properties` and the arguments side by side, so an annotation
/// is read where its argument is and no path to it is built ([`annotations`]'s order and depth).
fn mirror_into(
    doc: &[u8],
    schema: Span,
    arguments: &[u8],
    depth: usize,
    each: &mut dyn FnMut(&str, &str),
) {
    if depth >= MAX_PARAM_DEPTH {
        return;
    }
    let Some(props) = member(doc, schema.start, "properties").filter(|p| is_object_at(doc, *p))
    else {
        return;
    };
    each_member(doc, props, |property, definition| {
        let Some(argument) = crate::checks::member(arguments, &property) else {
            return;
        };
        let suffix = member(doc, definition.start, "x-mcp-header")
            .and_then(|s| crate::codec::wire_json::text(doc, s));
        match suffix {
            Some(suffix) => {
                if !param_suffix_valid(&suffix) {
                    return;
                }
                if let Some(text) = param_text(argument) {
                    each(&suffix, &text);
                }
            }
            None => mirror_into(doc, definition, argument, depth + 1, each),
        }
    });
}

/// The stateless revision's result members no session revision defines.
const STATELESS_ONLY_MEMBERS: &[&str] = &["resultType", "cacheScope", "ttlMs"];

/// What lowering one JSON-RPC answer came to ([`lower_answer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lowered {
    /// Nothing is lowered: the answer goes on as its own bytes.
    Unchanged,
    /// The answer's own bytes with only the stateless-only members' spans cut out of its result,
    /// written into the caller's buffer.
    Spliced,
    /// The result is not a complete one: the caller answers an error instead.
    Inexpressible,
}

/// LOWERS one JSON-RPC answer as BYTES, never parsed and printed again (Law 11, as
/// `framing::event_stream` relays the stateless answer): an answer that is not a complete result
/// has to be changed in is [`Lowered::Inexpressible`], one nothing is cut from is
/// [`Lowered::Unchanged`], and otherwise only the removed members' spans are cut out of the
/// answer's own text into `out`, so every other member keeps its order, its spacing and its
/// numbers' spelling.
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
    let _ = busbar_contract::spans::scan(answer, 0, |m| {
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
        busbar_contract::json::to_writer(&mut *out, &Part::Object(top)).ok()?;
    }
    Some(Lowered::Spliced)
}

/// `text` (one JSON-RPC answer) with every stateless-only member of its `result` cut out, with the
/// one comma that joined it, written into `out`: `None` when `text` is not one object with an
/// object `result`.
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

/// A capability group that declares it sends no list-changed notification.
#[derive(Serialize)]
struct Group {
    #[serde(rename = "listChanged")]
    list_changed: bool,
}

/// The `resources` capability: no list-changed notification, and subscribe.
#[derive(Serialize)]
struct ResourcesGroup {
    #[serde(rename = "listChanged")]
    list_changed: bool,
    subscribe: bool,
}

/// `{}`.
#[derive(Serialize)]
struct Declared {}

/// The capability groups an `initialize` answer declares, in key order.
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

/// The server's name and version when the discovery document gives none.
#[derive(Serialize)]
struct Busbar {
    name: &'static str,
    version: &'static str,
}

/// The `initialize` result, its members in key order.
#[derive(Serialize)]
struct InitializeResult<'a> {
    capabilities: Capabilities,
    #[serde(rename = "protocolVersion")]
    protocol_version: &'a str,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo<'a>,
}

/// The discovery document's own `serverInfo`, or busbar's.
#[derive(Serialize)]
#[serde(untagged)]
enum ServerInfo<'a> {
    Declared(Raw),
    Busbar(&'a Busbar),
}

/// Builds the `initialize` result from the stateless discovery document's `result` (the bytes it
/// is written as), for `revision`: only the capability groups the session revisions define and
/// discovery declared (`tools`, `prompts`, `resources` with `subscribe`, `logging`, and from
/// `2025-06-18` `completions`), plus the negotiated HTTP Apps extension. List-changed
/// notifications are disabled.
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
            subscribe: true,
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

/// One event-stream event, written into `out`. `data` is written one `data:` line per line it
/// holds, so a multi-line payload survives framing.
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

/// `f` over the event [`frame_into`] writes, in a buffer made for the event and released after it.
pub fn with_frame<R>(
    id: Option<&str>,
    event: Option<&str>,
    data: &str,
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    // One allocation for the usual event: its data on one line, a short event name and id.
    let mut out = Vec::with_capacity(data.len() + 64);
    frame_into(&mut out, id, event, data);
    f(&out)
}

/// One event as text, for the tests.
#[cfg(test)]
#[must_use]
pub fn frame(id: Option<&str>, event: Option<&str>, data: &str) -> String {
    with_frame(id, event, data, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

/// `f` over the `2024-11-05` stream's first event: the address, relative to the endpoint's own
/// origin, that messages for this session are POSTed to.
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

/// The `2024-11-05` stream's first event as text, for the tests.
#[cfg(test)]
#[must_use]
pub fn endpoint_event(mount_path: &str, session: &str) -> String {
    with_endpoint_event(mount_path, session, |bytes| {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

/// The event name a `2024-11-05` stream carries JSON-RPC messages under.
pub const EVENT_MESSAGE: &str = "message";

#[cfg(test)]
#[path = "tests/adapt_tests.rs"]
mod tests;
