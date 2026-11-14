// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION REVISIONS, READ INTO AND WRITTEN OUT OF THE ONE DISPATCH.
//!
//! The plane has one method dispatch, written against the stateless `2026-07-28` shape: every
//! request carries its revision and the client's capabilities in `params._meta`, and mirrors its
//! method (and target name) into request headers. A session revision states those facts once, in
//! `initialize`, and then relies on the session. So a session request is RAISED into the stateless
//! shape before dispatch ([`raise`]), and the answer is LOWERED back into the session revision after
//! it ([`lower_result`]). There is no second dispatch table.
//!
//! What a session client is allowed to reach is decided here too ([`session_method`]): the methods
//! the session revisions define. The stateless revision's own methods (`server/discover`,
//! `subscriptions/listen`, the tasks extension) are never offered to a session client, whether it
//! asks for them by name or reads the capabilities `initialize` answered with. The session's own
//! verbs (`resources/subscribe`, `resources/unsubscribe`, `logging/setLevel`) stay for the old
//! revisions and are answered from the session's state.
//!
//! The `2024-11-05` event-stream framing lives here as values ([`frame`], [`endpoint_event`]);
//! writing them to a connection is the caller's.

use busbar_contract::spans::members;
use serde_json::{Map, Value};

use crate::codec::{META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION, PROTOCOL_VERSION};
use crate::revision::Revision;

/// The method that opens a session.
pub const METHOD_INITIALIZE: &str = "initialize";
/// The notification that completes the opening.
pub const METHOD_INITIALIZED: &str = "notifications/initialized";
/// The liveness request every session revision defines.
pub const METHOD_PING: &str = "ping";
/// The response header that names a session, and the request header that carries it back.
pub const H_SESSION_ID: &str = "mcp-session-id";
/// The request header a resuming GET names its cursor in.
pub const H_LAST_EVENT_ID: &str = "last-event-id";
/// The query member the `2024-11-05` message address carries the session in.
pub const QUERY_SESSION_ID: &str = "sessionId";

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
    body: &Value,
    session_header: Option<&str>,
    message_session: Option<&str>,
) -> PostKind {
    if message_session.is_some() {
        return PostKind::EventStreamMessage;
    }
    let stateless_marker = body
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .is_some();
    if stateless_marker {
        return PostKind::Stateless;
    }
    if session_header.is_some() {
        return PostKind::InSession;
    }
    if body.get("method").and_then(Value::as_str) == Some(METHOD_INITIALIZE) {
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
    // Plugin-owned connection operations use the same authenticated session dispatch.
    "connections/authorize",
    "connections/callback",
    "connections/refresh",
    "connections/revoke",
    "connections/discover",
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

/// RAISES a session request into the stateless shape: `params._meta` gains the stateless revision
/// and an EMPTY client-capability declaration (a session client's own capabilities would read as
/// consent to an input-required answer it cannot receive).
#[must_use]
pub fn raise(message: &mut Value) -> Option<()> {
    message.get("method")?.as_str()?;
    let params = message
        .as_object_mut()?
        .entry("params")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()?;
    let meta = params
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()?;
    meta.insert(META_PROTOCOL_VERSION.into(), PROTOCOL_VERSION.into());
    meta.insert(META_CLIENT_CAPABILITIES.into(), Value::Object(Map::new()));
    Some(())
}

/// How deep a chain of `properties` the annotation walk follows. A pinned schema is the operator's,
/// so this bounds stack use, not an attack.
const MAX_PARAM_DEPTH: usize = 16;

/// THE `x-mcp-header` ANNOTATIONS of a tool's `inputSchema`: each annotated property's path (its
/// chain of `properties` keys, outermost first) and its header suffix.
#[must_use]
pub fn annotated_params(input_schema: Option<&Value>) -> Vec<(Vec<String>, String)> {
    let mut found = Vec::new();
    if let Some(schema) = input_schema {
        annotations(schema, &mut Vec::new(), &mut found);
    }
    found
}

/// A header suffix is a nonempty HTTP token, since it becomes part of a field name.
pub(crate) fn param_suffix_valid(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Validate annotation grammar before treating the schema as a complete header contract.
pub(crate) fn validate_param_annotations(schema: Option<&Value>) -> Result<(), String> {
    fn visit<'a>(
        schema: &'a Value,
        depth: usize,
        seen: &mut std::collections::BTreeSet<Folded<'a>>,
    ) -> Result<(), String> {
        let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
            return Ok(());
        };
        if depth >= MAX_PARAM_DEPTH && !properties.is_empty() {
            return Err(
                "The tool's header annotations exceed the supported property depth.".into(),
            );
        }
        for definition in properties.values() {
            if let Some(raw) = definition.get("x-mcp-header") {
                let Some(suffix) = raw.as_str().filter(|s| param_suffix_valid(s)) else {
                    #[expect(clippy::disallowed_methods, reason = "error: the refusal owns its message")]
                    return Err(
                        "The tool's `x-mcp-header` annotation is not a nonempty HTTP field-name token.".to_string(),
                    );
                };
                if !seen.insert(Folded(suffix)) {
                    return Err("The tool's `x-mcp-header` annotations repeat a header name after case folding.".into());
                }
            } else {
                visit(definition, depth + 1, seen)?;
            }
        }
        Ok(())
    }
    if let Some(schema) = schema {
        visit(schema, 0, &mut std::collections::BTreeSet::new())?;
    }
    Ok(())
}

/// A header suffix compared as its ASCII case-folded spelling, without folding a copy.
#[derive(Clone, Copy)]
struct Folded<'a>(&'a str);

impl Folded<'_> {
    fn folded(&self) -> impl Iterator<Item = u8> + '_ {
        self.0.bytes().map(|b| b.to_ascii_lowercase())
    }
}

impl PartialEq for Folded<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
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

fn annotations(schema: &Value, path: &mut Vec<String>, found: &mut Vec<(Vec<String>, String)>) {
    if path.len() >= MAX_PARAM_DEPTH {
        return;
    }
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (property, definition) in props {
        path.push(property.clone());
        match definition.get("x-mcp-header").and_then(Value::as_str) {
            Some(suffix) => found.push((path.clone(), suffix.to_string())),
            None => annotations(definition, path, found),
        }
        path.pop();
    }
}

/// The argument at `path` (an [`annotated_params`] path) in `arguments`.
#[must_use]
pub fn argument_at<'a>(arguments: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(arguments, |v, key| v.get(key))
}

/// THE TEXT AN `Mcp-Param-*` HEADER CARRIES for one argument value: a string as it is, an integer
/// in decimal, a boolean as `true` or `false`; `None` for any other value (no header mirrors it).
#[must_use]
pub fn param_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

/// THE CUSTOM PARAMETER MIRROR a raised or relayed `tools/call` must carry (a session client's
/// revision has none): for every `x-mcp-header` annotation ([`annotated_params`]) whose argument is
/// a string, an integer or a boolean ([`param_text`]), (`mcp-param-<suffix>`, the value in the
/// name sentinel where it needs one).
#[must_use]
pub fn param_mirror(
    input_schema: Option<&Value>,
    arguments: Option<&Value>,
) -> Vec<(String, String)> {
    let mut mirror = Vec::new();
    if let (Some(schema), Some(arguments)) = (input_schema, arguments) {
        mirror_into(schema, arguments, 0, &mut mirror);
    }
    mirror
}

/// The mirror's walk: the schema's `properties` and the arguments side by side, so an annotation
/// is read where its argument is and no path to it is built ([`annotations`]'s order and depth).
fn mirror_into(
    schema: &Value,
    arguments: &Value,
    depth: usize,
    mirror: &mut Vec<(String, String)>,
) {
    if depth >= MAX_PARAM_DEPTH {
        return;
    }
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (property, definition) in props {
        let Some(argument) = arguments.get(property) else {
            continue;
        };
        match definition.get("x-mcp-header").and_then(Value::as_str) {
            Some(suffix) => {
                if !param_suffix_valid(suffix) {
                    continue;
                }
                let mut digits = [0u8; 40];
                let Some(text) = param_str(argument, &mut digits) else {
                    continue;
                };
                let mut name = String::with_capacity(PARAM_HEADER_PREFIX.len() + suffix.len());
                name.push_str(PARAM_HEADER_PREFIX);
                name.push_str(suffix);
                name.make_ascii_lowercase();
                mirror.push((name, crate::client::jsonrpc::encode_sentinel(text)));
            }
            None => mirror_into(definition, argument, depth + 1, mirror),
        }
    }
}

/// The field-name prefix of a custom parameter header.
const PARAM_HEADER_PREFIX: &str = "mcp-param-";

/// [`param_text`], borrowed: a string as it is, a boolean as `true` or `false`, an integer in
/// decimal written into `digits`.
fn param_str<'a>(value: &'a Value, digits: &'a mut [u8; 40]) -> Option<&'a str> {
    match value {
        Value::String(s) => Some(s),
        Value::Bool(true) => Some("true"),
        Value::Bool(false) => Some("false"),
        Value::Number(n) if n.is_i64() || n.is_u64() => {
            let free = {
                let mut cursor = &mut digits[..];
                std::io::Write::write_fmt(&mut cursor, format_args!("{n}")).ok()?;
                cursor.len()
            };
            let written: &'a [u8] = &digits[..digits.len() - free];
            std::str::from_utf8(written).ok()
        }
        _ => None,
    }
}

/// The stateless revision's result members no session revision defines.
const STATELESS_ONLY_MEMBERS: &[&str] = &["resultType", "cacheScope", "ttlMs"];

/// LOWERS a stateless result into a session revision's shape: `false` when it is not a complete
/// one (an input-required or task answer), which no session revision can express.
pub fn lower_result(result: &mut Value) -> bool {
    let Some(obj) = result.as_object_mut() else {
        return true;
    };
    match obj.get("resultType").and_then(Value::as_str) {
        None | Some(crate::codec::RESULT_TYPE_COMPLETE) => {}
        Some(_) => return false,
    }
    for k in STATELESS_ONLY_MEMBERS {
        obj.remove(*k);
    }
    true
}

/// What lowering one JSON-RPC answer came to ([`lower_answer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lowered {
    /// Nothing is lowered: the answer goes on as its own bytes.
    Unchanged,
    /// The answer's own bytes with only the stateless-only members' spans cut out of its result.
    Spliced(Vec<u8>),
    /// The result is not a complete one: the caller answers an error instead.
    Inexpressible,
}

/// LOWERS one JSON-RPC answer as BYTES, never parsed and printed again (Law 11, as
/// `framing::event_stream` relays the stateless answer): an answer [`lower_result`] would change
/// nothing in is [`Lowered::Unchanged`], and otherwise only the removed members' spans are cut out
/// of the answer's own text, so every other member keeps its order, its spacing and its numbers'
/// spelling.
#[must_use]
pub fn lower_answer(answer: &[u8]) -> Option<Lowered> {
    let text = std::str::from_utf8(answer).ok()?;
    let mut value: Value = crate::codec::wire_json::parse_str(text).ok()?;
    let Some(result) = value.get_mut("result") else {
        return Some(Lowered::Unchanged);
    };
    let before = result.as_object().map(Map::len);
    if !lower_result(result) {
        return Some(Lowered::Inexpressible);
    }
    if result.as_object().map(Map::len) == before {
        return Some(Lowered::Unchanged);
    }

    let spliced =
        splice_result(text).unwrap_or_else(|| serde_json::to_vec(&value).unwrap_or_default());
    Some(Lowered::Spliced(spliced))
}

/// `text` (one JSON-RPC answer) with every stateless-only member of its `result` cut out, with the
/// one comma that joined it: `None` when `text` is not one object with an object `result`.
fn splice_result(text: &str) -> Option<Vec<u8>> {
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
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    for (from, to) in cuts {
        if from > at {
            out.extend_from_slice(&text.as_bytes()[at..from]);
        }
        at = at.max(to);
    }
    out.extend_from_slice(&text.as_bytes()[at..]);
    Some(out)
}

/// Builds the `initialize` result from the stateless discovery document, for `revision`: only the
/// capability groups the session revisions define and discovery declared (`tools`, `prompts`,
/// `resources` with `subscribe`, `logging`, and from `2025-06-18` `completions`); no list-changed
/// notifications are offered.
#[must_use]
pub fn initialize_result(discovery: &Value, revision: Revision) -> Value {
    let declared = discovery.get("capabilities");
    let has = |k: &str| declared.and_then(|c| c.get(k)).is_some();
    let mut caps = Map::new();
    for group in ["tools", "prompts", "resources"] {
        if has(group) {
            caps.insert(group.into(), serde_json::json!({ "listChanged": false }));
        }
    }
    if let Some(resources) = caps.get_mut("resources").and_then(Value::as_object_mut) {
        resources.insert("subscribe".into(), Value::Bool(true));
    }
    if has("logging") {
        caps.insert("logging".into(), Value::Object(Map::new()));
    }
    if has("completions") && revision != Revision::R2024_11_05 {
        caps.insert("completions".into(), Value::Object(Map::new()));
    }
    let server_info = discovery
        .get("serverInfo")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({ "name": "busbar", "version": "" }));
    serde_json::json!({
        "protocolVersion": revision.wire(),
        "capabilities": caps,
        "serverInfo": server_info,
    })
}

/// One event-stream event. `data` is written one `data:` line per line it holds, so a multi-line
/// payload survives framing.
#[must_use]
pub fn frame(id: Option<&str>, event: Option<&str>, data: &str) -> String {
    let mut out = String::with_capacity(data.len() + 48);
    if let Some(e) = event {
        out.push_str("event: ");
        out.push_str(e);
        out.push('\n');
    }
    if let Some(i) = id {
        out.push_str("id: ");
        out.push_str(i);
        out.push('\n');
    }
    let mut lines = data.split(['\r', '\n']).peekable();
    let mut start = 0;
    while let Some(line) = lines.next() {
        out.push_str("data: ");
        out.push_str(line);
        out.push('\n');
        let end = start + line.len();
        if data.as_bytes().get(end..end.saturating_add(2)) == Some(b"\r\n") {
            lines.next();
            start = end + 2;
        } else {
            start = end.saturating_add(1);
        }
    }
    out.push('\n');
    out
}

/// The `2024-11-05` stream's first event: the address, relative to the endpoint's own origin, that
/// messages for this session are POSTed to.
#[must_use]
pub fn endpoint_event(mount_path: &str, session: &str) -> String {
    frame(
        None,
        Some("endpoint"),
        &format!("{mount_path}?{QUERY_SESSION_ID}={session}"),
    )
}

/// The event name a `2024-11-05` stream carries JSON-RPC messages under.
pub const EVENT_MESSAGE: &str = "message";

#[cfg(test)]
#[path = "tests/adapt_tests.rs"]
mod tests;
