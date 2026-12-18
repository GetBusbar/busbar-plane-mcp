// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SESSION REVISIONS (2024-11-05, 2025-06-18, 2025-11-25) ON RECORDS: how a request is read as
//! a session's, what a session is, and the words of the legacy event stream.
//!
//! The plane keeps no session table: a session is one record in the caller's scope (`ses/<id>`,
//! `LK_CALLER`), so a session another caller presents is simply not found, a replica that did not
//! open it reads it back, and its idle expiry is the record's TTL, renewed by every message. The
//! `2024-11-05` event stream is a detached response whose answers arrive as mailbox records
//! (`lg/<id>/<order>`) that the stream session collects on its signal and on its poll tick. Pure:
//! the flows that write the records are `session.rs`.

use busbar_plugin_sdk::json::{self, JsonValueMutTrait as _, JsonValueTrait as _, Value};
use serde::{Deserialize, Serialize};

use crate::adapt::{self, PostKind, SessionMethod};
use crate::apps::{AppsCfg, Profile};
use crate::raw::Raw;
use crate::revision::{self, Revision, VersionHeader};
use crate::tool_arrival::Refusal;

/// How long a session lives without a message, in seconds (the record's TTL, renewed per message).
pub(crate) const SESSION_TTL_S: u64 = 30 * 60;
/// How long an answer waits in a legacy stream's mailbox for the stream to collect it.
pub(crate) const MAILBOX_TTL_S: u64 = 300;
/// How often a legacy stream looks at its mailbox when no signal came (another replica's answer).
pub(crate) const POLL_NS: u64 = 1_000_000_000;
/// The most mailbox answers one poll collects (a full poll polls again at once).
pub(crate) const POLL_LIMIT: u32 = 16;
/// The MCP logging levels `logging/setLevel` accepts.
const LOG_LEVELS: &[&str] = &[
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];
/// The most resources one session subscribes to.
pub(crate) const MAX_SUBSCRIPTIONS: usize = 256;
/// The ceiling on one subscribed uri, in bytes.
pub(crate) const MAX_URI_BYTES: usize = 2048;

/// The declared error number raised when a legacy stream opens on the ungoverned chain (`docs/diagnostics.json`).
pub(crate) const UNGOVERNED_STREAM: u16 = 7108;

/// The status of a session that is not the caller's (unknown, ended, expired, or another owner's).
pub(crate) const STATUS_NOT_FOUND: u32 = 404;
/// The status of a session request whose version header disagrees with its session.
pub(crate) const STATUS_BAD_REQUEST: u32 = 400;
/// The status of a verb a session's endpoint does not serve as it came.
pub(crate) const STATUS_METHOD_NOT_ALLOWED: u32 = crate::statement::STATUS_METHOD_NOT_ALLOWED;

/// The record key of one session (`ses/<id>`), written where it is used.
pub(crate) struct SessionKey<'a>(pub &'a str);

impl SessionKey<'_> {
    /// Whether `key` (a record key as read back) is exactly this session's key.
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"ses/") == Some(self.0.as_bytes())
    }
}

impl std::fmt::Display for SessionKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ses/{}", self.0)
    }
}

/// The key prefix of one legacy stream's mailbox (`lg/<id>/`), written where it is used.
pub(crate) struct MailboxPrefix<'a>(pub &'a str);

impl MailboxPrefix<'_> {
    /// Whether `key` (a record key as read back) lies under this mailbox.
    pub(crate) fn holds(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"lg/")
            .and_then(|rest| rest.strip_prefix(self.0.as_bytes()))
            .is_some_and(|rest| rest.starts_with(b"/"))
    }
}

impl std::fmt::Display for MailboxPrefix<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lg/{}/", self.0)
    }
}

/// The key of one mailbox answer: ordered by the clock, then by a per-call salt and sequence.
pub(crate) struct MailboxKey<'a> {
    /// The stream session's id.
    pub id: &'a str,
    /// The clock reading that orders the answer.
    pub now_ns: u64,
    /// The per-call salt.
    pub salt: &'a str,
    /// The answer's sequence in its call.
    pub seq: u32,
}

impl std::fmt::Display for MailboxKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "lg/{}/{:020}-{}-{:04}",
            self.id, self.now_ns, self.salt, self.seq
        )
    }
}

/// 128 bits as 32 lower-case hex digits: a session id.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Whether `id` is the shape [`hex`] of 16 bytes writes (anything else is no session, and never a key).
pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A session's id, held inline: 32 lowercase hex digits ([`valid_id`]), so taking or copying one is
/// never a heap allocation. The default is no id (empty).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionId {
    bytes: [u8; 32],
    set: bool,
}

impl SessionId {
    /// `id`, when it is a well-formed session id.
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        let bytes: [u8; 32] = id.as_bytes().try_into().ok()?;
        valid_id(id).then_some(Self { bytes, set: true })
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        if self.set {
            std::str::from_utf8(&self.bytes).unwrap_or_default()
        } else {
            ""
        }
    }
}

impl std::ops::Deref for SessionId {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for SessionId {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl Serialize for SessionId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A message of a session, raised for the one dispatch, decided under the capabilities its client declared in
/// `initialize`: `caps` stands as the message's `_meta` client capabilities unless the message declares its own
/// (a request's own declaration wins, as it does on the stateless revision).
pub(crate) fn with_session_caps(message: &mut Value, caps: &crate::raw::Raw) {
    let Some(object) = message.as_object_mut() else {
        return;
    };
    if !object.contains_key(&"method") {
        return;
    }
    let params = object.entry("params").or_insert_with(Value::new_object);
    let Some(params) = params.as_object_mut() else {
        return;
    };
    let meta = params.entry("_meta").or_insert_with(Value::new_object);
    if let Some(meta) = meta.as_object_mut() {
        meta.entry(crate::codec::META_CLIENT_CAPABILITIES)
            .or_insert_with(|| crate::codec::wire_json::parse(caps.as_bytes()).unwrap_or_default());
    }
}

/// Inject the session's `logging/setLevel` threshold into a raised request's `_meta` unless the
/// request already declared its own `io.modelcontextprotocol/logLevel`.
pub(crate) fn with_session_log_level(message: &mut Value, level: &str) {
    let Some(object) = message.as_object_mut() else {
        return;
    };
    if !object.contains_key(&"method") {
        return;
    }
    let params = object.entry("params").or_insert_with(Value::new_object);
    let Some(params) = params.as_object_mut() else {
        return;
    };
    let meta = params.entry("_meta").or_insert_with(Value::new_object);
    if let Some(meta) = meta.as_object_mut() {
        meta.entry(crate::codec::META_LOG_LEVEL)
            .or_insert_with(|| Value::from(level));
    }
}

/// Prefix minted on JSON-RPC request IDs for HTTP-session server asks relayed over SSE.
pub(crate) const ASK_REPLY_PREFIX: &str = "busbar-ask-";

/// Caller-scoped store key holding one pending SSE server ask (`sse_ask/<session>/<relay_id>`).
pub(crate) struct AskReplyKey<'a>(pub &'a str, pub &'a str);

impl AskReplyKey<'_> {
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        let Some(rest) = key.strip_prefix(b"sse_ask/") else {
            return false;
        };
        let Some(rest) = rest.strip_prefix(self.0.as_bytes()) else {
            return false;
        };
        let Some(rest) = rest.strip_prefix(b"/") else {
            return false;
        };
        rest == self.1.as_bytes()
    }
}

impl std::fmt::Display for AskReplyKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sse_ask/{}/{}", self.0, self.1)
    }
}

/// Upstream correlation record for one HTTP-session server ask relayed over SSE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingSseAsk {
    pub member: String,
    pub session: Option<String>,
    pub revision: Revision,
    pub up_id: crate::raw::Raw,
}

#[derive(serde::Serialize)]
struct PendingSseAskWire<'a> {
    member: &'a str,
    session: Option<&'a str>,
    revision: &'a str,
    up_id: &'a crate::raw::Raw,
}

#[derive(serde::Deserialize)]
struct PendingSseAskWireOwned {
    member: String,
    session: Option<String>,
    revision: String,
    up_id: crate::raw::Raw,
}

impl PendingSseAsk {
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let wire = PendingSseAskWire {
            member: &self.member,
            session: self.session.as_deref(),
            revision: self.revision.wire(),
            up_id: &self.up_id,
        };
        crate::raw::Raw::of(&wire).into_bytes()
    }

    pub(crate) fn encode_borrowed_into(
        member: &str,
        session: Option<&str>,
        revision: Revision,
        up_id: &crate::raw::Raw,
        out: &mut Vec<u8>,
    ) -> bool {
        let wire = PendingSseAskWire {
            member,
            session,
            revision: revision.wire(),
            up_id,
        };
        out.clear();
        busbar_plugin_sdk::json::to_writer(out, &wire).is_ok()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let wire: PendingSseAskWireOwned = busbar_plugin_sdk::json::parse(bytes).ok()?;
        let revision = Revision::parse(&wire.revision)?;
        Some(Self {
            member: wire.member,
            session: wire.session,
            revision,
            up_id: wire.up_id,
        })
    }
}

/// The resources a session subscribed, kept as the array its record writes (`["uri",...]`): a new
/// subscription is written into those bytes (the ones the record's commit carries), never held as a
/// String of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subs(Vec<u8>);

impl Default for Subs {
    fn default() -> Self {
        Self(vec![b'[', b']'])
    }
}

impl Subs {
    fn whole(&self) -> busbar_plugin_sdk::spans::Span {
        busbar_plugin_sdk::spans::Span::new(0, self.0.len())
    }

    /// Where the first uri `wanted` accepts (by its place and text) lies, and how many there are.
    fn find(
        &self,
        mut wanted: impl FnMut(usize, &str) -> bool,
    ) -> (Option<busbar_plugin_sdk::spans::Span>, usize) {
        let mut found = None;
        let mut count = 0;
        let doc = self.0.as_slice();
        let _ = crate::codec::wire_json::each_element(doc, self.whole(), |span| {
            if found.is_none()
                && crate::codec::wire_json::text(doc, span).is_some_and(|uri| wanted(count, &uri))
            {
                found = Some(span);
            }
            count += 1;
        });
        (found, count)
    }

    /// How many there are.
    pub(crate) fn len(&self) -> usize {
        self.find(|_, _| false).1
    }

    /// Whether there are none.
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `uri` is one of them.
    pub(crate) fn contains(&self, uri: &str) -> bool {
        self.find(|_, held| held == uri).0.is_some()
    }

    /// `uri` added at the end, written into the array.
    pub(crate) fn push(&mut self, uri: &str) {
        if self.0.pop() != Some(b']') {
            return;
        }
        if self.0.len() > 1 {
            self.0.push(b',');
        }
        let _ = json::to_writer(&mut self.0, uri);
        self.0.push(b']');
    }

    /// `uri` taken out, the last uri moved into its place (as a vector's `swap_remove` orders them);
    /// `false` when it is not one of them.
    pub(crate) fn swap_remove(&mut self, uri: &str) -> bool {
        let (Some(target), count) = self.find(|_, held| held == uri) else {
            return false;
        };
        let (Some(last), _) = self.find(|n, _| n + 1 == count) else {
            return false;
        };
        // The array is compact (the record's canonical bytes, or written here): elements are separated by
        // one comma, so the edit is made in place, with no second buffer.
        if target.start == last.start {
            // The last uri goes with the comma before it (or alone, when it is the only one).
            self.0.truncate(if target.start > 1 {
                target.start - 1
            } else {
                target.start
            });
        } else {
            // `T mid , L` becomes `L mid`: the last uri rotated over the removed one, the tail cut.
            let (t, l) = (target.end - target.start, last.end - last.start);
            let mid = (last.start - 1) - target.end;
            let Some(span) = self.0.get_mut(target.start..last.end) else {
                return false;
            };
            span.rotate_right(l);
            if let Some(rest) = span.get_mut(l..) {
                rest.rotate_left(t);
            }
            self.0.truncate(target.start + l + mid);
        }
        self.0.push(b']');
        true
    }

    /// The first of `found` over the uris in order.
    pub(crate) fn first_where<T>(&self, mut found: impl FnMut(&str) -> Option<T>) -> Option<T> {
        let doc = self.0.as_slice();
        let mut first = None;
        let _ = crate::codec::wire_json::each_element(doc, self.whole(), |span| {
            if first.is_none() {
                first = crate::codec::wire_json::text(doc, span).and_then(|uri| found(&uri));
            }
        });
        first
    }

    /// The uris `uris`, in order (tests).
    #[cfg(test)]
    pub(crate) fn of(uris: &[&str]) -> Self {
        let mut subs = Self::default();
        for uri in uris {
            subs.push(uri);
        }
        subs
    }

    /// The uris, in order (tests).
    #[cfg(test)]
    pub(crate) fn uris(&self) -> Vec<String> {
        let doc = self.0.as_slice();
        let mut uris = Vec::new();
        let _ = crate::codec::wire_json::each_element(doc, self.whole(), |span| {
            uris.extend(crate::codec::wire_json::text(doc, span).map(std::borrow::Cow::into_owned));
        });
        uris
    }
}

impl Serialize for Subs {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let lazy: json::LazyValue<'_> = json::parse(&self.0).map_err(serde::ser::Error::custom)?;
        lazy.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Subs {
    /// The array as the record holds it, written once more as the facade writes a value; anything but an
    /// array of strings is no record.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let subs = Self(crate::raw::Raw::deserialize(deserializer)?.into_bytes());
        let doc = subs.0.as_slice();
        let mut strings = true;
        crate::codec::wire_json::each_element(doc, subs.whole(), |span| {
            strings &= crate::codec::wire_json::text(doc, span).is_some();
        })
        .filter(|()| strings)
        .ok_or_else(|| serde::de::Error::custom("subs: an array of strings"))?;
        Ok(subs)
    }
}

/// What a session is: its revision, how it is carried, and the two things its own verbs keep.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionRec {
    /// The revision's wire string.
    pub v: std::borrow::Cow<'static, str>,
    /// Carried on the `2024-11-05` event stream (its messages arrive at the message address).
    #[serde(default)]
    pub legacy: bool,
    /// The log level `logging/setLevel` set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<std::borrow::Cow<'static, str>>,
    /// The resources `resources/subscribe` named.
    #[serde(default, skip_serializing_if = "Subs::is_empty")]
    pub subs: Subs,
    /// The client's initialize declaration for the generic session request adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<Raw>,
    /// The accepted Apps MIME set. An empty set is a completed decision. A missing one is an
    /// older record or a legacy stream whose client has yet to initialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_mime_types: Option<Profile>,
}

impl SessionRec {
    /// A new session at `revision`.
    pub(crate) fn new(revision: Revision, legacy: bool) -> Self {
        SessionRec {
            v: std::borrow::Cow::Borrowed(revision.wire()),
            legacy,
            log: None,
            subs: Subs::default(),
            caps: None,
            apps_mime_types: None,
        }
    }

    /// The revision, `None` for a record naming one this plane does not implement.
    pub(crate) fn revision(&self) -> Option<Revision> {
        Revision::parse(&self.v)
    }

    /// Record the handshake once. A repeated legacy initialize returns the accepted profile.
    pub(crate) fn initialize<'a>(
        &mut self,
        offered_caps: Option<Raw>,
        members: impl Iterator<Item = &'a AppsCfg>,
    ) -> &Profile {
        let stored_caps = &mut self.caps;
        self.apps_mime_types.get_or_insert_with(|| {
            let accepted = Profile::negotiate(offered_caps.as_ref(), members);
            *stored_caps = offered_caps;
            accepted
        })
    }

    /// The Apps state for a call after its HTTP session record is admitted.
    pub(crate) fn apps_session(&self, id: SessionId) -> Option<crate::apps_flow::Session> {
        crate::apps_flow::Session::initialized(id, self.apps_mime_types.as_ref()?)
    }

    /// The record's value.
    pub(crate) fn encode(&self) -> Vec<u8> {
        json::to_vec(self).unwrap_or_default()
    }

    /// Replace only the named fields of a typed edit. A newer writer may own other
    /// fields, and an older row may omit fields that now have defaults.
    pub(crate) fn edit_fields<'a>(
        &self,
        expected: &'a [u8],
        fields: &[&'static str],
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        use crate::codec::wire_json::Part;
        use std::borrow::Cow;
        if fields.is_empty() {
            return Some(Cow::Borrowed(expected));
        }
        let encoded = json::to_vec(self).ok()?;
        let mut row = Part::object_of(expected)?;
        let mut changed = Part::object_of(&encoded)?;
        for &field in fields {
            if let Some(value) = changed.remove(field) {
                row.insert(field.into(), value);
            } else {
                row.remove(field);
            }
        }
        json::to_vec(&Part::Object(row)).ok().map(Cow::Owned)
    }

    /// Reads a record's value back.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        json::parse(bytes).ok()
    }
}

/// How a session's message reached the plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carriage {
    /// The endpoint, the session named in `Mcp-Session-Id`.
    Endpoint,
    /// The `2024-11-05` message address, the session named in its query.
    Address,
}

/// What a request on a session is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Then {
    /// A message POSTed into the session.
    Message,
    /// The session's end.
    Delete,
    /// A held `GET` stream on the endpoint.
    Stream,
}

/// What one arrival on the endpoint is, before any record is read.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Arrival {
    /// Not a session's: the stateless revision, carried as before.
    Stateless,
    /// `initialize`: opens a session.
    Open {
        /// The request id.
        id: Value,
        /// The negotiated Streamable HTTP revision.
        revision: Revision,
    },
    /// A malformed opening message.
    Rejected(Refusal),
    /// An opening notification: accepted, no session.
    Notice,
    /// A request in a session: read the record first.
    Session {
        /// The session id (a well-formed one), held inline.
        id: SessionId,
        /// How it arrived.
        carriage: Carriage,
        /// The `MCP-Protocol-Version` the request carried, as read.
        header: VersionHeader,
        /// What it asks.
        then: Then,
    },
    /// A session id no record could hold: unknown.
    Unknown,
    /// The `2024-11-05` client's GET: open its event stream.
    OpenStream,
    /// A verb the endpoint does not serve as it came.
    NotAllowed,
}

/// Split HTTP list members or parameters without treating quoted delimiters as separators.
fn http_split(value: &str, delimiter: char) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    value.split(move |ch| {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == delimiter {
            return true;
        }
        false
    })
}

/// Whether an HTTP qvalue (up to three decimal digits) gives a representation positive weight.
fn positive_quality(value: &str) -> bool {
    match value.as_bytes() {
        b"1" => true,
        [b'1', b'.', digits @ ..] => digits.len() <= 3 && digits.iter().all(|digit| *digit == b'0'),
        [b'0', b'.', digits @ ..] => {
            digits.len() <= 3
                && digits.iter().all(u8::is_ascii_digit)
                && digits.iter().any(|digit| *digit != b'0')
        }
        _ => false,
    }
}

/// A GET client explicitly lists the event-stream representation with nonzero quality. The
/// response's Content-Type is bare text/event-stream, so ranges with media parameters do not match.
fn accepts_event_stream(accept: &str) -> bool {
    http_split(accept, ',').any(|range| {
        let mut parts = http_split(range, ';').map(str::trim_ascii);
        if !parts
            .next()
            .is_some_and(|media| media.eq_ignore_ascii_case("text/event-stream"))
        {
            return false;
        }
        let mut quality = None;
        for parameter in parts.filter(|part| !part.is_empty()) {
            let Some((name, value)) = parameter.split_once('=') else {
                return false;
            };
            if !name.trim_ascii().eq_ignore_ascii_case("q") || quality.is_some() {
                return false;
            }
            quality = Some(value.trim_ascii());
        }
        quality.is_none_or(positive_quality)
    })
}

/// Required lifecycle parameters on a session transport. The envelope reader has already
/// checked the types of supplied fields.
fn initialize_version<'a>(value: &'a Value, id: &impl Serialize) -> Result<&'a str, Refusal> {
    let missing = |name| Refusal {
        status: STATUS_BAD_REQUEST,
        id: Some(Raw::of(id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: crate::cold::owned!("HTTP initialize requires `params.{name}`.").into(),
        data: None,
    };
    for (path, name) in [
        ("/params/capabilities", "capabilities"),
        ("/params/clientInfo/name", "clientInfo.name"),
        ("/params/clientInfo/version", "clientInfo.version"),
    ] {
        if json::pointer(value, path).is_none() {
            return Err(missing(name));
        }
    }
    json::pointer(value, "/params/protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| missing("protocolVersion"))
}

/// [`initialize_version`] over the message as `Raw` holds it.
fn initialize_version_written<'m>(
    message: &'m Raw,
    id: &impl Serialize,
) -> Result<std::borrow::Cow<'m, str>, Refusal> {
    let missing = |name| Refusal {
        status: STATUS_BAD_REQUEST,
        id: Some(Raw::of(id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: crate::cold::owned!("HTTP initialize requires `params.{name}`.").into(),
        data: None,
    };
    for (path, name) in [
        ("/params/capabilities", "capabilities"),
        ("/params/clientInfo/name", "clientInfo.name"),
        ("/params/clientInfo/version", "clientInfo.version"),
    ] {
        if !message.has(path) {
            return Err(missing(name));
        }
    }
    message
        .text_at("/params/protocolVersion")
        .ok_or_else(|| missing("protocolVersion"))
}

/// READ ONE ARRIVAL on the endpoint. The session and version are their corresponding MCP headers,
/// `accept` holds the Accept field values, and `query` is the request's query string. The message is
/// held as a tree (the unit tests build one); the endpoint reads [`arrive_written`].
#[cfg(test)]
pub(crate) fn arrive<'a>(
    verb: &str,
    query: &'a str,
    accept: impl IntoIterator<Item = &'a str>,
    session: Option<&'a str>,
    versions: impl IntoIterator<Item = &'a str>,
    body: Option<&Value>,
) -> Arrival {
    arrive_written(
        verb,
        query,
        accept,
        session,
        versions,
        body.map(Raw::of).as_ref(),
    )
}

/// [`arrive`] over the message as `Raw` holds it: read in place, no tree.
pub(crate) fn arrive_written<'a>(
    verb: &str,
    query: &'a str,
    accept: impl IntoIterator<Item = &'a str>,
    session: Option<&'a str>,
    versions: impl IntoIterator<Item = &'a str>,
    body: Option<&Raw>,
) -> Arrival {
    let mut versions = versions.into_iter();
    let version = versions.next();
    let repeated_version = versions.next().is_some();
    let session = session.filter(|s| !s.is_empty());
    let known = |id: &str, carriage: Carriage, then: Then| match SessionId::new(id) {
        Some(id) => Arrival::Session {
            id,
            carriage,
            header: VersionHeader::of(version),
            then,
        },
        None => Arrival::Unknown,
    };
    match verb {
        "GET" => {
            let streams = accept.into_iter().any(accepts_event_stream);
            match session {
                None if streams && revision::sessionless_get_streams(version) => {
                    Arrival::OpenStream
                }
                // A session's own held stream (`2025-06-18`, `2025-11-25`).
                Some(id) if streams => known(id, Carriage::Endpoint, Then::Stream),
                _ => Arrival::NotAllowed,
            }
        }
        "DELETE" => match session {
            Some(id) => known(id, Carriage::Endpoint, Then::Delete),
            None => Arrival::NotAllowed,
        },
        "POST" => {
            let at = adapt::message_session_of(Some(query));
            let kind = match body {
                Some(written) => adapt::classify_post(written.as_bytes(), session, at),
                None if at.is_some() => PostKind::EventStreamMessage,
                None if session.is_some() => PostKind::InSession,
                None => PostKind::Stateless,
            };
            match (kind, body) {
                (PostKind::Initialize, Some(written)) => {
                    let request = crate::tool_arrival::request(written);
                    if repeated_version
                        || version.is_some_and(|header| Revision::parse(header).is_none())
                    {
                        let id = match request {
                            Ok(crate::tool_arrival::Envelope::Request { id, .. }) => Some(id),
                            Err(refusal) => refusal.id,
                            Ok(crate::tool_arrival::Envelope::Notification { .. }) => None,
                        };
                        return Arrival::Rejected(Refusal {
                            status: STATUS_BAD_REQUEST,
                            id,
                            code: crate::codec::CODE_UNSUPPORTED_PROTOCOL_VERSION,
                            message: "MCP-Protocol-Version must name one supported revision."
                                .into(),
                            data: None,
                        });
                    }
                    match request {
                        Ok(crate::tool_arrival::Envelope::Request { id, .. }) => {
                            match initialize_version_written(written, &id) {
                                Ok(asked)
                                    if Revision::parse(&asked) == Some(Revision::R2024_11_05) =>
                                {
                                    // The pinned client fallback opens the legacy GET after a 400.
                                    Arrival::Rejected(Refusal {
                                        status: STATUS_BAD_REQUEST,
                                        id: Some(id),
                                        code: crate::codec::CODE_UNSUPPORTED_PROTOCOL_VERSION,
                                        message: "2024-11-05 uses the event stream and its announced message address.".into(),
                                        data: None,
                                    })
                                }
                                Ok(asked) => Arrival::Open {
                                    id: id.to_value(),
                                    revision: revision::negotiate(Some(&asked)),
                                },
                                Err(refusal) => Arrival::Rejected(refusal),
                            }
                        }
                        Ok(crate::tool_arrival::Envelope::Notification { .. }) => Arrival::Notice,
                        Err(refusal) => Arrival::Rejected(refusal),
                    }
                }
                (PostKind::InSession, _) => known(
                    session.unwrap_or_default(),
                    Carriage::Endpoint,
                    Then::Message,
                ),
                (PostKind::EventStreamMessage, _) => {
                    known(at.unwrap_or_default(), Carriage::Address, Then::Message)
                }
                _ => Arrival::Stateless,
            }
        }
        _ => Arrival::NotAllowed,
    }
}

/// [`arrive`] for a POSTed body as it lies on the wire: the arrival, and the message as `Raw` holds it
/// (`None` for an empty or unreadable body).
pub(crate) fn arrive_body<'a>(
    verb: &str,
    query: &'a str,
    accept: impl IntoIterator<Item = &'a str>,
    session: Option<&'a str>,
    versions: impl IntoIterator<Item = &'a str>,
    body: &[u8],
) -> (Arrival, Option<Raw>) {
    // Validated once and written once, into a buffer sized for the body: no tree between the two.
    let written = if body.is_empty() {
        None
    } else {
        Raw::built(|out| {
            out.reserve(body.len());
            crate::codec::wire_json::canonical(body, out)
        })
        .ok()
    };
    let arrival = arrive_written(verb, query, accept, session, versions, written.as_ref());
    (arrival, written)
}

/// Whether the session record may be served on this carriage and header: the address carries exactly
/// the legacy sessions, the endpoint carries the rest, and a version header that names another
/// revision than the session's is a `400` (an absent one never is).
pub(crate) fn admits(
    rec: &SessionRec,
    carriage: Carriage,
    header: VersionHeader,
) -> Result<Revision, u32> {
    let Some(revision) = rec.revision() else {
        return Err(STATUS_NOT_FOUND);
    };
    if rec.legacy != (carriage == Carriage::Address) {
        return Err(STATUS_NOT_FOUND);
    }
    if carriage == Carriage::Endpoint && header.disagrees(revision) {
        return Err(STATUS_BAD_REQUEST);
    }
    Ok(revision)
}

/// What a message in a session is.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Step {
    /// A notification or a client's response: accepted (`202`), never answered.
    Accepted,
    /// The caller announced a change to its roots.
    RootsChanged,
    /// `ping`: an empty result.
    Ping(Value),
    /// A request the one dispatch answers, already raised into the stateless shape.
    Dispatch(Box<Value>),
    /// `initialize` on the address: the legacy handshake, answered from the discovery document.
    Initialize {
        /// The request id.
        id: Value,
        /// The capabilities declared at initialization.
        caps: Option<Raw>,
    },
    /// A verb of the session's own state.
    State {
        /// The request id.
        id: Value,
        /// The method.
        method: &'static str,
        /// The request's `params`.
        params: Option<Value>,
    },
    /// A client's JSON-RPC response answering a pending HTTP-session SSE server ask.
    AskReply {
        /// The relay suffix after [`ASK_REPLY_PREFIX`].
        id: SessionId,
        /// The JSON-RPC response body, as received.
        body: Raw,
    },
    /// Refused: the session revisions do not define it, or it is malformed.
    Refuse(Refusal),
}

/// The session state verb a method names, as its own text (the verbs `adapt::session_method` routes to the
/// session): the empty string for none, which `state_verb` refuses as unknown.
fn state_method(method: &str) -> &'static str {
    match method {
        "resources/subscribe" => "resources/subscribe",
        "resources/unsubscribe" => "resources/unsubscribe",
        "logging/setLevel" => "logging/setLevel",
        _ => "",
    }
}

/// Reads one message in its negotiated revision. `legacy` = it arrived at the message address.
pub(crate) fn step(message: Option<&Raw>, legacy: bool, revision: Revision) -> Step {
    // The message was read and written by the facade when it arrived: it reads back.
    let Some(mut value) = message.and_then(|m| crate::codec::wire_json::parse(m.as_bytes()).ok())
    else {
        return Step::Refuse(Refusal {
            status: STATUS_BAD_REQUEST,
            id: None,
            code: busbar_plugin_sdk::jsonrpc::PARSE_ERROR,
            message: "The body is not JSON.".into(),
            data: None,
        });
    };
    let written = Raw::of(&value);
    if value.get("method").is_none() {
        return match crate::tool_arrival::response(&written, revision) {
            Ok(()) => {
                if !legacy {
                    if let Some(id) = value
                        .get("id")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.strip_prefix(ASK_REPLY_PREFIX))
                        .and_then(SessionId::new)
                    {
                        return Step::AskReply { id, body: written };
                    }
                }
                Step::Accepted
            }
            Err(refusal) => Step::Refuse(refusal),
        };
    }
    let (id, method) = match crate::tool_arrival::request(&written) {
        Ok(crate::tool_arrival::Envelope::Notification { method }) => {
            return if crate::roots::announces(&method, &written) {
                Step::RootsChanged
            } else {
                Step::Accepted
            };
        }
        Ok(crate::tool_arrival::Envelope::Request { id, method }) => (id.to_value(), method),
        Err(refusal) => return Step::Refuse(refusal),
    };
    if legacy && method == adapt::METHOD_INITIALIZE {
        if let Err(refusal) = initialize_version(&value, &id) {
            return Step::Refuse(refusal);
        }
        return Step::Initialize {
            id,
            caps: initialize_caps(&value),
        };
    }
    match adapt::session_method(Some(&method), true) {
        SessionMethod::Accept => Step::Accepted,
        SessionMethod::Ping => Step::Ping(id),
        SessionMethod::Dispatch => {
            let raised = match adapt::raise(&written, revision) {
                Ok(raised) => raised,
                Err(error) => {
                    return Step::Refuse(Refusal {
                        status: STATUS_BAD_REQUEST,
                        id: Some(crate::raw::Raw::of(&id)),
                        code: crate::codec::CODE_INVALID_PARAMS,
                        message: match error.0 {
                            "params" => "`params` must be an object when present.".into(),
                            "params._meta" => "`params._meta` must be an object when present.".into(),
                            "params._meta.protocolVersion" => {
                                "`params._meta.io.modelcontextprotocol/protocolVersion` must be a string."
                                    .into()
                            }
                            _ => crate::cold::owned!(
                                "Cannot translate `{error}` from MCP {}.",
                                revision.wire()
                            )
                            .into(),
                        },
                        data: None,
                    })
                }
            };
            // seam (lane D): the raised message as the tree the session lane still dispatches.
            Step::Dispatch(Box::new(raised.to_value()))
        }
        SessionMethod::Session => {
            let params = value.get_mut("params").map(Value::take);
            Step::State {
                id,
                method: state_method(&method),
                params,
            }
        }
        SessionMethod::NotFound => Step::Refuse(Refusal {
            status: 200,
            id: Some(crate::raw::Raw::of(&id)),
            code: crate::codec::CODE_METHOD_NOT_FOUND,
            message: crate::cold::owned!("Method `{method}` is not implemented by this server.")
                .into(),
            data: None,
        }),
    }
}

/// Apply a session state verb and report the record fields it changed.
pub(crate) fn state_verb(
    rec: &mut SessionRec,
    id: &Value,
    method: &str,
    params: Option<&Value>,
) -> Result<&'static [&'static str], Refusal> {
    let invalid = |message: &'static str| Refusal {
        status: 200,
        id: Some(crate::raw::Raw::of(&id)),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: message.into(),
        data: None,
    };
    match method {
        "resources/subscribe" | "resources/unsubscribe" => {
            let uri = params
                .and_then(|p| p.get("uri"))
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| invalid("`params.uri` must be a non-empty string."))?;
            if uri.len() > MAX_URI_BYTES {
                return Err(invalid("`params.uri` is longer than this server keeps."));
            }
            let present = rec.subs.contains(uri);
            if present == (method == "resources/subscribe") {
                return Ok(&[]);
            }
            if !rec.subs.swap_remove(uri) {
                if rec.subs.len() >= MAX_SUBSCRIPTIONS {
                    return Err(invalid(
                        "This session already holds the most subscriptions.",
                    ));
                }
                rec.subs.push(uri);
            }
            Ok(&["subs"])
        }
        "logging/setLevel" => {
            let level = params
                .and_then(|p| p.get("level"))
                .and_then(Value::as_str)
                .and_then(|asked| LOG_LEVELS.iter().copied().find(|level| *level == asked));
            let Some(level) = level else {
                return Err(invalid("`params.level` must name an MCP logging level."));
            };
            if rec.log.as_deref() == Some(level) {
                return Ok(&[]);
            }
            rec.log = Some(std::borrow::Cow::Borrowed(level));
            Ok(&["log"])
        }
        _ => Err(invalid("Unknown session state method.")),
    }
}

/// A JSON-RPC answer whose result is the empty object.
pub(crate) fn empty_result(id: &Value) -> Vec<u8> {
    busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), b"{}")
}

/// A client's initialize capabilities as written, when supplied as an object.
pub(crate) fn initialize_caps(value: &Value) -> Option<Raw> {
    json::pointer(value, "/params/capabilities")
        .filter(|caps| caps.is_object())
        .map(Raw::of)
}

/// [`initialize_caps`] for a message held as written bytes.
pub(crate) fn initialize_caps_written(message: &Raw) -> Option<Raw> {
    message
        .at("/params/capabilities")
        .filter(|caps| caps.as_bytes().first() == Some(&b'{'))
}

/// The `initialize` answer for `id`, at `revision`, from the discovery answer's bytes: `None` when
/// that answer is not a result.
pub(crate) fn initialize_answer(
    id: &crate::raw::Raw,
    discovery: &[u8],
    revision: Revision,
    apps: &crate::apps::Profile,
) -> Option<Vec<u8>> {
    if !crate::codec::wire_json::valid(discovery) {
        return None;
    }
    let result = crate::codec::wire_json::at(discovery, "/result")?;
    let result = adapt::initialize_result(result.of(discovery), revision, apps);
    Some(busbar_plugin_sdk::jsonrpc::result_bytes(
        id.as_bytes(),
        result.as_bytes(),
    ))
}

/// A November 2025 endpoint refusal without a usable request ID omits the ID member.
pub(crate) fn unidentified_error(refusal: &Refusal) -> Vec<u8> {
    #[derive(Serialize)]
    struct Error<'a> {
        code: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<&'a Raw>,
        message: &'a str,
    }
    #[derive(Serialize)]
    struct Envelope<'a> {
        error: Error<'a>,
        jsonrpc: &'static str,
    }
    crate::codec::json(&Envelope {
        error: Error {
            code: refusal.code,
            data: refusal.data.as_ref(),
            message: &refusal.message,
        },
        jsonrpc: "2.0",
    })
}

/// The status and body a session's client receives for one dispatch answer: the result in the session
/// revision's shape (one it cannot carry becomes an error), every JSON-RPC answer at `200` but a
/// malformed message, which keeps its refusal status.
pub(crate) fn lowered(
    status: u32,
    body: &[u8],
    tool_revision: Option<Revision>,
) -> (u32, std::borrow::Cow<'_, [u8]>) {
    use crate::codec::wire_json::{at, int, member, valid};
    use std::borrow::Cow;
    if !valid(body) || member(body, 0, "jsonrpc").is_none() {
        return (status, Cow::Borrowed(body));
    }
    let malformed = at(body, "/error/code")
        .and_then(|code| int(body, code))
        .is_some_and(|code| {
            code == busbar_plugin_sdk::jsonrpc::PARSE_ERROR
                || code == crate::codec::CODE_INVALID_REQUEST
        });
    let kept = if malformed { status } else { 200 };
    let mut spliced = Vec::new();
    match adapt::lower_answer(body, tool_revision, &mut spliced) {
        None | Some(adapt::Lowered::Unchanged) => (kept, Cow::Borrowed(body)),
        Some(adapt::Lowered::Spliced) => (kept, Cow::Owned(spliced)),
        Some(adapt::Lowered::Inexpressible) => (
            200,
            Cow::Owned(busbar_plugin_sdk::jsonrpc::error_bytes(
                member(body, 0, "id").map_or(b"null", |id| id.of(body)),
                crate::codec::CODE_INTERNAL,
                "This answer needs a revision that this session's revision does not define.",
                None,
            )),
        ),
    }
}

/// One answer as the event the legacy stream carries it in.
pub(crate) fn message_event<R>(body: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_frame(
        None,
        Some(adapt::EVENT_MESSAGE),
        &String::from_utf8_lossy(body),
        f,
    )
}

/// The legacy stream's opening bytes: the event that names the message address.
pub(crate) fn opening_event<R>(mount_path: &str, session: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_endpoint_event(mount_path, session, f)
}

#[cfg(test)]
#[path = "tests/sessions.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/arrive_body.rs"]
mod arrive_body_tests;
