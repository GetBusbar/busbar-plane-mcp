// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record-backed MCP session state (`2024-11-05`, `2025-06-18`, `2025-11-25`): caller-scoped
//! `ses/<id>` records with per-message TTL renewal and `lg/<id>/<order>` legacy stream mailboxes.

use busbar_plugin_sdk::json;
#[cfg(test)]
use busbar_plugin_sdk::json::Value;
#[cfg(test)]
crate::use_json_traits!(JsonValueMutTrait, JsonValueTrait);
use serde::{Deserialize, Serialize};

use crate::adapt::{self, PostKind, SessionMethod};
use crate::apps::{AppsCfg, Profile};
use crate::raw::Raw;
use crate::revision::{self, Revision, VersionHeader};
use crate::tool_arrival::Refusal;

pub(crate) const SESSION_TTL_S: u64 = 30 * 60;
pub(crate) const MAILBOX_TTL_S: u64 = 300;
/// Fallback poll interval for legacy stream mailboxes when another replica writes an answer.
pub(crate) const POLL_NS: u64 = 1_000_000_000;
pub(crate) const POLL_LIMIT: u32 = 16;
/// The host's record value limit. A longer mailbox event is kept in parts.
pub(crate) const RECORD_MAX: usize = 64 * 1024;
/// One part of a mailbox event.
pub(crate) const MAILBOX_PART: usize = 60 * 1024;
/// The most parts one mailbox event is kept in (15 MiB).
pub(crate) const MAILBOX_PARTS: u32 = 256;
/// What a session record may hold when a caller adds to it: under [`RECORD_MAX`] by the room a
/// newer writer's own fields may take.
const SESSION_MAX: usize = RECORD_MAX - 1024;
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
pub(crate) const MAX_SUBSCRIPTIONS: usize = 256;
pub(crate) const MAX_URI_BYTES: usize = 2048;

/// Error code (`docs/diagnostics.json`) when a legacy stream opens on the ungoverned chain.
pub(crate) const UNGOVERNED_STREAM: u16 = 7108;

pub(crate) const STATUS_NOT_FOUND: u32 = 404;
pub(crate) const STATUS_BAD_REQUEST: u32 = 400;
pub(crate) const STATUS_METHOD_NOT_ALLOWED: u32 = crate::statement::STATUS_METHOD_NOT_ALLOWED;

pub(crate) struct SessionKey<'a>(pub &'a str);

impl SessionKey<'_> {
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"ses/") == Some(self.0.as_bytes())
    }
}

impl std::fmt::Display for SessionKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ses/{}", self.0)
    }
}

pub(crate) struct MailboxPrefix<'a>(pub &'a str);

impl MailboxPrefix<'_> {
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

pub(crate) struct MailboxKey<'a> {
    pub id: &'a str,
    pub now_ns: u64,
    pub salt: &'a str,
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

/// Where the parts of the mailbox event at a key are kept: apart from the mailbox, whose events are
/// read a few at a time and must each be read whole.
pub(crate) struct PartsPrefix<'a>(pub &'a MailboxKey<'a>);

impl std::fmt::Display for PartsPrefix<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = self.0;
        write!(
            f,
            "lp/{}/{:020}-{}-{:04}/",
            key.id, key.now_ns, key.salt, key.seq
        )
    }
}

/// The [`PartsPrefix`] of the event kept at mailbox key `key`, as written.
pub(crate) fn parts_prefix(key: &[u8]) -> Option<String> {
    let rest = std::str::from_utf8(key).ok()?.strip_prefix("lg/")?;
    Some(crate::cold::owned!("lp/{rest}/"))
}

/// What a mailbox record holds in place of an event kept in `count` parts: a NUL, which no event
/// begins with, the count, and the event to send if they are not all there.
pub(crate) fn parts_notice(count: usize, lost: &str) -> String {
    crate::cold::owned!("\0{count}\n{lost}")
}

/// Read back [`parts_notice`]; `None` for an ordinary event.
pub(crate) fn read_parts_notice(value: &[u8]) -> Option<(usize, &str)> {
    let rest = std::str::from_utf8(value.strip_prefix(&[0])?).ok()?;
    let (count, lost) = rest.split_once('\n')?;
    Some((count.parse().ok()?, lost))
}

/// The event that takes the place of an answer the mailbox could not carry: an error under the same
/// id, or nothing for a message that has none.
pub(crate) fn undelivered(message: &[u8]) -> String {
    let Some(id) = crate::codec::wire_json::read_raw(message, "/id") else {
        return String::new();
    };
    let error = busbar_plugin_sdk::jsonrpc::error_bytes(
        id,
        crate::codec::CODE_INTERNAL,
        "The answer is larger than this session's stream can carry.",
        None,
    );
    message_event(&error, |event| {
        crate::cold::owned!("{}", String::from_utf8_lossy(event))
    })
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Inline 32-byte lowercase hex session id (avoids heap allocation on copy).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionId {
    bytes: [u8; 32],
    set: bool,
}

impl SessionId {
    #[must_use]
    pub fn new(id: &str) -> Option<Self> {
        let bytes: [u8; 32] = id.as_bytes().try_into().ok()?;
        valid_id(id).then_some(Self { bytes, set: true })
    }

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

fn with_session_meta(message: &mut Raw, key: &'static str, value: &[u8]) {
    use crate::codec::wire_json::{is_object, member, Part};
    use std::borrow::Cow;

    let doc = message.as_bytes();
    if !doc.starts_with(b"{") || member(doc, 0, "method").is_none() {
        return;
    }
    let Some(mut meta_map) = (match member(doc, 0, "params") {
        Some(params_span) => {
            if !is_object(doc, params_span) {
                return;
            }
            match member(doc, params_span.start, "_meta") {
                Some(meta_span) => {
                    if !is_object(doc, meta_span) || member(doc, meta_span.start, key).is_some() {
                        return;
                    }
                    Part::object_of(meta_span.of(doc))
                }
                None => Part::object_of(b"{}"),
            }
        }
        None => Part::object_of(b"{}"),
    }) else {
        return;
    };
    meta_map.insert(Cow::Borrowed(key), Part::Written(value));
    let Some(mut params_map) = (match member(doc, 0, "params") {
        Some(params_span) => Part::object_of(params_span.of(doc)),
        None => Part::object_of(b"{}"),
    }) else {
        return;
    };
    params_map.insert(Cow::Borrowed("_meta"), Part::Object(meta_map));
    let Some(mut root_map) = Part::object_of(doc) else {
        return;
    };
    root_map.insert(Cow::Borrowed("params"), Part::Object(params_map));
    *message = Raw::of(&Part::Object(root_map));
}

/// Populate `_meta` log level from the session unless the request declared its own.
pub(crate) fn with_session_log_level(message: &mut Raw, level: &str) {
    let encoded = Raw::of(&level);
    with_session_meta(message, crate::codec::META_LOG_LEVEL, encoded.as_bytes());
}

pub(crate) const ASK_REPLY_PREFIX: &str = "busbar-ask-";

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingSseAsk {
    pub member: String,
    pub session: Option<String>,
    pub revision: Revision,
    pub up_id: crate::raw::Raw,
    /// The token scope the asking call was sent with, for a member that exchanges tokens.
    pub scope: Option<String>,
}

#[derive(serde::Serialize)]
struct PendingSseAskWire<'a> {
    member: &'a str,
    session: Option<&'a str>,
    revision: &'a str,
    up_id: &'a crate::raw::Raw,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

#[derive(serde::Deserialize)]
struct PendingSseAskWireOwned {
    member: String,
    session: Option<String>,
    revision: String,
    up_id: crate::raw::Raw,
    #[serde(default)]
    scope: Option<String>,
}

impl PendingSseAsk {
    #[cfg(test)]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let wire = PendingSseAskWire {
            member: &self.member,
            session: self.session.as_deref(),
            revision: self.revision.wire(),
            up_id: &self.up_id,
            scope: self.scope.as_deref(),
        };
        crate::raw::Raw::of(&wire).into_bytes()
    }

    pub(crate) fn encode_borrowed_into(
        member: &str,
        session: Option<&str>,
        revision: Revision,
        up_id: &crate::raw::Raw,
        scope: Option<&str>,
        out: &mut Vec<u8>,
    ) -> bool {
        let wire = PendingSseAskWire {
            member,
            session,
            revision: revision.wire(),
            up_id,
            scope,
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
            scope: wire.scope,
        })
    }
}

/// Subscribed resource URIs stored directly as compact JSON array bytes for in-place edits.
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

    pub(crate) fn len(&self) -> usize {
        self.find(|_, _| false).1
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn contains(&self, uri: &str) -> bool {
        self.find(|_, held| held == uri).0.is_some()
    }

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

    pub(crate) fn swap_remove(&mut self, uri: &str) -> bool {
        let (Some(target), count) = self.find(|_, held| held == uri) else {
            return false;
        };
        let (Some(last), _) = self.find(|n, _| n + 1 == count) else {
            return false;
        };
        // Elements are compact and single-comma separated, so swap-remove operates in place.
        if target.start == last.start {
            self.0.truncate(if target.start > 1 {
                target.start - 1
            } else {
                target.start
            });
        } else {
            // Rotate `T mid , L` into `L mid` and drop the trailing `, T`.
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

    pub(crate) fn each(&self, mut told: impl FnMut(&str)) {
        let doc = self.0.as_slice();
        let _ = crate::codec::wire_json::each_element(doc, self.whole(), |span| {
            if let Some(uri) = crate::codec::wire_json::text(doc, span) {
                told(&uri);
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn of(uris: &[&str]) -> Self {
        let mut subs = Self::default();
        for uri in uris {
            subs.push(uri);
        }
        subs
    }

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
        crate::raw::RawJson(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Subs {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionRec {
    pub v: std::borrow::Cow<'static, str>,
    #[serde(default)]
    pub legacy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<std::borrow::Cow<'static, str>>,
    #[serde(default, skip_serializing_if = "Subs::is_empty")]
    pub subs: Subs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caps: Option<Raw>,
    /// Negotiated Apps MIME set (`Some(empty)` = agreed none; `None` = legacy or uninitialized).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps_mime_types: Option<Profile>,
}

impl SessionRec {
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

    pub(crate) fn revision(&self) -> Option<Revision> {
        Revision::parse(&self.v)
    }

    /// Record the handshake once; a repeated legacy `initialize` returns the accepted profile.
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

    pub(crate) fn apps_session(&self, id: SessionId) -> Option<crate::apps_flow::Session> {
        crate::apps_flow::Session::initialized(id, self.apps_mime_types.as_ref()?)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        json::to_vec(self).unwrap_or_default()
    }

    /// Patch only the named fields so unknown fields from newer writers are preserved.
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

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        json::parse(bytes).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Carriage {
    Endpoint,
    Address,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Then {
    Message,
    Delete,
    Stream,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Arrival {
    Stateless,
    Open {
        id: Raw,
        revision: Revision,
    },
    Rejected(Refusal),
    Notice,
    Session {
        id: SessionId,
        carriage: Carriage,
        header: VersionHeader,
        then: Then,
    },
    Unknown,
    OpenStream,
    NotAllowed,
}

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

/// Requires explicit `text/event-stream` with nonzero quality and no media parameters.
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

fn initialize_version_written<'m>(
    message: &'m Raw,
    id: &Raw,
) -> Result<std::borrow::Cow<'m, str>, Refusal> {
    let missing = |name| Refusal {
        status: STATUS_BAD_REQUEST,
        id: Some(id.clone()),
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
                                    id,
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

pub(crate) fn arrive_body<'a>(
    verb: &str,
    query: &'a str,
    accept: impl IntoIterator<Item = &'a str>,
    session: Option<&'a str>,
    versions: impl IntoIterator<Item = &'a str>,
    body: &[u8],
) -> (Arrival, Option<Raw>) {
    // Canonicalize in one pass without building an intermediate Value tree.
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

/// `Address` serves legacy sessions only; `Endpoint` serves the rest and rejects version mismatches with 400.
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

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Step {
    Accepted,
    RootsChanged,
    Ping(Raw),
    Dispatch(Raw),
    Initialize {
        id: Raw,
        caps: Option<Raw>,
    },
    State {
        id: Raw,
        method: &'static str,
        params: Option<Raw>,
    },
    AskReply {
        id: SessionId,
        body: Raw,
    },
    Refuse(Refusal),
}

fn state_method(method: &str) -> &'static str {
    match method {
        "resources/subscribe" => "resources/subscribe",
        "resources/unsubscribe" => "resources/unsubscribe",
        "logging/setLevel" => "logging/setLevel",
        _ => "",
    }
}

pub(crate) fn step(message: Option<&Raw>, legacy: bool, revision: Revision) -> Step {
    let Some(written) = message.filter(|m| crate::codec::wire_json::valid(m.as_bytes())) else {
        return Step::Refuse(Refusal {
            status: STATUS_BAD_REQUEST,
            id: None,
            code: busbar_plugin_sdk::jsonrpc::PARSE_ERROR,
            message: "The body is not JSON.".into(),
            data: None,
        });
    };
    if !written.has("/method") {
        return match crate::tool_arrival::response(written, revision) {
            Ok(()) => {
                if !legacy {
                    if let Some(id) = written
                        .text_at("/id")
                        .as_deref()
                        .and_then(|s| s.strip_prefix(ASK_REPLY_PREFIX))
                        .and_then(SessionId::new)
                    {
                        return Step::AskReply {
                            id,
                            body: written.clone(),
                        };
                    }
                }
                Step::Accepted
            }
            Err(refusal) => Step::Refuse(refusal),
        };
    }
    let (id, method) = match crate::tool_arrival::request(written) {
        Ok(crate::tool_arrival::Envelope::Notification { method }) => {
            return if crate::roots::announces(&method, written) {
                Step::RootsChanged
            } else {
                Step::Accepted
            };
        }
        Ok(crate::tool_arrival::Envelope::Request { id, method }) => (id, method),
        Err(refusal) => return Step::Refuse(refusal),
    };
    if legacy && method == adapt::METHOD_INITIALIZE {
        if let Err(refusal) = initialize_version_written(written, &id) {
            return Step::Refuse(refusal);
        }
        return Step::Initialize {
            id,
            caps: initialize_caps_written(written),
        };
    }
    match adapt::session_method(Some(&method), true) {
        SessionMethod::Accept => Step::Accepted,
        SessionMethod::Ping => Step::Ping(id),
        SessionMethod::Dispatch => {
            let raised = match adapt::raise(written, revision) {
                Ok(raised) => raised,
                Err(error) => {
                    return Step::Refuse(Refusal {
                        status: STATUS_BAD_REQUEST,
                        id: Some(id),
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
            Step::Dispatch(raised)
        }
        SessionMethod::Session => Step::State {
            id,
            method: state_method(&method),
            params: written.at("/params"),
        },
        SessionMethod::NotFound => Step::Refuse(Refusal {
            status: 200,
            id: Some(id),
            code: crate::codec::CODE_METHOD_NOT_FOUND,
            message: crate::cold::owned!("Method `{method}` is not implemented by this server.")
                .into(),
            data: None,
        }),
    }
}

pub(crate) fn state_verb(
    rec: &mut SessionRec,
    id: &Raw,
    method: &str,
    params: Option<&Raw>,
) -> Result<&'static [&'static str], Refusal> {
    let invalid = |message: &'static str| Refusal {
        status: 200,
        id: Some(id.clone()),
        code: crate::codec::CODE_INVALID_PARAMS,
        message: message.into(),
        data: None,
    };
    match method {
        "resources/subscribe" | "resources/unsubscribe" => {
            let uri = params
                .and_then(|p| p.text_at("/uri"))
                .filter(|u| !u.is_empty())
                .ok_or_else(|| invalid("`params.uri` must be a non-empty string."))?;
            if uri.len() > MAX_URI_BYTES {
                return Err(invalid("`params.uri` is longer than this server keeps."));
            }
            if rec.legacy && method == "resources/subscribe" {
                return Err(Refusal {
                    status: 200,
                    id: Some(id.clone()),
                    code: crate::codec::CODE_METHOD_NOT_FOUND,
                    message: "A 2024-11-05 session's stream carries no resource updates, so its \
                              `resources` capability declares no `subscribe`."
                        .into(),
                    data: None,
                });
            }
            let present = rec.subs.contains(&uri);
            if present == (method == "resources/subscribe") {
                return Ok(&[]);
            }
            if !rec.subs.swap_remove(&uri) {
                let full = "This session already holds the most subscriptions.";
                if rec.subs.len() >= MAX_SUBSCRIPTIONS {
                    return Err(invalid(full));
                }
                rec.subs.push(&uri);
                if rec.encode().len() > SESSION_MAX {
                    rec.subs.swap_remove(&uri);
                    return Err(invalid(full));
                }
            }
            Ok(&["subs"])
        }
        "logging/setLevel" => {
            let level = params.and_then(|p| p.text_at("/level")).and_then(|asked| {
                LOG_LEVELS
                    .iter()
                    .copied()
                    .find(|level| *level == asked.as_ref())
            });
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

pub(crate) fn empty_result(id: &Raw) -> Vec<u8> {
    busbar_plugin_sdk::jsonrpc::result_bytes(id.as_bytes(), b"{}")
}

#[cfg(test)]
pub(crate) fn initialize_caps(value: &Value) -> Option<Raw> {
    json::pointer(value, "/params/capabilities")
        .filter(|caps| caps.is_object())
        .map(Raw::of)
}

pub(crate) fn initialize_caps_written(message: &Raw) -> Option<Raw> {
    message
        .at("/params/capabilities")
        .filter(|caps| caps.as_bytes().first() == Some(&b'{'))
}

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

/// MCP `2025-11-25` omits `id` on error responses when no usable request ID exists.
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

/// Lower a dispatch answer to the session revision; malformed JSON-RPC keeps its refusal status, others use 200.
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

pub(crate) fn message_event<R>(body: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_frame(
        None,
        Some(adapt::EVENT_MESSAGE),
        &String::from_utf8_lossy(body),
        f,
    )
}

pub(crate) fn opening_event<R>(mount_path: &str, session: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    adapt::with_endpoint_event(mount_path, session, f)
}

#[cfg(test)]
#[path = "tests/sessions.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/arrive_body.rs"]
mod arrive_body_tests;
