// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP APPS THROUGH THE PLANE, PURE: the `ui://` URIs a listing publishes, the mapping record that carries a
//! published URI back to the member's own, the read relayed to the member, and the references a tool reply
//! carries. The gateway is off unless a member's `apps.enabled` is set and the caller declared the extension.
//!
//! A published URI is a hash of the caller, catalogue generation, HTTP session, effective MIME profile,
//! member, published tool and original URI: derived,
//! never random, so a reply can name one without a lookup, and it reveals no principal, member or path. The
//! mapping record (`app/<hash>`, the caller's scope) is what a `resources/read` of it is judged against: it is
//! written when the URI is published, read back by the read, and a record of another generation is stale.
//! Rendering and app/model origin enforcement belong to the downstream host (`apps`); nothing here treats
//! visibility as identity. The `Plane` impl (`session`) drives these between its intents.

use std::borrow::Cow;
use std::fmt::Write as _;

use busbar_plugin_sdk::json::Value;
use serde::{Deserialize, Serialize};

use crate::apps::{self, AppsCfg, Profile, ResourcePolicy, Written};
use crate::ask::read::{elements, is_object, map_of, member, text, Verbatim};
use crate::client::jsonrpc::{parse_response_id, OutboundRequest, RpcOutcome};
use crate::raw::Raw;

/// A tree is a document written out, for the `apps` readers that take the bytes: a caller that holds a tree
/// is read through its bytes until it holds the bytes.
impl Written for Value {
    fn written(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Owned(crate::codec::json(self))
    }
}

/// A policy's `_meta.ui` as the configuration reader hands it (whatever tree the reader builds), kept as
/// the bytes a served document of the same members is written as: compact, keys in order.
pub(crate) fn normalized_ui<'de, D>(deserializer: D) -> Result<crate::raw::Raw, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let tree = Value::deserialize(deserializer)?;
    let written = crate::codec::json(&tree);
    let tree = crate::codec::wire_json::parse(&written).map_err(serde::de::Error::custom)?;
    Ok(crate::raw::Raw::of(&tree))
}

/// What every published URI starts with.
const PUBLIC_PREFIX: &str = "ui://busbar/";
/// What every mapping record's key starts with.
pub(crate) const RECORD_PREFIX: &str = "app/";
/// How long a mapping record lives in the caller's scope.
pub(crate) const RECORD_TTL_S: u64 = 3_600;

/// The Apps profile accepted during initialization of an admitted HTTP session.
#[derive(Debug)]
pub(crate) struct Session {
    id: crate::sessions::SessionId,
    profile: Profile,
}

impl Session {
    pub(crate) fn initialized(id: crate::sessions::SessionId, profile: &Profile) -> Option<Self> {
        profile.enabled().then(|| Self {
            id,
            profile: profile.clone(),
        })
    }
}

/// The caller and catalogue on whose behalf this HTTP session publishes resources.
#[derive(Clone, Copy)]
pub(crate) struct Scope<'a> {
    pub session: Option<&'a Session>,
    pub principal: &'a str,
    pub generation: u64,
}

impl Scope<'_> {
    pub(crate) fn effective(self, cfg: &AppsCfg) -> Profile {
        self.session
            .map_or_else(Profile::default, |session| session.profile.effective(cfg))
    }

    /// Both publication and authorization use the same identity tuple, including the public tool name.
    pub(crate) fn published(self, mapping: &Mapping, effective: &Profile) -> Option<String> {
        let session = self.session.filter(|_| effective.enabled())?;
        let tuple = crate::codec::json(&(
            "mcp-apps-uri-v3",
            self.principal,
            self.generation,
            &session.id,
            &effective.0,
            &mapping.server,
            &mapping.tool,
            &mapping.original,
        ));
        let mut uri = String::from(PUBLIC_PREFIX);
        let _ = write!(
            uri,
            "{}",
            crate::ask::Hex(crate::digest::sha256(&tuple).as_ref())
        );
        Some(uri)
    }

    /// A loaded row is usable only for its current catalogue entry, app policy, and session.
    pub(crate) fn matches(
        self,
        uri: &str,
        mapping: &Mapping,
        entry: &crate::catalogue::ToolEntry,
        cfg: &AppsCfg,
    ) -> bool {
        mapping.generation == self.generation
            && mapping.server == entry.server.as_ref()
            && mapping.tool == entry.namespaced.as_ref()
            && cfg.resources.contains_key(&mapping.original)
            && self.published(mapping, &self.effective(cfg)).as_deref() == Some(uri)
    }
}

/// Legacy member-only rows do not record the capabilities sent at initialization.
pub(crate) fn session_cache_key(
    generation: u64,
    member: &str,
    token_scope: Option<&str>,
    effective: &Profile,
) -> String {
    let identity = crate::codec::json(&(generation, member, token_scope, effective.capabilities()));
    crate::cold::owned!(
        "app-ups/v1/{}",
        crate::ask::Hex(crate::digest::sha256(&identity).as_ref())
    )
}

/// One published URI's meaning, the record a read is judged against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Mapping {
    pub server: String,
    /// The published tool name the URI was listed under (the grants a read needs are its).
    pub tool: String,
    /// The URI as the member spells it.
    pub original: String,
    /// The catalogue generation it was published under.
    pub generation: u64,
}

/// The record key of a published URI: its 64 hex digits, held inline (a key is never a heap copy),
/// written as `app/<hash>`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordKey([u8; 64]);

impl RecordKey {
    /// The hash, as text (hex digits: always UTF-8).
    fn hash(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Whether `key` (a record key as read back) is exactly this one.
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(RECORD_PREFIX.as_bytes()) == Some(self.0.as_slice())
    }
}

impl std::fmt::Display for RecordKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{RECORD_PREFIX}{}", self.hash())
    }
}

impl std::fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// The record key of a published URI; any other `ui://` URI (or malformed hash) names none.
pub(crate) fn record_key(uri: &str) -> Option<RecordKey> {
    let hash = uri.strip_prefix(PUBLIC_PREFIX)?;
    let hex = hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let hash: [u8; 64] = hash.as_bytes().try_into().ok()?;
    hex.then_some(RecordKey(hash))
}

/// Choose the UI fields for a single local catalogue row before the bounded
/// serializer writes it. A new mapping is held until the whole listing succeeds.
pub(crate) fn list_projection(
    tool: &crate::catalogue::ToolEntry,
    cfg: &AppsCfg,
    scope: Scope<'_>,
    mappings: &mut Vec<(RecordKey, Mapping)>,
) -> Result<crate::catalogue::Projection, String> {
    use crate::catalogue::Projection;
    use busbar_plugin_sdk::json::JsonValueTrait as _;
    if !cfg.enabled || !tool.meta.as_ref().is_some_and(Value::is_object) {
        return Ok(Projection::Original);
    }
    let profile = scope.effective(cfg);
    if !profile.enabled() {
        return Ok(Projection::StripUi);
    }
    let Some(ui) = tool.listed_ui.as_ref().map_err(Clone::clone)? else {
        return Ok(Projection::Original);
    };
    let published = match ui.get("resourceUri").and_then(Value::as_str) {
        Some(original) => Some(
            mapping_for(
                mappings,
                scope,
                &profile,
                &tool.server,
                &tool.namespaced,
                original,
            )
            .ok_or("The Apps resource could not be published.")?,
        ),
        None => None,
    };
    Ok(Projection::Publish(published))
}

/// A listed tool, as the catalogue and the member's registration hold it.
#[cfg(test)]
pub(crate) struct Listed<'a> {
    pub server: &'a str,
    pub apps: &'a AppsCfg,
    /// The approved tool `_meta`.
    pub meta: Option<&'a Value>,
}

/// A rewritten document and the mapping records that now need writing.
#[derive(Debug)]
pub(crate) struct Rewritten {
    pub body: Vec<u8>,
    pub mappings: Vec<(RecordKey, Mapping)>,
}

pub(crate) fn mapping_for(
    mappings: &mut Vec<(RecordKey, Mapping)>,
    scope: Scope<'_>,
    effective: &Profile,
    server: &str,
    tool: &str,
    original: &str,
) -> Option<String> {
    let mapping = Mapping {
        server: crate::cold::text(server),
        tool: crate::cold::text(tool),
        original: crate::cold::text(original),
        generation: scope.generation,
    };
    let uri = scope.published(&mapping, effective)?;
    let key = record_key(&uri)?;
    if !mappings.iter().any(|(k, _)| *k == key) {
        mappings.push((key, mapping));
    }
    Some(uri)
}
/// `bytes` (an object) with the named members set (`Some`: the value as written) or removed (`None`),
/// every member written in key order, each kept one as its bytes.
fn with(bytes: &[u8], edits: &[(&str, Option<&[u8]>)]) -> Raw {
    edited(bytes, edits.iter().copied())
}

/// [`with`], the edits read one by one as they are applied (no slice of them is built first).
fn edited<'a>(bytes: &'a [u8], edits: impl Iterator<Item = (&'a str, Option<&'a [u8]>)>) -> Raw {
    let mut members = map_of(bytes);
    for (key, value) in edits {
        match value {
            Some(value) => {
                members.insert(Cow::Borrowed(key), Verbatim(value));
            }
            None => {
                members.remove(key);
            }
        }
    }
    Raw::of(&members)
}

/// `bytes` (an array) with each element that has a replacement in `replaced` (by position) replaced.
#[cfg(test)]
fn with_element(bytes: &[u8], replaced: &[Option<Raw>]) -> Raw {
    let mut kept: Vec<Verbatim<'_>> = Vec::with_capacity(replaced.len());
    let mut at = 0;
    elements(bytes, |element| {
        kept.push(Verbatim(match replaced.get(at) {
            Some(Some(new)) => new.as_bytes(),
            _ => element,
        }));
        at += 1;
    });
    Raw::of(&kept)
}

/// `body` as the facade writes the document it holds (keys in order, the last of a repeated key kept).
fn document(body: &[u8], what: &'static str) -> Result<Raw, String> {
    crate::codec::wire_json::raw_of(body).ok_or_else(|| crate::cold::owned!("{what}"))
}

/// A `tools/list` answer with each Apps tool's `_meta.ui` stated for this caller: its `resourceUri` published
/// (and a mapping made) when the member is enabled and the caller declared the extension, the UI metadata
/// stripped when it did not. A tool of a member that is not enabled is left as it is.
#[cfg(test)]
pub(crate) fn project_list<'x>(
    body: &[u8],
    scope: Scope<'_>,
    tool_of: impl Fn(&str) -> Option<Listed<'x>>,
) -> Result<Rewritten, String> {
    let wire = document(body, "Invalid Apps tool list")?;
    let mut mappings = Vec::new();
    let tools = member(wire.as_bytes(), "result").and_then(|r| member(r, "tools"));
    let mut replaced: Vec<Option<Raw>> = Vec::new();
    let mut failed = None;
    let listed = tools.and_then(|tools| {
        elements(tools, |tool| {
            if failed.is_some() {
                replaced.push(None);
                return;
            }
            match project_tool(tool, scope, &tool_of, &mut mappings) {
                Ok(new) => replaced.push(new),
                Err(why) => {
                    failed = Some(why);
                    replaced.push(None);
                }
            }
        })
    });
    if let Some(why) = failed {
        return Err(why);
    }
    let (Some(tools), Some(_), Some(result)) = (tools, listed, member(wire.as_bytes(), "result"))
    else {
        return Ok(Rewritten {
            body: wire.into_bytes(),
            mappings,
        });
    };
    let tools = with_element(tools, &replaced);
    let result = with(result, &[("tools", Some(tools.as_bytes()))]);
    let wire = with(wire.as_bytes(), &[("result", Some(result.as_bytes()))]);
    Ok(Rewritten {
        body: wire.into_bytes(),
        mappings,
    })
}

/// One listed tool, rewritten: `None` when it is left as it is.
#[cfg(test)]
fn project_tool<'x>(
    tool: &[u8],
    scope: Scope<'_>,
    tool_of: &impl Fn(&str) -> Option<Listed<'x>>,
    mappings: &mut Vec<(RecordKey, Mapping)>,
) -> Result<Option<Raw>, String> {
    let Some(name) = member(tool, "name").and_then(text) else {
        return Ok(None);
    };
    let Some(listed) = tool_of(&name).filter(|l| l.apps.enabled) else {
        return Ok(None);
    };
    let Some(meta) = member(tool, "_meta").filter(|m| is_object(m)) else {
        return Ok(None);
    };
    let effective = scope.effective(listed.apps);
    if !effective.enabled() {
        let meta = with(meta, &[("ui", None), ("ui/resourceUri", None)]);
        return Ok(Some(with(tool, &[("_meta", Some(meta.as_bytes()))])));
    }
    let Some(ui) = apps::tool_meta(listed.meta, listed.apps.allow_legacy_resource_meta)? else {
        return Ok(None);
    };
    let ui = match apps::resource_uri(&ui) {
        Some(original) => {
            let uri = mapping_for(mappings, scope, &effective, listed.server, &name, &original)
                .ok_or("The Apps resource could not be published.")?;
            with(
                ui.as_bytes(),
                &[("resourceUri", Some(Raw::of(&uri).as_bytes()))],
            )
        }
        None => ui,
    };
    let meta = with(
        meta,
        &[("ui", Some(ui.as_bytes())), ("ui/resourceUri", None)],
    );
    Ok(Some(with(tool, &[("_meta", Some(meta.as_bytes()))])))
}

/// Publish a UI reference with the policy for its original URI.
fn publish_reference<'a>(
    original: &str,
    server: &str,
    tool: &str,
    cfg: &'a AppsCfg,
    scope: Scope<'_>,
    effective: &Profile,
    mappings: &mut Vec<(RecordKey, Mapping)>,
) -> Result<(String, &'a ResourcePolicy), String> {
    let policy = cfg
        .resources
        .get(original)
        .ok_or("Unmapped UI reference in tool reply")?;
    let published = mapping_for(mappings, scope, effective, server, tool, original)
        .ok_or("The Apps resource could not be published.")?;
    Ok((published, policy))
}

fn ui_uri(value: &[u8]) -> Option<Cow<'_, str>> {
    text(value).filter(|u| u.starts_with("ui://"))
}

struct UiContent<'a> {
    original: Cow<'a, str>,
    embedded: Option<&'a [u8]>,
}

/// Only resource links and embedded resources have protocol-defined resource URIs.
fn ui_content(item: &[u8]) -> Option<UiContent<'_>> {
    let (container, embedded) = match member(item, "type").and_then(text).as_deref() {
        Some("resource_link") => (item, None),
        Some("resource") => {
            let resource = member(item, "resource")?;
            (resource, Some(resource))
        }
        _ => return None,
    };
    let original = ui_uri(member(container, "uri")?)?;
    Some(UiContent { original, embedded })
}

/// The model view of a tool result, if it contains Apps fields to remove.
pub(crate) fn project_model_result(result: &[u8]) -> Option<Raw> {
    let meta = member(result, "_meta")
        .filter(|m| member(m, "ui").is_some() || member(m, "ui/resourceUri").is_some())
        .map(|m| with(m, &[("ui", None), ("ui/resourceUri", None)]));
    let content = member(result, "content").and_then(|content| {
        let mut kept = Vec::new();
        let count = elements(content, |item| {
            if ui_content(item).is_none() {
                kept.push(Verbatim(item));
            }
        })?;
        (kept.len() != count).then(|| Raw::of(&kept))
    });
    if meta.is_none() && content.is_none() {
        return None;
    }
    Some(edited(
        result,
        [("_meta", meta.as_ref()), ("content", content.as_ref())]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, Some(value.as_bytes())))),
    ))
}

/// Rewrite only the protocol-defined resource references of a `tools/call` answer (`_meta.ui.resourceUri`, a
/// `resource_link` and an embedded `resource`), never text, HTML or arbitrary tool data. With the extension
/// off the references are removed; with it on each must be a resource the operator approved for the member.
pub(crate) fn rewrite_reply(
    body: &[u8],
    server: &str,
    tool: &str,
    cfg: &AppsCfg,
    scope: Scope<'_>,
) -> Result<Rewritten, String> {
    let effective = scope.effective(cfg);
    let wire = document(body, "Invalid Apps tool reply")?;
    let mut mappings = Vec::new();
    let Some(result) = member(wire.as_bytes(), "result").filter(|r| is_object(r)) else {
        return Ok(Rewritten {
            body: wire.into_bytes(),
            mappings,
        });
    };
    if !effective.enabled() {
        let body = match project_model_result(result) {
            Some(result) => with(wire.as_bytes(), &[("result", Some(result.as_bytes()))]),
            None => wire,
        };
        return Ok(Rewritten {
            body: body.into_bytes(),
            mappings,
        });
    }
    let mut result_edits: Vec<(&str, Option<Raw>)> = Vec::new();
    if let Some(meta) = member(result, "_meta").filter(|m| is_object(m)) {
        if member(meta, "ui/resourceUri").is_some() {
            return Err("Flat result UI metadata is unsupported".into());
        }
        let uri = member(meta, "ui").and_then(|ui| {
            member(ui, "resourceUri")
                .and_then(ui_uri)
                .map(|uri| (ui, uri))
        });
        if let Some((ui, original)) = uri {
            let (published, _) = publish_reference(
                &original,
                server,
                tool,
                cfg,
                scope,
                &effective,
                &mut mappings,
            )?;
            let published = Raw::of(&published);
            let ui = with(ui, &[("resourceUri", Some(published.as_bytes()))]);
            let meta = with(meta, &[("ui", Some(ui.as_bytes()))]);
            result_edits.push(("_meta", Some(meta)));
        }
    }
    if let Some(content) = member(result, "content").filter(|c| elements(c, |_| {}).is_some()) {
        let mut items: Vec<Raw> = Vec::new();
        let mut failed = None;
        elements(content, |item| {
            if failed.is_some() {
                return;
            }
            let rewritten = ui_content(item).map(|ui| {
                let (published, policy) = publish_reference(
                    &ui.original,
                    server,
                    tool,
                    cfg,
                    scope,
                    &effective,
                    &mut mappings,
                )?;
                let (key, value) = match ui.embedded {
                    Some(resource) => (
                        "resource",
                        apps::resource_content(
                            resource,
                            &ui.original,
                            &published,
                            cfg.max_resource_bytes,
                            policy,
                        )?,
                    ),
                    None => ("uri", Raw::of(&published)),
                };
                Ok(with(item, &[(key, Some(value.as_bytes()))]))
            });
            match rewritten {
                Some(Err(why)) => failed = Some(why),
                Some(Ok(new)) => items.push(new),
                None => items.push(Raw::from_written(item)),
            }
        });
        if let Some(why) = failed {
            return Err(why);
        }
        // Each item serializes as its written bytes, as a Verbatim of them would.
        let content = Raw::of(&items);
        result_edits.push(("content", Some(content)));
    }
    let result = edited(
        result,
        result_edits
            .iter()
            .map(|(key, value)| (*key, value.as_ref().map(Raw::as_bytes))),
    );
    let wire = with(wire.as_bytes(), &[("result", Some(result.as_bytes()))]);
    Ok(Rewritten {
        body: wire.into_bytes(),
        mappings,
    })
}

/// The params of the `resources/read` (members in key order).
#[derive(Serialize)]
struct ReadParams<'a> {
    #[serde(rename = "_meta")]
    meta: std::collections::BTreeMap<&'static str, &'a crate::raw::Raw>,
    uri: &'a str,
}

/// The `resources/read` of the member's own URI, stating the effective capability (`effective` = the caller's
/// profile intersected with the member's configuration).
pub(crate) fn read_request(
    url: &str,
    id: &impl serde::Serialize,
    mapping: &Mapping,
    effective: &Profile,
) -> OutboundRequest {
    let version = crate::raw::Raw::of(&crate::codec::PROTOCOL_VERSION);
    let capabilities = effective.capabilities();
    let mut meta = std::collections::BTreeMap::new();
    meta.insert(crate::codec::META_PROTOCOL_VERSION, &version);
    meta.insert(crate::codec::META_CLIENT_CAPABILITIES, &capabilities);
    let params = crate::codec::json(&ReadParams {
        meta,
        uri: &mapping.original,
    });
    let body = busbar_plugin_sdk::jsonrpc::request_bytes(
        &crate::codec::json(id),
        "resources/read",
        Some(&params),
    );
    let mut request = OutboundRequest::default();
    crate::client::jsonrpc::envelope(
        &mut request,
        url,
        "resources/read",
        Some(&mapping.original),
        body,
        None,
    );
    request
}

/// Only the integer code of a recognized member error may leave the read parser.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    Upstream(i64),
    Invalid,
    Policy(String),
}

/// The member's answer to the read, judged against the approved policy and answered under the published URI.
#[cfg(test)]
pub(crate) fn finish_read(
    raw: &[u8],
    sse: bool,
    id: &impl Serialize,
    mapping: &Mapping,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Vec<u8>, ReadError> {
    finish_read_as(raw, sse, id, id, mapping, published, cfg)
}

/// Finish a read sent under its own upstream id (`sent`), answered to the
/// caller under the caller's (`id`).
pub(crate) fn finish_read_as(
    raw: &[u8],
    sse: bool,
    sent: &impl Serialize,
    id: &impl Serialize,
    mapping: &Mapping,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Vec<u8>, ReadError> {
    let body = crate::call::answer_body(raw, sse, sent);
    let result = match parse_response_id(&body, sent) {
        RpcOutcome::Result(result) => result,
        // The shared call parser also recognizes errors with no string message. A resource read
        // only exposes the code of a complete JSON-RPC error. These spans are validated JSON.
        RpcOutcome::Error { code, .. }
            if member(&body, "error")
                .and_then(|error| member(error, "message"))
                .is_some_and(|message| message.starts_with(b"\"")) =>
        {
            return Err(ReadError::Upstream(code));
        }
        _ => return Err(ReadError::Invalid),
    };
    let result = apps::resource_result(&result, &mapping.original, published, cfg)
        .map_err(ReadError::Policy)?;
    // The cacheable result: its two hints and `resultType`, the members in key order.
    let scope = Raw::of(&crate::catalogue::CACHE_SCOPE);
    let ttl = Raw::of(&crate::catalogue::CACHE_TTL_MS);
    let kind = Raw::of(&crate::codec::RESULT_TYPE_COMPLETE);
    let result = with(
        result.as_bytes(),
        &[
            ("cacheScope", Some(scope.as_bytes())),
            ("resultType", Some(kind.as_bytes())),
            ("ttlMs", Some(ttl.as_bytes())),
        ],
    );
    Ok(busbar_plugin_sdk::jsonrpc::result_bytes(
        &crate::codec::json(id),
        result.as_bytes(),
    ))
}
