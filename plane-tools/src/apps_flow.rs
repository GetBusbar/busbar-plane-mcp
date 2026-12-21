// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP Apps URI publication, caller-scoped `app/<hash>` mapping records, reply rewriting, and
//! relayed `resources/read` handling (active only when `apps.enabled` and caller-negotiated).

use std::borrow::Cow;
use std::fmt::Write as _;

use busbar_plugin_sdk::json::Value;
use serde::{Deserialize, Serialize};

use crate::apps::{self, AppsCfg, Profile, ResourcePolicy, Written};
use crate::ask::read::{elements, is_object, map_of, member, text, Verbatim};
use crate::client::jsonrpc::{parse_response_id, OutboundRequest, RpcOutcome};
use crate::raw::Raw;

impl Written for Value {
    fn written(&self) -> std::borrow::Cow<'_, [u8]> {
        std::borrow::Cow::Owned(crate::codec::json(self))
    }
}

/// Deserialize `_meta.ui` into canonical compact JSON with sorted keys.
pub(crate) fn normalized_ui<'de, D>(deserializer: D) -> Result<crate::raw::Raw, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let tree = Value::deserialize(deserializer)?;
    let written = crate::codec::json(&tree);
    let tree = crate::codec::wire_json::parse(&written).map_err(serde::de::Error::custom)?;
    Ok(crate::raw::Raw::of(&tree))
}

const PUBLIC_PREFIX: &str = "ui://busbar/";
pub(crate) const RECORD_PREFIX: &str = "app/";
pub(crate) const RECORD_TTL_S: u64 = 3_600;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Mapping {
    pub server: String,
    pub tool: String,
    pub original: String,
    pub generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordKey([u8; 64]);

impl RecordKey {
    fn hash(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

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

#[cfg(test)]
pub(crate) struct Listed<'a> {
    pub server: &'a str,
    pub apps: &'a AppsCfg,
    pub meta: Option<&'a Value>,
}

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
fn with(bytes: &[u8], edits: &[(&str, Option<&[u8]>)]) -> Raw {
    edited(bytes, edits.iter().copied())
}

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

fn document(body: &[u8], what: &'static str) -> Result<Raw, String> {
    crate::codec::wire_json::raw_of(body).ok_or_else(|| crate::cold::owned!("{what}"))
}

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

/// Rewrite only protocol-defined UI references (`_meta.ui.resourceUri`, `resource_link`, embedded
/// `resource`), stripping them when disabled and requiring operator approval when enabled.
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

#[derive(Serialize)]
struct ReadParams<'a> {
    #[serde(rename = "_meta")]
    meta: std::collections::BTreeMap<&'static str, &'a crate::raw::Raw>,
    uri: &'a str,
}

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
