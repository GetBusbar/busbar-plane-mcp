// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP APPS THROUGH THE PLANE, PURE: the `ui://` URIs a listing publishes, the mapping record that carries a
//! published URI back to the member's own, the read relayed to the member, and the references a tool reply
//! carries. The gateway is off unless a member's `apps.enabled` is set and the caller declared the extension.
//!
//! A published URI is `ui://busbar/<sha256 of (consumer, catalogue generation, member, original)>`: derived,
//! never random, so a reply can name one without a lookup, and it reveals no principal, member or path. The
//! mapping record (`app/<hash>`, the caller's scope) is what a `resources/read` of it is judged against: it is
//! written when the URI is published, read back by the read, and a record of another generation is stale.
//! Rendering and app/model origin enforcement belong to the downstream host (`apps`); nothing here treats
//! visibility as identity. The `Plane` impl (`session`) drives these between its intents.

use std::borrow::Cow;
use std::fmt::Write as _;

use busbar_contract::json::Value;
use serde::{Deserialize, Serialize};

use crate::apps::{self, AppsCfg, Profile, Written};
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

/// The URI published for `original` of `server`, to the session/profile consumer, under `generation`.
pub(crate) fn published(principal: &str, generation: u64, server: &str, original: &str) -> String {
    // The tuple as a compact array: what a canonical tree of it was written as.
    let tuple = crate::codec::json(&("mcp-apps-uri-v2", principal, generation, server, original));
    let mut uri = String::from(PUBLIC_PREFIX);
    // Writing to a String cannot fail.
    let _ = write!(
        uri,
        "{}",
        crate::ask::Hex(busbar_contract::crypto::sha256(&tuple).as_ref())
    );
    uri
}

/// The record key of a published URI; any other `ui://` URI (or malformed hash) names none.
pub(crate) fn record_key(uri: &str) -> Option<String> {
    let hash = uri.strip_prefix(PUBLIC_PREFIX)?;
    (hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| format!("{RECORD_PREFIX}{hash}"))
}

/// Stable consumer identity binds mappings to the authenticated session and its negotiated profile.
pub(crate) fn consumer(principal: &str, session: &str, profile: &Profile) -> String {
    let bytes = crate::codec::json(&(principal, session, profile.capabilities()));
    format!(
        "{}",
        crate::ask::Hex(busbar_contract::crypto::sha256(&bytes).as_ref())
    )
}

/// The callable projection matches the listing projection for this negotiated host.
pub(crate) fn call_visible(meta: Option<&Value>, cfg: &AppsCfg, profile: &Profile) -> bool {
    apps::model_visible(meta, true) || (profile.effective(cfg).enabled() && apps::app_visible(meta))
}

/// What the caller declared in this request's `_meta`; absent or malformed is the empty profile (off).
#[cfg(test)]
pub(crate) fn profile_of(params: Option<&Raw>) -> Profile {
    let capabilities = params
        .and_then(|p| member(p.as_bytes(), "_meta"))
        .and_then(|m| member(m, crate::codec::META_CLIENT_CAPABILITIES));
    Profile::parse(capabilities).unwrap_or_default()
}

/// A listed tool, as the catalogue and the member's registration hold it.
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
    pub mappings: Vec<(String, Mapping)>,
}

pub(crate) fn mapping_for(
    mappings: &mut Vec<(String, Mapping)>,
    principal: &str,
    generation: u64,
    server: &str,
    tool: &str,
    original: &str,
) -> Option<String> {
    let uri = published(principal, generation, server, original);
    let key = record_key(&uri)?;
    if !mappings.iter().any(|(k, _)| *k == key) {
        mappings.push((
            key,
            Mapping {
                server: server.to_owned(),
                tool: tool.to_owned(),
                original: original.to_owned(),
                generation,
            },
        ));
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
pub(crate) fn project_list<'x>(
    body: &[u8],
    profile: &Profile,
    principal: &str,
    generation: u64,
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
            match project_tool(
                tool,
                profile,
                principal,
                generation,
                &tool_of,
                &mut mappings,
            ) {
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
fn project_tool<'x>(
    tool: &[u8],
    profile: &Profile,
    principal: &str,
    generation: u64,
    tool_of: &impl Fn(&str) -> Option<Listed<'x>>,
    mappings: &mut Vec<(String, Mapping)>,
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
    if !profile.effective(listed.apps).enabled() {
        let meta = with(meta, &[("ui", None), ("ui/resourceUri", None)]);
        return Ok(Some(with(tool, &[("_meta", Some(meta.as_bytes()))])));
    }
    let Some(ui) = apps::tool_meta(listed.meta, listed.apps.allow_legacy_resource_meta)? else {
        return Ok(None);
    };
    let ui = match apps::resource_uri(&ui) {
        Some(original) => {
            let uri = mapping_for(
                mappings,
                principal,
                generation,
                listed.server,
                &name,
                &original,
            )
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

/// The reference `uri` (a JSON string) of a reply, published when it is a `ui://` one the operator
/// approved: `None` when it is left as it is.
fn publish_reference(
    uri: &[u8],
    server: &str,
    tool: &str,
    cfg: &AppsCfg,
    principal: &str,
    generation: u64,
    mappings: &mut Vec<(String, Mapping)>,
) -> Result<Option<Raw>, String> {
    let Some(original) = text(uri).filter(|u| u.starts_with("ui://")) else {
        return Ok(None);
    };
    if !cfg.resources.contains_key(&*original) {
        return Err("Unmapped UI reference in tool reply".into());
    }
    let published = mapping_for(mappings, principal, generation, server, tool, &original)
        .ok_or("The Apps resource could not be published.")?;
    Ok(Some(Raw::of(&published)))
}

/// Whether a content item names a `ui://` resource (`uri`, else `resource.uri`).
fn names_ui(item: &[u8]) -> bool {
    member(item, "uri")
        .or_else(|| member(item, "resource").and_then(|r| member(r, "uri")))
        .and_then(text)
        .is_some_and(|u| u.starts_with("ui://"))
}

/// Rewrite only the protocol-defined resource references of a `tools/call` answer (`_meta.ui.resourceUri`, a
/// `resource_link` and an embedded `resource`), never text, HTML or arbitrary tool data. With the extension
/// off the references are removed; with it on each must be a resource the operator approved for the member.
pub(crate) fn rewrite_reply(
    body: &[u8],
    server: &str,
    tool: &str,
    cfg: &AppsCfg,
    enabled: bool,
    principal: &str,
    generation: u64,
) -> Result<Rewritten, String> {
    let wire = document(body, "Invalid Apps tool reply")?;
    let mut mappings = Vec::new();
    let Some(result) = member(wire.as_bytes(), "result").filter(|r| is_object(r)) else {
        return Ok(Rewritten {
            body: wire.into_bytes(),
            mappings,
        });
    };
    let mut result_edits: Vec<(&str, Option<Raw>)> = Vec::new();
    if let Some(meta) = member(result, "_meta").filter(|m| is_object(m)) {
        if !enabled {
            let meta = with(meta, &[("ui", None), ("ui/resourceUri", None)]);
            result_edits.push(("_meta", Some(meta)));
        } else {
            if member(meta, "ui/resourceUri").is_some() {
                return Err("Flat result UI metadata is unsupported".into());
            }
            let uri = member(meta, "ui").and_then(|ui| member(ui, "resourceUri").map(|u| (ui, u)));
            if let Some((ui, uri)) = uri {
                let published = publish_reference(
                    uri,
                    server,
                    tool,
                    cfg,
                    principal,
                    generation,
                    &mut mappings,
                )?;
                if let Some(published) = published {
                    let ui = with(ui, &[("resourceUri", Some(published.as_bytes()))]);
                    let meta = with(meta, &[("ui", Some(ui.as_bytes()))]);
                    result_edits.push(("_meta", Some(meta)));
                }
            }
        }
    }
    if let Some(content) = member(result, "content").filter(|c| elements(c, |_| {}).is_some()) {
        let mut items: Vec<Raw> = Vec::new();
        let mut failed = None;
        elements(content, |item| {
            if failed.is_some() {
                return;
            }
            if !enabled {
                if !names_ui(item) {
                    items.push(Raw::from_written(item));
                }
                return;
            }
            let rewritten = match member(item, "type").and_then(text).as_deref() {
                Some("resource_link") => member(item, "uri").map(|uri| {
                    publish_reference(uri, server, tool, cfg, principal, generation, &mut mappings)
                        .map(|new| new.map(|new| with(item, &[("uri", Some(new.as_bytes()))])))
                }),
                Some("resource") => member(item, "resource")
                    .and_then(|r| member(r, "uri").map(|uri| (r, uri)))
                    .map(|(resource, uri)| {
                        publish_reference(
                            uri,
                            server,
                            tool,
                            cfg,
                            principal,
                            generation,
                            &mut mappings,
                        )
                        .map(|new| {
                            new.map(|new| {
                                let resource = with(resource, &[("uri", Some(new.as_bytes()))]);
                                with(item, &[("resource", Some(resource.as_bytes()))])
                            })
                        })
                    }),
                _ => None,
            };
            match rewritten {
                Some(Err(why)) => failed = Some(why),
                Some(Ok(Some(new))) => items.push(new),
                _ => items.push(Raw::from_written(item)),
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
    let body = busbar_contract::jsonrpc::request_bytes(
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

/// The member's answer to the read, judged against the approved policy and answered under the published URI.
#[cfg(test)]
pub(crate) fn finish_read(
    raw: &[u8],
    sse: bool,
    id: &impl Serialize,
    mapping: &Mapping,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Vec<u8>, String> {
    finish_read_as(raw, sse, id, id, mapping, published, cfg)
}

/// Finish a read sent under its own id (`sent`, a stdio member's `<slot>.<n>`), answered to the
/// caller under the caller's (`id`).
pub(crate) fn finish_read_as(
    raw: &[u8],
    sse: bool,
    sent: &impl Serialize,
    id: &impl Serialize,
    mapping: &Mapping,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Vec<u8>, String> {
    let body = crate::call::answer_body(raw, sse, sent);
    let RpcOutcome::Result(result) = parse_response_id(&body, sent) else {
        return Err("UI resource returned an invalid result.".into());
    };
    let result = apps::resource_result(&result, &mapping.original, published, cfg)?;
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
    Ok(busbar_contract::jsonrpc::result_bytes(
        &crate::codec::json(id),
        result.as_bytes(),
    ))
}
