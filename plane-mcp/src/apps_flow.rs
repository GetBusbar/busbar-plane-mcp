// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP APPS THROUGH THE PLANE, PURE: the `ui://` URIs a listing publishes, the mapping record that carries a
//! published URI back to the member's own, the read relayed to the member, and the references a tool reply
//! carries. The gateway is off unless a member's `apps.enabled` is set and the caller declared the extension.
//!
//! A published URI is `ui://busbar/<sha256 of (caller, catalogue generation, member, original)>`: derived,
//! never random, so a reply can name one without a lookup, and it reveals no principal, member or path. The
//! mapping record (`app/<hash>`, the caller's scope) is what a `resources/read` of it is judged against: it is
//! written when the URI is published, read back by the read, and a record of another generation is stale.
//! Rendering and app/model origin enforcement belong to the downstream host (`apps`); nothing here treats
//! visibility as identity. The `Plane` impl (`session`) drives these between its intents.

use busbar_contract::json::{self, json, JsonValueMutTrait as _, JsonValueTrait as _, Value};
use serde::{Deserialize, Serialize};

use crate::apps::{self, AppsCfg, Profile, Written};
use crate::client::jsonrpc::{parse_response_id, OutboundRequest, RpcOutcome};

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

/// The URI published for `original` of `server`, to `principal`, under `generation`.
pub(crate) fn published(principal: &str, generation: u64, server: &str, original: &str) -> String {
    let tuple = json!(["mcp-apps-uri-v2", principal, generation, server, original]);
    format!(
        "{PUBLIC_PREFIX}{}",
        busbar_contract::redacted::sha256_hex(crate::trust::canonical_json(&tuple).as_bytes())
    )
}

/// The record key of a published URI; any other `ui://` URI (or malformed hash) names none.
pub(crate) fn record_key(uri: &str) -> Option<String> {
    let hash = uri.strip_prefix(PUBLIC_PREFIX)?;
    (hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| format!("{RECORD_PREFIX}{hash}"))
}

/// What the caller declared in this request's `_meta`; absent or malformed is the empty profile (off).
pub(crate) fn profile_of(params: Option<&crate::raw::Raw>) -> Profile {
    // seam (lane C): params as written; Profile::parse still reads a tree.
    let params = params.map(crate::raw::Raw::to_value);
    let capabilities = params
        .as_ref()
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(crate::codec::META_CLIENT_CAPABILITIES));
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

fn mapping_for(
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
    let mut wire = json::parse_value(body).map_err(|_| "Invalid Apps tool list")?;
    let mut mappings = Vec::new();
    if let Some(tools) = json::pointer_mut(&mut wire, "/result/tools").and_then(Value::as_array_mut)
    {
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            let Some(listed) = tool_of(&name).filter(|l| l.apps.enabled) else {
                continue;
            };
            let Some(meta) = tool.get_mut("_meta").and_then(Value::as_object_mut) else {
                continue;
            };
            if !profile.effective(listed.apps).enabled() {
                meta.remove(&"ui");
                meta.remove(&"ui/resourceUri");
                continue;
            }
            let Some(ui) = apps::tool_meta(listed.meta, listed.apps.allow_legacy_resource_meta)?
            else {
                continue;
            };
            let original = apps::resource_uri(&ui).map(std::borrow::Cow::into_owned);
            // The normalized `_meta.ui` joins the listing's tree here (the listing is a tree until the
            // catalogue's answers are bytes).
            let mut ui = crate::codec::wire_json::parse(ui.as_bytes()).unwrap_or_default();
            if let Some(original) = original {
                let uri = mapping_for(
                    &mut mappings,
                    principal,
                    generation,
                    listed.server,
                    &name,
                    &original,
                )
                .ok_or("The Apps resource could not be published.")?;
                ui["resourceUri"] = Value::from(uri.as_str());
            }
            meta.insert("ui", ui);
            meta.remove(&"ui/resourceUri");
        }
    }
    Ok(Rewritten {
        body: crate::codec::json(&wire),
        mappings,
    })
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
    let mut wire = json::parse_value(body).map_err(|_| "Invalid Apps tool reply")?;
    let mut mappings = Vec::new();
    let mut rewrite = |uri: &mut Value| -> Result<(), String> {
        let Some(original) = uri.as_str().filter(|u| u.starts_with("ui://")) else {
            return Ok(());
        };
        if !cfg.resources.contains_key(original) {
            return Err("Unmapped UI reference in tool reply".into());
        }
        let published = mapping_for(&mut mappings, principal, generation, server, tool, original)
            .ok_or("The Apps resource could not be published.")?;
        *uri = Value::from(published.as_str());
        Ok(())
    };
    if let Some(result) = wire.get_mut("result") {
        if let Some(meta) = result.get_mut("_meta").and_then(Value::as_object_mut) {
            if !enabled {
                meta.remove(&"ui");
                meta.remove(&"ui/resourceUri");
            } else {
                if meta.contains_key(&"ui/resourceUri") {
                    return Err("Flat result UI metadata is unsupported".into());
                }
                if let Some(uri) = meta.get_mut(&"ui").and_then(|u| u.get_mut("resourceUri")) {
                    rewrite(uri)?;
                }
            }
        }
        if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
            if !enabled {
                content.retain(|c| {
                    !c.get("uri")
                        .or_else(|| json::pointer(c, "/resource/uri"))
                        .and_then(Value::as_str)
                        .is_some_and(|u| u.starts_with("ui://"))
                });
            } else {
                for item in content {
                    match item.get("type").and_then(Value::as_str) {
                        Some("resource_link") => {
                            if let Some(uri) = item.get_mut("uri") {
                                rewrite(uri)?;
                            }
                        }
                        Some("resource") => {
                            if let Some(uri) = json::pointer_mut(item, "/resource/uri") {
                                rewrite(uri)?;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(Rewritten {
        body: crate::codec::json(&wire),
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
    id: &Value,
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
    sent: &Value,
    id: &Value,
    mapping: &Mapping,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Vec<u8>, String> {
    let body = crate::call::answer_body(raw, sse, sent);
    let RpcOutcome::Result(result) = parse_response_id(&body, sent) else {
        return Err("UI resource returned an invalid result.".into());
    };
    let result = apps::resource_result(&result, &mapping.original, published, cfg)?;
    // The catalogue's answers are trees: the judged result joins one here.
    let result = crate::codec::wire_json::parse(result.as_bytes()).unwrap_or_default();
    Ok(crate::catalogue::complete(
        id,
        crate::catalogue::cache_hints(result),
    ))
}
