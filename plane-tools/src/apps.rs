// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP Apps 2026-01-26 gateway policy. Rendering and app/model origin enforcement belong to
//! the authenticated downstream host. Nothing in this module treats visibility as identity.
//!
//! No JSON tree is built here: a document is read as the bytes it is written as (`ask::read`) and
//! what is answered is written once, its members in key order, each kept member as its bytes.
use base64::Engine as _;
#[cfg(test)]
use busbar_plugin_sdk::json::{
    json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::ask::read::{
    canonical, elements, is_empty_object, is_object, map_of, member, members, owned_text, text,
    Verbatim,
};
use crate::raw::Raw;

pub(crate) const EXTENSION: &str = "io.modelcontextprotocol/ui";
pub(crate) const MIME: &str = "text/html;profile=mcp-app";
pub(crate) const SPEC: &str = "2026-01-26";

/// A JSON document a caller holds, read here as the bytes the facade writes for it: a [`Raw`] is
/// those bytes, a tree is written out (the caller's tree goes when the caller holds bytes).
pub(crate) trait Written {
    /// The document's written bytes.
    fn written(&self) -> Cow<'_, [u8]>;
}

impl Written for [u8] {
    fn written(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self)
    }
}

impl Written for Raw {
    fn written(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.as_bytes())
    }
}

/// `{}`.
#[derive(Serialize)]
struct EmptyObject {}

/// The one UI type a member supports unless its configuration names others.
static DEFAULT_MIME_TYPES: [Cow<'static, str>; 1] = [Cow::Borrowed(MIME)];

/// Per-member Apps opt-in. The gateway implements HTTP relay, not a browser sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppsCfg {
    /// Disabled unless explicitly enabled by the operator.
    pub enabled: bool,
    /// Pinned extension version.
    pub spec_version: Cow<'static, str>,
    /// Supported UI types; intersected with the downstream session's advertised types.
    pub mime_types: Cow<'static, [Cow<'static, str>]>,
    /// Maximum decoded HTML bytes per resource response.
    pub max_resource_bytes: usize,
    /// Explicit compatibility adapter for deprecated `_meta["ui/resourceUri"]`.
    pub allow_legacy_resource_meta: bool,
    /// Exact upstream UI resources authorized for dynamic reads.
    pub resources: BTreeMap<String, ResourcePolicy>,
}
impl Default for AppsCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            spec_version: Cow::Borrowed(SPEC),
            mime_types: Cow::Borrowed(&DEFAULT_MIME_TYPES),
            max_resource_bytes: 1_048_576,
            allow_legacy_resource_meta: false,
            resources: BTreeMap::new(),
        }
    }
}
/// Approved resource security metadata and optional immutable content digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcePolicy {
    /// SHA-256 of decoded HTML bytes, or absent for a mutable trusted-origin resource.
    #[serde(default)]
    pub digest: Option<String>,
    /// Exact `_meta.ui` security metadata approved by the operator; absent means `{}`.
    #[serde(
        default = "empty_object",
        deserialize_with = "crate::apps_flow::normalized_ui"
    )]
    pub ui: Raw,
}
fn empty_object() -> Raw {
    Raw::of(&EmptyObject {})
}
impl AppsCfg {
    pub(crate) fn validate(&self) -> Result<(), String> {
        // Non-empty, and every entry the one supported type: one run of equal entries, naming it.
        let mut runs = self.mime_types.chunk_by(|a, b| a == b);
        let mime_types_ok = runs.next().is_some_and(|run| run[0] == MIME) && runs.next().is_none();
        if self.spec_version != SPEC
            || !mime_types_ok
            || !(1..=8 * 1024 * 1024).contains(&self.max_resource_bytes)
        {
            return Err("apps: unsupported version, MIME type or resource byte bound".into());
        }
        if self.resources.len() > 1024 {
            return Err("apps: too many UI resources".into());
        }
        for (uri, policy) in &self.resources {
            validate_uri(uri)?;
            security_metadata(policy.ui.as_bytes())?;
            if policy.digest.as_ref().is_some_and(|d| {
                !d.strip_prefix("sha256:")
                    .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            }) {
                return Err("apps: resource digest must be sha256:<64 hex digits>".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Profile(pub BTreeSet<Cow<'static, str>>);

/// `{"extensions": {EXTENSION: {"mimeTypes": [..]}}}` (members in key order).
#[derive(Serialize)]
struct Capabilities<'a> {
    extensions: BTreeMap<&'static str, MimeTypes<'a>>,
}

/// An extension's declaration.
#[derive(Serialize)]
struct MimeTypes<'a> {
    #[serde(rename = "mimeTypes")]
    mime_types: &'a BTreeSet<Cow<'static, str>>,
}

impl Profile {
    pub(crate) fn parse(capabilities: Option<&(impl Written + ?Sized)>) -> Result<Self, String> {
        let Some(capabilities) = capabilities else {
            return Ok(Self::default());
        };
        let capabilities = capabilities.written();
        let Some(extension) =
            member(&capabilities, "extensions").and_then(|e| member(e, EXTENSION))
        else {
            return Ok(Self::default());
        };
        let types = member(extension, "mimeTypes");
        let count = types.and_then(|t| elements(t, |_| {}));
        let Some(count) = count else {
            return Err("Apps capability requires a mimeTypes array".into());
        };
        if count > 16 {
            return Err("Too many Apps MIME types".into());
        }
        let mut result = BTreeSet::new();
        let mut valid = true;
        elements(types.unwrap_or_default(), |element| {
            match text(element).filter(|s| !s.is_empty() && s.len() <= 128) {
                Some(mime) => {
                    // The supported type is the static one; any other is read out as owned text.
                    result.insert(if mime == MIME {
                        Cow::Borrowed(MIME)
                    } else {
                        match owned_text(element) {
                            Some(owned) => owned,
                            None => {
                                valid = false;
                                return;
                            }
                        }
                    });
                }
                None => valid = false,
            }
        });
        if !valid {
            return Err("Invalid Apps MIME type".into());
        }
        Ok(Self(result))
    }
    pub(crate) fn effective(&self, cfg: &AppsCfg) -> Self {
        let mut kept = BTreeSet::new();
        if cfg.enabled {
            for mime in &self.0 {
                if cfg.mime_types.contains(mime) {
                    kept.insert(mime.clone());
                }
            }
        }
        Self(kept)
    }
    /// The types this host and at least one configured Apps member have in common.
    pub(crate) fn negotiate<'a>(
        capabilities: Option<&Raw>,
        members: impl Iterator<Item = &'a AppsCfg>,
    ) -> Self {
        let offered = Self::parse(capabilities).unwrap_or_default();
        let mut negotiated = Self::default();
        for cfg in members {
            negotiated.0.extend(offered.effective(cfg).0);
        }
        negotiated
    }

    pub(crate) fn enabled(&self) -> bool {
        self.0.contains(MIME)
    }
    pub(crate) fn capabilities(&self) -> Raw {
        if self.0.is_empty() {
            return empty_object();
        }
        Raw::of(&Capabilities {
            extensions: self.declarations(),
        })
    }

    pub(crate) fn extensions(&self) -> Option<Raw> {
        (!self.0.is_empty()).then(|| Raw::of(&self.declarations()))
    }

    fn declarations(&self) -> BTreeMap<&'static str, MimeTypes<'_>> {
        BTreeMap::from([(
            EXTENSION,
            MimeTypes {
                mime_types: &self.0,
            },
        )])
    }
}

pub(crate) fn validate_uri(uri: &str) -> Result<(), String> {
    let parsed = url::Url::parse(uri).map_err(|_| "Invalid Apps URI")?;
    if !uri.starts_with("ui://")
        || parsed.host_str().is_none()
        || uri.len() > 8192
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || uri.chars().any(char::is_whitespace)
        || uri.contains(['{', '}'])
    {
        return Err(
            "Apps resource must be an exact ui:// URI without userinfo or template expressions"
                .into(),
        );
    }
    Ok(())
}

/// The `resourceUri` of a normalized `_meta.ui`, when it has one.
pub(crate) fn resource_uri(ui: &Raw) -> Option<Cow<'_, str>> {
    member(ui.as_bytes(), "resourceUri").and_then(text)
}

/// Validate and normalize only the declared metadata location; arbitrary strings are never rewritten.
/// The normalized `_meta.ui`: its members in key order, `resourceUri` the deprecated flat key's when
/// the object names none, `visibility` the sorted set of what it names (both when it names none).
pub(crate) fn tool_meta(
    meta: Option<&(impl Written + ?Sized)>,
    legacy: bool,
) -> Result<Option<Raw>, String> {
    let Some(meta) = meta else {
        return Ok(None);
    };
    let meta = meta.written();
    if !is_object(&meta) {
        return Err("Tool _meta must be an object".into());
    }
    let flat = member(&meta, "ui/resourceUri");
    if flat.is_some() && !legacy {
        return Err("Deprecated UI metadata requires explicit compatibility opt-in".into());
    }
    let ui = member(&meta, "ui");
    if ui.is_some_and(|v| !is_object(v)) {
        return Err("Tool _meta.ui must be an object".into());
    }
    let flat_text = match flat {
        Some(flat) => Some(text(flat).ok_or("Deprecated UI resourceUri must be a string")?),
        None => None,
    };
    let own_uri = ui.and_then(|u| member(u, "resourceUri"));
    if let (Some(flat), Some(current)) = (&flat_text, own_uri) {
        if text(current).as_deref() != Some(&**flat) {
            return Err("Conflicting UI resource URIs".into());
        }
    }
    let flat_raw = flat_text.as_deref().map(|t| Raw::of(&t));
    if ui.is_none() && flat_raw.is_none() {
        return Ok(None);
    }
    let uri = own_uri.or_else(|| flat_raw.as_ref().map(Raw::as_bytes));
    if let Some(uri) = uri {
        validate_uri(&text(uri).ok_or("UI resourceUri must be a string")?)?;
    }
    let mut normalized: BTreeSet<&'static str> = BTreeSet::new();
    match ui.and_then(|u| member(u, "visibility")) {
        Some(values) => {
            let mut verdict = Ok(());
            let array = elements(values, |value| {
                if verdict.is_err() {
                    return;
                }
                let kept = match text(value).as_deref() {
                    Some("model") => "model",
                    Some("app") => "app",
                    _ => {
                        verdict = Err("Invalid UI visibility");
                        return;
                    }
                };
                if !normalized.insert(kept) {
                    verdict = Err("Duplicate UI visibility");
                }
            });
            if array.is_none() {
                return Err("UI visibility must be an array".into());
            }
            verdict?;
        }
        None => {
            normalized.extend(["model", "app"]);
        }
    }
    let visibility = Raw::of(&normalized);
    let mut members = ui.map(map_of).unwrap_or_default();
    if own_uri.is_none() {
        if let Some(flat) = &flat_raw {
            members.insert(Cow::Borrowed("resourceUri"), Verbatim(flat.as_bytes()));
        }
    }
    members.insert(Cow::Borrowed("visibility"), Verbatim(visibility.as_bytes()));
    Ok(Some(Raw::of(&members)))
}

/// Whether a normalized `_meta.ui` lists `who` in its `visibility`.
fn lists(ui: &Raw, who: &str) -> bool {
    member(ui.as_bytes(), "visibility").is_some_and(|values| {
        let mut listed = false;
        elements(values, |value| {
            listed |= text(value).as_deref() == Some(who)
        });
        listed
    })
}

/// Whether a tool's UI metadata makes it visible to the app that renders it (`visibility` names `app`); a tool
/// with no UI metadata, or malformed metadata, is not an app's.
pub(crate) fn app_visible(meta: Option<&(impl Written + ?Sized)>) -> bool {
    tool_meta(meta, true).is_ok_and(|ui| ui.is_some_and(|ui| lists(&ui, "app")))
}

pub(crate) fn model_visible(meta: Option<&(impl Written + ?Sized)>, legacy: bool) -> bool {
    tool_meta(meta, legacy).is_ok_and(|ui| ui.is_none_or(|ui| lists(&ui, "model")))
}

/// What an Apps approval digest is taken over (members in key order; the digest is taken over the
/// canonical form, so the order is not part of it).
#[derive(Serialize)]
struct ApprovalBody<'a> {
    description: &'a str,
    #[serde(rename = "inputSchema")]
    input_schema: Verbatim<'a>,
    meta: Verbatim<'a>,
    name: &'a str,
    ui: Verbatim<'a>,
    version: &'static str,
}

/// `sha256:` and the digest in lowercase hex: the approval digest the caller keeps.
fn sha256_text(digest: &[u8]) -> String {
    let mut out = String::from("sha256:");
    // Writing to a String cannot fail.
    let _ = write!(out, "{}", crate::ask::Hex(digest));
    out
}

/// Apps approvals have a domain-separated digest. Legacy tools retain their existing digest.
pub(crate) fn digest(
    name: &str,
    description: &str,
    schema: &(impl Written + ?Sized),
    meta: Option<&(impl Written + ?Sized)>,
    legacy: bool,
) -> Result<String, String> {
    let schema = schema.written();
    let Some(ui) = tool_meta(meta, legacy)? else {
        // `trust::tool_digest`: the name, the description and the canonical schema, each
        // length-framed, hashed as they are written.
        let mut canon_len = 0;
        canonical(&schema, &mut |part| canon_len += part.len());
        let mut context = busbar_contract::crypto::Sha256::new();
        for part in [name.as_bytes(), description.as_bytes()] {
            context.update(&(part.len() as u64).to_be_bytes());
            context.update(part);
        }
        context.update(&(canon_len as u64).to_be_bytes());
        canonical(&schema, &mut |part| context.update(part));
        return Ok(sha256_text(&context.finish()));
    };
    let meta = meta.map(Written::written);
    let mut normalized = meta.as_deref().map(map_of).unwrap_or_default();
    normalized.remove("ui/resourceUri");
    normalized.insert(Cow::Borrowed("ui"), Verbatim(ui.as_bytes()));
    let normalized = Raw::of(&normalized);
    let body = Raw::of(&ApprovalBody {
        description,
        input_schema: Verbatim(&schema),
        meta: Verbatim(normalized.as_bytes()),
        name,
        ui: Verbatim(ui.as_bytes()),
        version: "busbar-mcp-apps-v1",
    });
    let mut context = busbar_contract::crypto::Sha256::new();
    canonical(body.as_bytes(), &mut |part| context.update(part));
    Ok(sha256_text(&context.finish()))
}

/// Whether `url` is an exact origin of `schemes`: no userinfo, query, fragment or path.
fn exact_origin(parsed: &url::Url) -> bool {
    parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.path() == "/"
}

/// One origin of a CSP directive.
fn csp_origin(domain: &[u8]) -> Result<(), &'static str> {
    let domain = text(domain).ok_or("CSP origin must be a string")?;
    let parsed = url::Url::parse(&domain).map_err(|_| "Invalid CSP origin")?;
    if !matches!(parsed.scheme(), "https" | "wss")
        || !exact_origin(&parsed)
        || domain.contains(['*', '\'', ';'])
        || domain.chars().any(char::is_whitespace)
    {
        return Err("CSP domains must be exact HTTPS/WSS origins");
    }
    Ok(())
}

/// One directive of `csp`.
fn csp_directive(key: &str, domains: &[u8]) -> Result<(), &'static str> {
    if !matches!(
        key,
        "connectDomains" | "resourceDomains" | "frameDomains" | "baseUriDomains"
    ) {
        return Err("Unknown CSP directive");
    }
    if !elements(domains, |_| {}).is_some_and(|n| n <= 64) {
        return Err("CSP domains must be a bounded array");
    }
    let mut verdict = Ok(());
    elements(domains, |domain| {
        if verdict.is_ok() {
            verdict = csp_origin(domain);
        }
    });
    verdict
}

/// `csp`: an object of directives, each a bounded array of exact origins.
fn csp(value: &[u8]) -> Result<(), &'static str> {
    if !is_object(value) {
        return Err("UI CSP must be an object");
    }
    let mut verdict = Ok(());
    members(value, |key, domains| {
        if verdict.is_ok() {
            verdict = csp_directive(&key, domains);
        }
    });
    verdict
}

/// `permissions`: an object of the four known names, each `{}`.
fn permissions(value: &[u8]) -> Result<(), &'static str> {
    if !is_object(value) {
        return Err("UI permissions must be an object");
    }
    let mut verdict = Ok(());
    members(value, |key, granted| {
        if verdict.is_ok()
            && (!matches!(
                &*key,
                "camera" | "microphone" | "geolocation" | "clipboardWrite"
            ) || !is_empty_object(granted))
        {
            verdict = Err("Invalid UI permission");
        }
    });
    verdict
}

/// `domain`: an exact HTTPS origin.
fn domain(value: &[u8]) -> Result<(), &'static str> {
    let domain = text(value).ok_or("UI domain must be a string")?;
    let parsed = url::Url::parse(&domain).map_err(|_| "Invalid UI domain")?;
    if parsed.scheme() != "https" || !exact_origin(&parsed) {
        return Err("Invalid UI domain");
    }
    Ok(())
}

pub(crate) fn security_metadata(ui: &[u8]) -> Result<(), String> {
    if !is_object(ui) {
        return Err("Resource _meta.ui must be an object".into());
    }
    let mut verdict = Ok(());
    members(ui, |key, value| {
        if verdict.is_err() {
            return;
        }
        verdict = match &*key {
            "csp" => csp(value),
            "permissions" => permissions(value),
            "domain" => domain(value),
            "prefersBorder" if value == b"true" || value == b"false" => Ok(()),
            _ => Err("Unknown or malformed UI security metadata"),
        };
    });
    verdict.map_err(crate::cold::text)
}

/// The served `result` of a `resources/read`, judged against the approved policy and rewritten: the
/// one resource's `uri` the published one, its `_meta` marked mutable or not. Members of the objects
/// it rewrites are written in key order, every other member as it came.
pub(crate) fn resource_result(
    result: &Raw,
    original: &str,
    published: &str,
    cfg: &AppsCfg,
) -> Result<Raw, String> {
    let policy = cfg
        .resources
        .get(original)
        .ok_or("UI resource is not approved")?;
    let mut only = None;
    let count = member(result.as_bytes(), "contents").and_then(|c| elements(c, |e| only = Some(e)));
    let content = only
        .filter(|_| count == Some(1))
        .ok_or("UI read must return exactly one resource")?;
    let content = resource_content(content, original, published, cfg.max_resource_bytes, policy)?;
    let contents = Raw::of(&[Verbatim(content.as_bytes())]);
    let mut rewritten = map_of(result.as_bytes());
    rewritten.insert(Cow::Borrowed("contents"), Verbatim(contents.as_bytes()));
    Ok(Raw::of(&rewritten))
}

/// Judge and rewrite one UI resource shared by a read and an embedded tool result.
pub(crate) fn resource_content(
    content: &[u8],
    original: &str,
    published: &str,
    max_resource_bytes: usize,
    policy: &ResourcePolicy,
) -> Result<Raw, String> {
    let uri_ok = member(content, "uri")
        .and_then(text)
        .is_some_and(|u| u == original);
    let mime_ok = member(content, "mimeType")
        .and_then(text)
        .is_some_and(|m| m == MIME);
    if !(uri_ok && mime_ok) {
        return Err("UI read returned an unexpected URI or MIME type".into());
    }
    let html = member(content, "text").map(text);
    let blob = member(content, "blob").map(text);
    let bytes: Cow<'_, [u8]> = match (html, blob) {
        (Some(Some(html)), None) if html.len() <= max_resource_bytes => match html {
            Cow::Borrowed(html) => Cow::Borrowed(html.as_bytes()),
            Cow::Owned(html) => Cow::Owned(html.into_bytes()),
        },
        (None, Some(Some(blob)))
            if blob.len()
                <= max_resource_bytes
                    .saturating_mul(4)
                    .div_ceil(3)
                    .saturating_add(4) =>
        {
            Cow::Owned(
                base64::engine::general_purpose::STANDARD
                    .decode(&*blob)
                    .map_err(|_| "Invalid UI base64")?,
            )
        }
        _ => return Err("UI resource needs exactly one bounded text or blob content".into()),
    };
    if bytes.len() > max_resource_bytes || std::str::from_utf8(&bytes).is_err() {
        return Err("UI HTML is oversized or not UTF-8".into());
    }
    // The served metadata is judged in place; an absent `_meta.ui` is `{}`.
    let served = member(content, "_meta");
    let drifted = match served.and_then(|m| member(m, "ui")) {
        Some(ui) => {
            security_metadata(ui)?;
            ui != policy.ui.as_bytes()
        }
        None => !is_empty_object(policy.ui.as_bytes()),
    };
    if drifted {
        return Err("UI security metadata drifted from its approved policy".into());
    }
    if policy
        .digest
        .as_ref()
        .is_some_and(|expected| !digest_is(expected, &bytes))
    {
        return Err("UI resource content digest drifted".into());
    }
    if served.is_some_and(|m| !is_object(m)) {
        return Err("UI resource metadata must be an object".into());
    }
    let published = Raw::of(&published);
    let mutable = Raw::of(&policy.digest.is_none());
    let mut meta = served.map(map_of).unwrap_or_default();
    meta.insert(
        Cow::Borrowed("io.busbar/mutable"),
        Verbatim(mutable.as_bytes()),
    );
    let meta = Raw::of(&meta);
    let mut kept = map_of(content);
    kept.insert(Cow::Borrowed("uri"), Verbatim(published.as_bytes()));
    kept.insert(Cow::Borrowed("_meta"), Verbatim(meta.as_bytes()));
    Ok(Raw::of(&kept))
}

/// Whether `expected` is `sha256:` then the SHA-256 of `bytes` in case-insensitive ASCII hex.
fn digest_is(expected: &str, bytes: &[u8]) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = busbar_contract::crypto::sha256(bytes);
    let digest = digest.as_slice();
    expected.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 2 * digest.len()
            && hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .zip(digest)
                .all(|([hi, lo], b)| {
                    hi.eq_ignore_ascii_case(&HEX[usize::from(b >> 4)])
                        && lo.eq_ignore_ascii_case(&HEX[usize::from(b & 0x0f)])
                })
    })
}

#[cfg(test)]
#[path = "tests/apps.rs"]
mod tests;
