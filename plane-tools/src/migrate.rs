// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` is the plane's migration (IF 7.2, round 31; MIGRATE-ON-BOOT r41): every load path (boot, reload,
//! admin install) judges the settings bag here, converts an older `tools:` section to the canonical settings
//! (`format` 2) and hands the core config the older shape held back through `Open::settled`:
//!
//! - a server's `url`, `tls` (CA, SPKI pin, client identity) and, for a stdio server, its program (command, args,
//!   env, `cwd` and the `local_program` pin) become core-owned fields inside `servers.<server>`;
//! - core first converts the older credential registration into `auth`; that opaque member stays
//!   inside `servers.<server>` (IF 12.18 round 21), and core keeps credential custody;
//! - the plane keeps what is protocol policy: the allow-lists (tools, prompts, resources, templates), asks,
//!   sampling bounds, the pin mechanism word, timeouts, transport word, hooks and the `mcp:` block's resource facts.
//!
//! A `format` version marker selects the current grammar. Format `2` returns normalized CONFIG. Anything
//! newer is refused R_VERSION with text starting NEWER. A bag without a marker uses the 1.5.x shape (the
//! bare `tools:` section, or wrapped as `{tools, mcp}`). Pools are core's top-level `pools:`; the host used
//! to inject them into this section and they are dropped here.

use std::collections::BTreeSet;

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};
use busbar_plugin_abi::fail::{refused, Fail};

use crate::tools_config::{LegacyToolsCfg, ToolsCfg};

/// The settings format this plugin writes and reads as current.
pub(crate) const FORMAT: u64 = 2;

/// Core-owned registration fields omitted from the served protocol settings. The credential
/// mode also governs plane policy, so its member override stays in both views.
const CORE_OWNED: &[&str] = &[
    "url",
    "tls",
    "client_identity",
    "command",
    "args",
    "env",
    "cwd",
    "auth",
    "aud",
    "allow_private",
];

/// The `mcp:` block, as the plane keeps it (the audience is core's `public_url`; the facts the discovery document
/// states and the browser origins admitted beyond loopback stay).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Resource {
    pub authorization_servers: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub allowed_origins: Vec<String>,
}

/// What judging a bag produced.
#[derive(Debug)]
pub(crate) struct Settled {
    /// Normalized CONFIG, including an unchanged canonical bag.
    pub config: Option<Vec<u8>>,
    /// The registrations, judged.
    pub section: ToolsCfg,
    /// Core's public base URL, as bound (None when the bag held none).
    pub public_url: Option<String>,
    /// The resource facts and admitted origins.
    pub resource: Resource,
}

fn check_name(name: &str) -> Result<(), Fail> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
    {
        return Err(config_error(format!(
            "servers.{name}: an upstream name must match [a-z0-9_.-]{{1,64}}"
        )));
    }
    Ok(())
}

fn config_error(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

fn string_list(value: Option<&Value>, at: &str) -> Result<Vec<String>, Fail> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(config_error(format!("{at} must be a list of strings")));
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| config_error(format!("{at} must be a list of strings")))
        })
        .collect()
}

/// The keys of the documented `mcp:` block (docs/mcp.md). `canonical_uri` is the audience, which is core's: one
/// still written is accepted and settled into core's `routes.<id>.audience` (CC-53), never kept in the bag.
const BLOCK_KEYS: [&str; 4] = [
    "canonical_uri",
    "authorization_servers",
    "scopes_supported",
    "allowed_origins",
];

/// The reserved key inside `tools:` where core's migrate puts the 1.5.5 `mcp:` root (`D_ADOPTS_ROOT mcp →
/// endpoint`). A registration may not bear this name.
pub(crate) const ENDPOINT_KEY: &str = "endpoint";

/// The route bindings key inside `tools:`: core's (D6), never read by the plane.
const ROUTES_KEY: &str = "routes";

/// Take the adopted block's `canonical_uri` off it: it is core's route audience, never the plane's.
fn audience_of(block: &mut Value) -> Result<Option<String>, Fail> {
    let Some(map) = block.as_object_mut() else {
        return Err(config_error("mcp: must be a mapping"));
    };
    audience_in(map)
}

/// Take `canonical_uri` off `map`: the audience as written (trimmed), `None` when absent or null.
fn audience_in(map: &mut Map) -> Result<Option<String>, Fail> {
    match map.remove(&"canonical_uri") {
        None => Ok(None),
        Some(uri) if uri.is_null() => Ok(None),
        Some(uri) => uri
            .as_str()
            .map(|uri| Some(uri.trim().to_owned()))
            .ok_or_else(|| config_error("mcp.canonical_uri must be a string")),
    }
}

/// Bind `audience` to every route a caller's credential is presented on, as core's
/// `routes.<id>.audience` (D6). A route that already names a different audience is refused: the
/// audience would be written twice.
fn bind_audience(routes: &mut Map, audience: &str) -> Result<(), Fail> {
    for id in crate::describe::AUDIENCE_ROUTES {
        let key = id.to_string();
        if routes.get(&key.as_str()).is_none() {
            routes.insert(key.as_str(), json!({}));
        }
        let Some(route) = routes.get_mut(&key.as_str()).and_then(Value::as_object_mut) else {
            return Err(config_error(format!("routes.{key} must be a mapping")));
        };
        match route.get(&"audience").map(Value::as_str) {
            None => {
                route.insert("audience", audience);
            }
            Some(Some(same)) if same == audience => {}
            Some(_) => {
                return Err(config_error(format!(
                    "routes.{key}.audience and mcp.canonical_uri differ; write the audience once"
                )))
            }
        }
    }
    Ok(())
}

/// The `routes` mapping of `top`, created when absent.
fn routes_of(top: &mut Map) -> Result<Map, Fail> {
    match top.remove(&ROUTES_KEY) {
        None => Ok(Map::new()),
        Some(routes) if routes.is_null() => Ok(Map::new()),
        Some(routes) => routes
            .into_object()
            .ok_or_else(|| config_error("routes: must be a mapping")),
    }
}

/// An RFC 9728 issuer identifier as docs/mcp.md admits one: an absolute http(s) URI naming an authority.
fn issuer(uri: &str) -> bool {
    // Check the written authority before URL parsing, which can repair missing authority separators.
    uri.strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
        && !uri
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b' ' | b'\\'))
        && url::Url::parse(uri).is_ok_and(|url| url.host_str().is_some())
}

fn resource_of(block: Option<&Value>) -> Result<Resource, Fail> {
    let Some(block) = block.filter(|b| !b.is_null()) else {
        return Ok(Resource::default());
    };
    let Some(map) = block.as_object() else {
        return Err(config_error("mcp: must be a mapping"));
    };
    for (key, _) in map {
        if !BLOCK_KEYS.contains(&key) {
            return Err(config_error(format!("mcp: unknown key `{key}`")));
        }
    }
    let mut authorization_servers = string_list(
        map.get(&"authorization_servers"),
        "mcp.authorization_servers",
    )?;
    for (index, entry) in authorization_servers.iter_mut().enumerate() {
        let trimmed = entry.trim_ascii();
        if !issuer(trimmed) {
            return Err(config_error(format!(
                "mcp.authorization_servers[{index}] must be an absolute http(s) URI with a host"
            )));
        }
        if trimmed.len() != entry.len() {
            *entry = trimmed.to_owned();
        }
    }
    let scopes_supported = string_list(map.get(&"scopes_supported"), "mcp.scopes_supported")?;
    let allowed_origins = string_list(map.get(&"allowed_origins"), "mcp.allowed_origins")?;
    // No issuer is no refusal: the plane carries no auth policy (auth is core's, plane-agnostic).
    // RFC 9728 makes `authorization_servers` OPTIONAL; the document omits it when none is listed,
    // which is the deployment whose core chain admits callers presenting no credential.
    Ok(Resource {
        authorization_servers,
        scopes_supported,
        allowed_origins,
    })
}

/// Judge `bag` (any shape this plugin supports) and convert it.
///
/// # Errors
/// R_CONFIG naming the field; R_VERSION (NEWER...) for a `format` above [`FORMAT`], R_VERSION for a marker this
/// plugin does not know.
pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let trimmed = bag.trim_ascii();
    let top = if trimmed.is_empty() || trimmed == b"null" {
        Map::new()
    } else {
        match json::parse_value(trimmed).map(Value::into_object) {
            Ok(Some(map)) => map,
            Ok(None) => {
                return Err(config_error(
                    "the mcp plane's settings must be one JSON object",
                ))
            }
            Err(e) => {
                return Err(config_error(format!(
                    "the mcp plane's settings must be one JSON object: {e}"
                )))
            }
        }
    };
    // Legacy registrations may be named `format`, `servers`, or `resource`. A current-shaped
    // servers or resource block still calls for a version marker.
    let format = top
        .get(&"format")
        .filter(|marker| {
            !has_server_pin(marker)
                || ["servers", "resource"]
                    .iter()
                    .any(|key| top.get(key).is_some_and(|value| !has_server_pin(value)))
        })
        .map(Value::as_u64);
    match format {
        Some(format) => current(top, format),
        None => older(top),
    }
}

/// The required discriminator of a server definition. The typed reader validates the definition.
fn has_server_pin(value: &Value) -> bool {
    value
        .get("pin")
        .and_then(|pin| pin.get("mechanism"))
        .is_some_and(Value::is_str)
}

/// The section's text for `ToolsCfg`: reserved keys and the servers, one object.
fn parse_section(mut section: Map, migrating_legacy: bool) -> Result<ToolsCfg, Fail> {
    // Core owns this opaque member in both the older and canonical registration shapes.
    // Keep it in CONFIG, but never deserialize it as plane policy.
    for (name, value) in &mut section {
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(def) = value.as_object_mut() {
            def.remove(&"auth");
            if migrating_legacy && def.get(&"exchanges_token").is_some_and(Value::is_boolean) {
                // The served pass validates derived scope names after assigning the effective mode.
                def.remove(&"exchanges_token");
            }
        }
    }
    // ToolsCfg reads each registration through the section split (a foreign YAML value): numbers reach
    // it through `parse_foreign`, in binary64, never as the facade's exact-number token map.
    let text = json::to_vec(&Value::from(section)).map_err(|e| config_error(e.to_string()))?;
    let cfg = if migrating_legacy {
        json::parse_foreign::<LegacyToolsCfg>(&text).map(|legacy| legacy.0)
    } else {
        json::parse_foreign::<ToolsCfg>(&text)
    }
    .map_err(|e| config_error(e.to_string()))?;
    crate::tools_config::validate_published_names(&cfg).map_err(config_error)?;
    Ok(cfg)
}

/// Both loader versions protect the same position before check and open. The earlier
/// array identifies only caller bindings; its contents say nothing about scoped bindings.
#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum UpstreamBindings {
    Callers(BTreeSet<String>),
    Resolved {
        caller_upstreams: BTreeSet<String>,
        #[serde(rename = "token_exchange_upstreams")]
        scoped: BTreeSet<String>,
    },
}

impl UpstreamBindings {
    fn callers(&self) -> &BTreeSet<String> {
        match self {
            Self::Callers(names) => names,
            Self::Resolved {
                caller_upstreams, ..
            } => caller_upstreams,
        }
    }
}

fn take_bindings(top: &mut Map) -> Result<Option<UpstreamBindings>, Fail> {
    top.remove(&"caller_upstreams")
        .as_ref()
        .map(json::from_value::<UpstreamBindings>)
        .transpose()
        .map_err(|_| config_error("caller_upstreams must be a member-name array or an object containing both resolved member-name arrays"))
}

fn current(mut top: Map, format: Option<u64>) -> Result<Settled, Fail> {
    match format {
        Some(FORMAT) => {}
        Some(newer) if newer > FORMAT => {
            return Err(Fail::refused_because(
                refused::R_VERSION,
                format!(
                    "NEWER: the mcp plane's settings are format {newer}; this plugin reads up to format {FORMAT}"
                ),
            ));
        }
        _ => {
            return Err(Fail::refused_because(
                refused::R_VERSION,
                "the mcp plane's settings carry a `format` this plugin does not know",
            ));
        }
    }
    let bindings = take_bindings(&mut top)?;
    // Written by core at D_PUBLIC_URL_PATH before every open; the plane reads it, never writes it back: core
    // refuses an operator config that already holds that position.
    let public_url = top
        .remove(&"public_url")
        .and_then(|v| v.as_str().map(str::to_owned));
    // The adopted `mcp:` root (`endpoint`): its audience becomes core's route binding, the rest the
    // plane's resource facts, so the normalized bag carries neither the key nor the audience.
    if let Some(mut endpoint) = top.remove(&ENDPOINT_KEY) {
        if top.get(&"resource").is_some() {
            return Err(config_error(
                "endpoint: the block is written as both `endpoint` and `resource`; write it once",
            ));
        }
        if let Some(audience) = audience_of(&mut endpoint)? {
            let mut routes = routes_of(&mut top)?;
            bind_audience(&mut routes, &audience)?;
            top.insert(ROUTES_KEY, Value::from(routes));
        }
        top.insert("resource", endpoint);
    }
    // CC-53: the audience (RFC 8707 `canonical_uri`) is core's, read only as `routes.<id>.audience`. A
    // current-shape block that still states it, beside the bag or inside its `resource` block, is written back
    // with it bound to every route a caller's credential is presented on, so core never reads the plane's word.
    let mut audiences = Vec::new();
    if let Some(audience) = audience_in(&mut top)? {
        audiences.push(audience);
    }
    if let Some(resource) = top.get_mut(&"resource").filter(|r| r.is_object()) {
        if let Some(audience) = audience_of(resource)? {
            audiences.push(audience);
        }
    }
    if !audiences.is_empty() {
        let mut routes = routes_of(&mut top)?;
        for audience in &audiences {
            bind_audience(&mut routes, audience)?;
        }
        top.insert(ROUTES_KEY, Value::from(routes));
    }
    let resource = resource_of(top.get(&"resource"))?;
    if let Some(issuers) = top
        .get_mut(&"resource")
        .and_then(|block| block.get_mut("authorization_servers"))
        .filter(|issuers| issuers.is_array())
    {
        *issuers = json!(resource.authorization_servers);
    }
    let normalized = to_bytes(&Value::from(top.clone()))?;
    top.remove(&"format");
    // Core's route bindings (D6, incl. the audience): read by core, never by the plane.
    top.remove(&ROUTES_KEY);
    top.remove(&"resource");
    let servers = match top.remove(&"servers") {
        None => Map::new(),
        Some(servers) if servers.is_null() => Map::new(),
        Some(servers) => servers
            .into_object()
            .ok_or_else(|| config_error("servers: must be a mapping"))?,
    };
    if let Some(unknown) = top
        .iter()
        .map(|(k, _)| k)
        .find(|k| !matches!(*k, "hooks" | "upstream_credentials"))
    {
        return Err(config_error(format!(
            "the mcp plane's settings: unknown key `{unknown}`"
        )));
    }
    let connection_default =
        top.get(&"upstream_credentials").and_then(Value::as_str) == Some("connection");
    let mut section = top;
    for (name, def) in &servers {
        check_name(name)?;
        // Project the native binding only onto the typed policy copy. CONFIG must leave the
        // consumed registration fields absent so core can reattach the original values.
        let mut def = def.clone();
        if let (Some(UpstreamBindings::Resolved { scoped, .. }), Some(fields)) =
            (&bindings, def.as_object_mut())
        {
            // A resolved list supersedes a saved boolean, including after a binding changes.
            // Preserve malformed authored values for the ordinary typed diagnostic.
            if fields.get(&"exchanges_token").is_none_or(Value::is_boolean) {
                fields.insert("exchanges_token", scoped.contains(name));
            }
        }
        if let (Some(bindings), Some(fields)) = (&bindings, def.as_object_mut()) {
            if bindings.callers().contains(name) {
                // The binding supplies ownership for an unmarked provider reference. Leave a
                // malformed authored marker in place for the ordinary typed validation.
                if fields
                    .get(&"core_upstream")
                    .is_none_or(|value| value.as_bool().is_some())
                {
                    fields.insert("core_upstream", true);
                }
                fields.insert("upstream_credentials", "connection");
            } else if fields
                .get(&"upstream_credentials")
                .and_then(Value::as_str)
                .map_or(connection_default, |mode| mode == "connection")
            {
                fields.insert("upstream_credentials", "own");
            }
        }
        if matches!(name, ENDPOINT_KEY | ROUTES_KEY) || section.insert(name, def).is_some() {
            return Err(config_error(format!(
                "servers.{name}: the name is reserved for a section key"
            )));
        }
    }
    Ok(Settled {
        config: Some(normalized),
        section: parse_section(section, false)?,
        public_url,
        resource,
    })
}

fn older(mut top: Map) -> Result<Settled, Fail> {
    // No legacy registrations live at /servers/* yet. Core still injects binding facts, but the
    // migration must judge and retain the modes authored on the old registrations.
    take_bindings(&mut top)?;
    // IF §12.7 writes this core value before open, including a legacy bag.
    let public_url = top
        .remove(&"public_url")
        .and_then(|v| v.as_str().map(str::to_owned));
    // The documented `mcp:` block is this instance's own section, so core hands it over flat. A key of the block
    // whose value is not a mapping is the block's; a registration is always a mapping, so a server that happens
    // to bear one of these names keeps its meaning.
    let mut flat = Map::new();
    for key in BLOCK_KEYS {
        if top.get(&key).is_some_and(|value| !value.is_object()) {
            if let Some(value) = top.remove(&key) {
                flat.insert(key, value);
            }
        }
    }
    // The 1.5.x bag is the section itself; a host that wrapped it as `{tools: <section>, mcp: <block>}` is read
    // the same way. A server named `tools` or `mcp` has its own pin mechanism.
    let wrapped = !top.is_empty()
        && top.iter().all(|(k, _)| k == "tools" || k == "mcp")
        && top
            .get(&"tools")
            .is_none_or(|t| t.is_null() || (t.is_object() && !has_server_pin(t)))
        && top.get(&"mcp").is_none_or(|mcp| !has_server_pin(mcp));
    let (mut section, block): (Map, Option<Value>) = if wrapped {
        let section = match top.remove(&"tools") {
            None => Map::new(),
            Some(tools) if tools.is_null() => Map::new(),
            Some(tools) => tools
                .into_object()
                .ok_or_else(|| config_error("tools: must be a mapping"))?,
        };
        (section, top.remove(&"mcp"))
    } else {
        (top, None)
    };
    // The adopted `mcp:` root (`D_ADOPTS_ROOT mcp → endpoint`) is the documented block at its reserved key;
    // core's route bindings (`routes`) are core's and come back unchanged beside the audience bound below.
    let mut routes = routes_of(&mut section)?;
    if section
        .get(&ENDPOINT_KEY)
        .is_some_and(|e| e.get("pin").is_some() || e.get("url").is_some())
    {
        return Err(config_error(
            "tools.endpoint: `endpoint` is reserved for the mcp: block inside tools:; rename this server",
        ));
    }
    let block = match (block, section.remove(&ENDPOINT_KEY)) {
        (block, None) => block,
        (None, Some(endpoint)) if flat.is_empty() => Some(endpoint),
        (_, Some(_)) => {
            return Err(config_error(
                "mcp: the block is written both as `endpoint` and as `mcp:`; write it once",
            ))
        }
    };
    let mut block = block.filter(|b| !b.is_null());
    let flat_audience = audience_in(&mut flat)?;
    let wrapped_audience = match block.as_mut() {
        Some(block) => audience_of(block)?,
        None => None,
    };
    for audience in [wrapped_audience, flat_audience].iter().flatten() {
        bind_audience(&mut routes, audience)?;
    }
    // Pools and the host-only accounting policy are core's.
    section.remove(&"pools");
    section.remove(&"usage_observations");
    unpin_plaintext_key_pins(&mut section);
    // The whole legacy section is judged first, in its grammar's words.
    let mut legacy_section = section.clone();
    for (name, value) in &mut legacy_section {
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(def) = value.as_object_mut() {
            if def.get(&"client_identity").is_some_and(|v| !v.is_null()) {
                return Err(config_error(format!("servers.{name}.client_identity: combine the certificate and private key PEM into one secret reference for canonical tls.client_identity")));
            }
            if let Some(private) = def.remove(&"allow_private") {
                if !private.is_boolean() {
                    return Err(config_error(format!(
                        "servers.{name}.allow_private must be a boolean"
                    )));
                }
                if def.get(&"transport").and_then(Value::as_str) == Some("stdio") {
                    return Err(config_error(format!(
                        "servers.{name}.allow_private is inapplicable to stdio"
                    )));
                }
            }
        }
    }
    let legacy = parse_section(legacy_section, true)?;

    let block = match (block, flat.is_empty()) {
        (block, true) => block,
        (None, false) => Some(Value::from(flat)),
        (Some(_), false) => {
            return Err(config_error(
                "mcp: the block is written both wrapped and flat; write it once",
            ))
        }
    };
    let resource = resource_of(block.as_ref())?;

    let mut authored_servers = Map::new();
    let mut canonical = Map::new();
    let mut servers = Map::new();
    for (name, value) in &section {
        if matches!(name, "hooks" | "upstream_credentials") {
            canonical.insert(name, value.clone());
            continue;
        }
        let Some(mut def) = value.as_object().cloned() else {
            return Err(config_error(format!("tools.{name} must be a mapping")));
        };
        check_name(name)?;
        let mut upstream = upstream_of(&def);
        if let Some(credentials) = legacy.effective_upstream_credentials(name) {
            upstream.insert("upstream_credentials", json!(credentials));
        }

        let exchanges_token = upstream.contains_key(&"auth")
            && legacy.effective_upstream_credentials(name)
                != Some(busbar_contract::config::UpstreamCreds::Connection);
        for key in CORE_OWNED {
            def.remove(key);
        }
        if let Some(pin) = def.get_mut(&"pin").and_then(Value::as_object_mut) {
            pin.remove(&"key");
        }
        def.insert("core_upstream", true);
        if exchanges_token {
            def.insert("exchanges_token", true);
        } else if legacy.effective_upstream_credentials(name)
            == Some(busbar_contract::config::UpstreamCreds::Connection)
        {
            def.remove(&"exchanges_token");
        }
        let mut authored = def.clone();
        authored.append(&mut upstream);
        authored_servers.insert(name, Value::from(authored));

        servers.insert(name, Value::from(def));
    }

    let config = {
        let mut bag = Map::new();
        bag.insert("format", FORMAT);
        for (k, v) in &canonical {
            bag.insert(k, v.clone());
        }
        if resource != Resource::default() {
            bag.insert(
                "resource",
                json!({
                    "authorization_servers": resource.authorization_servers,
                    "scopes_supported": resource.scopes_supported,
                    "allowed_origins": resource.allowed_origins,
                }),
            );
        }
        bag.insert("servers", Value::from(authored_servers));
        if !routes.is_empty() {
            bag.insert(ROUTES_KEY, Value::from(routes));
        }
        Some(to_bytes(&Value::from(bag))?)
    };
    // The state the instance serves is the canonical shape's, so both load paths run one reader.
    let mut served = canonical;
    served.append(&mut servers);
    let section = parse_section(served, false)?;
    Ok(Settled {
        config,
        section,
        public_url,
        resource,
    })
}

/// A 1.5.x registration that reaches its server over plaintext `http://` and names a TLS-key pin
/// (`cert_spki`, `mtls`) with no TLS material of its own (`tls:`, `client_identity:`) never had a key to
/// compare: a plaintext connection presents none, so that pin authenticated nothing. The current grammar
/// refuses that pairing, so the conversion writes the root it really was, `unpinned` (no key, no
/// `pin_spki` to core): registrable, never approvable, so nothing is served on trust that the pin claimed
/// to protect. A registration that writes TLS material beside `http://` is left as written and refused.
fn unpin_plaintext_key_pins(section: &mut Map) {
    for (name, value) in &mut *section {
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        let Some(def) = value.as_object_mut() else {
            continue;
        };
        let plaintext = def
            .get(&"url")
            .and_then(Value::as_str)
            .is_some_and(|url| url.trim_start().starts_with("http://"));
        let tls_material = ["tls", "client_identity"]
            .iter()
            .any(|key| def.get(key).is_some_and(|v| !v.is_null()));
        let key_pin = def
            .get(&"pin")
            .and_then(Value::as_object)
            .and_then(|pin| pin.get(&"mechanism"))
            .and_then(Value::as_str)
            .is_some_and(|mechanism| matches!(mechanism, "cert_spki" | "mtls"));
        if plaintext && key_pin && !tls_material {
            def.insert("pin", json!({ "mechanism": "unpinned" }));
        }
    }
}

fn to_bytes(value: &Value) -> Result<Vec<u8>, Fail> {
    json::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_abi::fail::failed::F_INTERNAL,
            format!("the mcp plane could not write its settings: {e}"),
        )
    })
}

/// One server entry's core-owned fields, kept inside its registration (`auth` in IF 12.18's vocabulary).
/// The documented `pin.key` (`sha256/<base64>`, or the plain base64 alias) is carried to core's
/// `tls.pin_spki` exactly as written: core reads that spelling (`upstreams/entry.rs` `spki_digest`), and core
/// keeps a moved connection value only when the operator's own block holds it (`upstreams::declared`
/// `reattach`), so a re-spelled pin would be refused as minted. A value that is not one digest reaches core
/// unchanged and core refuses it.
fn upstream_of(def: &Map) -> Map {
    let mut up = Map::new();
    if let Some(url) = def
        .get(&"url")
        .filter(|u| u.as_str().is_some_and(|s| !s.is_empty()))
    {
        up.insert("url", url.clone());
    }
    let pin = def.get(&"pin").and_then(Value::as_object);
    let mechanism = pin
        .and_then(|p| p.get(&"mechanism"))
        .and_then(Value::as_str);
    let key = pin.and_then(|p| p.get(&"key")).filter(|key| !key.is_null());
    // Core's TLS grammar, written in the registration, reaches core exactly as written (core reads every pin
    // spelling it documents, and keeps only values the operator's block holds); the 1.5.x spellings are moved
    // onto it: `ca_cert_pem` is `trust`, a `cert_spki`/`mtls` `pin.key` is the one `pin_spki`. The section was
    // judged first (`validate_tls`), so neither is written twice.
    let mut tls = Map::new();
    let written = def.get(&"tls").and_then(Value::as_object);
    for member in ["pin_spki", "trust", "client_identity"] {
        if let Some(v) = written
            .and_then(|t| t.get(&member))
            .filter(|v| !v.is_null())
        {
            tls.insert(member, v.clone());
        }
    }
    if let Some(ca) = written
        .and_then(|t| t.get(&"ca_cert_pem"))
        .filter(|v| !v.is_null())
    {
        tls.insert("trust", ca.clone());
    }
    if let (Some("cert_spki" | "mtls"), Some(key)) = (mechanism, key) {
        tls.insert("pin_spki", json!([key]));
    }
    if !tls.is_empty() {
        up.insert("tls", Value::from(tls));
    }
    if def.get(&"transport").and_then(Value::as_str) == Some("stdio") {
        let mut command = Map::new();
        let mut argv: Vec<Value> = Vec::new();
        if let Some(program) = def.get(&"command").and_then(Value::as_str) {
            argv.push(Value::from(program));
        }
        if let Some(args) = def.get(&"args").and_then(Value::as_array) {
            argv.extend(args.iter().cloned());
        }
        command.insert("argv", Value::from(argv));
        for member in ["env", "cwd"] {
            if let Some(v) = def.get(&member) {
                command.insert(member, v.clone());
            }
        }
        if let (Some("local_program"), Some(key)) = (mechanism, key) {
            command.insert("pin", json!({"mechanism": "local_program", "key": key}));
        }
        up.insert("command", Value::from(command));
    }
    if let Some(private) = def.get(&"allow_private") {
        up.insert("allow_private", private.clone());
    }

    if let Some(auth) = def.get(&"auth").filter(|auth| !auth.is_null()) {
        up.insert("auth", auth.clone());
    }
    up
}

#[cfg(test)]
mod declared_tests {
    use super::*;

    #[test]
    fn migration_preserves_member_credential_overrides_in_the_served_section() {
        use busbar_contract::config::UpstreamCreds;

        for default in [None, Some("own"), Some("connection")] {
            let mut legacy = json!({
                "files": {
                    "url": "https://mcp.example/mcp",
                    "pin": {"mechanism": "unpinned"},
                    "upstream_credentials": "own"
                }
            });
            if let Some(default) = default {
                legacy
                    .as_object_mut()
                    .expect("section")
                    .insert("upstream_credentials", Value::from(default));
            }
            let first = settle(&json::to_vec(&legacy).expect("JSON"))
                .expect("the member overrides the section default");
            assert_eq!(
                first.section.effective_upstream_credentials("files"),
                Some(UpstreamCreds::Own),
                "section default {default:?}"
            );
            let written = first.config.expect("CONFIG");
            let config: Value = json::parse(&written).expect("JSON");
            assert_eq!(config["servers"]["files"]["upstream_credentials"], "own");
            let second = settle(&written).expect("the canonical bag settles again");
            assert_eq!(
                second.section.effective_upstream_credentials("files"),
                Some(UpstreamCreds::Own)
            );
            assert_eq!(second.config, Some(written));
        }
    }

    #[test]
    fn an_authored_connection_retains_core_custody_after_migration() {
        let auth = json!({"connection": {
            "issuer": "https://auth.example", "resource": "https://mcp.example/mcp",
            "client_id": "files", "redirect_uri": "https://client.example/callback",
            "authorization_endpoint": "https://auth.example/authorize",
            "token_endpoint": "https://auth.example/token"
        }});
        let mut source = json!({"upstream_credentials":"connection", "files": {
            "url":"https://mcp.example/mcp", "auth":auth.clone(), "pin":{"mechanism":"unpinned"},
            "exchanges_token":true, "tools_allow":{"list":{"publish_as":"List Files"}}
        }});
        let first = settle(&json::to_vec(&source).expect("JSON")).expect("legacy connection");
        let written = first.config.expect("CONFIG");
        let config: Value = json::parse(&written).expect("JSON");
        assert_eq!(config["servers"]["files"]["auth"], auth);
        assert!(config["servers"]["files"].get("exchanges_token").is_none());
        assert_eq!(config["servers"]["files"]["core_upstream"], true);
        assert_eq!(
            config["servers"]["files"]["upstream_credentials"],
            "connection"
        );
        assert!(!first.section.servers["files"].exchanges_token);
        let second = settle(&written).expect("canonical connection");
        assert_eq!(second.config, Some(written));
        for invalid in ["http://localhost/mcp", "https://mcp.example/mcp#part", ""] {
            source["files"]["url"] = json!(invalid);
            assert!(settle(&json::to_vec(&source).expect("JSON")).is_err());
        }
    }

    #[test]
    fn null_legacy_auth_is_absent_from_the_migrated_registration() {
        for auth in [json!(null), Value::from("files-auth")] {
            let source = json!({"files": {
                "url": "https://mcp.example/mcp",
                "pin": {"mechanism": "unpinned"},
                "auth": auth.clone(),
            }});
            let settled = settle(&json::to_vec(&source).expect("JSON")).expect("legacy");
            let exchanges_token = !auth.is_null();
            assert_eq!(
                settled.section.servers["files"].exchanges_token,
                exchanges_token
            );

            let written = settled.config.expect("CONFIG");
            let config: Value = json::parse(&written).expect("JSON");
            let registration = &config["servers"]["files"];
            assert_eq!(registration.get("auth"), exchanges_token.then_some(&auth));
            assert_eq!(
                registration.get("exchanges_token").and_then(Value::as_bool),
                exchanges_token.then_some(true)
            );
        }
    }

    #[test]
    fn conversion_keeps_core_fields_in_the_registration_without_fragments() {
        let settled = settle(
            br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#,
        )
        .expect("legacy");
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        assert_eq!(config["servers"]["files"]["url"], "https://mcp.example/mcp");
        assert!(settled.section.servers["files"].url.is_empty());
    }

    #[test]
    fn canonical_open_always_returns_normalized_config() {
        let settled = settle(br#"{"format":2,"servers":{"files":{"core_upstream":true,"pin":{"mechanism":"unpinned"}}}}"#).expect("visible bag");
        assert!(settled.config.is_some());
    }

    /// The `tls` core receives for `files` when `bag` (a 1.5.x-shaped section) is converted.
    fn converted_tls(bag: &str) -> Value {
        let settled = settle(bag.as_bytes()).unwrap_or_else(|e| panic!("converts: {}", e.text()));
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        config["servers"]["files"]["tls"].clone()
    }

    /// MCP-CORE-TLS: a registration written in core's TLS grammar reaches core exactly as written: every pin,
    /// the operator CA and the client certificate. None is dropped, re-spelled or widened.
    #[test]
    fn cores_tls_grammar_reaches_core_exactly_as_written() {
        const HEX: &str = "b93f9e171af474b0ef67011fbf85ab5a0ad642c87103802cc326d4dc7c405893";
        const B64: &str = "sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM=";
        let tls = converted_tls(&format!(
            r#"{{"files":{{"url":"https://mcp.example/mcp","pin":{{"mechanism":"cert_spki"}},"tls":{{"pin_spki":["{HEX}","{B64}"],"trust":"CA PEM"}}}}}}"#
        ));
        assert_eq!(tls, json!({"pin_spki": [HEX, B64], "trust": "CA PEM"}));

        let tls = converted_tls(
            r#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"mtls"},"tls":{"pin_spki":["b93f9e171af474b0ef67011fbf85ab5a0ad642c87103802cc326d4dc7c405893"],"client_identity":{"module":"file","settings":{"path":"/client.pem"}}}}}"#,
        );
        assert_eq!(
            tls["client_identity"],
            json!({"module": "file", "settings": {"path": "/client.pem"}})
        );
        assert_eq!(tls["pin_spki"], json!([HEX]));
    }

    #[test]
    fn a_null_legacy_identity_leaves_the_canonical_identity_intact() {
        let tls = converted_tls(
            r#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"},"client_identity":null,"tls":{"client_identity":{"module":"file","settings":{"path":"/client.pem"}}}}}"#,
        );
        assert_eq!(
            tls["client_identity"],
            json!({"module": "file", "settings": {"path": "/client.pem"}})
        );
    }

    #[test]
    fn a_null_legacy_key_leaves_the_canonical_tls_pins_intact() {
        const HEX: &str = "b93f9e171af474b0ef67011fbf85ab5a0ad642c87103802cc326d4dc7c405893";
        let tls = converted_tls(&format!(
            r#"{{"files":{{"url":"https://mcp.example/mcp","pin":{{"mechanism":"cert_spki","key":null}},"tls":{{"pin_spki":["{HEX}"]}}}}}}"#
        ));
        assert_eq!(tls["pin_spki"], json!([HEX]));
    }

    /// MCP-CORE-TLS: the 1.5.x spellings are moved onto core's: `ca_cert_pem` is `trust`, and a `cert_spki` key
    /// is the one `pin_spki`, carried as the operator wrote it.
    #[test]
    fn the_older_tls_spellings_move_onto_cores() {
        let tls = converted_tls(
            r#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"cert_spki","key":"sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM="},"tls":{"ca_cert_pem":"CA PEM"}}}"#,
        );
        assert_eq!(
            tls,
            json!({"pin_spki": ["sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM="], "trust": "CA PEM"})
        );
    }

    /// T37: a 1.5.x registration over plaintext `http://` with a `cert_spki` pin (a key no plaintext
    /// connection presents) converts to `unpinned`: it loads, keeps its prompt, and hands core no pin.
    /// One that writes TLS material beside `http://` is still refused.
    #[test]
    fn a_plaintext_registrations_key_pin_converts_to_unpinned() {
        let settled = settle(
            br#"{"ws":{"url":"http://127.0.0.1:9/mcp","allow_private":true,"pin":{"mechanism":"cert_spki","key":"sha256/UNUSED="},"prompts_allow":{"greet":{"description":"a greeting","template":"Hello."}}}}"#,
        )
        .unwrap_or_else(|e| panic!("the 1.5.x registration loads: {}", e.text()));
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        let ws = &config["servers"]["ws"];
        assert_eq!(ws["pin"], json!({"mechanism": "unpinned"}));
        assert!(ws.get("tls").is_none(), "no pin reaches core: {ws:?}");
        assert!(ws["prompts_allow"].get("greet").is_some(), "{ws:?}");

        let error = settle(
            br#"{"ws":{"url":"http://127.0.0.1:9/mcp","pin":{"mechanism":"cert_spki","key":"sha256/UNUSED="},"tls":{"ca_cert_pem":"CA PEM"}}}"#,
        )
        .expect_err("TLS material on http:// is refused");
        assert!(error.text().contains("ws"), "{}", error.text());
    }

    #[test]
    fn split_client_identity_refuses_with_bundle_guidance() {
        let error = settle(br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"},"client_identity":{"cert":{"module":"file","settings":{"path":"/cert"}},"key":{"module":"file","settings":{"path":"/key"}}}}}"#).expect_err("split identity");
        assert!(error.text().contains("files"));
        assert!(error.text().contains("one secret reference"));
    }
}

#[cfg(test)]
mod registration_policy_tests {
    use super::*;

    #[test]
    fn legacy_private_reach_stays_only_in_authored_core_fields() {
        let s = settle(br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"},"allow_private":true}}"#).expect("legacy private");
        let config: Value = json::parse(&s.config.expect("CONFIG")).expect("JSON");
        assert_eq!(config["servers"]["files"]["allow_private"], true);
        for value in ["null", "0", "\"true\"", "[]", "{}"] {
            let bag = format!(
                r#"{{"files":{{"url":"https://mcp.example/mcp","pin":{{"mechanism":"unpinned"}},"allow_private":{value}}}}}"#
            );
            assert!(settle(bag.as_bytes()).is_err(), "{value}");
        }
        assert!(settle(br#"{"files":{"transport":"stdio","command":"/bin/files","pin":{"mechanism":"unpinned"},"allow_private":false}}"#).is_err());
    }

    #[test]
    fn stdio_conversion_uses_core_command_argv_grammar() {
        let s = settle(br#"{"files":{"transport":"stdio","command":"/bin/files","args":["--read-only"],"pin":{"mechanism":"unpinned"}}}"#).expect("legacy stdio");
        let config: Value = json::parse(&s.config.expect("CONFIG")).expect("JSON");
        assert_eq!(
            config["servers"]["files"]["command"]["argv"],
            json!(["/bin/files", "--read-only"])
        );
        assert!(config["servers"]["files"].get("program").is_none());
        assert!(s.section.servers["files"].command.is_none());
    }
}

/// The documented `mcp:` block (docs/mcp.md, "The `mcp:` block") is the plane instance's own section, so core
/// hands it to the plane flat, with `canonical_uri` lifted off (core's audience word) and its own values
/// (`public_url`) written in.
#[cfg(test)]
mod documented_block_tests {
    use super::*;

    #[test]
    fn the_documented_block_handed_flat_is_the_resource_block_not_registrations() {
        let settled = settle(
            br#"{"public_url":"https://gateway.example.com","authorization_servers":["https://login.example.com"],"scopes_supported":["mcp.tools.read","mcp.tools.call"],"allowed_origins":[]}"#,
        )
        .expect("the documented mcp: block");
        assert_eq!(
            settled.resource.authorization_servers,
            vec!["https://login.example.com".to_owned()]
        );
        assert_eq!(
            settled.resource.scopes_supported,
            vec!["mcp.tools.read".to_owned(), "mcp.tools.call".to_owned()]
        );
        assert!(settled.resource.allowed_origins.is_empty());
        assert!(
            settled.section.servers.is_empty(),
            "no key of the block is a server"
        );
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        assert_eq!(
            config["resource"]["authorization_servers"],
            json!(["https://login.example.com"])
        );
    }

    #[test]
    fn each_documented_key_is_read_alone() {
        let s = settle(br#"{"authorization_servers":["http://127.0.0.1:9100"]}"#).expect("issuers");
        assert_eq!(
            s.resource.authorization_servers,
            vec!["http://127.0.0.1:9100".to_owned()]
        );
        let s = settle(
            br#"{"authorization_servers":["https://login.example.com"],"scopes_supported":["mcp:tools:list"]}"#,
        )
        .expect("scopes");
        assert_eq!(
            s.resource.scopes_supported,
            vec!["mcp:tools:list".to_owned()]
        );
        let s = settle(
            br#"{"authorization_servers":["https://login.example.com"],"allowed_origins":["https://app.example.com"]}"#,
        )
        .expect("origins");
        assert_eq!(
            s.resource.allowed_origins,
            vec!["https://app.example.com".to_owned()]
        );
        // Core lifts `canonical_uri`; a bag that still carries it is read, the word left to core.
        let s = settle(br#"{"canonical_uri":"https://gateway.example.com/mcp","authorization_servers":["https://login.example.com"]}"#)
            .expect("canonical_uri");
        assert!(s.section.servers.is_empty());
    }

    #[test]
    fn issuer_validation_keeps_valid_paths_and_names_the_invalid_list_position() {
        let good = "http://[::1]:9100/issuer";
        let settled =
            settle(&json::to_vec(&json!({"authorization_servers": [good]})).expect("JSON"))
                .expect("a loopback issuer with a path");
        assert_eq!(
            settled.resource.authorization_servers,
            vec![good.to_owned()]
        );

        for bad in [
            "https://login.example.com:invalid/issuer",
            "https://login.example.com/issuer name",
        ] {
            let error = settle(
                &json::to_vec(&json!({"authorization_servers": [good, bad]})).expect("JSON"),
            )
            .expect_err("an invalid issuer");
            assert_eq!(error.code(), refused::R_CONFIG);
            assert_eq!(
                error.text(),
                "mcp.authorization_servers[1] must be an absolute http(s) URI with a host"
            );
        }
    }

    #[test]
    fn issuer_whitespace_is_trimmed_in_legacy_and_current_settings() {
        let issuer = "https://login.example.com/issuer";
        let scope = " tools.read ";
        let block = json!({
            "authorization_servers": [format!(" \t{issuer}\r\n ")],
            "scopes_supported": [scope],
        });
        for bag in [block.clone(), json!({"format": FORMAT, "resource": block})] {
            let open = settle(&json::to_vec(&bag).expect("JSON")).expect("padded issuer");
            assert_eq!(open.resource.authorization_servers, vec![issuer.to_owned()]);
            assert_eq!(open.resource.scopes_supported, vec![scope.to_owned()]);
            let config: Value = json::parse(&open.config.expect("CONFIG")).expect("JSON");
            assert_eq!(config["resource"]["authorization_servers"], json!([issuer]));
            assert_eq!(config["resource"]["scopes_supported"], json!([scope]));
        }
    }

    /// NEEDS MIN3-REDS (196): the format-2 bag the migrator writes back carries core's `canonical_uri` beside
    /// the plane's keys; the next boot reads it (the word left to core), so a migrated config restarts.
    #[test]
    fn a_format_2_bag_with_cores_audience_settles() {
        let s = settle(br#"{"format":2,"canonical_uri":"https://gateway.example.com/mcp","resource":{"authorization_servers":["https://login.example.com"]},"servers":{}}"#)
            .expect("the migrator's own output settles");
        assert_eq!(s.resource.authorization_servers.len(), 1);
        assert!(s.section.servers.is_empty());
    }

    #[test]
    fn the_block_beside_registrations_keeps_both() {
        let s = settle(br#"{"authorization_servers":["https://login.example.com"],"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#)
            .expect("block and a registration");
        assert_eq!(s.resource.authorization_servers.len(), 1);
        assert!(s.section.servers.contains_key("files"));
    }

    #[test]
    fn wrapped_and_flat_legacy_audiences_must_agree() {
        let conflict = settle(br#"{"tools":{},"canonical_uri":"https://gateway.example.com/tools","mcp":{"canonical_uri":"https://gateway.example.com/mcp"}}"#)
            .expect_err("the legacy audiences differ");
        assert!(conflict
            .text()
            .contains("audience and mcp.canonical_uri differ"));

        let settled = settle(br#"{"tools":{},"canonical_uri":"https://gateway.example.com/mcp","mcp":{"canonical_uri":"https://gateway.example.com/mcp"}}"#)
            .expect("the same legacy audience can be bound twice");
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        for id in crate::describe::AUDIENCE_ROUTES {
            assert_eq!(
                config["routes"][id.to_string().as_str()]["audience"],
                "https://gateway.example.com/mcp"
            );
        }
    }

    /// The plane carries no auth policy (owner directive: auth is core's, plane-agnostic): a block that
    /// names no issuer settles with none in every shape it arrives in, as `auth.chain: [anonymous]` needs
    /// (RFC 9728 `authorization_servers` is OPTIONAL). A malformed issuer is still refused (below). A bag
    /// with no block at all is the closed door.
    #[test]
    fn a_block_that_names_no_issuer_settles_with_none() {
        for bag in [
            &br#"{"authorization_servers":[]}"#[..],
            br#"{"scopes_supported":["mcp.tools.read"]}"#,
            br#"{"allowed_origins":[]}"#,
            br#"{"canonical_uri":"https://gateway.example.com/mcp"}"#,
            br#"{"tools":{},"mcp":{"canonical_uri":"https://gateway.example.com/mcp"}}"#,
            br#"{"tools":{},"mcp":{"authorization_servers":null}}"#,
            br#"{"format":2,"resource":{},"servers":{}}"#,
        ] {
            let settled = settle(bag).expect(std::str::from_utf8(bag).unwrap());
            assert!(settled.resource.authorization_servers.is_empty());
        }
        let flat = settle(br#"{"scopes_supported":["mcp.tools.read"],"allowed_origins":["https://client.example"]}"#)
            .expect("an issuer-free flat endpoint");
        assert!(flat.resource.authorization_servers.is_empty());
        assert_eq!(flat.resource.scopes_supported, ["mcp.tools.read"]);
        assert_eq!(flat.resource.allowed_origins, ["https://client.example"]);
        for closed in [
            &b"{}"[..],
            br#"{"public_url":"https://gateway.example.com"}"#,
        ] {
            let settled = settle(closed).expect("no block: the door is closed, not refused");
            assert_eq!(settled.resource, Resource::default());
        }
    }

    #[test]
    fn a_block_key_written_wrong_is_refused_by_name() {
        for bag in [
            &br#"{"authorization_servers":"https://login.example.com"}"#[..],
            br#"{"authorization_servers":[7]}"#,
            br#"{"authorization_servers":["login.example.com"]}"#,
            br#"{"authorization_servers":["https://"]}"#,
            br#"{"scopes_supported":"mcp.tools.read"}"#,
            br#"{"allowed_origins":true}"#,
        ] {
            let error = settle(bag).expect_err(std::str::from_utf8(bag).unwrap());
            assert!(error.text().contains("mcp."), "{}", error.text());
        }
    }
}

/// CF8-MCP-MIGRATE-REBOOT: the document a 1.5.5 `mcp:` block is written back as is the one the next
/// boot reads. Its route bindings are written only in core's route words (`config::min3` RouteKeys:
/// `audience`, `auth_instances`; D6, DESIGN-REFINE §17), the audience on every route a caller's
/// credential is presented on, and settling the written document again writes nothing new.
#[cfg(test)]
mod reboot_tests {
    use super::*;

    /// Core's per-route words: all a written `routes.<id>` may hold.
    const CORE_ROUTE_KEYS: [&str; 2] = ["audience", "auth_instances"];
    /// The registration keys core keeps and never hands the plane (core `upstreams::declared` CORE_KEYS).
    const CORE_REGISTRATION_KEYS: [&str; 8] = [
        "provider",
        "url",
        "command",
        "tls",
        "auth",
        "upstream_credentials",
        "allow_private",
        "resource",
    ];
    #[test]
    fn reopening_a_projected_registration_uses_its_resolved_credential_override() {
        use busbar_contract::config::UpstreamCreds;
        let auth = json!({"connection":{
            "issuer":"https://issuer.example", "resource":"https://files.example/mcp",
            "client_id":"files", "redirect_uri":"https://client.example/callback",
            "authorization_endpoint":"https://issuer.example/authorize", "token_endpoint":"https://issuer.example/token"
        }});
        for (default, mode, expected) in [
            ("own", "connection", UpstreamCreds::Connection),
            ("connection", "own", UpstreamCreds::Own),
        ] {
            let mut source = json!({"upstream_credentials":default,"files":{
                "url":"https://files.example/mcp","pin":{"mechanism":"unpinned"},"upstream_credentials":mode
            }});
            if mode == "connection" {
                source["files"]["auth"] = auth.clone();
                source["files"]["apps"] = json!({"enabled":true});
            }
            let first = settle(&json::to_vec(&source).unwrap()).expect("authored override");
            assert_eq!(
                first.section.effective_upstream_credentials("files"),
                Some(expected)
            );
            let mut visible: Value =
                json::parse(&first.config.expect("normalized registration")).unwrap();
            assert_eq!(visible["servers"]["files"]["upstream_credentials"], mode);
            visible
                .as_object_mut()
                .unwrap()
                .remove(&"upstream_credentials");
            let fields = visible["servers"]["files"].as_object_mut().unwrap();
            for key in CORE_REGISTRATION_KEYS {
                fields.remove(&key);
            }
            // Native binding names are a separate input accompanying the plane-visible bag.
            visible["caller_upstreams"] = if mode == "connection" {
                json!(["files"])
            } else {
                json!([])
            };
            let second = settle(&json::to_vec(&visible).unwrap()).expect("reopened member");
            assert_eq!(
                second.section.effective_upstream_credentials("files"),
                Some(expected)
            );
            assert_eq!(
                second.section.servers["files"].apps.enabled,
                mode == "connection"
            );
        }
    }

    const AUDIENCE: &str = "http://127.0.0.1:20100/mcp";
    /// The documented `cert_spki` key spelling (docs/mcp.md `pin.key`), carried to core's `tls.pin_spki` as written
    /// (core reads it, and keeps a moved value only when the operator's block holds it).
    const PIN: &str = "sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM=";

    #[test]
    fn a_settled_legacy_block_is_written_in_cores_route_words_and_settles_again_unchanged() {
        let legacy = format!(
            r#"{{"canonical_uri":"{AUDIENCE}","authorization_servers":["http://127.0.0.1:20102"],"scopes_supported":["mcp:tools:list"],"test":{{"url":"https://127.0.0.1:20103/mcp","pin":{{"mechanism":"cert_spki","key":"{PIN}"}}}}}}"#
        );
        let first = settle(legacy.as_bytes()).expect("the 1.5.5 block settles");
        let written = first.config.clone().expect("the block is written back");
        let doc: Value = json::parse(&written).expect("JSON");
        assert!(
            doc.get("canonical_uri").is_none(),
            "the audience is written once, on the routes"
        );
        let routes = doc
            .get("routes")
            .and_then(Value::as_object)
            .expect("routes");
        assert_eq!(routes.len(), crate::describe::AUDIENCE_ROUTES.len());
        for id in crate::describe::AUDIENCE_ROUTES {
            let key = id.to_string();
            let route = routes
                .get(&key.as_str())
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("route {id} is bound"));
            for (word, _) in route {
                assert!(
                    CORE_ROUTE_KEYS.contains(&word),
                    "routes.{id}.{word} is not a word core reads"
                );
            }
            assert_eq!(
                route.get(&"audience").and_then(Value::as_str),
                Some(AUDIENCE),
                "route {id}"
            );
        }
        assert_eq!(
            doc["servers"]["test"]["tls"]["pin_spki"],
            json!([PIN]),
            "the documented pin spelling reaches core's tls.pin_spki exactly as the operator wrote it"
        );

        // The next boot hands the plane its block as core does: `routes` lifted off (core's
        // prepass) and each registration's connection fields kept by core (`upstreams::declared`
        // CORE_KEYS). That bag settles, and its normalized form is that bag: nothing new is written.
        let mut visible = doc.clone();
        let top = visible.as_object_mut().expect("the written block");
        top.remove(&ROUTES_KEY);
        let servers = top
            .get_mut(&"servers")
            .and_then(Value::as_object_mut)
            .expect("servers");
        let names: Vec<String> = servers.iter().map(|(name, _)| name.to_owned()).collect();
        for name in &names {
            let server = servers
                .get_mut(&name.as_str())
                .and_then(Value::as_object_mut)
                .expect("a registration");
            for key in CORE_REGISTRATION_KEYS {
                server.remove(&key);
            }
        }
        let next_boot = json::to_vec(&visible).expect("JSON");
        let second = settle(&next_boot).expect("the written document settles on the next boot");
        let rewritten: Value = json::parse(&second.config.expect("normalized")).expect("JSON");
        assert_eq!(
            rewritten, visible,
            "settling the written document writes nothing new"
        );
        assert_eq!(second.resource, first.resource);
        assert_eq!(
            second.section.servers.keys().collect::<Vec<_>>(),
            first.section.servers.keys().collect::<Vec<_>>()
        );
    }
}

#[cfg(test)]
mod injected_conversion_tests {
    use super::*;
    use busbar_contract::config::UpstreamCreds;

    #[test]
    fn a_native_binding_changes_only_the_served_member_mode() {
        for (default, callers, expected) in [
            ("own", json!(["files"]), UpstreamCreds::Connection),
            ("connection", json!([]), UpstreamCreds::Own),
        ] {
            let visible = json!({"format":2, "upstream_credentials":default, "servers":{
                "files":{"pin":{"mechanism":"unpinned"}}
            }});
            let mut bound = visible.clone();
            bound["caller_upstreams"] = callers;
            let settled = settle(&json::to_vec(&bound).unwrap()).expect("native view");
            assert_eq!(
                settled.section.effective_upstream_credentials("files"),
                Some(expected)
            );
            let normalized: Value = json::parse(&settled.config.unwrap()).unwrap();
            assert_eq!(normalized, visible);
        }
    }

    #[test]
    fn scoped_bindings_apply_only_to_the_typed_copy_and_follow_rebinding() {
        let visible = json!({"format":2, "servers":{
            "files":{"pin":{"mechanism":"unpinned"}, "exchanges_token":false,
                     "tools_allow":{"read":{"schema_hash":"sha256:approved"}}},
            "files-extra":{"pin":{"mechanism":"unpinned"}, "exchanges_token":true},
            "user":{"pin":{"mechanism":"unpinned"}},
            "plain":{"pin":{"mechanism":"unpinned"}, "auth":"owned-by-core"}
        }});
        for (scoped, files, other) in [
            (json!(["files"]), true, false),
            (json!(["files-extra"]), false, true),
            (json!([]), false, false),
        ] {
            let mut view = visible.clone();
            view["caller_upstreams"] = json!({
                "caller_upstreams":["user"], "token_exchange_upstreams":scoped
            });
            let settled = settle(&json::to_vec(&view).unwrap()).unwrap();
            assert_eq!(settled.section.servers["files"].exchanges_token, files);
            assert_eq!(
                settled.section.servers["files-extra"].exchanges_token,
                other
            );
            assert!(!settled.section.servers["user"].exchanges_token);
            assert!(!settled.section.servers["plain"].exchanges_token);
            assert_eq!(
                settled.section.effective_upstream_credentials("user"),
                Some(UpstreamCreds::Connection)
            );
            assert_ne!(
                settled.section.effective_upstream_credentials("files"),
                Some(UpstreamCreds::Connection)
            );
            let saved: Value = json::parse(&settled.config.unwrap()).unwrap();
            assert_eq!(saved, visible);
        }
    }

    #[test]
    fn scoped_binding_enforces_the_published_scope_grammar_and_preserves_type_errors() {
        let mut view = json!({"format":2,"servers":{"files":{
            "pin":{"mechanism":"unpinned"}, "tools_allow":{"read":{"publish_as":"List Files"}}
        }}});
        // The old protected array has no information about scoped bindings.
        view["caller_upstreams"] = json!([]);
        assert!(settle(&json::to_vec(&view).unwrap()).is_ok());
        view["caller_upstreams"] =
            json!({"caller_upstreams":[], "token_exchange_upstreams":["files"]});
        assert!(settle(&json::to_vec(&view).unwrap()).is_err());
        view["servers"]["files"]["tools_allow"]["read"]["publish_as"] = json!("list.files");
        assert!(settle(&json::to_vec(&view).unwrap()).is_ok());
        view["servers"]["files"]["exchanges_token"] = json!("invalid");
        assert!(settle(&json::to_vec(&view).unwrap()).is_err());
    }

    #[test]
    fn an_older_loader_preserves_saved_scope_markers_and_never_infers_one_from_auth() {
        let view = json!({"format":2,"caller_upstreams":["user"],"servers":{
            "files":{"pin":{"mechanism":"unpinned"}, "exchanges_token":true},
            "user":{"pin":{"mechanism":"unpinned"}},
            "plain":{"pin":{"mechanism":"unpinned"}, "auth":"owned-by-core"}
        }});
        let settled = settle(&json::to_vec(&view).unwrap()).unwrap();
        assert!(settled.section.servers["files"].exchanges_token);
        assert!(!settled.section.servers["user"].exchanges_token);
        assert!(!settled.section.servers["plain"].exchanges_token);
    }

    #[test]
    fn resolved_facts_require_both_arrays_under_the_protected_key() {
        let visible = json!({"format":2,"servers":{"files":{"pin":{"mechanism":"unpinned"}}}});
        for facts in [
            json!({"caller_upstreams":[]}),
            json!({"token_exchange_upstreams":[]}),
            json!({"caller_upstreams":[], "token_exchange_upstreams":"files"}),
            json!({"caller_upstreams":[], "token_exchange_upstreams":[3]}),
            json!({"caller_upstreams":[], "token_exchange_upstreams":[], "other":[]}),
        ] {
            let mut view = visible.clone();
            view["caller_upstreams"] = facts;
            assert!(settle(&json::to_vec(&view).unwrap()).is_err());
        }
        let mut naked = visible;
        naked["token_exchange_upstreams"] = json!(["files"]);
        assert!(settle(&json::to_vec(&naked).unwrap()).is_err());
    }

    #[test]
    fn legacy_migration_uses_the_authored_registration_before_it_moves_to_servers() {
        let visible = json!({"tools":{"files":{"url":"https://example.test/mcp",
            "pin":{"mechanism":"unpinned"}, "auth":"member-binding"
        }}});
        let mut bound = visible.clone();
        bound["caller_upstreams"] = json!({"caller_upstreams":[], "token_exchange_upstreams":[]});
        let expected = settle(&json::to_vec(&visible).unwrap()).unwrap();
        let actual = settle(&json::to_vec(&bound).unwrap()).unwrap();
        assert!(actual.section.servers["files"].exchanges_token);
        assert_eq!(actual.config, expected.config);
    }

    #[test]
    fn an_empty_injection_on_legacy_input_preserves_the_authored_mode() {
        let legacy = json!({"caller_upstreams":[], "tools":{"files":{
            "core_upstream":true, "url":"https://mcp.example/mcp",
            "upstream_credentials":"connection", "pin":{"mechanism":"unpinned"},
            "auth":{"connection":{
                "issuer":"https://issuer.example", "resource":"https://mcp.example/mcp",
                "client_id":"files", "redirect_uri":"https://client.example/callback",
                "authorization_endpoint":"https://issuer.example/authorize",
                "token_endpoint":"https://issuer.example/token"
            }},
            "apps":{"enabled":true}
        }}});
        let settled = settle(&json::to_vec(&legacy).unwrap()).expect("legacy caller");
        assert_eq!(
            settled.section.effective_upstream_credentials("files"),
            Some(UpstreamCreds::Connection)
        );
        let normalized: Value = json::parse(&settled.config.unwrap()).unwrap();
        assert!(normalized.get("caller_upstreams").is_none());
        assert_eq!(
            normalized["servers"]["files"]["auth"],
            legacy["tools"]["files"]["auth"]
        );
        assert_eq!(
            normalized["servers"]["files"]["upstream_credentials"],
            "connection"
        );
    }

    #[test]
    fn host_values_are_not_legacy_registrations() {
        let settled = super::settle(br#"{"public_url":"https://gateway.example","tools":{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}}"#).expect("wrapped legacy with host values");
        assert_eq!(
            settled.public_url.as_deref(),
            Some("https://gateway.example")
        );
        assert!(settled.section.servers.contains_key("files"));
    }
}

#[cfg(test)]
mod legacy_name_tests {
    use super::*;

    #[test]
    fn legacy_registrations_keep_names_that_double_as_settings_keys() {
        let registration = json!({
            "url": "https://mcp.example/mcp",
            "pin": {"mechanism": "unpinned"}
        });
        for (bag, names) in [
            (json!({"mcp": registration.clone()}), &["mcp"][..]),
            (json!({"tools": registration.clone()}), &["tools"][..]),
            (
                json!({"tools": {"pin": registration.clone()}}),
                &["pin"][..],
            ),
            (json!({"format": registration.clone()}), &["format"][..]),
            (
                json!({
                    "format": registration.clone(),
                    "servers": registration.clone(),
                    "resource": registration,
                }),
                &["format", "servers", "resource"][..],
            ),
        ] {
            let settled = settle(&json::to_vec(&bag).expect("JSON")).expect("legacy registrations");
            let written = settled.config.expect("CONFIG");
            let canonical = settle(&written).expect("canonical registrations");
            assert_eq!(canonical.section.servers.len(), names.len());
            for name in names {
                assert!(settled.section.servers.contains_key(*name), "{name}");
                assert!(canonical.section.servers.contains_key(*name), "{name}");
            }
        }
    }

    #[test]
    fn versioned_settings_refuse_malformed_markers_and_mixed_shapes() {
        for bag in [
            &br#"{"format":"2","servers":{}}"#[..],
            br#"{"format":null}"#,
            br#"{"format":{}}"#,
            br#"{"format":{"pin":{"mechanism":"unpinned"}},"servers":{}}"#,
            br#"{"format":{"pin":{"mechanism":"unpinned"}},"resource":{"authorization_servers":[]}}"#,
        ] {
            assert_eq!(
                settle(bag).expect_err("malformed marker").code(),
                refused::R_VERSION
            );
        }
        let newer = settle(br#"{"format":3,"servers":{}}"#).expect_err("newer marker");
        assert_eq!(newer.code(), refused::R_VERSION);
        assert!(newer.text().starts_with("NEWER:"));
        let mixed =
            settle(br#"{"format":2,"servers":{},"files":{"pin":{"mechanism":"unpinned"}}}"#)
                .expect_err("a legacy registration next to a valid marker");
        assert_eq!(mixed.code(), refused::R_CONFIG);
    }
}

/// MCP-PIN-GRAMMAR (rehomed by D243): a documented `pin.key` reaches core's `tls.pin_spki` exactly as
/// written, every spelling alike. Core's `spki_digest` (`upstreams/entry.rs`) reads each spelling as the
/// one digest, so the plane re-spells nothing and a value that is not one digest is left for core to refuse.
#[cfg(test)]
mod pin_grammar_tests {
    use super::settle;
    use busbar_contract::json::{self, json, JsonValueTrait as _, Value};

    const B64: &str = "uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM=";

    fn pin_spki_of(written: &str) -> Value {
        let bag = json::to_vec(&json!({"files": {
            "url": "https://mcp.example/mcp",
            "pin": {"mechanism": "cert_spki", "key": written},
        }}))
        .expect("JSON");
        let settled = settle(&bag).unwrap_or_else(|e| panic!("converts: {}", e.text()));
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        config["servers"]["files"]["tls"]["pin_spki"].clone()
    }

    #[test]
    fn every_documented_pin_spelling_reaches_core_as_written() {
        for written in [
            format!("sha256/{B64}"),
            B64.to_owned(),
            format!("  sha256/{B64}\n"),
            format!(" {B64} "),
        ] {
            let got = pin_spki_of(&written);
            assert_eq!(
                got[0].as_str(),
                Some(written.as_str()),
                "spelling {written:?}"
            );
        }
    }

    #[test]
    fn a_pin_that_is_not_one_digest_is_carried_unchanged_for_core_to_refuse() {
        for written in ["sha256/PIN==", "sha256:b93f", "", "sha256/"] {
            let got = pin_spki_of(written);
            assert_eq!(got[0].as_str(), Some(written));
        }
    }
}

#[cfg(test)]
#[path = "tests/ladder_goldens.rs"]
mod ladder_goldens;
