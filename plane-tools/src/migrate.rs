// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` judges the plane's settings bag (IF 7.2, round 31; MIGRATE-ON-BOOT r41): every load path (boot,
//! reload, admin install) reads the bag here and hands back its normalized form through `Open::settled`.
//!
//! - a server's `url`, `tls` (CA, SPKI pin, client identity), stdio program (`command: {argv, env?, cwd?,
//!   pin?}`), `auth` and `allow_private` are core-owned fields inside `servers.<server>` (IF 12.18 round 21):
//!   core consumes them at the declared `/servers/*` path, and core keeps credential custody;
//! - the plane keeps what is protocol policy: the allow-lists (tools, prompts, resources, templates), asks,
//!   sampling bounds, the pin mechanism word, timeouts, transport word, hooks and the `resource` block's facts.
//!
//! The marker is `format`: `2` is current (normalized CONFIG is returned); anything newer is refused R_VERSION,
//! text starting NEWER, and nothing is written. A bag that carries settings but no `format` is refused
//! R_VERSION: there is no earlier shape to convert. A bag with no settings at all (empty, `null`, or only the
//! core-written `public_url`) is the empty current section.

use std::collections::BTreeSet;

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};

use crate::tools_config::ToolsCfg;

/// The settings format this plugin writes and reads as current.
pub(crate) const FORMAT: u64 = 2;

/// The `resource` block, as the plane keeps it (the audience is core's `public_url`; the facts the discovery
/// document states and the browser origins admitted beyond loopback stay).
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

/// The keys of the documented `resource` block (docs/mcp.md). `canonical_uri` is the audience, which is core's:
/// one still written is accepted and settled into core's `routes.<id>.audience` (CC-53), never kept in the bag.
const BLOCK_KEYS: [&str; 4] = [
    "canonical_uri",
    "authorization_servers",
    "scopes_supported",
    "allowed_origins",
];

/// The route bindings key inside `tools:`: core's (D6), never read by the plane.
const ROUTES_KEY: &str = "routes";

/// Take the block's `canonical_uri` off it: it is core's route audience, never the plane's.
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

/// Judge `bag` and normalize it.
///
/// # Errors
/// R_CONFIG naming the field; R_VERSION (NEWER...) for a `format` above [`FORMAT`], R_VERSION for a marker this
/// plugin does not know or for settings that carry none.
pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let trimmed = bag.trim_ascii();
    let mut top = if trimmed.is_empty() || trimmed == b"null" {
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
    match top.get(&"format").map(Value::as_u64) {
        Some(format) => current(top, format),
        // No settings at all (core writes `public_url` before every open): the empty current section.
        None if top.iter().all(|(key, _)| key == "public_url") => {
            top.insert("format", FORMAT);
            top.insert("servers", json!({}));
            current(top, Some(FORMAT))
        }
        None => Err(Fail::refused_because(
            refused::R_VERSION,
            format!(
                "the mcp plane's settings carry no `format`; write `format: {FORMAT}` with the registrations under `servers`"
            ),
        )),
    }
}

/// The section's text for `ToolsCfg`: reserved keys and the servers, one object.
fn parse_section(mut section: Map) -> Result<ToolsCfg, Fail> {
    // Core owns this opaque member of a registration. Keep it in CONFIG, but never deserialize it as plane
    // policy.
    for (name, value) in &mut section {
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(def) = value.as_object_mut() {
            def.remove(&"auth");
        }
    }
    // ToolsCfg reads each registration through the section split (a foreign YAML value): numbers reach
    // it through `parse_foreign`, in binary64, never as the facade's exact-number token map.
    let text = json::to_vec(&Value::from(section)).map_err(|e| config_error(e.to_string()))?;
    // The shape, then the plane's own rules outside serde (RULING E8): a refusal reaches the operator in the
    // plane's words, not the facade's fixed text.
    let cfg = ToolsCfg::read(&text).map_err(config_error)?;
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
        if name == ROUTES_KEY || section.insert(name, def).is_some() {
            return Err(config_error(format!(
                "servers.{name}: the name is reserved for a section key"
            )));
        }
    }
    Ok(Settled {
        config: Some(normalized),
        section: parse_section(section)?,
        public_url,
        resource,
    })
}

fn to_bytes(value: &Value) -> Result<Vec<u8>, Fail> {
    json::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_sdk::fail::failed::F_INTERNAL,
            format!("the mcp plane could not write its settings: {e}"),
        )
    })
}

#[cfg(test)]
mod declared_tests {
    use super::*;

    #[test]
    fn a_member_credential_override_beats_the_section_default_in_the_served_section() {
        use busbar_contract::config::UpstreamCreds;

        for default in [None, Some("own"), Some("connection")] {
            let mut bag = json!({
                "format": 2,
                "servers": {"files": {
                    "core_upstream": true,
                    "pin": {"mechanism": "unpinned"},
                    "upstream_credentials": "own"
                }}
            });
            if let Some(default) = default {
                bag.as_object_mut()
                    .expect("bag")
                    .insert("upstream_credentials", Value::from(default));
            }
            let first = settle(&json::to_vec(&bag).expect("JSON"))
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
    fn canonical_open_always_returns_normalized_config() {
        let settled = settle(br#"{"format":2,"servers":{"files":{"core_upstream":true,"pin":{"mechanism":"unpinned"}}}}"#).expect("visible bag");
        assert!(settled.config.is_some());
    }

    /// There is no earlier shape: settings that carry no `format` are refused by version, and nothing is
    /// written. A bag with no settings at all is the empty current section.
    #[test]
    fn settings_without_a_format_are_refused_and_no_settings_is_the_empty_section() {
        for bag in [
            &br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#[..],
            br#"{"servers":{}}"#,
            br#"{"authorization_servers":["https://login.example.com"]}"#,
        ] {
            let error = settle(bag).expect_err(std::str::from_utf8(bag).unwrap());
            assert!(error.text().contains("`format`"), "{}", error.text());
        }
        for empty in [
            &b""[..],
            b"null",
            b"{}",
            br#"{"public_url":"https://gateway.example.com"}"#,
        ] {
            let settled = settle(empty).expect(std::str::from_utf8(empty).unwrap());
            assert!(settled.section.servers.is_empty());
            assert_eq!(settled.resource, Resource::default());
            let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
            assert_eq!(config, json!({"format": 2, "servers": {}}));
        }
    }

    /// MCP-CORE-TLS: a registration written in core's TLS grammar is kept in the bag exactly as written: every
    /// pin, the operator CA and the client certificate. None is dropped, re-spelled or widened.
    #[test]
    fn cores_tls_grammar_reaches_core_exactly_as_written() {
        const HEX: &str = "b93f9e171af474b0ef67011fbf85ab5a0ad642c87103802cc326d4dc7c405893";
        const B64: &str = "sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM=";
        let written_tls = |server: Value| -> Value {
            let bag =
                json::to_vec(&json!({"format": 2, "servers": {"files": server}})).expect("JSON");
            let settled = settle(&bag).unwrap_or_else(|e| panic!("settles: {}", e.text()));
            let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
            config["servers"]["files"]["tls"].clone()
        };
        let tls = written_tls(json!({
            "url": "https://mcp.example/mcp",
            "pin": {"mechanism": "cert_spki"},
            "tls": {"pin_spki": [HEX, B64], "trust": "CA PEM"}
        }));
        assert_eq!(tls, json!({"pin_spki": [HEX, B64], "trust": "CA PEM"}));

        let tls = written_tls(json!({
            "url": "https://mcp.example/mcp",
            "pin": {"mechanism": "mtls"},
            "tls": {"pin_spki": [HEX], "client_identity": {"module": "file", "settings": {"path": "/client.pem"}}}
        }));
        assert_eq!(
            tls["client_identity"],
            json!({"module": "file", "settings": {"path": "/client.pem"}})
        );
        assert_eq!(tls["pin_spki"], json!([HEX]));
    }
}

/// The documented `resource` block (docs/mcp.md): the facts the discovery document states.
#[cfg(test)]
mod documented_block_tests {
    use super::*;

    #[test]
    fn each_documented_key_is_read_alone() {
        let s = settle(
            br#"{"format":2,"resource":{"authorization_servers":["http://127.0.0.1:9100"]}}"#,
        )
        .expect("issuers");
        assert_eq!(
            s.resource.authorization_servers,
            vec!["http://127.0.0.1:9100".to_owned()]
        );
        let s = settle(
            br#"{"format":2,"resource":{"authorization_servers":["https://login.example.com"],"scopes_supported":["mcp:tools:list"]}}"#,
        )
        .expect("scopes");
        assert_eq!(
            s.resource.scopes_supported,
            vec!["mcp:tools:list".to_owned()]
        );
        let s = settle(
            br#"{"format":2,"resource":{"authorization_servers":["https://login.example.com"],"allowed_origins":["https://app.example.com"]}}"#,
        )
        .expect("origins");
        assert_eq!(
            s.resource.allowed_origins,
            vec!["https://app.example.com".to_owned()]
        );
        // `canonical_uri` is core's audience: a block that still carries it is read, the word left to core.
        let s = settle(br#"{"format":2,"resource":{"canonical_uri":"https://gateway.example.com/mcp","authorization_servers":["https://login.example.com"]}}"#)
            .expect("canonical_uri");
        assert!(s.section.servers.is_empty());
    }

    #[test]
    fn issuer_validation_keeps_valid_paths_and_names_the_invalid_list_position() {
        let good = "http://[::1]:9100/issuer";
        let settled = settle(
            &json::to_vec(
                &json!({"format": FORMAT, "resource": {"authorization_servers": [good]}}),
            )
            .expect("JSON"),
        )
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
                &json::to_vec(
                    &json!({"format": FORMAT, "resource": {"authorization_servers": [good, bad]}}),
                )
                .expect("JSON"),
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
    fn issuer_whitespace_is_trimmed_in_current_settings() {
        let issuer = "https://login.example.com/issuer";
        let scope = " tools.read ";
        let block = json!({
            "authorization_servers": [format!(" \t{issuer}\r\n ")],
            "scopes_supported": [scope],
        });
        for bag in [json!({"format": FORMAT, "resource": block})] {
            let open = settle(&json::to_vec(&bag).expect("JSON")).expect("padded issuer");
            assert_eq!(open.resource.authorization_servers, vec![issuer.to_owned()]);
            assert_eq!(open.resource.scopes_supported, vec![scope.to_owned()]);
            let config: Value = json::parse(&open.config.expect("CONFIG")).expect("JSON");
            assert_eq!(config["resource"]["authorization_servers"], json!([issuer]));
            assert_eq!(config["resource"]["scopes_supported"], json!([scope]));
        }
    }

    /// NEEDS MIN3-REDS (196): a format-2 bag carrying core's `canonical_uri` beside the plane's keys is read (the
    /// word left to core), so such a config restarts.
    #[test]
    fn a_format_2_bag_with_cores_audience_settles() {
        let s = settle(br#"{"format":2,"canonical_uri":"https://gateway.example.com/mcp","resource":{"authorization_servers":["https://login.example.com"]},"servers":{}}"#)
            .expect("the bag settles");
        assert_eq!(s.resource.authorization_servers.len(), 1);
        assert!(s.section.servers.is_empty());
    }

    #[test]
    fn the_block_beside_registrations_keeps_both() {
        let s = settle(br#"{"format":2,"resource":{"authorization_servers":["https://login.example.com"]},"servers":{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}}"#)
            .expect("block and a registration");
        assert_eq!(s.resource.authorization_servers.len(), 1);
        assert!(s.section.servers.contains_key("files"));
    }

    /// The two places a format-2 bag may still state the audience (beside the bag, inside its `resource`
    /// block) must agree. The legacy `tools:`/`mcp:` roots this test once used are refused by `format` since bc3fee2b.
    #[test]
    fn the_bag_and_block_audiences_must_agree() {
        let conflict = settle(br#"{"format":2,"canonical_uri":"https://gateway.example.com/tools","resource":{"canonical_uri":"https://gateway.example.com/mcp"}}"#)
            .expect_err("the audiences differ");
        assert!(conflict
            .text()
            .contains("audience and mcp.canonical_uri differ"));

        let settled = settle(br#"{"format":2,"canonical_uri":"https://gateway.example.com/mcp","resource":{"canonical_uri":"https://gateway.example.com/mcp"}}"#)
            .expect("the same audience can be bound twice");
        let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
        for id in crate::describe::AUDIENCE_ROUTES {
            assert_eq!(
                config["routes"][id.to_string().as_str()]["audience"],
                "https://gateway.example.com/mcp"
            );
        }
    }

    /// The plane carries no auth policy (owner directive: auth is core's, plane-agnostic): a block that
    /// names no issuer settles with none, as `auth.chain: [anonymous]` needs (RFC 9728
    /// `authorization_servers` is OPTIONAL). A malformed issuer is still refused (below). A bag with no
    /// block at all is the closed door.
    #[test]
    fn a_block_that_names_no_issuer_settles_with_none() {
        for bag in [
            &br#"{"format":2,"resource":{"authorization_servers":[]}}"#[..],
            br#"{"format":2,"resource":{"scopes_supported":["mcp.tools.read"]}}"#,
            br#"{"format":2,"resource":{"allowed_origins":[]}}"#,
            br#"{"format":2,"resource":{"authorization_servers":null}}"#,
            br#"{"format":2,"canonical_uri":"https://gateway.example.com/mcp"}"#,
            br#"{"format":2,"resource":{},"servers":{}}"#,
        ] {
            let settled = settle(bag).expect(std::str::from_utf8(bag).unwrap());
            assert!(settled.resource.authorization_servers.is_empty());
        }
        // The pre-format-2 flat spelling is gone (bc3fee2b); the same issuer-free endpoint is a format-2 block.
        let flat = settle(br#"{"format":2,"resource":{"scopes_supported":["mcp.tools.read"],"allowed_origins":["https://client.example"]}}"#)
            .expect("an issuer-free endpoint block");
        assert!(flat.resource.authorization_servers.is_empty());
        assert_eq!(flat.resource.scopes_supported, ["mcp.tools.read"]);
        assert_eq!(flat.resource.allowed_origins, ["https://client.example"]);
        for closed in [
            &b"{}"[..],
            br#"{"public_url":"https://gateway.example.com"}"#,
            br#"{"format":2,"servers":{}}"#,
        ] {
            let settled = settle(closed).expect("no block: the door is closed, not refused");
            assert_eq!(settled.resource, Resource::default());
        }
    }

    #[test]
    fn a_block_key_written_wrong_is_refused_by_name() {
        for block in [
            &br#"{"authorization_servers":"https://login.example.com"}"#[..],
            br#"{"authorization_servers":[7]}"#,
            br#"{"authorization_servers":["login.example.com"]}"#,
            br#"{"authorization_servers":["https://"]}"#,
            br#"{"scopes_supported":"mcp.tools.read"}"#,
            br#"{"allowed_origins":true}"#,
        ] {
            let block: Value = json::parse(block).expect("JSON");
            let bag = json::to_vec(&json!({"format": 2, "resource": block})).expect("JSON");
            let error = settle(&bag).expect_err(std::str::from_utf8(&bag).unwrap());
            assert!(error.text().contains("mcp."), "{}", error.text());
        }
    }
}

/// CF8-MCP-MIGRATE-REBOOT: the document a format-2 block stating `canonical_uri` is written back as is the one
/// the next boot reads. Its route bindings are written only in core's route words (`config::min3` RouteKeys:
/// `audience`, `auth_instances`; D6, DESIGN-REFINE §17), the audience on every route a caller's credential is
/// presented on, and settling the written document again writes nothing new.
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
            // Format 2 (the pre-format-2 flat section is refused since bc3fee2b): a per-user connection is a
            // core-owned registration.
            let mut source = json!({"format":2,"upstream_credentials":default,"servers":{"files":{
                "url":"https://files.example/mcp","pin":{"mechanism":"unpinned"},"upstream_credentials":mode
            }}});
            if mode == "connection" {
                source["servers"]["files"]["auth"] = auth.clone();
                source["servers"]["files"]["apps"] = json!({"enabled":true});
                source["servers"]["files"]["core_upstream"] = json!(true);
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
            // Core consumed every `upstream_credentials` word; the binding list is all the plane reads. A
            // member it names is a connection; one it does not name is no connection (core holds which
            // mode), and an unmarked member is the default, `own`.
            assert_eq!(
                second
                    .section
                    .effective_upstream_credentials("files")
                    .unwrap_or_default(),
                expected
            );
            assert_eq!(
                second.section.servers["files"].apps.enabled,
                mode == "connection"
            );
        }
    }

    const AUDIENCE: &str = "http://127.0.0.1:20100/mcp";
    /// A `tls.pin_spki` entry, carried to core as written.
    const PIN: &str = "sha256/uT+eFxr0dLDvZwEfv4WrWgrWQshxA4AswybU3HxAWJM=";

    #[test]
    fn a_settled_audience_is_written_in_cores_route_words_and_settles_again_unchanged() {
        let bag = format!(
            r#"{{"format":2,"canonical_uri":"{AUDIENCE}","resource":{{"authorization_servers":["http://127.0.0.1:20102"],"scopes_supported":["mcp:tools:list"]}},"servers":{{"test":{{"url":"https://127.0.0.1:20103/mcp","pin":{{"mechanism":"cert_spki"}},"tls":{{"pin_spki":["{PIN}"]}}}}}}}}"#
        );
        let first = settle(bag.as_bytes()).expect("the block settles");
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
            "the pin reaches core's tls.pin_spki exactly as the operator wrote it"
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

/// The current format through the real describe/check/open entry points (DESIGN-REFINE M3, M6; MG-5): the
/// formats describe declares, a marker above current or one never shipped refused by version, and `check`
/// (the dry run) writing the same CONFIG and CORE_CFG records `open` writes for a current bag.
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
}

#[cfg(test)]
mod check_open_tests {
    use super::*;

    /// A current bag: the resource facts, the audience on core's routes and one registration.
    const CURRENT_BAG: &[u8] = br#"{"format":2,"resource":{"allowed_origins":["https://app.example.com"],"authorization_servers":["https://auth.example.com"],"scopes_supported":["tools.read"]},"routes":{"2":{"audience":"https://gateway.example.com/mcp"},"3":{"audience":"https://gateway.example.com/mcp"},"4":{"audience":"https://gateway.example.com/mcp"}},"servers":{"files":{"core_upstream":true,"pin":{"mechanism":"unpinned"}}}}"#;

    #[test]
    fn a_current_bag_is_written_as_it_is_every_time() {
        let first = settle(CURRENT_BAG).expect("a current bag reads");
        assert_eq!(first.config.as_deref(), Some(CURRENT_BAG));
        let again = settle(CURRENT_BAG).expect("a current bag reads");
        assert_eq!(first.config, again.config);
    }

    #[test]
    fn a_marker_above_current_is_refused_newer_and_writes_nothing() {
        let newer = FORMAT.saturating_add(1);
        let bag = format!(r#"{{"format":{newer}}}"#);
        let fail = settle(bag.as_bytes()).expect_err("a newer bag is refused");
        assert_eq!(fail.code(), refused::R_VERSION);
        assert!(fail.text().starts_with("NEWER"), "{}", fail.text());
        assert_eq!(
            settle(br#"{"format":1}"#)
                .expect_err("format 1 never shipped")
                .code(),
            refused::R_VERSION
        );
    }

    // Exercise the real describe/check/open entry points, including CONFIG and CORE_CFG framing.
    #[test]
    fn declared_formats_and_check_records_match_open_for_a_current_bag() {
        use busbar_plugin_sdk::host::{Host, HostFns};
        use busbar_plugin_sdk::plugin::__rt::{
            host::{OpenAnswer, OutLease},
            image::Admitted,
            kind,
        };
        use busbar_plugin_sdk::plugin::OPEN_DRY_RUN;
        use busbar_plugin_sdk::records::{tag, Records, FMT_CHECK_SETTLES};
        use busbar_plugin_sdk::types::Status;

        static HOST: Host = Host::new(
            0,
            HostFns {
                now: None,
                mono: None,
                random: None,
                crypto: None,
                log: None,
                log_level: None,
                grow: None,
                deployment: None,
                service: None,
            },
        );
        let image = Admitted::linked(&crate::PLUGIN).expect("linked plane");
        let mut out = OutLease::new(vec![0; 65536], 65536).expect("answer storage");
        assert_eq!(image.describe(&HOST, &mut out), Status::OK);
        let formats = out.with_answer(|bytes| {
            Records::new(bytes)
                .map(|r| r.expect("describe record"))
                .find(|r| r.tag == tag::D_FORMATS)
                .expect("D_FORMATS")
                .body
                .to_vec()
        });
        let words: Vec<u32> = formats
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().expect("format word")))
            .collect();
        assert_eq!(
            words,
            vec![
                u32::try_from(FORMAT).unwrap(),
                0,
                0,
                0,
                FMT_CHECK_SETTLES,
                0
            ]
        );

        let records = |bytes: &[u8]| -> Vec<(u16, Vec<u8>)> {
            Records::new(bytes)
                .map(|r| r.expect("settled record"))
                .filter(|r| matches!(r.tag, tag::CONFIG | tag::CORE_CFG))
                .map(|r| (r.tag, r.body.to_vec()))
                .collect()
        };
        let mut checked = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, CURRENT_BAG.to_vec(), OPEN_DRY_RUN, &mut checked)
        else {
            panic!("check must perform no I/O")
        };
        assert_eq!(status, Status::OK, "check");
        assert!(instance.is_none());
        let mut opened = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, CURRENT_BAG.to_vec(), 0, &mut opened)
        else {
            panic!("opening a current bag needs no I/O")
        };
        assert_eq!(status, Status::OK, "open");
        assert!(instance.is_some());
        assert_eq!(checked.with_answer(records), opened.with_answer(records));
        drop(instance);
    }
}

#[cfg(test)]
mod versioned_marker_tests {
    use super::*;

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
