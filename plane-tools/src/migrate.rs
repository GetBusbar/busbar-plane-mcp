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

use busbar_contract::json::{
    self, json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Map, Value,
};
use busbar_plugin_abi::fail::{refused, Fail};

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
    uri.strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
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
    let authorization_servers = string_list(
        map.get(&"authorization_servers"),
        "mcp.authorization_servers",
    )?;
    if let Some(entry) = authorization_servers.iter().find(|entry| !issuer(entry)) {
        return Err(config_error(format!(
            "mcp.authorization_servers: the entry `{entry}` is not an absolute http(s) URI"
        )));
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
    let cfg = json::parse_foreign::<ToolsCfg>(&text).map_err(|e| config_error(e.to_string()))?;
    crate::tools_config::validate_published_names(&cfg).map_err(config_error)?;
    Ok(cfg)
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
    let normalized = to_bytes(&Value::from(top.clone()))?;
    top.remove(&"format");
    // Core's route bindings (D6, incl. the audience): read by core, never by the plane.
    top.remove(&ROUTES_KEY);
    let resource = resource_of(top.remove(&"resource").as_ref())?;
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
    let mut section = top;
    for (name, def) in &servers {
        check_name(name)?;
        if name == ROUTES_KEY || section.insert(name, def.clone()).is_some() {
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
            busbar_plugin_abi::fail::failed::F_INTERNAL,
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
        use busbar_plugin_abi::host::{Host, HostFns};
        use busbar_plugin_abi::plugin::__rt::{
            host::{OpenAnswer, OutLease},
            image::Admitted,
            kind,
        };
        use busbar_plugin_abi::plugin::OPEN_DRY_RUN;
        use busbar_plugin_abi::records::{tag, Records, FMT_CHECK_SETTLES};
        use busbar_plugin_abi::types::Status;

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
