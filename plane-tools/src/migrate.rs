// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Validates and normalizes the plane's settings bag across boot, reload, and install.
//! Core owns transport/TLS/stdio/auth fields under `servers.*`; the plane owns protocol policy and `resource`.

use std::collections::BTreeSet;

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json::{self, json, Map, Value};
crate::use_json_traits!(JsonContainerTrait, JsonValueMutTrait, JsonValueTrait);

fn into_object(mut value: Value) -> Option<Map> {
    value.as_object_mut().map(std::mem::take)
}

use crate::tools_config::ToolsCfg;

pub(crate) const FORMAT: u64 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Resource {
    pub authorization_servers: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub allowed_origins: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Settled {
    pub config: Option<Vec<u8>>,
    pub section: ToolsCfg,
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

/// Documented `resource` keys; `canonical_uri` is normalized into `routes.<id>.audience` for core.
const BLOCK_KEYS: [&str; 4] = [
    "canonical_uri",
    "authorization_servers",
    "scopes_supported",
    "allowed_origins",
];

const ROUTES_KEY: &str = "routes";

fn audience_of(block: &mut Value) -> Result<Option<String>, Fail> {
    let Some(map) = block.as_object_mut() else {
        return Err(config_error("mcp: must be a mapping"));
    };
    audience_in(map)
}

fn audience_in(map: &mut Map) -> Result<Option<String>, Fail> {
    let Some(uri) = map.remove("canonical_uri").filter(|uri| !uri.is_null()) else {
        return Ok(None);
    };
    let uri = uri
        .as_str()
        .ok_or_else(|| config_error("mcp.canonical_uri must be a string"))?
        .trim();
    check_audience(uri)?;
    Ok(Some(uri.to_owned()))
}

/// The audience is compared for equality with a token's `aud`, so a value that cannot name this
/// deployment's endpoint refuses boot instead of refusing every caller.
fn check_audience(uri: &str) -> Result<(), Fail> {
    use crate::tool_claims::DEFAULT_MOUNT;

    if uri.is_empty() {
        return Err(config_error("mcp.canonical_uri is required"));
    }
    if uri.contains(['?', '#']) {
        return Err(config_error(format!(
            "mcp.canonical_uri `{uri}` carries a query or fragment"
        )));
    }
    if !issuer(uri) {
        return Err(config_error(format!(
            "mcp.canonical_uri `{uri}` is not an absolute http(s) URI"
        )));
    }
    let path = uri
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .unwrap_or_default()
        .trim_end_matches('/');
    if path.is_empty() {
        return Err(config_error(format!(
            "mcp.canonical_uri `{uri}` has no path"
        )));
    }
    if path != DEFAULT_MOUNT {
        return Err(config_error(format!(
            "mcp.canonical_uri `{uri}` names the path `{path}`, but the MCP endpoint is served only at `{DEFAULT_MOUNT}`"
        )));
    }
    Ok(())
}

/// Bind `audience` onto each credentialed route, refusing conflicting existing values.
fn bind_audience(routes: &mut Map, audience: &str) -> Result<(), Fail> {
    for id in crate::describe::AUDIENCE_ROUTES {
        let key = id.to_string();
        if routes.get(key.as_str()).is_none() {
            routes.insert(key.clone(), json!({}));
        }
        let Some(route) = routes.get_mut(key.as_str()).and_then(Value::as_object_mut) else {
            return Err(config_error(format!("routes.{key} must be a mapping")));
        };
        match route.get("audience").map(Value::as_str) {
            None => {
                route.insert(String::from("audience"), Value::from(audience));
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

fn routes_of(top: &mut Map) -> Result<Map, Fail> {
    match top.remove(ROUTES_KEY) {
        None => Ok(Map::new()),
        Some(routes) if routes.is_null() => Ok(Map::new()),
        Some(routes) => {
            into_object(routes).ok_or_else(|| config_error("routes: must be a mapping"))
        }
    }
}

/// RFC 9728 issuer identifier: absolute http(s) URI with explicit authority and no query or fragment.
fn issuer(uri: &str) -> bool {
    // Check the written authority before URL parsing, which can repair missing authority separators.
    uri.strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| !authority.is_empty())
        && !uri
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b' ' | b'\\' | b'?' | b'#'))
        && url::Url::parse(uri).is_ok_and(|url| {
            url.host_str().is_some() && url.query().is_none() && url.fragment().is_none()
        })
}

fn resource_of(block: Option<&Value>) -> Result<Resource, Fail> {
    let Some(block) = block.filter(|b| !b.is_null()) else {
        return Ok(Resource::default());
    };
    let Some(map) = block.as_object() else {
        return Err(config_error("mcp: must be a mapping"));
    };
    for (key, _) in map {
        let key: &str = AsRef::<str>::as_ref(key);
        if !BLOCK_KEYS.contains(&key) {
            return Err(config_error(format!("mcp: unknown key `{key}`")));
        }
    }
    let mut authorization_servers = string_list(
        map.get("authorization_servers"),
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
    let scopes_supported = string_list(map.get("scopes_supported"), "mcp.scopes_supported")?;
    let allowed_origins = string_list(map.get("allowed_origins"), "mcp.allowed_origins")?;
    // RFC 9728 makes `authorization_servers` optional; omitting it is valid for unauthenticated deployments.
    Ok(Resource {
        authorization_servers,
        scopes_supported,
        allowed_origins,
    })
}

/// Two written values of one key, padding around an issuer aside (settling trims it).
fn same_facts(a: &Value, b: &Value) -> bool {
    match (a.as_array(), b.as_array()) {
        (Some(a), Some(b)) => {
            a.len() == b.len()
                && a.iter().zip(b.iter()).all(|(a, b)| {
                    a.as_str().map(str::trim_ascii) == b.as_str().map(str::trim_ascii)
                })
        }
        _ => a == b,
    }
}

/// Read the top-level `mcp:` block, which core copies into the bag under its own name or as
/// `endpoint` ([`crate::describe::ADOPTED_ROOTS`]), as `resource`. Returns whether one was written.
fn lift_endpoint(top: &mut Map) -> Result<bool, Fail> {
    let mut lifted = false;
    for key in ["mcp", "endpoint"] {
        let Some(block) = top.remove(key).filter(|block| !block.is_null()) else {
            continue;
        };
        let block = into_object(block).ok_or_else(|| config_error("mcp: must be a mapping"))?;
        if block.get("canonical_uri").is_none_or(Value::is_null) {
            return Err(config_error("mcp.canonical_uri is required"));
        }
        let mut resource = match top.remove("resource").filter(|held| !held.is_null()) {
            None => Map::new(),
            Some(held) => {
                into_object(held).ok_or_else(|| config_error("resource: must be a mapping"))?
            }
        };
        for (name, value) in &block {
            let name: &str = AsRef::<str>::as_ref(name);
            if let Some(held) = resource.get(name) {
                if !same_facts(held, value) {
                    return Err(config_error(format!(
                        "mcp.{name} and tools.resource.{name} differ; write the endpoint's facts once"
                    )));
                }
                continue;
            }
            resource.insert(String::from(name), value.clone());
        }
        top.insert(String::from("resource"), Value::from(resource));
        lifted = true;
    }
    Ok(lifted)
}

pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let trimmed = bag.trim_ascii();
    let mut top = if trimmed.is_empty() || trimmed == b"null" {
        Map::new()
    } else {
        match json::parse_value(trimmed).map(into_object) {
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
    let _lifted = lift_endpoint(&mut top)?;
    match top.get("format").map(Value::as_u64) {
        Some(format) => current(top, format),
        None => {
            if !top.contains_key("servers")
                && top.iter().all(|(key, _)| {
                    matches!(
                        AsRef::<str>::as_ref(key),
                        "public_url" | "caller_upstreams" | "resource"
                    )
                })
            {
                top.insert(String::from("servers"), json!({}));
            }
            current(top, Some(FORMAT))
        }
    }
}

fn parse_section(mut section: Map) -> Result<ToolsCfg, Fail> {
    // Core owns `auth`; keep it in CONFIG, strip it before plane policy parsing.
    for (name, value) in &mut section {
        let name: &str = AsRef::<str>::as_ref(name);
        if matches!(name, "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(def) = value.as_object_mut() {
            def.remove("auth");
        }
    }
    let text = json::to_vec(&Value::from(section)).map_err(|e| config_error(e.to_string()))?;
    // Validate outside serde so refusals report plane diagnostics rather than generic serde errors.
    let cfg = ToolsCfg::read(&text).map_err(config_error)?;
    crate::tools_config::validate_published_names(&cfg).map_err(config_error)?;
    Ok(cfg)
}

/// Loader-injected binding list (legacy array covers caller bindings only; object adds scoped bindings).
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
    top.remove("caller_upstreams")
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
    // Core injects `public_url` before open; strip it so it is not persisted in plane CONFIG.
    top.remove("public_url");
    // Lift RFC 8707 `canonical_uri` into core's `routes.<id>.audience` on all credentialed routes.
    let mut audiences = Vec::new();
    if let Some(audience) = audience_in(&mut top)? {
        audiences.push(audience);
    }
    if let Some(resource) = top.get_mut("resource").filter(|r| r.is_object()) {
        if let Some(audience) = audience_of(resource)? {
            audiences.push(audience);
        }
    }
    if !audiences.is_empty() {
        let mut routes = routes_of(&mut top)?;
        for audience in &audiences {
            bind_audience(&mut routes, audience)?;
        }
        top.insert(String::from(ROUTES_KEY), Value::from(routes));
    }
    let resource = resource_of(top.get("resource"))?;
    if let Some(issuers) = top
        .get_mut("resource")
        .and_then(|block| block.get_mut("authorization_servers"))
        .filter(|issuers| issuers.is_array())
    {
        *issuers = json!(resource.authorization_servers);
    }
    let normalized = to_bytes(&Value::from(top.clone()))?;
    top.remove("format");
    top.remove(ROUTES_KEY);
    top.remove("resource");
    let servers = match top.remove("servers") {
        None => Map::new(),
        Some(servers) if servers.is_null() => Map::new(),
        Some(servers) => {
            into_object(servers).ok_or_else(|| config_error("servers: must be a mapping"))?
        }
    };
    if let Some(unknown) = top
        .iter()
        .map(|(k, _)| AsRef::<str>::as_ref(k))
        .find(|k| !matches!(*k, "hooks" | "upstream_credentials"))
    {
        return Err(config_error(format!(
            "the mcp plane's settings: unknown key `{unknown}`"
        )));
    }
    let connection_default =
        top.get("upstream_credentials").and_then(Value::as_str) == Some("connection");
    let mut section = top;
    for (name, def) in &servers {
        let name: &str = AsRef::<str>::as_ref(name);
        check_name(name)?;
        // Project the native binding only onto the typed policy copy. CONFIG must leave the
        // consumed registration fields absent so core can reattach the original values.
        let mut def = def.clone();
        if let (Some(UpstreamBindings::Resolved { scoped, .. }), Some(fields)) =
            (&bindings, def.as_object_mut())
        {
            // A resolved list supersedes a saved boolean, including after a binding changes.
            // Preserve malformed authored values for the ordinary typed diagnostic.
            if fields.get("exchanges_token").is_none_or(Value::is_boolean) {
                fields.insert(
                    String::from("exchanges_token"),
                    Value::from(scoped.contains(name)),
                );
            }
        }
        if let (Some(bindings), Some(fields)) = (&bindings, def.as_object_mut()) {
            if bindings.callers().contains(name) {
                // The binding supplies ownership for an unmarked provider reference. Leave a
                // malformed authored marker in place for the ordinary typed validation.
                if fields
                    .get("core_upstream")
                    .is_none_or(|value| value.as_bool().is_some())
                {
                    fields.insert(String::from("core_upstream"), Value::from(true));
                }
                fields.insert(
                    String::from("upstream_credentials"),
                    Value::from("connection"),
                );
            } else if fields
                .get("upstream_credentials")
                .and_then(Value::as_str)
                .map_or(connection_default, |mode| mode == "connection")
            {
                fields.insert(String::from("upstream_credentials"), Value::from("own"));
            }
        }
        if matches!(name, ROUTES_KEY | "hooks" | "upstream_credentials")
            || section.insert(String::from(name), def).is_some()
        {
            return Err(config_error(format!(
                "servers.{name}: the name is reserved for a section key"
            )));
        }
    }
    Ok(Settled {
        config: Some(normalized),
        section: parse_section(section)?,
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
        use busbar_plugin_sdk::config::UpstreamCreds;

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
                    .insert(String::from("upstream_credentials"), Value::from(default));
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

    #[test]
    fn settings_without_a_format_settle_under_servers_and_refuse_unknown_top_level_keys() {
        for bag in [
            &br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#[..],
            br#"{"authorization_servers":["https://login.example.com"]}"#,
        ] {
            let error = settle(bag).expect_err(std::str::from_utf8(bag).unwrap());
            assert_eq!(error.code(), refused::R_CONFIG, "{}", error.text());
            assert!(error.text().contains("unknown key"), "{}", error.text());
        }
        for bag in [
            &br#"{"servers":{}}"#[..],
            br#"{"servers":{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}}"#,
            br#"{"resource":{"authorization_servers":["https://login.example.com"]}}"#,
        ] {
            let settled = settle(bag)
                .unwrap_or_else(|e| panic!("{}: {e:?}", std::str::from_utf8(bag).unwrap()));
            let written = settled.config.expect("CONFIG");
            let again = settle(&written).expect("normalized bag settles again");
            assert_eq!(again.config, Some(written));
        }
        for empty in [
            &b""[..],
            b"null",
            b"{}",
            br#"{"public_url":"https://gateway.example.com"}"#,
        ] {
            let settled = settle(empty)
                .unwrap_or_else(|e| panic!("{}: {e:?}", std::str::from_utf8(empty).unwrap()));
            assert!(settled.section.servers.is_empty());
            assert_eq!(settled.resource, Resource::default());
            let config: Value = json::parse(&settled.config.expect("CONFIG")).expect("JSON");
            assert_eq!(config, json!({"servers": {}}));
        }
    }

    #[test]
    fn a_registration_may_not_take_a_section_keys_name_even_when_the_key_is_unwritten() {
        for bag in [
            &br#"{"format":2,"servers":{"upstream_credentials":"connection"}}"#[..],
            br#"{"format":2,"servers":{"hooks":["x"]}}"#,
        ] {
            let error = settle(bag).expect_err(std::str::from_utf8(bag).unwrap());
            assert!(
                error
                    .text()
                    .contains("the name is reserved for a section key"),
                "{}",
                error.text()
            );
        }
    }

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
        {
            let bag = json!({"format": FORMAT, "resource": block});
            let open = settle(&json::to_vec(&bag).expect("JSON")).expect("padded issuer");
            assert_eq!(open.resource.authorization_servers, vec![issuer.to_owned()]);
            assert_eq!(open.resource.scopes_supported, vec![scope.to_owned()]);
            let config: Value = json::parse(&open.config.expect("CONFIG")).expect("JSON");
            assert_eq!(config["resource"]["authorization_servers"], json!([issuer]));
            assert_eq!(config["resource"]["scopes_supported"], json!([scope]));
        }
    }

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

    #[test]
    fn the_bag_and_block_audiences_must_agree() {
        let conflict = settle(br#"{"format":2,"canonical_uri":"https://other.example.com/mcp","resource":{"canonical_uri":"https://gateway.example.com/mcp"}}"#)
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
            let settled = settle(bag)
                .unwrap_or_else(|e| panic!("{}: {e:?}", std::str::from_utf8(bag).unwrap()));
            assert!(settled.resource.authorization_servers.is_empty());
        }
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

#[cfg(test)]
mod reboot_tests {
    use super::*;

    const CORE_ROUTE_KEYS: [&str; 2] = ["audience", "auth_instances"];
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
        use busbar_plugin_sdk::config::UpstreamCreds;
        let auth = json!({"connection":{
            "issuer":"https://issuer.example", "resource":"https://files.example/mcp",
            "client_id":"files", "redirect_uri":"https://client.example/callback",
            "authorization_endpoint":"https://issuer.example/authorize", "token_endpoint":"https://issuer.example/token"
        }});
        for (default, mode, expected) in [
            ("own", "connection", UpstreamCreds::Connection),
            ("connection", "own", UpstreamCreds::Own),
        ] {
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
                .remove("upstream_credentials");
            let fields = visible["servers"]["files"].as_object_mut().unwrap();
            for key in CORE_REGISTRATION_KEYS {
                fields.remove(key);
            }
            // Native binding names are a separate input accompanying the plane-visible bag.
            visible["caller_upstreams"] = if mode == "connection" {
                json!(["files"])
            } else {
                json!([])
            };
            let second = settle(&json::to_vec(&visible).unwrap()).expect("reopened member");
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
                .get(key.as_str())
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("route {id} is bound"));
            for (word, _) in route {
                let word: &str = AsRef::<str>::as_ref(word);
                assert!(
                    CORE_ROUTE_KEYS.contains(&word),
                    "routes.{id}.{word} is not a word core reads"
                );
            }
            assert_eq!(
                route.get("audience").and_then(Value::as_str),
                Some(AUDIENCE),
                "route {id}"
            );
        }
        assert_eq!(
            doc["servers"]["test"]["tls"]["pin_spki"],
            json!([PIN]),
            "the pin reaches core's tls.pin_spki exactly as the operator wrote it"
        );

        // Simulate next boot after core strips `routes` and core-owned registration keys.
        let mut visible = doc.clone();
        let top = visible.as_object_mut().expect("the written block");
        top.remove(ROUTES_KEY);
        let servers = top
            .get_mut("servers")
            .and_then(Value::as_object_mut)
            .expect("servers");
        let names: Vec<String> = servers
            .iter()
            .map(|(name, _)| AsRef::<str>::as_ref(name).to_owned())
            .collect();
        for name in &names {
            let server = servers
                .get_mut(name.as_str())
                .and_then(Value::as_object_mut)
                .expect("a registration");
            for key in CORE_REGISTRATION_KEYS {
                server.remove(key);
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
    use busbar_plugin_sdk::config::UpstreamCreds;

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
