// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` is the plane's migration (IF 7.2, round 31; MIGRATE-ON-BOOT r41): every load path (boot, reload,
//! admin install) judges the settings bag here, converts an older `tools:` section to the canonical settings
//! (`format` 2) and hands the core config the older shape held back through `Open::settled`:
//!
//! - a server's `url`, `tls` (CA, SPKI pin, client identity) and, for a stdio server, its program (command, args,
//!   env, `cwd` and the `local_program` pin) become core-owned fields inside `servers.<server>`;
//! - `token_exchange:` (with `aud` as the resource) and `oauth:` become that definition's `auth` member
//!   (`upstreams.<server>.auth`, IF 12.18 round 21): core builds the implicit auth instance and keeps the
//!   credential, the cache and the caller's grants;
//! - the plane keeps what is protocol policy: the allow-lists (tools, prompts, resources, templates), asks,
//!   sampling bounds, the pin mechanism word, timeouts, transport word, hooks and the `mcp:` block's resource facts.
//!
//! The marker is `format`: absent = the 1.5.x shape (the bare `tools:` section, or wrapped as `{tools, mcp}`);
//! `2` = current (normalized CONFIG is returned); anything newer is refused R_VERSION, text starting NEWER, and
//! nothing is written. Pools are core's top-level `pools:`; the host used to inject them into this section and
//! they are dropped here.

use busbar_plugin_abi::fail::{refused, Fail};
use serde_json::{json, Map, Value};

use crate::tools_config::ToolsCfg;

/// The settings format this plugin writes and reads as current.
pub(crate) const FORMAT: u64 = 2;

/// The members a server entry loses to core's `upstreams:` when it is converted.
const CORE_OWNED: &[&str] = &[
    "url",
    "tls",
    "client_identity",
    "command",
    "args",
    "env",
    "cwd",
    "token_exchange",
    "aud",
    "allow_private",
    "upstream_credentials",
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
    /// Always empty: registration dial facts are returned inside CONFIG.
    pub upstreams: Vec<(String, Vec<u8>)>,
    /// The registrations, judged.
    pub section: ToolsCfg,
    /// Core's public base URL, as bound (None when the bag held none).
    pub public_url: Option<String>,
    /// The members bound to the caller's own connection: core's list at `/caller_upstreams`, or (an older bag, before
    /// core has written one) the members whose effective `upstream_credentials` is `connection`.
    pub caller_upstreams: Vec<String>,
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
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| config_error(format!("{at} must be a list of strings")))
            })
            .collect(),
        Some(_) => Err(config_error(format!("{at} must be a list of strings"))),
    }
}

fn resource_of(block: Option<&Value>) -> Result<Resource, Fail> {
    let Some(block) = block.filter(|b| !b.is_null()) else {
        return Ok(Resource::default());
    };
    let Some(map) = block.as_object() else {
        return Err(config_error("mcp: must be a mapping"));
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "canonical_uri" | "authorization_servers" | "scopes_supported" | "allowed_origins"
        ) {
            return Err(config_error(format!("mcp: unknown key `{key}`")));
        }
    }
    Ok(Resource {
        authorization_servers: string_list(
            map.get("authorization_servers"),
            "mcp.authorization_servers",
        )?,
        scopes_supported: string_list(map.get("scopes_supported"), "mcp.scopes_supported")?,
        allowed_origins: string_list(map.get("allowed_origins"), "mcp.allowed_origins")?,
    })
}

/// Judge `bag` (any shape this plugin supports) and convert it.
///
/// # Errors
/// R_CONFIG naming the field; R_VERSION (NEWER...) for a `format` above [`FORMAT`], R_VERSION for a marker this
/// plugin does not know.
pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let trimmed = bag.trim_ascii();
    let top: Map<String, Value> = if trimmed.is_empty() || trimmed == b"null" {
        Map::new()
    } else {
        match serde_json::from_slice::<Value>(trimmed) {
            Ok(Value::Object(map)) => map,
            Ok(_) => {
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
    match top.get("format") {
        Some(format) => current(top.clone(), format.as_u64()),
        None => older(top),
    }
}

/// The section's text for `ToolsCfg`: reserved keys and the servers, one object.
fn parse_section(section: Map<String, Value>) -> Result<ToolsCfg, Fail> {
    let cfg = serde_json::from_value::<ToolsCfg>(Value::Object(section))
        .map_err(|e| config_error(e.to_string()))?;
    crate::tools_config::validate_published_names(&cfg).map_err(config_error)?;
    Ok(cfg)
}

fn current(mut top: Map<String, Value>, format: Option<u64>) -> Result<Settled, Fail> {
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
    let normalized = to_bytes(&Value::Object(top.clone()))?;
    top.remove("format");
    // Written by core at D_PUBLIC_URL_PATH; the plane reads it from the public URL, never from here.
    let public_url = top
        .remove("public_url")
        .and_then(|v| v.as_str().map(str::to_owned));
    let caller_upstreams =
        string_list(top.remove("caller_upstreams").as_ref(), "caller_upstreams")?;
    let resource = resource_of(top.remove("resource").as_ref())?;
    let servers = match top.remove("servers") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(servers)) => servers,
        Some(_) => return Err(config_error("servers: must be a mapping")),
    };
    if let Some(unknown) = top
        .keys()
        .find(|k| !matches!(k.as_str(), "hooks" | "upstream_credentials"))
    {
        return Err(config_error(format!(
            "the mcp plane's settings: unknown key `{unknown}`"
        )));
    }
    let mut section = top;
    for (name, def) in servers {
        check_name(&name)?;
        if section.insert(name.clone(), def).is_some() {
            return Err(config_error(format!(
                "servers.{name}: the name is reserved for a section key"
            )));
        }
    }
    Ok(Settled {
        config: Some(normalized),
        upstreams: Vec::new(),
        section: parse_section(section)?,
        public_url,
        caller_upstreams,
        resource,
    })
}

fn older(mut top: Map<String, Value>) -> Result<Settled, Fail> {
    // IF §12.7 writes these core values before open, including a legacy bag.
    let public_url = top
        .remove("public_url")
        .and_then(|v| v.as_str().map(str::to_owned));
    let caller_upstreams = top.remove("caller_upstreams");
    let caller_upstreams = caller_upstreams
        .as_ref()
        .map(|value| string_list(Some(value), "caller_upstreams"))
        .transpose()?;
    // The 1.5.x bag is the section itself; a host that wrapped it as `{tools: <section>, mcp: <block>}` is read
    // the same way. A server named `tools` is told apart by its `pin`.
    let wrapped = !top.is_empty()
        && top.keys().all(|k| k == "tools" || k == "mcp")
        && top
            .get("tools")
            .is_none_or(|t| t.is_null() || (t.is_object() && t.get("pin").is_none()));
    let (mut section, block): (Map<String, Value>, Option<Value>) = if wrapped {
        let section = match top.remove("tools") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(map)) => map,
            Some(_) => return Err(config_error("tools: must be a mapping")),
        };
        (section, top.remove("mcp"))
    } else {
        (top, None)
    };
    // Pools and the host-only accounting policy are core's.
    section.remove("pools");
    section.remove("usage_observations");
    // The whole legacy section is judged first, in its grammar's words.
    let mut legacy_section = section.clone();
    for (name, value) in &mut legacy_section {
        if matches!(name.as_str(), "hooks" | "upstream_credentials") {
            continue;
        }
        if let Some(def) = value.as_object_mut() {
            if def.get("client_identity").is_some_and(|v| !v.is_null()) {
                return Err(config_error(format!("servers.{name}.client_identity: combine the certificate and private key PEM into one secret reference for canonical tls.client_identity")));
            }
            if let Some(private) = def.remove("allow_private") {
                if !private.is_boolean() {
                    return Err(config_error(format!(
                        "servers.{name}.allow_private must be a boolean"
                    )));
                }
                if def.get("transport").and_then(Value::as_str) == Some("stdio") {
                    return Err(config_error(format!(
                        "servers.{name}.allow_private is inapplicable to stdio"
                    )));
                }
            }
        }
    }
    let legacy = parse_section(legacy_section)?;

    let resource = resource_of(block.as_ref())?;

    let upstreams = Vec::new();
    let mut authored_servers = Map::new();
    let mut canonical = Map::new();
    let mut servers = Map::new();
    for (name, value) in section {
        if matches!(name.as_str(), "hooks" | "upstream_credentials") {
            canonical.insert(name, value);
            continue;
        }
        let Value::Object(mut def) = value else {
            return Err(config_error(format!("tools.{name} must be a mapping")));
        };
        check_name(&name)?;
        let mut upstream = upstream_of(&def);
        if let Some(credentials) = legacy.effective_upstream_credentials(&name) {
            upstream
                .as_object_mut()
                .expect("upstream object")
                .insert("upstream_credentials".to_owned(), json!(credentials));
        }

        for key in CORE_OWNED {
            def.remove(*key);
        }
        if let Some(pin) = def.get_mut("pin").and_then(Value::as_object_mut) {
            pin.remove("key");
        }
        def.insert("core_upstream".to_owned(), Value::Bool(true));
        if legacy
            .servers
            .get(&name)
            .is_some_and(|d| d.token_exchange.is_some())
        {
            def.insert("exchanges_token".to_owned(), Value::Bool(true));
        }
        let mut authored = def.clone();
        authored.extend(upstream.as_object().expect("upstream object").clone());
        authored_servers.insert(name.clone(), Value::Object(authored));

        servers.insert(name, Value::Object(def));
    }

    let config = {
        let mut bag = Map::new();
        bag.insert("format".to_owned(), json!(FORMAT));
        for (k, v) in &canonical {
            bag.insert(k.clone(), v.clone());
        }
        if resource != Resource::default() {
            bag.insert(
                "resource".to_owned(),
                json!({
                    "authorization_servers": resource.authorization_servers,
                    "scopes_supported": resource.scopes_supported,
                    "allowed_origins": resource.allowed_origins,
                }),
            );
        }
        bag.insert("servers".to_owned(), Value::Object(authored_servers));
        Some(to_bytes(&Value::Object(bag))?)
    };
    // The state the instance serves is the canonical shape's, so both load paths run one reader.
    let mut served = canonical;
    served.extend(servers);
    let section = parse_section(served)?;
    let caller_upstreams = caller_upstreams.unwrap_or_else(|| {
        legacy
            .servers
            .keys()
            .filter(|name| {
                matches!(
                    section.effective_upstream_credentials(name),
                    Some(busbar_contract::config::UpstreamCreds::Connection)
                )
            })
            .cloned()
            .collect()
    });
    Ok(Settled {
        config,
        upstreams,
        section,
        public_url,
        caller_upstreams,
        resource,
    })
}

fn to_bytes(value: &Value) -> Result<Vec<u8>, Fail> {
    serde_json::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_abi::fail::failed::F_INTERNAL,
            format!("the mcp plane could not write its settings: {e}"),
        )
    })
}

/// One server entry's core-owned part: core's `UpstreamDef` (round 21) with `auth` in IF 12.18's vocabulary.
fn upstream_of(def: &Map<String, Value>) -> Value {
    let mut up = Map::new();
    if let Some(url) = def
        .get("url")
        .filter(|u| u.as_str().is_some_and(|s| !s.is_empty()))
    {
        up.insert("url".to_owned(), url.clone());
    }
    let pin = def.get("pin").and_then(Value::as_object);
    let mechanism = pin.and_then(|p| p.get("mechanism")).and_then(Value::as_str);
    let key = pin.and_then(|p| p.get("key")).cloned();
    let mut tls = Map::new();
    if let Some(ca) = def.get("tls").and_then(|t| t.get("ca_cert_pem")) {
        tls.insert("trust".to_owned(), ca.clone());
    }
    if let (Some("cert_spki" | "mtls"), Some(key)) = (mechanism, key.clone()) {
        tls.insert("pin_spki".to_owned(), json!([key]));
    }
    if let Some(identity) = def.get("client_identity") {
        tls.insert("client_identity".to_owned(), identity.clone());
    }
    if !tls.is_empty() {
        up.insert("tls".to_owned(), Value::Object(tls));
    }
    if def.get("transport").and_then(Value::as_str) == Some("stdio") {
        let mut command = Map::new();
        let mut argv = Vec::new();
        if let Some(program) = def.get("command").and_then(Value::as_str) {
            argv.push(json!(program));
        }
        if let Some(args) = def.get("args").and_then(Value::as_array) {
            argv.extend(args.iter().cloned());
        }
        command.insert("argv".to_owned(), json!(argv));
        for member in ["env", "cwd"] {
            if let Some(v) = def.get(member) {
                command.insert(member.to_owned(), v.clone());
            }
        }
        if let (Some("local_program"), Some(key)) = (mechanism, key) {
            command.insert(
                "pin".to_owned(),
                json!({"mechanism":"local_program", "key":key}),
            );
        }
        up.insert("command".to_owned(), Value::Object(command));
    }
    if let Some(private) = def.get("allow_private") {
        up.insert("allow_private".to_owned(), private.clone());
    }

    if let Some(exchange) = def.get("token_exchange").and_then(Value::as_object) {
        let mut tx = Map::new();
        for member in ["token_url", "subject_token", "subject_token_type"] {
            if let Some(v) = exchange.get(member) {
                tx.insert(member.to_owned(), v.clone());
            }
        }
        if let Some(aud) = def.get("aud") {
            tx.insert("resource".to_owned(), aud.clone());
        }
        up.insert("auth".to_owned(), json!({ "token_exchange": tx }));
    } else if let Some(oauth) = def.get("oauth") {
        up.insert("auth".to_owned(), json!({ "connection": oauth }));
    }
    Value::Object(up)
}

#[cfg(test)]
mod declared_tests {
    use super::*;

    #[test]
    fn conversion_keeps_core_fields_in_the_registration_without_fragments() {
        let settled = settle(
            br#"{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}"#,
        )
        .expect("legacy");
        let config: Value = serde_json::from_slice(&settled.config.expect("CONFIG")).expect("JSON");
        assert_eq!(config["servers"]["files"]["url"], "https://mcp.example/mcp");
        assert!(settled.upstreams.is_empty());
        assert!(settled.section.servers["files"].url.is_empty());
    }

    #[test]
    fn canonical_open_always_returns_normalized_config() {
        let settled = settle(br#"{"format":2,"servers":{"files":{"core_upstream":true,"pin":{"mechanism":"unpinned"}}}}"#).expect("visible bag");
        assert!(settled.config.is_some());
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
        let config: Value = serde_json::from_slice(&s.config.expect("CONFIG")).expect("JSON");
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
        let config: Value = serde_json::from_slice(&s.config.expect("CONFIG")).expect("JSON");
        assert_eq!(
            config["servers"]["files"]["command"]["argv"],
            json!(["/bin/files", "--read-only"])
        );
        assert!(config["servers"]["files"].get("program").is_none());
        assert!(s.section.servers["files"].command.is_none());
    }
}

#[cfg(test)]
mod injected_conversion_tests {
    #[test]
    fn host_values_are_not_legacy_registrations() {
        let settled = super::settle(br#"{"public_url":"https://gateway.example","caller_upstreams":[],"tools":{"files":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"}}}}"#).expect("wrapped legacy with host values");
        assert_eq!(
            settled.public_url.as_deref(),
            Some("https://gateway.example")
        );
        assert!(settled.section.servers.contains_key("files"));
    }
}
