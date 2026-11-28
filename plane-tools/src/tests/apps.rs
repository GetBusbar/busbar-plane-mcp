// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// The judged read, as the tree the assertions are over.
fn resource_result(
    result: &mut Value,
    original: &str,
    published: &str,
    cfg: &AppsCfg,
) -> Result<(), String> {
    let judged = super::resource_result(&Raw::of(result), original, published, cfg)?;
    *result = crate::codec::wire_json::parse(judged.as_bytes()).expect("a document");
    Ok(())
}

/// The normalized `_meta.ui`, as the tree the assertions are over.
fn tool_meta(meta: Option<&Value>, legacy: bool) -> Result<Option<Value>, String> {
    Ok(super::tool_meta(meta, legacy)?
        .map(|ui| crate::codec::wire_json::parse(ui.as_bytes()).expect("a document")))
}

const ORIGINAL: &str = "ui://dashboard/index.html";
const PUBLISHED: &str = "ui://gateway/member/dashboard";

fn config(ui: Value, digest: Option<String>) -> AppsCfg {
    AppsCfg {
        enabled: true,
        resources: [(
            ORIGINAL.to_owned(),
            ResourcePolicy {
                digest,
                ui: Raw::of(&ui),
            },
        )]
        .into_iter()
        .collect(),
        ..AppsCfg::default()
    }
}

fn html(text: &str, ui: Value) -> Value {
    json!({"contents": [{"uri": ORIGINAL, "mimeType": MIME, "text": text,
        "_meta": {"ui": ui, "upstream": "preserved"}}]})
}

#[test]
fn capability_negotiation_intersects_operator_and_session_support() {
    let caps = json!({"extensions": {EXTENSION: {"mimeTypes": [MIME, "image/png", MIME]}}});
    let offered = Profile::parse(Some(&caps)).unwrap();
    let cfg = config(json!({}), None);
    let effective = offered.effective(&cfg);
    assert!(effective.enabled());
    assert_eq!(
        effective.capabilities().to_value(),
        json!({"extensions": {EXTENSION: {"mimeTypes": [MIME]}}})
    );
    assert!(!offered.effective(&AppsCfg::default()).enabled());
    assert!(!Profile::parse(None::<&Raw>)
        .unwrap()
        .effective(&cfg)
        .enabled());
    assert!(!Profile::parse(Some(&json!({}))).unwrap().enabled());
    let other = json!({"extensions": {EXTENSION: {"mimeTypes": ["image/png"]}}});
    assert_eq!(
        Profile::parse(Some(&other))
            .unwrap()
            .effective(&cfg)
            .capabilities()
            .to_value(),
        json!({})
    );
}

#[test]
fn malformed_capabilities_are_rejected() {
    for extension in [
        json!(null),
        json!({}),
        json!({"mimeTypes": null}),
        json!({"mimeTypes": MIME}),
        json!({"mimeTypes": [1]}),
        json!({"mimeTypes": [""]}),
        json!({"mimeTypes": ["x".repeat(129)]}),
        json!({"mimeTypes": vec![MIME; 17]}),
    ] {
        assert!(
            Profile::parse(Some(&json!({"extensions": {EXTENSION: extension}}))).is_err(),
            "{extension}"
        );
    }
}

#[test]
fn visibility_defaults_to_model_and_app_and_app_only_is_hidden() {
    let default = json!({"ui": {"resourceUri": ORIGINAL}});
    assert_eq!(
        tool_meta(Some(&default), false).unwrap().unwrap()["visibility"],
        json!(["app", "model"])
    );
    assert!(model_visible(Some(&default), false));
    assert!(model_visible(None::<&Value>, false));
    assert!(!model_visible(
        Some(&json!({"ui": {"visibility": ["app"]}})),
        false
    ));
    assert!(!model_visible(
        Some(&json!({"ui": {"visibility": []}})),
        false
    ));
    for visibility in [
        json!(null),
        json!("model"),
        json!(["unknown"]),
        json!(["app", "app"]),
        json!([false]),
    ] {
        let meta = json!({"ui": {"visibility": visibility}});
        assert!(tool_meta(Some(&meta), false).is_err());
        assert!(!model_visible(Some(&meta), false));
    }
}

#[test]
fn apps_approval_digest_binds_resource_visibility_and_security_metadata() {
    let schema = json!({"type": "object"});
    let base = json!({"ui": {"resourceUri": ORIGINAL, "visibility": ["model", "app"]}});
    let approved = digest("tool", "description", &schema, Some(&base), false).unwrap();
    for meta in [
        json!({"ui": {"resourceUri": "ui://dashboard/changed.html", "visibility": ["model", "app"]}}),
        json!({"ui": {"resourceUri": ORIGINAL, "visibility": ["app"]}}),
        json!({"ui": {"resourceUri": ORIGINAL, "visibility": ["model", "app"], "csp": {"connectDomains": ["https://api.example"]}}}),
        json!({"ui": {"resourceUri": ORIGINAL, "visibility": ["model", "app"], "permissions": {"camera": {}}}}),
    ] {
        assert_ne!(
            approved,
            digest("tool", "description", &schema, Some(&meta), false).unwrap()
        );
    }
    let legacy = crate::trust::tool_digest("tool", "description", &schema);
    assert_eq!(
        digest("tool", "description", &schema, None::<&Value>, false).unwrap(),
        legacy
    );
    assert_eq!(
        digest(
            "tool",
            "description",
            &schema,
            Some(&json!({"ordinary": "metadata"})),
            false
        )
        .unwrap(),
        legacy
    );
}

#[test]
fn deprecated_resource_metadata_requires_explicit_adapter() {
    let flat = json!({"ui/resourceUri": ORIGINAL});
    assert!(tool_meta(Some(&flat), false).is_err());
    assert_eq!(
        tool_meta(Some(&flat), true).unwrap().unwrap()["resourceUri"],
        ORIGINAL
    );
    assert!(tool_meta(
        Some(&json!({"ui/resourceUri": ORIGINAL, "ui": {"resourceUri": "ui://other/resource"}})),
        true
    )
    .is_err());
}

#[test]
fn resources_preserve_html_bytes_and_blob_encoding_while_rewriting_only_envelope() {
    let text = "<!doctype html>\r\n<script>const uri='ui://dashboard/index.html';</script>雪\n";
    let cfg = config(json!({}), None);
    let mut result = html(text, json!({}));
    resource_result(&mut result, ORIGINAL, PUBLISHED, &cfg).unwrap();
    assert_eq!(
        result["contents"][0]["text"].as_str().unwrap().as_bytes(),
        text.as_bytes()
    );
    assert_eq!(result["contents"][0]["uri"], PUBLISHED);
    assert_eq!(result["contents"][0]["_meta"]["upstream"], "preserved");
    assert_eq!(result["contents"][0]["_meta"]["io.busbar/mutable"], true);
    let encoded = base64::engine::general_purpose::STANDARD.encode(text);
    let mut blob = json!({"contents": [{"uri": ORIGINAL, "mimeType": MIME, "blob": encoded}]});
    resource_result(&mut blob, ORIGINAL, PUBLISHED, &cfg).unwrap();
    assert_eq!(blob["contents"][0]["blob"], encoded);
    assert!(blob["contents"][0].get("text").is_none());
}

#[test]
fn resources_require_one_correct_uri_mime_and_bounded_utf8_payload() {
    let mut cfg = config(json!({}), None);
    cfg.max_resource_bytes = 4;
    let valid = html("html", json!({}));
    let mut malformed = vec![
        json!({}),
        json!({"contents": []}),
        json!({"contents": [valid["contents"][0].clone(), valid["contents"][0].clone()]}),
        html("12345", json!({})),
        html("雪雪", json!({})),
    ];
    for (key, value) in [
        ("mimeType", json!("text/html")),
        ("uri", json!("ui://other/index.html")),
        ("text", json!(null)),
        ("blob", json!("aHRtbA==")),
        ("_meta", json!(false)),
    ] {
        let mut result = valid.clone();
        result["contents"][0][key] = value;
        malformed.push(result);
    }
    for blob in ["!!!", "////", "MTIzNDU="] {
        malformed.push(json!({"contents": [{"uri": ORIGINAL, "mimeType": MIME, "blob": blob}]}));
    }
    for mut result in malformed {
        assert!(
            resource_result(&mut result, ORIGINAL, PUBLISHED, &cfg).is_err(),
            "{result}"
        );
    }
    assert!(resource_result(
        &mut valid.clone(),
        "ui://unapproved/index.html",
        PUBLISHED,
        &cfg
    )
    .is_err());
}

#[test]
fn resource_csp_drift_and_unsafe_security_metadata_are_refused() {
    let approved = json!({"csp": {"connectDomains": ["https://api.example"]}, "permissions": {"clipboardWrite": {}}});
    let cfg = config(approved.clone(), None);
    resource_result(&mut html("html", approved), ORIGINAL, PUBLISHED, &cfg).unwrap();
    for ui in [
        json!({}),
        json!({"csp": {"connectDomains": ["https://evil.example"]}}),
        json!({"csp": {"connectDomains": ["https://*.example"]}}),
        json!({"csp": {"connectDomains": ["http://api.example"]}}),
        json!({"csp": {"scriptSrc": ["https://api.example"]}}),
        json!({"permissions": {"camera": true}}),
        json!({"unknown": true}),
        json!(null),
    ] {
        assert!(resource_result(&mut html("html", ui), ORIGINAL, PUBLISHED, &cfg).is_err());
    }
}

#[test]
fn immutable_resources_pin_decoded_bytes_and_override_mutability_claims() {
    let text = "<html>approved</html>";
    let hex = crate::digest::sha256_hex(text.as_bytes());
    let (first_half, second_half) = hex.split_at(32);
    let mixed_case = format!("{}{second_half}", first_half.to_ascii_uppercase());
    let encoded = base64::engine::general_purpose::STANDARD.encode(text);
    for hex in [hex.to_ascii_uppercase(), hex, mixed_case] {
        let cfg = config(json!({}), Some(format!("sha256:{hex}")));
        cfg.validate().unwrap();
        let mut result = html(text, json!({}));
        result["contents"][0]["_meta"]["io.busbar/mutable"] = json!(true);
        resource_result(&mut result, ORIGINAL, PUBLISHED, &cfg).unwrap();
        assert_eq!(result["contents"][0]["_meta"]["io.busbar/mutable"], false);
        assert_eq!(
            resource_result(
                &mut html("<html>changed</html>", json!({})),
                ORIGINAL,
                PUBLISHED,
                &cfg
            ),
            Err("UI resource content digest drifted".into())
        );
        let mut blob = json!({"contents": [{"uri": ORIGINAL, "mimeType": MIME, "blob": encoded}]});
        resource_result(&mut blob, ORIGINAL, PUBLISHED, &cfg).unwrap();
        assert_eq!(blob["contents"][0]["_meta"]["io.busbar/mutable"], false);
    }
}

#[test]
fn scalar_ui_with_legacy_alias_is_refused_without_indexing_it() {
    for ui in [json!(null), json!(1), json!([]), json!("x")] {
        assert!(tool_meta(Some(&json!({"ui":ui,"ui/resourceUri":ORIGINAL})), true).is_err());
    }
}

/// The plane's own Apps approval rules, over the registration as core hands it (format 2: core owns the
/// url, the connection's consent metadata and the item approvals, so the entry reads `core_upstream` and
/// carries no `oauth:`).
#[test]
fn apps_settings_require_explicit_metadata_approval_and_dynamic_resource_policy() {
    fn plane(cfg: &Value) -> Result<crate::tools_config::ToolsCfg, String> {
        let text = busbar_plugin_sdk::json::to_vec(cfg).map_err(|e| e.to_string())?;
        let read = crate::tools_config::ToolsCfg::read(&text)?;
        // The digest comparison hashes, so it is `open`'s, not CHECK's.
        read.validate_apps_digests()?;
        Ok(read)
    }
    let meta = json!({"ui":{"resourceUri":ORIGINAL,"visibility":["app"]}});
    // Existing approvals cover the original properties-only spelling.
    let schema = json!({"properties":{"path":{"type":"string"}}});
    let hash = digest("refresh", "", &schema, Some(&meta), false).unwrap();
    let cfg = json!({"s":{
        "core_upstream": true, "pin":{"mechanism":"unpinned"}, "upstream_credentials":"connection",
        "apps":{"enabled":true,"resources":{ORIGINAL:{"ui":{}}}},
        "tools_allow":{"refresh":{"schema_hash":hash,"input_schema":schema,"meta":meta}}
    }});
    let read = plane(&cfg);
    assert!(read.is_ok(), "{read:?}");
    let mut legacy_hash = cfg.clone();
    legacy_hash["s"]["tools_allow"]["refresh"]["schema_hash"] =
        busbar_plugin_sdk::json::Value::from(
            crate::trust::tool_digest("refresh", "", &schema).as_str(),
        );
    let refused = plane(&legacy_hash).expect_err("a pre-Apps digest is no Apps approval");
    assert!(
        refused.contains("Apps approval requires the versioned definition and metadata digest"),
        "{refused}"
    );
    let mut no_policy = cfg.clone();
    no_policy["s"]["apps"]["resources"] = json!({});
    let refused = plane(&no_policy).expect_err("a UI resource needs its policy");
    assert!(
        refused.contains("UI resource requires an apps.resources policy"),
        "{refused}"
    );
    let mut disabled = cfg;
    disabled["s"]["apps"]["enabled"] = false.into();
    let refused = plane(&disabled).expect_err("UI metadata needs Apps enabled");
    assert!(
        refused.contains("UI metadata requires apps.enabled"),
        "{refused}"
    );
}

#[test]
fn apps_digest_normalizes_effective_visibility_and_opted_in_legacy_metadata() {
    let schema = json!({});
    let current = json!({"ui":{"resourceUri":ORIGINAL}});
    let explicit = json!({"ui":{"resourceUri":ORIGINAL,"visibility":["app","model"]}});
    let legacy = json!({"ui/resourceUri":ORIGINAL});
    let expected = digest("view", "", &schema, Some(&current), false).unwrap();
    assert_eq!(
        expected,
        digest("view", "", &schema, Some(&explicit), false).unwrap()
    );
    assert_eq!(
        expected,
        digest("view", "", &schema, Some(&legacy), true).unwrap()
    );
    assert!(digest("view", "", &schema, Some(&legacy), false).is_err());
}

/// THE TREE READERS THESE FUNCTIONS REPLACED (54c40cb, verbatim but for their names): every answer of
/// the byte readers is compared with theirs, over a corpus, as bytes.
mod reference {
    use super::super::*;

    fn empty_object() -> Value {
        crate::cold::empty_object()
    }

    fn default_visibility() -> Value {
        crate::cold::value_of(&["model", "app"])
    }

    fn apps_digest_body(
        name: &str,
        description: &str,
        schema: &Value,
        ui: &Value,
        meta: &Value,
    ) -> Value {
        let mut map = busbar_plugin_sdk::json::Map::new();
        map.insert("version", Value::from("busbar-mcp-apps-v1"));
        map.insert("name", Value::from(name));
        map.insert("description", Value::from(description));
        map.insert("inputSchema", schema.clone());
        map.insert("ui", ui.clone());
        map.insert("meta", meta.clone());
        Value::from(map)
    }

    /// Validate and normalize only the declared metadata location; arbitrary strings are never rewritten.
    pub(crate) fn old_tool_meta(
        meta: Option<&Value>,
        legacy: bool,
    ) -> Result<Option<Value>, String> {
        let Some(meta) = meta else {
            return Ok(None);
        };
        let obj = meta.as_object().ok_or("Tool _meta must be an object")?;
        let flat = obj.get(&"ui/resourceUri");
        if flat.is_some() && !legacy {
            return Err("Deprecated UI metadata requires explicit compatibility opt-in".into());
        }
        let mut ui = obj.get(&"ui").cloned();
        if ui.as_ref().is_some_and(|v| !v.is_object()) {
            return Err("Tool _meta.ui must be an object".into());
        }
        if let Some(flat) = flat {
            let uri = flat
                .as_str()
                .ok_or("Deprecated UI resourceUri must be a string")?;
            if let Some(current) = ui.as_ref().and_then(|u| u.get("resourceUri")) {
                if current != flat {
                    return Err("Conflicting UI resource URIs".into());
                }
            } else {
                ui.get_or_insert_with(empty_object)["resourceUri"] = Value::from(uri);
            }
        }
        let Some(mut ui) = ui else {
            return Ok(None);
        };
        let obj = ui
            .as_object_mut()
            .ok_or("Tool _meta.ui must be an object")?;
        if let Some(uri) = obj.get(&"resourceUri") {
            validate_uri(uri.as_str().ok_or("UI resourceUri must be a string")?)?;
        }
        let visibility = obj.entry("visibility").or_insert_with(default_visibility);
        let values = visibility
            .as_array()
            .ok_or("UI visibility must be an array")?;
        let mut normalized: BTreeSet<&'static str> = BTreeSet::new();
        for value in values {
            let v = match value.as_str() {
                Some("model") => "model",
                Some("app") => "app",
                _ => return Err("Invalid UI visibility".into()),
            };
            if !normalized.insert(v) {
                return Err("Duplicate UI visibility".into());
            }
        }
        *visibility = crate::cold::value_of(&normalized);
        Ok(Some(ui))
    }

    pub(crate) fn old_security_metadata(ui: &Value) -> Result<(), String> {
        let obj = ui
            .as_object()
            .ok_or("Resource _meta.ui must be an object")?;
        for (key, value) in obj {
            match key {
                "csp" => {
                    let csp = value.as_object().ok_or("UI CSP must be an object")?;
                    for (key, domains) in csp {
                        if !matches!(
                            key,
                            "connectDomains"
                                | "resourceDomains"
                                | "frameDomains"
                                | "baseUriDomains"
                        ) {
                            return Err("Unknown CSP directive".into());
                        }
                        let domains = domains
                            .as_array()
                            .filter(|v| v.len() <= 64)
                            .ok_or("CSP domains must be a bounded array")?;
                        for domain in domains {
                            let domain = domain.as_str().ok_or("CSP origin must be a string")?;
                            let parsed =
                                url::Url::parse(domain).map_err(|_| "Invalid CSP origin")?;
                            if !matches!(parsed.scheme(), "https" | "wss")
                                || parsed.host_str().is_none()
                                || !parsed.username().is_empty()
                                || parsed.password().is_some()
                                || parsed.query().is_some()
                                || parsed.fragment().is_some()
                                || parsed.path() != "/"
                                || domain.contains(['*', '\'', ';'])
                                || domain.chars().any(char::is_whitespace)
                            {
                                return Err("CSP domains must be exact HTTPS/WSS origins".into());
                            }
                        }
                    }
                }
                "permissions" => {
                    for (key, value) in value
                        .as_object()
                        .ok_or("UI permissions must be an object")?
                    {
                        if !matches!(
                            key,
                            "camera" | "microphone" | "geolocation" | "clipboardWrite"
                        ) || value.as_object().is_none_or(|v| !v.is_empty())
                        {
                            return Err("Invalid UI permission".into());
                        }
                    }
                }
                "domain" => {
                    let domain = value.as_str().ok_or("UI domain must be a string")?;
                    let u = url::Url::parse(domain).map_err(|_| "Invalid UI domain")?;
                    if u.scheme() != "https"
                        || u.host_str().is_none()
                        || !u.username().is_empty()
                        || u.password().is_some()
                        || u.query().is_some()
                        || u.fragment().is_some()
                        || u.path() != "/"
                    {
                        return Err("Invalid UI domain".into());
                    }
                }
                "prefersBorder" if value.is_boolean() => {}
                _ => return Err("Unknown or malformed UI security metadata".into()),
            }
        }
        Ok(())
    }

    pub(crate) fn old_resource_result(
        result: &mut Value,
        original: &str,
        published: &str,
        cfg: &AppsCfg,
    ) -> Result<(), String> {
        let policy = cfg
            .resources
            .get(original)
            .ok_or("UI resource is not approved")?;
        let policy_ui = crate::codec::wire_json::parse(policy.ui.as_bytes()).expect("a document");
        let contents = result
            .get_mut("contents")
            .and_then(Value::as_array_mut)
            .filter(|v| v.len() == 1)
            .ok_or("UI read must return exactly one resource")?;
        let content = &mut contents[0];
        if content.get("uri").and_then(Value::as_str) != Some(original)
            || content.get("mimeType").and_then(Value::as_str) != Some(MIME)
        {
            return Err("UI read returned an unexpected URI or MIME type".into());
        }
        let text = content.get("text").map(Value::as_str);
        let blob = content.get("blob").map(Value::as_str);
        let bytes: std::borrow::Cow<'_, [u8]> = match (text, blob) {
            (Some(Some(text)), None) if text.len() <= cfg.max_resource_bytes => {
                std::borrow::Cow::Borrowed(text.as_bytes())
            }
            (None, Some(Some(blob)))
                if blob.len()
                    <= cfg
                        .max_resource_bytes
                        .saturating_mul(4)
                        .div_ceil(3)
                        .saturating_add(4) =>
            {
                std::borrow::Cow::Owned(
                    base64::engine::general_purpose::STANDARD
                        .decode(blob)
                        .map_err(|_| "Invalid UI base64")?,
                )
            }
            _ => return Err("UI resource needs exactly one bounded text or blob content".into()),
        };
        if bytes.len() > cfg.max_resource_bytes || std::str::from_utf8(&bytes).is_err() {
            return Err("UI HTML is oversized or not UTF-8".into());
        }
        // The served metadata is judged in place; an absent `_meta.ui` is `{}`.
        let ui = content.get("_meta").and_then(|m| m.get("ui"));
        let drifted = match ui {
            Some(ui) => {
                old_security_metadata(ui)?;
                *ui != policy_ui
            }
            None => policy_ui.as_object().is_none_or(|o| !o.is_empty()),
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
        content["uri"] = published.into();
        if content.get("_meta").is_some_and(|m| !m.is_object()) {
            return Err("UI resource metadata must be an object".into());
        }
        if content.get("_meta").is_none() {
            content["_meta"] = crate::cold::empty_object();
        }
        content["_meta"]["io.busbar/mutable"] = policy.digest.is_none().into();
        Ok(())
    }

    pub(crate) fn old_digest(
        name: &str,
        description: &str,
        schema: &Value,
        meta: Option<&Value>,
        legacy: bool,
    ) -> Result<String, String> {
        let Some(ui) = old_tool_meta(meta, legacy)? else {
            return Ok(crate::trust::tool_digest(name, description, schema));
        };
        let mut normalized = meta.cloned().unwrap_or_else(empty_object);
        normalized
            .as_object_mut()
            .expect("validated metadata")
            .remove(&"ui/resourceUri");
        normalized["ui"] = ui.clone();
        let body = apps_digest_body(name, description, schema, &ui, &normalized);
        Ok(crate::cold::fmt(format_args!(
            "sha256:{}",
            crate::digest::sha256_hex(crate::trust::canonical_json(&body).as_bytes())
        )))
    }
}

fn parsed(text: &str) -> Value {
    crate::codec::wire_json::parse(text.as_bytes()).expect("a document")
}

/// `tool_meta`, `digest` and the visibility readers answer as the tree readers did, byte for byte
/// (the error text too).
#[test]
fn the_byte_readers_answer_as_the_tree_readers_did() {
    let uri = ORIGINAL;
    let corpus = [
        r#"{}"#.to_owned(),
        r#"[]"#.to_owned(),
        r#""x""#.to_owned(),
        format!(r#"{{"ui":{{"resourceUri":"{uri}"}}}}"#),
        format!(r#"{{"ui":{{"visibility":["app"],"resourceUri":"{uri}"}}}}"#),
        format!(
            r#"{{"ui":{{"visibility":["model","app"],"resourceUri":"{uri}","zeta":{{"b":1,"a":[1,2.50,{{"y":true,"x":null}}]}}}}}}"#
        ),
        format!(r#"{{"ui":{{"visibility":["model","model"],"resourceUri":"{uri}"}}}}"#),
        format!(r#"{{"ui":{{"visibility":["other"],"resourceUri":"{uri}"}}}}"#),
        format!(r#"{{"ui":{{"visibility":"app","resourceUri":"{uri}"}}}}"#),
        format!(r#"{{"ui":{{"visibility":[1],"resourceUri":"{uri}"}}}}"#),
        r#"{"ui":{"resourceUri":7}}"#.to_owned(),
        r#"{"ui":{"resourceUri":"https://not-ui"}}"#.to_owned(),
        r#"{"ui":{}}"#.to_owned(),
        r#"{"ui":[]}"#.to_owned(),
        r#"{"ui":"x"}"#.to_owned(),
        r#"{"other":1}"#.to_owned(),
        format!(r#"{{"ui/resourceUri":"{uri}"}}"#),
        format!(r#"{{"ui/resourceUri":"{uri}","ui":{{}}}}"#),
        format!(
            r#"{{"ui/resourceUri":"{uri}","ui":{{"resourceUri":"{uri}","visibility":["app"]}},"k":"v"}}"#
        ),
        format!(r#"{{"ui/resourceUri":"{uri}","ui":{{"resourceUri":"ui://other/x"}}}}"#),
        format!(r#"{{"ui/resourceUri":"{uri}","ui":{{"resourceUri":5}}}}"#),
        r#"{"ui/resourceUri":3}"#.to_owned(),
        r#"{"ui/resourceUri":"ui://café/\"q\""}"#.to_owned(),
        r#"{"ui":{"resourceUri":"ui://esc/x","visibility":["app"]}}"#.to_owned(),
    ];
    let schemas = [
        r#"{}"#,
        r#"{"type":"object","properties":{"b":{"type":"integer"},"a":{"enum":[1,"x"]}}}"#,
    ];
    for text in &corpus {
        let meta = parsed(text);
        for legacy in [false, true] {
            let old = reference::old_tool_meta(Some(&meta), legacy);
            let new = super::tool_meta(Some(&meta), legacy);
            assert_eq!(
                old.as_ref().map(|ui| ui.as_ref().map(crate::codec::json)),
                new.as_ref()
                    .map(|ui| ui.as_ref().map(|ui| ui.as_bytes().to_vec())),
                "tool_meta {text} legacy={legacy}"
            );
            for schema in schemas {
                let schema = parsed(schema);
                assert_eq!(
                    reference::old_digest("t", "d", &schema, Some(&meta), legacy),
                    digest("t", "d", &schema, Some(&meta), legacy),
                    "digest {text} legacy={legacy}"
                );
                assert_eq!(
                    reference::old_digest("t", "d", &schema, None::<&Value>, legacy),
                    digest("t", "d", &schema, None::<&Value>, legacy),
                );
            }
        }
        assert_eq!(
            reference::old_tool_meta(Some(&meta), true)
                .is_ok_and(|ui| ui.is_none_or(|ui| ui["visibility"]
                    .as_array()
                    .is_some_and(|v| v.iter().any(|v| v == "model")))),
            model_visible(Some(&meta), true),
            "model_visible {text}"
        );
        assert_eq!(
            reference::old_tool_meta(Some(&meta), true)
                .is_ok_and(|ui| ui.is_some_and(|ui| ui["visibility"]
                    .as_array()
                    .is_some_and(|v| v.iter().any(|v| v == "app")))),
            app_visible(Some(&meta)),
            "app_visible {text}"
        );
    }
}

/// `security_metadata` and `resource_result` answer as the tree readers did.
#[test]
fn the_byte_judges_answer_as_the_tree_judges_did() {
    let uis = [
        r#"{}"#,
        r#"[]"#,
        r#"{"csp":{"connectDomains":["https://a.example","wss://b.example"],"frameDomains":[]}}"#,
        r#"{"csp":{"connectDomains":["http://a.example"]}}"#,
        r#"{"csp":{"connectDomains":["https://a.example/x"]}}"#,
        r#"{"csp":{"connectDomains":["https://*.example"]}}"#,
        r#"{"csp":{"connectDomains":[1]}}"#,
        r#"{"csp":{"connectDomains":"x"}}"#,
        r#"{"csp":{"other":[]}}"#,
        r#"{"csp":[]}"#,
        r#"{"permissions":{"camera":{},"microphone":{}}}"#,
        r#"{"permissions":{"camera":{"x":1}}}"#,
        r#"{"permissions":{"camera":true}}"#,
        r#"{"permissions":{"other":{}}}"#,
        r#"{"permissions":[]}"#,
        r#"{"domain":"https://d.example"}"#,
        r#"{"domain":"https://d.example/p"}"#,
        r#"{"domain":"http://d.example"}"#,
        r#"{"domain":3}"#,
        r#"{"prefersBorder":true}"#,
        r#"{"prefersBorder":false,"domain":"https://d.example"}"#,
        r#"{"prefersBorder":"yes"}"#,
        r#"{"unknown":1}"#,
        r#"{"csp":{"connectDomains":["https://a.example"]},"zz":1}"#,
    ];
    for ui in uis {
        let tree = parsed(ui);
        assert_eq!(
            reference::old_security_metadata(&tree),
            security_metadata(crate::raw::Raw::of(&tree).as_bytes()),
            "security_metadata {ui}"
        );
    }
    let html = "<h1>hi</h1>";
    let digest_of = |bytes: &[u8]| {
        let digest = crate::digest::sha256(bytes);
        let hex: String = digest
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("sha256:{hex}")
    };
    let blob = base64::engine::general_purpose::STANDARD.encode(html);
    let results = [
        format!(r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}"}}]}}"#),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}","_meta":{{"ui":{{"domain":"https://d.example"}},"upstream":{{"b":1,"a":2}}}}}}],"x":[1,{{"k":"v"}}]}}"#
        ),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","blob":"{blob}","_meta":{{"ui":{{}}}}}}]}}"#
        ),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}","_meta":"x"}}]}}"#
        ),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}","blob":"{blob}"}}]}}"#
        ),
        format!(r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}"}}]}}"#),
        format!(r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":5}}]}}"#),
        format!(r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","blob":"!!"}}]}}"#),
        format!(r#"{{"contents":[{{"uri":"ui://other","mimeType":"{MIME}","text":"{html}"}}]}}"#),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"text/html","text":"{html}"}}]}}"#
        ),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}"}},{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}"}}]}}"#
        ),
        r#"{"contents":[]}"#.to_owned(),
        r#"{"contents":{}}"#.to_owned(),
        r#"{"other":1}"#.to_owned(),
        r#"[]"#.to_owned(),
        r#"null"#.to_owned(),
        format!(
            r#"{{"contents":[{{"uri":"{ORIGINAL}","mimeType":"{MIME}","text":"{html}","_meta":{{"ui":{{"csp":{{"connectDomains":["http://bad"]}}}}}}}}]}}"#
        ),
    ];
    let policies = [
        (json!({}), None),
        (json!({}), Some(digest_of(html.as_bytes()))),
        (json!({}), Some(digest_of(b"other"))),
        (json!({"domain": "https://d.example"}), None),
    ];
    for result in &results {
        for (ui, pinned) in &policies {
            let cfg = config(ui.clone(), pinned.clone());
            let mut old = parsed(result);
            let old_verdict = reference::old_resource_result(&mut old, ORIGINAL, PUBLISHED, &cfg);
            let new = super::resource_result(
                &crate::raw::Raw::of(&parsed(result)),
                ORIGINAL,
                PUBLISHED,
                &cfg,
            );
            assert_eq!(
                old_verdict.map(|()| crate::codec::json(&old)),
                new.map(|r| r.as_bytes().to_vec()),
                "resource_result {result} policy {ui} {pinned:?}"
            );
        }
    }
}

/// CHECK never hashes: core runs it on a host that denies crypto, often before `open` has installed one. A valid
/// Apps configuration settles (the check's whole judgement) without a single digest; the digest comparison is
/// `validate_apps_digests`, run by `open`, and it does hash (the counter would catch the old `read` doing it).
#[test]
fn check_and_settle_never_digest_and_the_apps_digest_is_open_only() {
    let meta = json!({"ui":{"resourceUri":ORIGINAL,"visibility":["app"]}});
    let schema = json!({"properties":{"path":{"type":"string"}}});
    let hash = digest("refresh", "", &schema, Some(&meta), false).unwrap();
    let bag = json!({"format": 2, "servers": {"s": {
        "core_upstream": true, "pin":{"mechanism":"unpinned"}, "upstream_credentials":"connection",
        "apps":{"enabled":true,"resources":{ORIGINAL:{"ui":{}}}},
        "tools_allow":{"refresh":{"schema_hash":hash,"input_schema":schema,"meta":meta}}
    }}});
    let text = busbar_plugin_sdk::json::to_vec(&bag).unwrap();
    let before = crate::digest::calls();
    let settled = crate::migrate::settle(&text).expect("a valid Apps configuration settles");
    assert_eq!(
        crate::digest::calls(),
        before,
        "CHECK (settle) must not hash: it runs on a crypto-denied host, often before open"
    );
    settled
        .section
        .validate_apps_digests()
        .expect("the approved digest matches");
    assert!(
        crate::digest::calls() > before,
        "the Apps digest comparison is open's, and it hashes"
    );
}
