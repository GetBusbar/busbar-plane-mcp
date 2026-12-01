// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The stateless revision's envelope checks answer as the served engine does: the same order, the
//! same codes and the same sentences.

use busbar_plugin_sdk::json::JsonValueMutTrait as _;
use busbar_plugin_sdk::json::{json, Value};

use super::*;

/// A well-formed request for `method`, its body and its mirrored fields.
fn well_formed(method: &str) -> (Value, Vec<(&'static str, String)>) {
    let mut params = json!({
        "_meta": {
            META_PROTOCOL_VERSION: PROTOCOL_VERSION,
            META_CLIENT_CAPABILITIES: {},
        }
    });
    let mut fields = vec![
        (H_PROTOCOL_VERSION, PROTOCOL_VERSION.to_string()),
        (H_MCP_METHOD, method.to_string()),
    ];
    if let Some(source) = name_source_of(method) {
        params[source] = json!("read_file");
        fields.push((H_MCP_NAME, "read_file".to_string()));
    }
    (
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
        fields,
    )
}

fn check(value: &Value, method: &str, fields: &[(&'static str, String)]) -> Result<(), Refused> {
    check_request(&Raw::of(value), method, |name| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    })
}

fn without(fields: &[(&'static str, String)], name: &str) -> Vec<(&'static str, String)> {
    fields.iter().filter(|(n, _)| *n != name).cloned().collect()
}

fn with(
    fields: &[(&'static str, String)],
    name: &'static str,
    v: &str,
) -> Vec<(&'static str, String)> {
    let mut out = without(fields, name);
    out.push((name, v.to_string()));
    out
}

#[test]
fn a_well_formed_request_passes_every_check() {
    for method in ["tools/list", "tools/call", "prompts/get", "resources/read"] {
        let (v, f) = well_formed(method);
        assert_eq!(check(&v, method, &f), Ok(()), "{method}");
    }
}

#[test]
fn client_capabilities_must_be_an_object() {
    let (mut v, f) = well_formed("tools/list");
    for capabilities in [json!({}), json!({ "roots": {} })] {
        v["params"]["_meta"][META_CLIENT_CAPABILITIES] = capabilities;
        assert_eq!(check(&v, "tools/list", &f), Ok(()));
    }
    for capabilities in [
        json!(null),
        json!([]),
        json!(false),
        json!(1),
        json!("roots"),
    ] {
        v["params"]["_meta"][META_CLIENT_CAPABILITIES] = capabilities;
        let refused = check(&v, "tools/list", &f).unwrap_err();
        assert_eq!(refused.code, CODE_INVALID_PARAMS);
        assert!(refused.message.ends_with("must be an object."));
    }
}

#[test]
fn a_missing_meta_or_member_is_a_400_invalid_params_in_the_served_words() {
    let (mut v, f) = well_formed("tools/list");
    v["params"].as_object_mut().unwrap().remove(&"_meta");
    let r = check(&v, "tools/list", &f).unwrap_err();
    assert_eq!(r.code, -32602);
    assert!(r
        .message
        .starts_with("`params._meta` is required on every request."));

    let (mut v, f) = well_formed("tools/list");
    v["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove(&META_PROTOCOL_VERSION);
    let r = check(&v, "tools/list", &f).unwrap_err();
    assert_eq!(r.code, -32602);
    assert!(r
        .message
        .contains("must carry `io.modelcontextprotocol/protocolVersion`"));

    let (mut v, f) = well_formed("tools/list");
    v["params"]["_meta"]
        .as_object_mut()
        .unwrap()
        .remove(&META_CLIENT_CAPABILITIES);
    let r = check(&v, "tools/list", &f).unwrap_err();
    assert_eq!(r.code, -32602);
    assert!(r
        .message
        .contains("must carry `io.modelcontextprotocol/clientCapabilities`"));
}

/// Every mirror/body disagreement is one class: `-32020`.
#[test]
fn every_field_body_disagreement_is_a_header_mismatch() {
    let (v, f) = well_formed("tools/call");
    let cases = [
        without(&f, H_PROTOCOL_VERSION),
        with(&f, H_PROTOCOL_VERSION, "2025-06-18"),
        without(&f, H_MCP_METHOD),
        with(&f, H_MCP_METHOD, "tools/list"),
        with(&f, H_MCP_METHOD, "TOOLS/CALL"),
        without(&f, H_MCP_NAME),
        with(&f, H_MCP_NAME, "write_file"),
        with(&f, H_MCP_NAME, "=?base64?not base64?="),
    ];
    for (i, fields) in cases.iter().enumerate() {
        let r = check(&v, "tools/call", fields).unwrap_err();
        assert_eq!(r.code, -32020, "case {i}: {}", r.message);
    }
}

/// The sentinel is decoded before comparison.
#[test]
fn an_encoded_name_matches_its_decoded_body_name() {
    let (v, f) = well_formed("tools/call");
    let encoded = format!("=?base64?{}?=", "cmVhZF9maWxl");
    assert_eq!(
        check(&v, "tools/call", &with(&f, H_MCP_NAME, &encoded)),
        Ok(())
    );
}

/// An unsupported revision is judged last and names what is supported.
#[test]
fn an_unsupported_revision_is_a_400_naming_the_supported() {
    let (mut v, f) = well_formed("tools/list");
    v["params"]["_meta"][META_PROTOCOL_VERSION] = json!("2025-06-18");
    let f = with(&f, H_PROTOCOL_VERSION, "2025-06-18");
    let r = check(&v, "tools/list", &f).unwrap_err();
    assert_eq!(r.code, -32022);
    let data = r.data.expect("data names the revisions");
    assert_eq!(
        data.as_text(),
        format!(r#"{{"requested":"2025-06-18","supported":["{PROTOCOL_VERSION}"]}}"#)
    );
}

/// A malformed request is refused for its malformation before its revision is judged.
#[test]
fn a_malformed_request_is_refused_before_the_revision_is_judged() {
    let (mut v, f) = well_formed("tools/list");
    v["params"]["_meta"][META_PROTOCOL_VERSION] = json!("2025-06-18");
    let r = check(&v, "tools/list", &without(&f, H_MCP_METHOD)).unwrap_err();
    assert_eq!(r.code, -32020);
}
