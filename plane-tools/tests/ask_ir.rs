// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plane_tools::registry::{self, Revision};

#[test]
fn malformed_elicitation_is_refused_before_it_can_be_written() {
    for params in [
        r#"{"message":7,"requestedSchema":{"type":"object","properties":{}}}"#,
        r#"{"message":"Consent","mode":"other"}"#,
        r#"{"message":"Consent","mode":"url","url":"https://example.test"}"#,
        r#"{"message":"Consent","requestedSchema":[]}"#,
    ] {
        let body = format!(
            r#"{{"resultType":"input_required","inputRequests":{{"ask":{{"method":"elicitation/create","params":{params}}}}}}}"#
        );
        assert!(registry::read_result(Revision::R2026_07_28, body.as_bytes()).is_err());
    }
}

#[test]
fn revision_refuses_input_requests_even_without_the_result_discriminator() {
    let body = br#"{"inputRequests":{"ask":{"method":"roots/list","params":{}}}}"#;
    let result = registry::read_result(Revision::R2026_07_28, body).unwrap();
    for revision in [
        Revision::R2024_11_05,
        Revision::R2025_06_18,
        Revision::R2025_11_25,
    ] {
        let mut out = b"untouched".to_vec();
        assert!(registry::write_result(revision, &result, &mut out).is_err());
        assert_eq!(out, b"untouched");
    }
}

#[test]
fn elicitation_forms_urls_and_roots_roundtrip_without_losing_extensions() {
    for request in [
        r#"{"method":"roots/list","params":{"_meta":{"trace":"root"}}}"#,
        r#"{"method":"elicitation/create","params":{"message":"Fill form","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}}},"_meta":{"trace":"form"}}}"#,
        r#"{"method":"elicitation/create","params":{"mode":"url","message":"Consent","url":"https://example.test","elicitationId":"consent","_meta":{"trace":"url"}}}"#,
    ] {
        let body =
            format!(r#"{{"resultType":"input_required","inputRequests":{{"ask":{request}}}}}"#);
        let result = registry::read_result(Revision::R2026_07_28, body.as_bytes()).unwrap();
        let mut out = Vec::new();
        registry::write_result(Revision::R2026_07_28, &result, &mut out).unwrap();
        let original: busbar_contract::json::Value =
            busbar_contract::json::parse(body.as_bytes()).unwrap();
        let written: busbar_contract::json::Value = busbar_contract::json::parse(&out).unwrap();
        assert_eq!(written, original);
    }
}
