// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLOSED SET OF ISSUED METHODS, checked against the GENERATED matrix rather than
//! against a list in a comment.

use super::super::verb::UpstreamVerb;
use busbar_contract::json::JsonValueTrait as _;

/// `all()` IS ONE INSTANCE OF EVERY VARIANT, not most of them.
#[test]
fn every_variant_appears_in_all_exactly_once() {
    let all = UpstreamVerb::all();
    let variants: std::collections::BTreeSet<_> = all
        .iter()
        .map(|verb| match verb {
            UpstreamVerb::Discover => "server/discover",
            UpstreamVerb::Initialize { .. } => "initialize",
            UpstreamVerb::NotificationsInitialized => "notifications/initialized",
        })
        .collect();
    assert_eq!(
        variants,
        std::collections::BTreeSet::from([
            "server/discover",
            "initialize",
            "notifications/initialized"
        ])
    );
    let before = all.len();
    let names: std::collections::BTreeSet<&str> = all.iter().map(UpstreamVerb::method).collect();
    assert_eq!(
        before,
        names.len(),
        "`UpstreamVerb::all()` lists a method twice, which would double-count the column"
    );
}

/// A NOTIFICATION HAS NO `id` AND A REQUEST DOES, and it is the VARIANT that decides.
#[test]
fn notifications_carry_no_id_and_requests_do() {
    let mut notifications = 0;
    for verb in UpstreamVerb::all() {
        let request = verb.build("https://u.example.com/mcp", 42, None);
        let body: busbar_contract::json::Value =
            busbar_contract::json::parse(&request.body).expect("the body is JSON");
        assert_eq!(
            body["jsonrpc"],
            "2.0",
            "{} must carry the JSON-RPC version",
            verb.method()
        );
        assert_eq!(
            body["method"],
            verb.method(),
            "the body's method must be the verb's own"
        );
        if verb.is_notification() {
            notifications += 1;
            assert!(
                body.get("id").is_none(),
                "{} is a notification and must carry NO `id` member: {body}",
                verb.method()
            );
        } else {
            assert_eq!(
                body["id"],
                42,
                "{} is a request and must carry the id it was built with: {body}",
                verb.method()
            );
        }
    }
    assert_eq!(
        notifications, 1,
        "`notifications/initialized`, the one notification busbar issues through this builder, \
         must be classified as one; a request misclassified as one would never be answered, and a \
         notification misclassified as a request hangs the leg"
    );
}

/// EVERY VERB CARRIES `params._meta`, which this revision REQUIRES on every request.
#[test]
fn every_verb_carries_the_required_meta() {
    for verb in UpstreamVerb::all() {
        let request = verb.build("https://u.example.com/mcp", 1, None);
        let body: busbar_contract::json::Value =
            busbar_contract::json::parse(&request.body).expect("json");
        let meta = &body["params"]["_meta"];
        assert!(
            meta.is_object(),
            "{} must carry `params._meta`: {body}",
            verb.method()
        );
        assert_eq!(
            meta["io.modelcontextprotocol/protocolVersion"],
            crate::codec::PROTOCOL_VERSION,
            "{} must state the protocol revision in `_meta`",
            verb.method()
        );
    }
}

/// THE MIRRORED `Mcp-Method` HEADER IS THE BODY'S OWN METHOD, on every verb.
#[test]
fn the_mirrored_method_header_matches_the_body() {
    for verb in UpstreamVerb::all() {
        let request = verb.build("https://u.example.com/mcp", 1, None);
        let sent: Vec<&str> = request
            .headers
            .iter()
            .filter(|(n, _)| n == "mcp-method")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            sent,
            vec![verb.method()],
            "{} must mirror its method in exactly one `Mcp-Method` header",
            verb.method()
        );
    }
}

/// THE CREDENTIAL IS SENT WHEN THERE IS ONE AND NEVER OTHERWISE.
#[test]
fn the_credential_is_present_only_when_one_was_planned() {
    for verb in UpstreamVerb::all() {
        let bare = verb.build("https://u.example.com/mcp", 1, None);
        assert!(
            !bare.headers.iter().any(|(n, _)| n == "authorization"),
            "{} must send no `Authorization` when no credential was planned",
            verb.method()
        );
        let credentialled = verb.build("https://u.example.com/mcp", 1, Some("tok"));
        assert!(
            credentialled
                .headers
                .iter()
                .any(|(n, v)| n == "authorization" && v == "Bearer tok"),
            "{} must send the planned credential",
            verb.method()
        );
    }
}

impl UpstreamVerb {
    /// ONE INSTANCE OF EVERY VARIANT, for the tests of the builder's shape. The method inventory
    /// test counts production construction sites, never this list.
    pub fn all() -> Vec<UpstreamVerb> {
        vec![
            UpstreamVerb::Discover,
            UpstreamVerb::Initialize {
                client_version: "0.0.0",
            },
            UpstreamVerb::NotificationsInitialized,
        ]
    }
}

#[test]
fn initialization_requests_a_supported_session_revision() {
    let body = UpstreamVerb::Initialize {
        client_version: "1.6.0",
    }
    .build("", 1, None)
    .body;
    let value: busbar_contract::json::Value = busbar_contract::json::parse(&body).unwrap();
    assert_eq!(value["params"]["protocolVersion"], "2025-11-25");
}
