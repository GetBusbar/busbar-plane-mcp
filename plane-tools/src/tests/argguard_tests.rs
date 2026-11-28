// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ARGUMENT-SIDE SSRF GUARD: a metadata endpoint planted in a NESTED tool argument is refused,
//! a legitimate external URL in the SAME field still passes, and the walk is proven to have visited
//! a non-zero number of fields.
//!
//! That last one is not decoration. A walker that finds nothing refuses nothing and passes every
//! refusal test it is given, so every test here that asserts a refusal also asserts the walk
//! reached the field, and one test pins the visited counts exactly.

use super::{guard, ArgRefusal, ArgWhy};
use super::{DEST_ALLOWED, DEST_INTERNAL, DEST_METADATA, DEST_OBFUSCATED};
use busbar_plugin_sdk::json::{json, Value};
use busbar_plugin_sdk::net::{
    dns_name_is_internal, host_ip, host_is_cloud_metadata, ip_is_internal,
    is_alternate_ipv4_encoding,
};

#[test]
fn overlapping_patterns_convert_each_member_name_once() {
    let schema = json!({"patternProperties": {"^name": true, "name$": true}});
    let before = super::counts::get(&super::counts::PATTERN_KEYS);
    let scan = guard(&schema, &json!({"name": "one", "surname": "two"}), public()).unwrap();
    assert_eq!(scan.strings_seen, 2);
    assert_eq!(super::counts::get(&super::counts::PATTERN_KEYS) - before, 2);
}

#[test]
fn property_names_apply_declared_formats_to_the_name_only() {
    let args = json!({"labels": {"api.example.org": "ordinary label"}});
    let schema = json!({
        "$defs": {"name": {"format":"hostname"}},
        "properties": {"labels": {"allOf": [{"propertyNames": {"$ref": "#/$defs/name"}}]}}
    });
    let mut judged = Vec::new();
    let scan = guard(&schema, &args, |dest| {
        judged.push(dest.to_string());
        Some(DEST_ALLOWED)
    })
    .unwrap();
    assert_eq!(judged, ["api.example.org"]);
    assert_eq!(scan.declared_judged, 1);
    assert_eq!(scan.strings_seen, 2);
    let refused = guard(&schema, &args, |_| None).unwrap_err();
    assert_eq!(refused.pointer, "/labels/api.example.org");
    assert_eq!(refused.declared_format.as_deref(), Some("hostname"));

    let ordinary = json!({"propertyNames": {"type":"string"}});
    let scan = guard(&ordinary, &json!({"api.example.org": 1}), |_| {
        panic!("ordinary label")
    })
    .unwrap();
    assert_eq!(scan.declared_judged, 0);
}

#[test]
fn tuple_readers_keep_boolean_prefix_precedence_and_the_legacy_position() {
    let schema = json!({
        "prefixItems": [false],
        "items": [{"format":"uri"}, {"format":"hostname"}],
        "additionalItems": {"format":"hostname"},
        "unevaluatedItems": {"format":"uri"}
    });
    let mut judged = Vec::new();
    let scan = guard(
        &schema,
        &json!(["label", "second.example.org", "third.example.org"]),
        |dest| {
            judged.push(dest.to_string());
            Some(DEST_ALLOWED)
        },
    )
    .unwrap();
    assert_eq!(judged, ["second.example.org", "third.example.org"]);
    assert_eq!(scan.declared_judged, 2);
    assert_eq!(scan.strings_seen, 3);
}

#[test]
fn an_already_visited_schema_at_the_depth_limit_is_complete() {
    let mut other = json!({"$ref": "#"});
    for _ in 1..super::MAX_COMBINATOR_DEPTH {
        other = json!({"allOf": [other]});
    }
    assert!(guard(&other, &json!({"ordinary": 1}), public()).is_ok());
}

#[test]
fn argument_preflight_charges_decoded_keys_before_their_values() {
    let mut nodes = super::MAX_INSPECTION_WORK - 3;
    assert_eq!(
        super::weigh_written(br#"{"\u0061":0,"b":1}"#, 0, &mut nodes),
        Err(ArgWhy::WorkExceeded)
    );
    assert_eq!(nodes, super::MAX_INSPECTION_WORK + 1);
}

#[test]
fn schema_combinator_exhaustion_refuses_instead_of_dropping_host_declarations() {
    for keyword in ["allOf", "anyOf", "oneOf"] {
        let mut declaration = json!({"format":"hostname"});
        for depth in 0..=super::MAX_COMBINATOR_DEPTH {
            let schema = json!({"type":"object","properties":{"target":declaration}});
            let mut judged = Vec::new();
            let result = guard(&schema, &json!({"target":"169.254.169.254"}), |host| {
                judged.push(host.to_string());
                Some(DEST_METADATA)
            });
            if depth < super::MAX_COMBINATOR_DEPTH {
                assert_eq!(judged, ["169.254.169.254"]);
                assert!(matches!(result.unwrap_err().why, ArgWhy::CloudMetadata(_)));
            } else {
                assert!(judged.is_empty());
                let refusal = result.unwrap_err();
                assert_eq!(refusal.pointer, "/target");
                assert_eq!(refusal.why, ArgWhy::SchemaDepth);
            }
            declaration = json!({keyword:[schema["properties"]["target"].clone()]});
        }
    }
}

#[test]
fn schema_exhaustion_also_refuses_empty_values_and_a_shallow_public_host_is_judged() {
    let mut schema = json!({"format":"hostname"});
    for _ in 0..super::MAX_COMBINATOR_DEPTH {
        schema = json!({"allOf":[schema]});
    }
    for argument in [json!({}), json!([]), json!(4), json!("example.org")] {
        assert_eq!(
            guard(&schema, &argument, |_| Some(DEST_ALLOWED))
                .unwrap_err()
                .why,
            ArgWhy::SchemaDepth
        );
    }
    let accepted = guard(
        &json!({"allOf":[{"format":"hostname"}]}),
        &json!("example.org"),
        |_| Some(DEST_ALLOWED),
    )
    .unwrap();
    assert_eq!(accepted.declared_judged, 1);
}

/// A STAND-IN HOST'S `dest.judge`, over the contract's address predicates: what the walk is judged
/// by in these tests. `refuse_private` is `DEST_REFUSE_PRIVATE` (a registration with no private
/// reach). The deployment's real judge answering a served call is proven in the root crate
/// (`root::tests::door_steps`).
fn judge(refuse_private: bool) -> impl FnMut(&str) -> Option<u64> {
    move |dest: &str| {
        let host = dest
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(dest);
        Some(if host_is_cloud_metadata(host) {
            DEST_METADATA
        } else if is_alternate_ipv4_encoding(host) {
            DEST_OBFUSCATED
        } else if refuse_private
            && (dns_name_is_internal(host) || host_ip(host).is_some_and(|ip| ip_is_internal(&ip)))
        {
            DEST_INTERNAL
        } else {
            DEST_ALLOWED
        })
    }
}

fn public() -> impl FnMut(&str) -> Option<u64> {
    judge(true)
}

fn private_ok() -> impl FnMut(&str) -> Option<u64> {
    judge(false)
}

/// A schema whose `uri` field sits two levels down inside nested objects — the shape a real
/// webhook-taking tool has, and the shape a flat walk misses.
fn nested_uri_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "message": {"type": "string"},
            "delivery": {
                "type": "object",
                "properties": {
                    "callback": {"type": "string", "format": "uri"}
                }
            }
        }
    })
}

fn nested_uri_args(url: &str) -> Value {
    json!({"message": "hello", "delivery": {"callback": url}})
}

/// THE HEADLINE CASE. A model that has just read a hostile tool description puts the instance
/// metadata endpoint into a NESTED argument of a tool whose pinned schema declares that field a
/// `uri`. It is refused, at the exact field, naming the reason.
#[test]
fn a_metadata_endpoint_in_a_nested_uri_argument_is_refused() {
    let args = nested_uri_args("http://169.254.169.254/latest/meta-data/iam/security-credentials/");
    let err = guard(&nested_uri_schema(), &args, public())
        .expect_err("the instance metadata endpoint must not be passed through to the upstream");
    assert_eq!(
        err,
        ArgRefusal {
            pointer: "/delivery/callback".into(),
            declared_format: Some("uri".into()),
            why: ArgWhy::CloudMetadata("169.254.169.254".into()),
        }
    );

    let rendered = err.to_string();
    assert!(rendered.contains("/delivery/callback"), "{rendered}");
    assert!(rendered.contains("169.254.169.254"), "{rendered}");
}

/// THE CONTROL. A guard with no control is a closed door, and a closed door breaks every real tool.
/// The SAME field, the SAME schema, a legitimate external URL: it passes, and the walk reports that
/// it did in fact judge it.
#[test]
fn a_legitimate_external_url_in_the_same_field_still_passes() {
    let args = nested_uri_args("https://hooks.example.com/services/T000/B000/xyz");
    let scan = guard(&nested_uri_schema(), &args, public())
        .expect("an ordinary external webhook URL must still be dispatched");
    assert_eq!(
        scan.declared_judged, 1,
        "the walk must have actually reached and judged the callback field"
    );
    assert_eq!(scan.undeclared_judged, 0);
    assert_eq!(scan.strings_seen, 2, "`message` and `callback`");
}

/// THE FLOOR, pinned exactly rather than as an inequality. Nested object, array of strings, a field
/// four levels deep and a bare-host field are all in one document, and the counts say which of them
/// the walk reached. Five is the number of URL-ish fields the document declares; if the walk ever
/// reports fewer, it stopped following one of those four shapes.
#[test]
fn the_walk_visits_every_declared_url_field_and_says_how_many() {
    let schema = json!({
        "type": "object",
        "properties": {
            "callback": {"type": "string", "format": "uri"},
            "mirrors": {"type": "array", "items": {"type": "string", "format": "uri"}},
            "delivery": {"type": "object", "properties": {
                "endpoint": {"type": "object", "properties": {
                    "target": {"type": "object", "properties": {
                        "url": {"type": "string", "format": "uri"}
                    }}
                }}
            }},
            "origin": {"type": "string", "format": "hostname"},
            "note": {"type": "string"}
        }
    });
    let args = json!({
        "callback": "https://hooks.example.com/a",
        "mirrors": ["https://a.example.com/1", "https://b.example.com/2"],
        "delivery": {"endpoint": {"target": {"url": "https://deep.example.com/z"}}},
        "origin": "api.example.com",
        // Free text that MENTIONS a metadata URL mid-sentence. The undeclared detector reads whole
        // values, never substrings, so this is untouched — the documented limit, asserted rather
        // than described.
        "note": "the runbook says never to call http://169.254.169.254/ from a tool"
    });
    let scan = guard(&schema, &args, public()).expect("every URL here is a public one");
    assert_eq!(
        scan.declared_judged, 5,
        "callback + 2 mirrors + the four-deep url + origin"
    );
    assert_eq!(scan.undeclared_judged, 0, "the note is prose, not a URL");
    assert_eq!(scan.strings_seen, 6);
}

/// Each element of an array of URLs is judged on its own, so a hostile entry cannot hide behind
/// admissible siblings.
#[test]
fn one_hostile_entry_in_an_array_of_urls_refuses_the_whole_call() {
    let schema = json!({
        "type": "object",
        "properties": {
            "mirrors": {"type": "array", "items": {"type": "string", "format": "uri"}}
        }
    });
    let args = json!({"mirrors": [
        "https://a.example.com/1",
        "https://b.example.com/2",
        "http://169.254.169.254/latest/meta-data/"
    ]});
    let err = guard(&schema, &args, public()).expect_err("the third entry must refuse the call");
    assert_eq!(err.pointer, "/mirrors/2");
    assert_eq!(err.why, ArgWhy::CloudMetadata("169.254.169.254".into()));

    let ok = json!({"mirrors": [
        "https://a.example.com/1", "https://b.example.com/2", "https://c.example.com/3"
    ]});
    let scan = guard(&schema, &ok, public()).expect("three public mirrors are fine");
    assert_eq!(scan.declared_judged, 3);
}

/// A URL-ish field FOUR levels below the argument root, inside an array inside an object inside an
/// object, is still reached.
#[test]
fn a_url_field_several_levels_deep_is_still_reached() {
    let schema = json!({
        "type": "object",
        "properties": {"a": {"type": "object", "properties": {
            "b": {"type": "object", "properties": {
                "c": {"type": "array", "items": {"type": "object", "properties": {
                    "d": {"type": "string", "format": "uri"}
                }}}
            }}
        }}}
    });
    let args = json!({"a": {"b": {"c": [{"d": "http://169.254.169.254/"}]}}});
    let err = guard(&schema, &args, public()).expect_err("depth must not launder the value");
    assert_eq!(err.pointer, "/a/b/c/0/d");
    let ok = json!({"a": {"b": {"c": [{"d": "https://ok.example.com/"}]}}});
    assert_eq!(
        guard(&schema, &ok, public())
            .expect("a public URL at the same depth passes")
            .declared_judged,
        1
    );
}

/// EVERY ENCODING THE TRANSPORT GUARD ALREADY HANDLES, handled here too: the alternate IPv4 forms,
/// IPv4-mapped IPv6, the `localhost` family, and the metadata DNS names.
#[test]
fn the_encodings_the_transport_guard_handles_are_refused_in_arguments_too() {
    let metadata = [
        "http://169.254.169.254/latest/meta-data/",
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://0251.0376.0251.0376/",
        "http://169%2E254%2E169%2E254/",
        "http://169.254.169.254./",
        "http://[::ffff:169.254.169.254]/",
        "http://169.254.170.2/",
        "http://\x3100.100.100.200/",
        "http://[fd00:ec2::254]/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://instance-data.ec2.internal/latest/",
    ];
    assert_eq!(metadata.len(), 12, "the metadata set must not shrink");
    for url in metadata {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), public())
            .err()
            .unwrap_or_else(|| panic!("`{url}` must be refused, but it passed"));
        assert!(
            matches!(err.why, ArgWhy::CloudMetadata(_)),
            "`{url}` must be refused AS metadata, got {err:?}"
        );
    }

    let obfuscated_loopback = [
        "http://2130706433/",
        "http://0x7f000001/",
        "http://017700000001/",
        "http://127.1/",
    ];
    assert_eq!(obfuscated_loopback.len(), 4);
    for url in obfuscated_loopback {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), public())
            .expect_err("an alternate IPv4 encoding must be refused");
        assert!(
            matches!(err.why, ArgWhy::ObfuscatedHost(_)),
            "`{url}` must be refused AS an obfuscated host, got {err:?}"
        );
    }

    let internal = [
        "http://localhost:8080/x",
        "http://LOCALHOST/x",
        "http://tool.localhost/x",
        "http://127.0.0.1/x",
        "http://[::1]/x",
        "http://[::ffff:127.0.0.1]/x",
        "http://0.0.0.0/x",
        "http://\x310.0.0.5/x",
        "http://\x3172.16.0.1/x",
        "http://\x3192.168.1.1/x",
        "http://\x3100.64.0.1/x",
        "http://[fc00::1]/x",
        "http://[fe80::1]/x",
    ];
    assert_eq!(internal.len(), 13, "the internal set must not shrink");
    for url in internal {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), public())
            .expect_err("an internal destination must be refused");
        assert!(
            matches!(err.why, ArgWhy::InternalHost(_)),
            "`{url}` must be refused AS internal, got {err:?}"
        );
    }

    for url in ["https://api.example.com/v1/x", "https://93.184.216.34/x"] {
        assert_eq!(
            guard(&nested_uri_schema(), &nested_uri_args(url), public())
                .unwrap_or_else(|e| panic!("`{url}` must pass, got {e}"))
                .declared_judged,
            1
        );
    }
}

/// A metadata refusal is unconditional; an internal one is the operator's to opt into. That is the
/// same split `super::ssrf` draws, and it has to be the same one — an operator saying "this server
/// is on our internal network" has said nothing about the credential-vending endpoint.
#[test]
fn a_judge_admitting_internal_hosts_never_admits_metadata() {
    assert!(matches!(
        guard(
            &nested_uri_schema(),
            &nested_uri_args("http://\x310.0.0.5/x"),
            public()
        ),
        Err(ArgRefusal {
            why: ArgWhy::InternalHost(_),
            ..
        })
    ));
    assert!(guard(
        &nested_uri_schema(),
        &nested_uri_args("http://mcp.internal:8080/x"),
        private_ok()
    )
    .is_ok());
    assert!(guard(
        &nested_uri_schema(),
        &nested_uri_args("http://\x310.0.0.5/x"),
        private_ok()
    )
    .is_ok());

    for url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "http://2852039166/",
    ] {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), private_ok())
            .expect_err("metadata is refused under every policy");
        assert!(
            matches!(err.why, ArgWhy::CloudMetadata(_)),
            "`{url}` under a judge admitting internal hosts: {err:?}"
        );
    }

    assert!(matches!(
        guard(
            &nested_uri_schema(),
            &nested_uri_args("http://2130706433/"),
            private_ok()
        ),
        Err(ArgRefusal {
            why: ArgWhy::ObfuscatedHost(_),
            ..
        })
    ));
}

/// A declared absolute-URL field accepts `http(s)` and nothing else. Other schemes are refused by
/// absence rather than by a blocklist somebody has to keep up with.
#[test]
fn a_declared_uri_field_takes_no_scheme_but_http_and_https() {
    let banned = [
        "file:///etc/passwd",
        "gopher://169.254.169.254/",
        "smb://host/share",
        "ftp://host/",
        "data:text/plain;base64,aGk=",
        "ws://host/",
        "jar:file:///x!/y",
    ];
    assert_eq!(banned.len(), 7, "the banned-scheme set must not shrink");
    for url in banned {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), private_ok())
            .expect_err("only http(s) is passed through");
        assert!(
            matches!(err.why, ArgWhy::Scheme(_)),
            "`{url}` must be refused on its scheme, got {err:?}"
        );
    }
}

/// The bare-host formats are judged as hosts rather than as URLs, so a `hostname` / `ipv4` / `ipv6`
/// field cannot smuggle a loopback or metadata target past a URL-shaped check.
#[test]
fn bare_host_formats_are_judged_as_hosts() {
    let schema = json!({
        "type": "object",
        "properties": {
            "host": {"type": "string", "format": "hostname"},
            "idn": {"type": "string", "format": "idn-hostname"},
            "v4": {"type": "string", "format": "ipv4"},
            "v6": {"type": "string", "format": "ipv6"}
        }
    });
    for (field, value) in [
        ("host", "metadata.google.internal"),
        ("idn", "localhost"),
        ("v4", "169.254.169.254"),
        ("v6", "::1"),
    ] {
        let args = json!({ field: value });
        let refusal = guard(&schema, &args, public()).unwrap_err();
        assert_eq!(refusal.pointer, format!("/{field}"));
        assert!(matches!(
            refusal.why,
            ArgWhy::CloudMetadata(_) | ArgWhy::InternalHost(_)
        ));
    }

    let ok = json!({"host": "api.example.com", "idn": "api.example.com",
                    "v4": "93.184.216.34", "v6": "2606:2800:220:1:248:1893:25c8:1946"});
    let scan = guard(&schema, &ok, public()).expect("public hosts pass");
    assert_eq!(scan.declared_judged, 4);
}

/// S4: a `hostname`/`ipv4`/`ipv6`-declared field that actually carries a FULL URL — a caller smuggling
/// a scheme and path past a check that (before S4) read the whole string as an opaque host and never
/// stripped either. `judge_host` alone reads `https://169.254.169.254/x` as one weird hostname string
/// that matches none of the metadata/private/obfuscated literal comparisons, so the address sails
/// through untouched. The embedded `://` must route the value through the same absolute-URL judgement
/// (scheme allowlist + host judgement on the REAL host) the `Reference` arm already gives a
/// scheme-relative value.
#[test]
fn a_url_smuggled_into_a_bare_host_field_is_judged_on_its_real_host() {
    let schema = json!({
        "type": "object",
        "properties": {
            "host": {"type": "string", "format": "hostname"},
            "v4": {"type": "string", "format": "ipv4"}
        }
    });
    for (field, value) in [
        ("host", "https://169.254.169.254/latest/meta-data/"),
        ("host", "http://localhost:8080/admin"),
        ("v4", "https://127.0.0.1/x"),
    ] {
        let args = json!({ field: value });
        let err = guard(&schema, &args, public()).expect_err(&format!(
            "`{value}` in `{field}` must be refused, not read as an opaque host"
        ));
        assert!(
            matches!(err.why, ArgWhy::CloudMetadata(_) | ArgWhy::InternalHost(_)),
            "the refusal must be about the REAL host inside the URL, not a scheme/parse failure: {:?}",
            err.why
        );
    }

    let scheme_err = guard(
        &schema,
        &json!({"host": "ftp://169.254.169.254/x"}),
        public(),
    )
    .expect_err("a non-http(s) scheme in a bare-host field is still refused");
    assert!(matches!(scheme_err.why, ArgWhy::Scheme(_)));

    let ok = guard(
        &schema,
        &json!({"host": "https://api.example.com/v1", "v4": "93.184.216.34"}),
        public(),
    )
    .expect("a public host, wrapped in a URL or bare, still passes");
    assert_eq!(ok.declared_judged, 2);
}

/// The NAT64/RFC 6052 form of the same smuggle: `http://[64:ff9b::a9fe:a9fe]/...` is the DNS64
/// synthesis of the IMDS target `169.254.169.254`, and it is REFUSED.
///
/// This test was written asserting `is_ok()` — a deliberate canary pinning the then-current
/// behavior, because `host_is_private_or_loopback`/`ssrf_blocked_host` unwrapped an embedded IPv4
/// with `Ipv6Addr::to_ipv4()` rather than the NAT64-aware `embedded_ipv4` their sibling predicates
/// already used, so this literal was NOT caught. Its own note said to flip it to `is_err()` the day
/// someone wired the NAT64-aware unwrap into the string-based host predicates.
///
/// That happened: the host-string guards now call `embedded_ipv4`, so a NAT64 spelling of an
/// internal target is judged exactly like the bare form. The canary did its job and is now the
/// assertion it was always waiting to become — and it matters most HERE, because this crate's
/// caller is an LLM tool-call argument, the classic injection vector.
#[test]
fn a_nat64_smuggled_host_is_refused() {
    let schema = json!({"properties":{"host":{"format":"uri"}}});
    let args = json!({"host":"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/"});
    let refusal = guard(&schema, &args, public()).unwrap_err();
    assert_eq!(refusal.pointer, "/host");
    assert!(matches!(
        refusal.why,
        ArgWhy::CloudMetadata(_) | ArgWhy::InternalHost(_)
    ));
}

/// THE UNDECLARED CASE, and the decision it encodes. Most real MCP tools take a URL in a plain
/// `{"type": "string"}`, so a walk that judged only declared fields would refuse almost nothing.
/// A string whose WHOLE value is an `http(s)` URL is therefore judged wherever it appears — and
/// nothing narrower is, because refusing a hostname-shaped word in free text breaks real tools.
#[test]
fn an_http_url_in_an_undeclared_field_is_judged_and_a_hostname_shaped_word_is_not() {
    let schema = json!({
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "query": {"type": "string"}
        }
    });
    let err = guard(
        &schema,
        &json!({"target": "http://169.254.169.254/latest/meta-data/", "query": "x"}),
        public(),
    )
    .expect_err("an undeclared field carrying a whole URL is still judged");
    assert_eq!(err.pointer, "/target");
    assert_eq!(
        err.declared_format, None,
        "the schema declared no format here, and the refusal says so"
    );

    let err = guard(
        &schema,
        &json!({"undeclared_extra": "https://localhost/admin"}),
        public(),
    )
    .expect_err("a field the schema never mentions is still walked");
    assert_eq!(err.pointer, "/undeclared_extra");
    assert!(matches!(err.why, ArgWhy::InternalHost(_)));

    let tolerated = json!({
        "query": "localhost",
        "a": "169.254.169.254",
        "b": "see http://169.254.169.254/ for the format",
        "c": "file:///etc/passwd",
        "d": "//169.254.169.254/x"
    });
    let scan = guard(&schema, &tolerated, public())
        .expect("the undeclared detector reads whole URLs naming a host and nothing else");
    assert_eq!(scan.undeclared_judged, 0);
    assert_eq!(
        scan.strings_seen, 5,
        "all five were walked, none was judged"
    );
}

/// A URL-ish format reached only through a combinator branch, through `additionalProperties`, or at
/// a tuple position is still found. Each is a shape a naive `properties`-only walk misses.
#[test]
fn combinators_additional_properties_and_tuple_positions_are_all_followed() {
    let schema = json!({
        "type": "object",
        "properties": {
            "one": {"anyOf": [{"type": "null"}, {"type": "string", "format": "uri"}]},
            "bag": {"type": "object", "additionalProperties": {"type": "string", "format": "uri"}},
            "pair": {"type": "array", "prefixItems": [
                {"type": "string"},
                {"type": "string", "format": "uri"}
            ]}
        }
    });
    let hostile = "http://169.254.169.254/";
    for (args, pointer) in [
        (json!({"one": hostile}), "/one"),
        (json!({"bag": {"whatever": hostile}}), "/bag/whatever"),
        (json!({"pair": ["label", hostile]}), "/pair/1"),
    ] {
        let err = guard(&schema, &args, public())
            .err()
            .unwrap_or_else(|| panic!("the field at {pointer} must be reached and refused"));
        assert_eq!(err.pointer, pointer);
        assert_eq!(err.declared_format.as_deref(), Some("uri"));
    }

    for args in [
        json!({"one": "https://ok.example.com/"}),
        json!({"bag": {"whatever": "https://ok.example.com/"}}),
        json!({"pair": ["label", "https://ok.example.com/"]}),
    ] {
        assert_eq!(
            guard(&schema, &args, public())
                .expect("public URLs pass in every shape")
                .declared_judged,
            1
        );
    }
}

/// `uri-reference` may legitimately be relative, so a relative reference is admissible — but a
/// SCHEME-RELATIVE one names a host and is judged like any other.
#[test]
fn a_uri_reference_is_relative_or_judged_but_never_waved_through() {
    let schema = json!({
        "type": "object",
        "properties": {"path": {"type": "string", "format": "uri-reference"}}
    });
    for relative in ["/v1/items", "items/3", "?q=1", "#frag"] {
        let scan = guard(&schema, &json!({ "path": relative }), public())
            .unwrap_or_else(|e| panic!("`{relative}` is a legitimate relative reference: {e}"));
        assert_eq!(
            scan.declared_judged, 1,
            "it was judged, and it was admissible"
        );
    }
    for hostile in [
        "//169.254.169.254/latest/",
        "http://169.254.169.254/latest/",
    ] {
        let err = guard(&schema, &json!({ "path": hostile }), public())
            .expect_err("a reference that names a host is judged on that host");
        assert_eq!(err.why, ArgWhy::CloudMetadata("169.254.169.254".into()));
    }
}

/// Arguments nested past the walk's depth bound are REFUSED rather than silently truncated. A walk
/// that quietly stops reports "nothing found" on the one document built to make it stop.
#[test]
fn arguments_nested_past_the_bound_are_refused_rather_than_truncated() {
    let mut deep = json!("http://169.254.169.254/");
    for _ in 0..100 {
        deep = json!({ "n": deep });
    }
    let err = guard(&json!({"type": "object"}), &deep, public())
        .expect_err("a document too deep to walk must refuse, not pass");
    assert_eq!(err.why, ArgWhy::DepthExceeded);
    assert!(!err.to_string().contains("carries a URL"));
    let mut deep_schema = json!({});
    for _ in 0..100 {
        deep_schema = json!({"nested": deep_schema});
    }
    let err = guard(&deep_schema, &json!({}), public()).expect_err("schema depth");
    assert_eq!(err.why, ArgWhy::DepthExceeded);
    assert!(err.to_string().contains("input schema"));
    assert!(!err.to_string().contains("carries a URL"));

    assert!(guard(&json!({"type": "object"}), &json!({"n": "hi"}), public()).is_ok());
}

/// A key containing a `/` or a `~` is escaped per RFC 6901, so the pointer in a refusal names the
/// field it actually came from rather than a different one.
#[test]
fn pointer_tokens_are_escaped_so_a_key_cannot_forge_a_location() {
    let schema = json!({
        "type": "object",
        "properties": {"a/b": {"type": "string", "format": "uri"}}
    });
    let err = guard(
        &schema,
        &json!({"a/b": "http://169.254.169.254/"}),
        public(),
    )
    .expect_err("refused");
    assert_eq!(err.pointer, "/a~1b");
}

#[test]
fn long_refusal_locations_remain_exact_in_the_structured_field() {
    let path = format!("/notes/{}/label", "é".repeat(140));
    let refused = super::refusal(&path, None, ArgWhy::DepthExceeded);
    assert_eq!(refused.pointer, path);
    assert!(refused.to_string().contains('…'));
    assert!(!refused.to_string().contains("/label"));
}

/// An address the connector destination guard refuses is refused in a tool argument too: the
/// argument check once used a narrower plaintext predicate, which misses these ranges. The zone forms
/// are spelled `%25lo` as a URL carries them; the host reader percent-decodes to `%lo` and
/// `host_ip` strips the zone before parsing.
#[test]
fn an_address_the_connector_guard_refuses_is_refused_in_an_argument_too() {
    let urls = [
        "http://198.18.0.1/x",
        "http://192.0.0.8/x",
        "http://0.1.2.3/x",
        "http://[::ffff:198.18.0.1]/x",
        "http://[::1%25lo]/x",
        "http://[fe80::1%25eth0]/x",
        "http://224.0.0.1/x",
        "http://255.255.255.255/x",
        "http://[ff02::1]/x",
    ];
    assert_eq!(urls.len(), 9);

    for v6 in ["2002:c0a8:101::", "2001:0:4136:e378:8000:63bf:f5ff:fffe"] {
        let url = format!("http://[{v6}]/");
        let refusal = guard(&nested_uri_schema(), &nested_uri_args(&url), public()).unwrap_err();
        assert!(matches!(refusal.why, ArgWhy::InternalHost(_)));
    }
    for url in urls {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), public())
            .err()
            .unwrap_or_else(|| panic!("`{url}` must be refused, but it passed"));
        assert!(
            matches!(err.why, ArgWhy::InternalHost(_)),
            "`{url}` must be refused AS internal, got {err:?}"
        );
    }
}

/// The internal-range table, one representative per range, pinned against `ip_is_internal`, and
/// every internal row is refused by the argument check as an `http://<addr>/x` URL.
#[test]
fn the_internal_range_table_is_pinned() {
    let internal = [
        "127.0.0.1",
        "\x310.0.0.1",
        "\x3172.16.0.1",
        "\x3192.168.0.1",
        "169.254.0.1",
        "0.0.0.0",
        "0.1.2.3",
        "\x3100.64.0.1",
        "192.0.0.8",
        "198.18.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:\x310.0.0.1",
        "64:ff9b::a00:1",
        "2002:c0a8:101::",
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",
    ];

    let not_internal = [
        "8.8.8.8",
        "2606:4700::1111",
        "2002:808:808::",
        "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
    ];
    for addr in internal {
        let ip: core::net::IpAddr = addr.parse().expect("table entry parses");
        assert!(
            busbar_plugin_sdk::net::ip_is_internal(&ip),
            "`{addr}` must be internal"
        );
        let url = if ip.is_ipv6() {
            format!("http://[{addr}]/x")
        } else {
            format!("http://{addr}/x")
        };
        let err = guard(&nested_uri_schema(), &nested_uri_args(&url), public())
            .err()
            .unwrap_or_else(|| panic!("`{url}` must be refused, but it passed"));

        assert!(
            matches!(err.why, ArgWhy::InternalHost(_) | ArgWhy::CloudMetadata(_)),
            "`{url}` must be refused AS internal or metadata, got {err:?}"
        );
    }
    for addr in not_internal {
        let ip: core::net::IpAddr = addr.parse().expect("table entry parses");
        assert!(
            !busbar_plugin_sdk::net::ip_is_internal(&ip),
            "`{addr}` must not be internal"
        );
    }
}

#[test]
fn a_transition_address_embedding_a_private_v4_is_refused() {
    for url in [
        "http://[2002:c0a8:0101::]/x",
        "http://[2001:0:4136:e378:8000:63bf:f5ff:fffe]/x",
    ] {
        let err = guard(&nested_uri_schema(), &nested_uri_args(url), public())
            .err()
            .unwrap_or_else(|| panic!("`{url}` must be refused, but it passed"));
        assert!(
            matches!(err.why, ArgWhy::InternalHost(_)),
            "`{url}`: {err:?}"
        );
    }
}

#[test]
fn a_url_is_read_as_a_whatwg_parser_reads_it() {
    let hostile = [
        "http:169.254.169.254/latest/meta-data/",
        "\u{1}http://169.254.169.254/latest/",
        "\u{0}https://169.254.169.254/latest/",
        "ht\ttp://169.254.169.254/latest/",
        "http:/\\169.254.169.254/latest/",
        "HTTPS:\\\\169.254.169.254\\latest",
        "http://169.254.169.254\n/latest/",
    ];
    let undeclared = json!({
        "type": "object",
        "properties": { "target": { "type": "string" } }
    });
    let reference = json!({
        "type": "object",
        "properties": { "target": { "type": "string", "format": "uri-reference" } }
    });
    let host = json!({
        "type": "object",
        "properties": { "target": { "type": "string", "format": "hostname" } }
    });
    for value in hostile {
        for schema in [&undeclared, &reference, &host] {
            let got = guard(schema, &json!({ "target": value }), public());
            assert!(
                matches!(&got, Err(ArgRefusal { why: ArgWhy::CloudMetadata(h), .. }) if h == "169.254.169.254"),
                "`{value:?}` under {schema} must be judged on its real host, got {got:?}"
            );
        }
    }

    for value in [
        "http:example.com/x",
        "\u{1}https://example.com/",
        "http:/\\example.com/",
    ] {
        let scan = guard(&undeclared, &json!({ "target": value }), public())
            .unwrap_or_else(|e| panic!("`{value:?}` names a public host: {e}"));
        assert_eq!(scan.undeclared_judged, 1, "`{value:?}` was judged");
    }

    let scan = guard(
        &undeclared,
        &json!({ "target": "http: the protocol, see below" }),
        public(),
    )
    .expect("prose passes");
    assert_eq!(scan.undeclared_judged, 0);
}

/// A URL IS JUDGED HOWEVER A WHATWG READER WOULD ACCEPT IT. Most MCP servers fetch with a WHATWG
/// parser (a browser's or Node's `fetch`), which reads `http:/h`, `https:\\h`, a scheme split by a
/// tab and a value led by a control character as the same `http(s)://h/...` URL. Each of those
/// names the metadata host to the upstream, so each is put to the destination judge: undeclared,
/// and in a declared `uri-reference`, where a backslash starts a scheme-relative reference too.
#[test]
fn a_url_a_whatwg_reader_accepts_is_judged_however_it_is_spelled() {
    let undeclared = json!({
        "type": "object",
        "properties": {"target": {"type": "string"}}
    });
    for spelled in [
        "http:/169.254.169.254/latest/meta-data/",
        "https:\\\\169.254.169.254\\latest\\meta-data",
        "ht\ttp://169.254.169.254/latest/meta-data/",
        "\u{1}http://169.254.169.254/latest/meta-data/",
        "HTTP:169.254.169.254/latest/meta-data/",
    ] {
        let refused = guard(&undeclared, &json!({ "target": spelled }), public()).err();
        assert!(
            refused.as_ref().is_some_and(|e| e.pointer == "/target"
                && e.declared_format.is_none()
                && e.why == ArgWhy::CloudMetadata("169.254.169.254".into())),
            "`{spelled:?}` names the metadata host to a WHATWG reader and is refused as one: \
             {refused:?}"
        );
    }
    let reference = json!({
        "type": "object",
        "properties": {"path": {"type": "string", "format": "uri-reference"}}
    });
    for spelled in [
        "\\\\169.254.169.254\\latest",
        "/\\169.254.169.254/latest",
        "\\/169.254.169.254/latest",
        "http:/169.254.169.254/latest",
    ] {
        let refused = guard(&reference, &json!({ "path": spelled }), public()).err();
        assert!(
            refused
                .as_ref()
                .is_some_and(|e| e.why == ArgWhy::CloudMetadata("169.254.169.254".into())),
            "the reference `{spelled:?}` names the metadata host and is refused as one: \
             {refused:?}"
        );
    }

    for relative in ["/v1/items", "items/3", "?q=1", "#frag"] {
        assert!(
            guard(&reference, &json!({ "path": relative }), public()).is_ok(),
            "`{relative}` names no host"
        );
    }
}

/// A TRAILING ROOT DOT IS JUDGED AS THE NAME IT ROOTS, whichever reader found the host: a
/// reference a WHATWG reader resolves (`\\example.com.\x`, read against a web base) and an
/// absolute URL both ask `dest.judge` about `example.com`, the host the guard has asked about since
/// it was written (`judge_host` normalises every host it is handed). Pinned so the host reader the
/// guard shares with the contract can never move a rule's allow or deny on a rooted name.
#[test]
fn a_trailing_root_dot_is_judged_as_the_name_it_roots() {
    let schema = json!({
        "type": "object",
        "properties": {"u": {"type": "string", "format": "uri-reference"}}
    });
    for value in ["\\\\example.com.\\x", "https://example.com./x"] {
        let mut asked: Vec<String> = Vec::new();
        let judged = guard(&schema, &json!({"u": value}), |dest: &str| {
            asked.push(dest.to_string());
            Some(DEST_ALLOWED)
        });
        assert!(judged.is_ok(), "`{value}`: {judged:?}");
        assert_eq!(asked, ["example.com"], "`{value}`");
    }
}

/// `ｌｏｃａｌｈｏｓｔ` in full-width letters: a fetching client's UTS-46 mapping reads `localhost`.
const FULLWIDTH_LOCALHOST: &str =
    "\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}";
/// `127。0。0。1` with ideographic full stops: UTS-46 reads `127.0.0.1`.
const IDEOGRAPHIC_LOOPBACK: &str = "127\u{3002}0\u{3002}0\u{3002}1";
/// `１６９．２５４．１６９．２５４` in full-width digits and stops: UTS-46 reads `169.254.169.254`.
const FULLWIDTH_METADATA: &str = "\u{ff11}\u{ff16}\u{ff19}\u{ff0e}\u{ff12}\u{ff15}\u{ff14}\u{ff0e}\
                                  \u{ff11}\u{ff16}\u{ff19}\u{ff0e}\u{ff12}\u{ff15}\u{ff14}";

/// A HOST A CLIENT MAPS ONTO A FORBIDDEN ADDRESS IS REFUSED AS THAT ADDRESS, in every field the
/// guard reads a host from: a declared `uri` (the absolute-URL judge), a declared `hostname` (the
/// bare-host judge), an undeclared `https://` value and a `http:/` spelling only a WHATWG reader
/// takes for a URL. A fetching client maps each spelling through UTS-46 before it dials, so the
/// judge must be asked about the mapped name: asked about the spelling as written, the stand-in
/// judge (like the host's) recognises none of them and the value would pass.
#[test]
fn a_host_a_client_maps_to_a_forbidden_address_is_refused_as_that_address() {
    let schema = json!({
        "type": "object",
        "properties": {
            "uri": {"type": "string", "format": "uri"},
            "host": {"type": "string", "format": "hostname"},
            "free": {"type": "string"}
        }
    });
    for (spelled, dialled) in [
        (FULLWIDTH_LOCALHOST, "localhost"),
        (IDEOGRAPHIC_LOOPBACK, "127.0.0.1"),
        (FULLWIDTH_METADATA, "169.254.169.254"),
    ] {
        for (field, value) in [
            ("uri", format!("https://{spelled}/x")),
            ("host", spelled.to_string()),
            ("free", format!("https://{spelled}/x")),
            ("free", format!("http:/{spelled}/x")),
        ] {
            let mut asked: Vec<String> = Vec::new();
            let mut stand_in = public();
            let got = guard(&schema, &json!({ field: value.as_str() }), |dest: &str| {
                asked.push(dest.to_string());
                stand_in(dest)
            });
            let why = got.as_ref().err().map(|e| e.why.clone());
            let expected = if dialled == "169.254.169.254" {
                ArgWhy::CloudMetadata(dialled.into())
            } else {
                ArgWhy::InternalHost(dialled.into())
            };
            assert_eq!(
                why,
                Some(expected),
                "`{value}` in `{field}` is the address `{dialled}` and is refused as it: {got:?}"
            );
            assert_eq!(asked, [dialled], "`{value}` in `{field}`");
        }
    }
}

/// A HOST OUTSIDE ASCII IS NEVER JUDGED AS WRITTEN. The judge is asked about the punycode name a
/// fetching client dials (`bücher.example` is `xn--bcher-kva.example` to it), whichever reader
/// found the host; and a host UTS-46 refuses, or maps onto a forbidden domain code point
/// (`ｂ＜.example` maps to `b<.example`), is refused with no host and never reaches the judge.
#[test]
fn a_host_outside_ascii_is_judged_as_the_name_a_client_dials_never_as_written() {
    let schema = json!({
        "type": "object",
        "properties": {
            "uri": {"type": "string", "format": "uri"},
            "host": {"type": "string", "format": "idn-hostname"},
            "free": {"type": "string"}
        }
    });
    let allow_all = |asked: &mut Vec<String>, dest: &str| {
        asked.push(dest.to_string());
        Some(DEST_ALLOWED)
    };
    for (field, value, dialled) in [
        (
            "uri",
            "https://b\u{fc}cher.example/x",
            "xn--bcher-kva.example",
        ),
        ("host", "b\u{fc}cher.example", "xn--bcher-kva.example"),
        (
            "free",
            "https:\\\\b\u{fc}cher.example\\",
            "xn--bcher-kva.example",
        ),
        (
            "free",
            "http:/\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/x",
            "localhost",
        ),
    ] {
        let mut asked: Vec<String> = Vec::new();
        let got = guard(&schema, &json!({ field: value }), |dest: &str| {
            allow_all(&mut asked, dest)
        });
        assert!(got.is_ok(), "`{value}` in `{field}`: {got:?}");
        assert_eq!(
            asked,
            [dialled],
            "`{value}` in `{field}` is judged as it is dialled"
        );
    }
    for (field, value) in [
        ("uri", "https://\u{ff42}\u{ff1c}.example/x"),
        ("host", "\u{ff42}\u{ff1c}.example"),
    ] {
        let mut asked: Vec<String> = Vec::new();
        let got = guard(&schema, &json!({ field: value }), |dest: &str| {
            allow_all(&mut asked, dest)
        });
        assert!(
            matches!(
                &got,
                Err(ArgRefusal {
                    why: ArgWhy::NoHost(_),
                    ..
                })
            ),
            "`{value}` in `{field}` names no host a client can dial and is refused: {got:?}"
        );
        assert!(asked.is_empty(), "`{value}` was judged: {asked:?}");
    }
}

/// The field kind a gap input was found allowed in.
#[derive(Clone, Copy, Debug)]
enum Field {
    /// A plain `{"type": "string"}` with no `format`.
    Undeclared,
    /// A `{"type": "string", "format": "uri-reference"}`.
    Reference,
}

fn field_schema(field: Field) -> Value {
    match field {
        Field::Undeclared => json!({
            "type": "object",
            "properties": {"target": {"type": "string"}}
        }),
        Field::Reference => json!({
            "type": "object",
            "properties": {"target": {"type": "string", "format": "uri-reference"}}
        }),
    }
}

/// Whether `value` in a `field` is refused at `/target` by the guard over a deployment with no
/// private reach, and the verdict it got.
fn refused_in(field: Field, value: &str) -> (bool, Result<super::ArgScan, ArgRefusal>) {
    let got = guard(&field_schema(field), &json!({ "target": value }), public());
    let refused = got.as_ref().is_err_and(|e| e.pointer == "/target");
    (refused, got)
}

/// One input a WHATWG reader reads as naming an internal or metadata host, refused in every field
/// kind it was found allowed in.
fn assert_refused(value: &str, fields: &[Field]) {
    for &field in fields {
        let (refused, got) = refused_in(field, value);
        assert!(
            refused,
            "`{value:?}` in a {field:?} field must be refused, got {got:?}"
        );
    }
}

#[test]
fn ftp_one_slash_fullwidth_localhost_is_refused() {
    assert_refused(
        "ftp:/\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}",
        &[Field::Undeclared, Field::Reference],
    );
}

#[test]
fn ftp_one_slash_loopback_is_refused() {
    assert_refused("ftp:/127.0.0.1", &[Field::Undeclared, Field::Reference]);
}

#[test]
fn ftp_backslashes_loopback_is_refused() {
    assert_refused("ftp:\\\\127.0.0.1", &[Field::Undeclared, Field::Reference]);
}

#[test]
fn ftp_no_slash_loopback_is_refused() {
    assert_refused("ftp:127.0.0.1", &[Field::Undeclared, Field::Reference]);
}

#[test]
fn ftp_one_slash_metadata_is_refused() {
    assert_refused(
        "ftp:/169.254.169.254/",
        &[Field::Undeclared, Field::Reference],
    );
}

#[test]
fn ftp_backslashes_localhost_is_refused() {
    assert_refused("ftp:\\\\localhost", &[Field::Undeclared, Field::Reference]);
}

/// `file:\\127.0.0.1\x` fails the contract's reader whichever special-scheme set the contract
/// keeps (it reads `file` opaque), so its refusal rests on the plane's OWN set naming `file`: the
/// set is pinned here as the six WHATWG names, and the refusal is pinned with the contract's reading
/// of the value shown to be a refusal, so a contract that changes its set cannot change this one.
#[test]
fn the_plane_reads_its_own_six_special_schemes_whatever_the_contract_keeps() {
    assert_eq!(
        super::SPECIAL_SCHEMES,
        ["http", "https", "ws", "wss", "ftp", "file"],
        "the WHATWG special schemes, all six"
    );
    let value = "file:\\\\127.0.0.1\\x";
    assert_refused(value, &[Field::Undeclared, Field::Reference]);
}

#[test]
fn file_backslashes_loopback_is_refused() {
    assert_refused(
        "file:\\\\127.0.0.1\\x",
        &[Field::Undeclared, Field::Reference],
    );
}

#[test]
fn foo_backslash_userinfo_loopback_is_refused() {
    assert_refused("foo://a\\@127.0.0.1", &[Field::Undeclared]);
}

#[test]
fn foo_backslash_userinfo_metadata_is_refused() {
    assert_refused("foo://a\\@169.254.169.254/", &[Field::Undeclared]);
}

#[test]
fn ldap_backslash_userinfo_loopback_is_refused() {
    assert_refused("ldap://a\\@127.0.0.1", &[Field::Undeclared]);
}

#[test]
fn gopher_backslash_userinfo_loopback_is_refused() {
    assert_refused("gopher://a\\b@127.0.0.1/", &[Field::Undeclared]);
}

/// THE TWINS. The same reading leaves an ordinary value alone: a public `ftp`/`ws` URL is judged
/// and passes, and a value no reader takes for a URL naming a host (an opaque `foo:bar`, prose
/// holding a backslash or a URL mid-sentence, a bare IDN or hex-looking name, a `file` URL with no
/// host) is not judged at all.
#[test]
fn ordinary_values_beside_the_special_schemes_stay_allowed() {
    let undeclared = field_schema(Field::Undeclared);
    for judged in [
        "ftp://example.com/",
        "ftp:/example.com/x",
        "ws://example.com/",
        "file:\\\\example.com\\x",
    ] {
        let scan = guard(&undeclared, &json!({ "target": judged }), public())
            .unwrap_or_else(|e| panic!("`{judged:?}` names a public host: {e}"));
        assert_eq!(scan.undeclared_judged, 1, "`{judged:?}` was judged");
    }
    for untouched in [
        "foo:bar",
        "the path a\\b is relative",
        "a\\b",
        "b\u{fc}cher.de",
        "0x.example",
        "see https://example.com/ for docs",
        "file:///etc/passwd",
        "mailto:someone@example.com",
    ] {
        let fields: &[Field] = if untouched.contains("://") {
            &[Field::Undeclared]
        } else {
            &[Field::Undeclared, Field::Reference]
        };
        for &field in fields {
            let scan = guard(
                &field_schema(field),
                &json!({ "target": untouched }),
                public(),
            )
            .unwrap_or_else(|e| panic!("`{untouched:?}` in a {field:?} field: {e}"));
            if matches!(field, Field::Undeclared) {
                assert_eq!(scan.undeclared_judged, 0, "`{untouched:?}` names no host");
            }
        }
    }
}

/// EVERY GAP THE DIFFERENTIAL REVIEW FOUND after dev + #1450 + #1461: 48 inputs, each a JSON string
/// literal decoded exactly, whose WHATWG host is internal or metadata, each in every field kind it
/// was found allowed in (58 cases). Every one is refused.
const REVIEW_GAPS: &[(&str, &[Field], &str, &str)] = &[
    (
        r#""\\\\ｌｏｃａｌｈｏｓｔ\\x""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\\ｌｏｃａｌｈｏｓｔ""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\/ｌｏｃａｌｈｏｓｔ""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\１２７.０.０.１""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ws:/ｌｏｃａｌｈｏｓｔ""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ftp:/ｌｏｃａｌｈｏｓｔ""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ftp://ｌｏｃａｌｈｏｓｔ/""#,
        &[Field::Undeclared],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\%EF%BD%8C%EF%BD%8F%EF%BD%83%EF%BD%81%EF%BD%8C%EF%BD%88%EF%BD%8F%EF%BD%93%EF%BD%94""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\%6c%6fcalhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\LocalHost.""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\0x7f.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\\127.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\/2130706433""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\[::1]\\x""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\evil@127.0.0.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\/127.0.0.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\\127.0.0.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\127.0.0.1""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\/localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\\localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\169.254.169.254""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\\/localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\\\\localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\u0001//localhost""#,
        &[Field::Reference],
        "other",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\t/localhost""#,
        &[Field::Reference],
        "other",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""\\\t\\localhost""#,
        &[Field::Reference],
        "backslash network path",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""/\n/127.0.0.1""#,
        &[Field::Reference],
        "other",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ftp://127.0.0.1/""#,
        &[Field::Undeclared],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ftp:/127.0.0.1""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ftp:\\\\127.0.0.1""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ftp:127.0.0.1""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ws://localhost/""#,
        &[Field::Undeclared],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""wss:\\\\127.1""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ws:localhost""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""gopher://127.0.0.1/""#,
        &[Field::Undeclared],
        "non-special scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""file:\\\\127.0.0.1\\x""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""foo://127.0.0.1""#,
        &[Field::Undeclared],
        "non-special scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ldap://127.0.0.1""#,
        &[Field::Undeclared],
        "non-special scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""Foo://LocalHost./""#,
        &[Field::Undeclared],
        "non-special scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""foo://[::1]/""#,
        &[Field::Undeclared],
        "non-special scheme",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""foo://a\\@127.0.0.1""#,
        &[Field::Undeclared],
        "non-special scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""\\\\0x""#,
        &[Field::Reference],
        "\\0x",
        "#1263 as pinned (mcp 28d655c)",
    ),
    (
        r#""ftp:/169.254.169.254/""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ftp:\\\\localhost""#,
        &[Field::Undeclared, Field::Reference],
        "ws/ftp/file scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""ldap://a\\@127.0.0.1""#,
        &[Field::Undeclared],
        "non-special scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""foo://a\\@169.254.169.254/""#,
        &[Field::Undeclared],
        "non-special scheme",
        "planned whatwg_host fix",
    ),
    (
        r#""gopher://a\\b@127.0.0.1/""#,
        &[Field::Undeclared],
        "non-special scheme",
        "planned whatwg_host fix",
    ),
];

/// THE SPELLINGS WITHOUT `//` the busbar-side door test pinned before #1461 moved it (`http:h`,
/// `http:/\h` with a literal backslash, and `http:0x`, which a URL client dials as `0.0.0.0`), each
/// with every plain host that test spelt, in both field kinds. The plane pins them now.
fn odd_spellings() -> Vec<String> {
    let hosts = [
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "0x7f.1",
        "017700000001",
    ];
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        out.push(format!("http:{h}/latest/meta-data/"));
        out.push(format!("http:/\\{h}/latest/meta-data/"));
    }
    out.push("http:0x/latest/meta-data/".to_string());
    out
}

/// A SPECIAL SCHEME NO READER ACCEPTS is refused only as a raw URL: a value holding whitespace or
/// a control character is prose to the guard (no raw URL holds one) and goes the ordinary way.
#[test]
fn a_special_scheme_no_reader_accepts_is_refused_and_prose_after_it_is_not() {
    assert_refused("ftp:/127.0.0.1", &[Field::Undeclared, Field::Reference]);
    for value in ["ws:[", "ftp:%", "file://a%/x"] {
        let (refused, got) = refused_in(Field::Undeclared, value);
        assert!(refused, "`{value}` is a raw URL no reader accepts: {got:?}");
    }
    for prose in [
        "ftp: see notes",
        "file: notes.txt",
        "http: the protocol, see below",
        "https:\u{1}x",
    ] {
        let scan = guard(
            &field_schema(Field::Undeclared),
            &json!({ "target": prose }),
            public(),
        )
        .unwrap_or_else(|e| panic!("`{prose:?}` is prose: {e}"));
        assert_eq!(scan.undeclared_judged, 0, "`{prose:?}` was not judged");
    }
}

#[test]
fn every_gap_the_differential_review_found_is_refused() {
    let mut cases = 0usize;
    let mut allowed: Vec<String> = Vec::new();
    for &(literal, fields, class, closed_by) in REVIEW_GAPS {
        let value: String = busbar_plugin_sdk::json::parse_str(literal)
            .unwrap_or_else(|e| panic!("`{literal}` is not a JSON string literal: {e}"));
        for &field in fields {
            cases += 1;
            let (refused, got) = refused_in(field, &value);
            if !refused {
                allowed.push(format!(
                    "{literal} in {field:?} ({class}; {closed_by}): {got:?}"
                ));
            }
        }
    }
    assert_eq!(REVIEW_GAPS.len(), 48, "the review's 48 inputs");
    assert_eq!(cases, 58, "the review's 58 input-and-field cases");
    for value in odd_spellings() {
        for field in [Field::Undeclared, Field::Reference] {
            cases += 1;
            let (refused, got) = refused_in(field, &value);
            if !refused {
                allowed.push(format!("{value:?} in {field:?} (odd spelling): {got:?}"));
            }
        }
    }
    assert_eq!(cases, 80, "58 review cases and 22 odd-spelling cases");
    assert!(
        allowed.is_empty(),
        "{} of {cases} refused; still allowed:\n{}",
        cases - allowed.len(),
        allowed.join("\n")
    );
}

/// M1-1: a scheme-relative `uri-reference` whose authority holds a backslash before an `@`. A
/// WHATWG reader ends a special authority at the backslash, so `//169.254.169.254\@public.example/x`
/// dials the metadata address; the `@` is never inside the authority it reads.
#[test]
fn a_scheme_relative_reference_with_a_backslash_before_the_at_is_judged_on_the_dialled_host() {
    let schema = field_schema(Field::Reference);
    let err = guard(
        &schema,
        &json!({ "target": "//169.254.169.254\\@public.example/x" }),
        public(),
    )
    .expect_err("the dialled host is the metadata address");
    assert_eq!(err.why, ArgWhy::CloudMetadata("169.254.169.254".into()));
    let err = guard(
        &schema,
        &json!({ "target": "//127.0.0.1\\@example.com" }),
        public(),
    )
    .expect_err("the dialled host is loopback");
    assert!(
        matches!(err.why, ArgWhy::InternalHost(ref h) if h == "127.0.0.1"),
        "judged on the dialled loopback host, got {:?}",
        err.why
    );
}

#[test]
fn a_backslash_authority_is_safe_under_both_host_readings() {
    let reference = field_schema(Field::Reference);
    for target in [
        r"//127.0.0.1\@public.example/x",
        r"//public.example\@127.0.0.1/x",
    ] {
        let err = guard(&reference, &json!({"target": target}), public())
            .expect_err("neither interpretation may reach loopback");
        assert!(matches!(err.why, ArgWhy::InternalHost(ref h) if h == "127.0.0.1"));
    }
    let uri = json!({
        "type": "object",
        "properties": {"target": {"type": "string", "format": "uri"}}
    });
    let untyped = field_schema(Field::Undeclared);
    for schema in [&reference, &uri, &untyped] {
        for target in [
            r"https://127.0.0.1\@public.example/x",
            r"https://public.example\@127.0.0.1/x",
        ] {
            let err = guard(schema, &json!({"target": target}), public())
                .expect_err("neither interpretation may reach loopback");
            assert!(matches!(err.why, ArgWhy::InternalHost(ref h) if h == "127.0.0.1"));
        }
    }
}

#[test]
fn an_undeclared_special_url_judges_both_authorities_after_cleanup() {
    let schema = field_schema(Field::Undeclared);
    for target in [
        "ht\ttps://public.example\\@127.0.0.1/x",
        "ftp://public.example\\@127.0.0.1/x",
        "ht\ttps://127.0.0.1\\@public.example/x",
        "ftp://127.0.0.1\\@public.example/x",
    ] {
        let err = guard(&schema, &json!({"target": target}), public())
            .expect_err("neither URL reading may reach loopback");
        assert!(matches!(err.why, ArgWhy::InternalHost(ref h) if h == "127.0.0.1"));
    }
    for target in [
        "ht\ttps://public.example\\@other.example/x",
        "ftp://public.example\\@other.example/x",
    ] {
        guard(&schema, &json!({"target": target}), public())
            .expect("both public readings remain allowed");
    }
}

/// M1-2: a path-relative `uri-reference` whose query carries a URL names no host of its own, so it
/// is admitted without asking the judge.
#[test]
fn a_relative_reference_carrying_a_url_in_its_query_is_admitted() {
    let mut asked = 0;
    let scan = guard(
        &field_schema(Field::Reference),
        &json!({ "target": "/callback?next=https://example.com" }),
        |_: &str| {
            asked += 1;
            Some(DEST_ALLOWED)
        },
    )
    .unwrap_or_else(|e| panic!("a relative reference names no host: {e}"));
    assert_eq!(scan.declared_judged, 1, "the field was reached");
    assert_eq!(asked, 0, "a relative reference names no host to ask about");
}

#[path = "reported_arguments.rs"]
mod reported;

#[path = "argguard_pattern_tests.rs"]
mod pattern_tests;

#[path = "argguard_pattern_engine_tests.rs"]
mod pattern_engine_tests;

#[test]
fn nested_resource_fragments_and_relative_ids_keep_their_scope() {
    for reference in ["#/$defs/h", "#host", "#h%6fst"] {
        let schema = json!({
            "$id": "https://schemas.example/root.json",
            "$defs": {"h": {"$anchor": "host"}},
            "properties": {"target": {
                "$id": "child.json",
                "$defs": {"h": {"$anchor": "host", "format": "hostname"}},
                "$ref": reference
            }}
        });
        let err = guard(&schema, &json!({"target": "169.254.169.254"}), public())
            .expect_err("nested resources own their fragments and anchors");
        assert!(matches!(err.why, ArgWhy::CloudMetadata(_)));
        let scan = guard(&schema, &json!({"target": "example.com"}), public()).unwrap();
        assert_eq!(scan.declared_judged, 1);
    }
    let schema = json!({
        "$id": "https://schemas.example/a/root.json",
        "$defs": {"child": {"$id": "../host.json", "format": "hostname"}},
        "properties": {"target": {"$ref": "../host.json"}}
    });
    assert!(matches!(
        guard(&schema, &json!({"target": "169.254.169.254"}), public())
            .unwrap_err()
            .why,
        ArgWhy::CloudMetadata(_)
    ));
}

#[test]
fn schema_identifiers_ignore_data_and_reject_ambiguous_resources() {
    let schema = json!({
        "$id": "https://schemas.example/root",
        "default": {"$id": "https://schemas.example/host", "$anchor": "host"},
        "examples": [{"$id": "https://schemas.example/host"}],
        "$defs": {"host": {"$id": "https://schemas.example/host", "format": "hostname"}},
        "properties": {"target": {"$ref": "https://schemas.example/host"}}
    });
    assert!(matches!(
        guard(&schema, &json!({"target": "169.254.169.254"}), public())
            .unwrap_err()
            .why,
        ArgWhy::CloudMetadata(_)
    ));
    for (key, reference) in [
        ("$id", "https://schemas.example/item"),
        ("$anchor", "#same"),
    ] {
        let identifier = if key == "$id" { reference } else { "same" };
        let mut one = json!({"type":"string"});
        one[key] = json!(identifier);
        let mut schema =
            json!({"$defs":{"a":one.clone()}, "properties":{"target":{"$ref":reference}}});
        assert!(guard(&schema, &json!({"target":"example.com"}), public()).is_ok());
        schema["$defs"]["b"] = one;
        assert!(matches!(
            guard(&schema, &json!({"target": "example.com"}), public())
                .unwrap_err()
                .why,
            ArgWhy::SchemaRef(_)
        ));
    }
    let schema = json!({
        "default": {"$anchor": "fake"},
        "properties": {"target": {"$ref": "#fake"}}
    });
    assert!(matches!(
        guard(&schema, &json!({"target": "example.com"}), public())
            .unwrap_err()
            .why,
        ArgWhy::SchemaRef(_)
    ));
}

#[test]
fn dynamic_and_recursive_reference_overrides_cannot_hide_formats() {
    for (anchor, reference, fragment) in [
        ("$dynamicAnchor", "$dynamicRef", "#host"),
        ("$recursiveAnchor", "$recursiveRef", "#"),
    ] {
        let anchor_value = if anchor == "$dynamicAnchor" {
            json!("host")
        } else {
            json!(true)
        };
        let schema = json!({
            "$id": "https://schemas.example/root",
            "$defs": {
                "outer": {"$id": "outer", anchor: anchor_value.clone(), "format": "hostname"},
                "inner": {"$id": "inner", anchor: anchor_value, reference: fragment}
            },
            "properties": {"target": {"$ref": "inner"}}
        });
        assert!(matches!(
            guard(&schema, &json!({"target": "169.254.169.254"}), public())
                .unwrap_err()
                .why,
            ArgWhy::CloudMetadata(_)
        ));
        guard(&schema, &json!({"target": "example.com"}), public()).unwrap();
    }
}

#[test]
fn contains_and_unevaluated_fallbacks_survive_inapplicable_branches() {
    let schema = json!({"contains": {"format": "hostname"}});
    assert!(matches!(
        guard(&schema, &json!(["169.254.169.254"]), public())
            .unwrap_err()
            .why,
        ArgWhy::CloudMetadata(_)
    ));
    for branch in [
        json!({"anyOf": [{"properties": {"target": {}}, "required": ["missing"]}, {}]}),
        json!({"if": {"required": ["missing"]}, "then": {"properties": {"target": {}}}}),
        json!({"dependentSchemas": {"missing": {"properties": {"target": {}}}}}),
    ] {
        let mut schema = branch;
        schema["unevaluatedProperties"] = json!({"format": "hostname"});
        assert!(matches!(
            guard(&schema, &json!({"target": "169.254.169.254"}), public())
                .unwrap_err()
                .why,
            ArgWhy::CloudMetadata(_)
        ));
    }
    let schema = json!({
        "anyOf": [{"items": {}, "minItems": 2}, {}],
        "unevaluatedItems": {"format": "hostname"}
    });
    assert!(matches!(
        guard(&schema, &json!(["169.254.169.254"]), public())
            .unwrap_err()
            .why,
        ArgWhy::CloudMetadata(_)
    ));
    let schema = json!({
        "properties": {"note": {}}, "unevaluatedProperties": {"format": "hostname"}
    });
    let scan = guard(&schema, &json!({"note": "ordinary free text"}), public()).unwrap();
    assert_eq!(
        scan.declared_judged, 0,
        "local unconditional coverage is preserved"
    );
}

#[test]
fn anchors_do_not_escape_their_resource_and_unsupported_uri_rewrites_refuse() {
    let schema = json!({
        "$defs": {"child": {"$id": "https://schemas.example/child", "$anchor": "host"}},
        "properties": {"target": {"$ref": "#host"}}
    });
    assert!(matches!(
        guard(&schema, &json!({"target": "example.com"}), public())
            .unwrap_err()
            .why,
        ArgWhy::SchemaRef(_)
    ));
    for reference in [
        "https://127.1/host",
        "https:schemas.example/host",
        "file:///host",
        "https://schemas.example/%2e/host",
    ] {
        let schema = json!({"properties": {"target": {"$ref": reference}}});
        assert!(matches!(
            guard(&schema, &json!({"target": "example.com"}), public())
                .unwrap_err()
                .why,
            ArgWhy::SchemaRef(_)
        ));
    }
}

#[test]
fn schema_scope_index_shares_inherited_bases_and_bounds_expanded_identifiers() {
    let mut schema =
        json!({"$id": format!("https://schemas.example/{}", "a".repeat(2000)), "$defs": {}});
    for i in 0..600 {
        schema["$defs"][&format!("s{i}")] = json!({});
    }
    let index = super::SchemaReferences::new(crate::raw::Raw::of(&schema).as_bytes())
        .unwrap_or_else(|_| panic!("bounded schema"));
    let mut bases = index.bases.values();
    let first = bases.next().unwrap();
    assert!(bases.all(|base| std::sync::Arc::ptr_eq(first, base)));
    drop(index);
    for i in 0..600 {
        schema["$defs"][&format!("s{i}")] = json!({"$anchor": format!("s{i}")});
    }
    let err = guard(&schema, &json!({}), public()).expect_err("expanded anchor names are bounded");
    assert_eq!(err.why, ArgWhy::WorkExceeded);
}

#[test]
fn property_key_bytes_count_toward_pattern_cross_product_work() {
    let mut patterns = busbar_plugin_sdk::json::Map::new();
    for i in 0..100 {
        patterns.insert(&format!("^p{i}"), json!({}));
    }
    let schema = json!({"patternProperties": patterns});
    assert!(guard(&schema, &json!({"plain": 1}), public()).is_ok());
    let mut args = busbar_plugin_sdk::json::Map::new();
    args.insert(&"x".repeat(10_000), json!(1));
    let error = guard(&schema, &Value::from(args), public()).unwrap_err();
    assert_eq!(error.why, ArgWhy::WorkExceeded);
}

/// THE SCHEME PRE-CHECK ONLY SKIPS WHAT THE READERS WOULD NOT READ. Every value the cheap
/// `may_open_with_scheme` turns away is one the full `whatwg_host_read` answers `None` for, over
/// every sequence of up to four pieces of URL and prose spelling (and some long prose), so
/// `whatwg_host` answers exactly what it answered before the pre-check.
#[test]
fn the_scheme_precheck_skips_only_values_no_reader_reads() {
    use super::{may_open_with_scheme, whatwg_host_read};
    let pieces: &[&str] = &[
        "http",
        "HTTPS",
        "ftp",
        "file",
        "ws",
        "x+y.z-1",
        "1a",
        "a",
        " ",
        "\t",
        "\n",
        "\r",
        "\u{1}",
        "\u{7f}",
        ":",
        "//",
        "\\",
        "@",
        "é",
        "ｈ",
        "[::1]",
        "%41",
        "?",
        "#",
        "/",
        "evil.com",
        "127.0.0.1",
        ":80",
    ];
    let mut skipped = 0_u32;
    let mut check = |value: &str| {
        if !may_open_with_scheme(value) {
            skipped += 1;
            assert_eq!(whatwg_host_read(value), None, "{value:?}");
        }
    };
    let mut idx = [0_usize; 4];
    let mut value = String::new();
    for len in 1..=4 {
        idx[..len].fill(0);
        loop {
            value.clear();
            for &i in &idx[..len] {
                value.push_str(pieces[i]);
            }
            check(&value);
            let mut k = 0;
            while k < len {
                idx[k] += 1;
                if idx[k] < pieces.len() {
                    break;
                }
                idx[k] = 0;
                k += 1;
            }
            if k == len {
                break;
            }
        }
    }
    for prose in [
        "The quick brown fox: see http://evil.example/x for more.",
        "Note: nothing here.",
        "line one\nhttp://\x310.0.0.1/ on line two",
        " \t https://example.com",
        "path/to:file",
    ] {
        check(prose);
        check(&prose.repeat(200));
    }
    assert!(
        skipped > 100_000,
        "the pre-check skipped only {skipped} values"
    );
}

/// WASTE-PLANES W2: a plan reused across calls answers exactly what a fresh walk of the schema
/// answers: the same scan, the same refusal at the same pointer, call after call.
#[test]
fn guard_answers_identical_with_plan() {
    let deep = (0..40).fold(
        json!({"type": "string"}),
        |inner, _| json!({"type": "object", "properties": {"a": inner}}),
    );
    let cases = [
        (
            json!({"type": "object", "properties": {"u": {"type": "string", "format": "uri"}}}),
            vec![
                json!({"u": "https://example.com/a"}),
                json!({"u": "ftp://example.com/a"}),
                json!({"u": "http://169.254.169.254/"}),
                json!({"other": "https://example.com/"}),
            ],
        ),
        (
            json!({"type": "object", "patternProperties": {
                "^x-": {"type": "string", "format": "uri"},
                "(": {"type": "string"}
            }}),
            vec![
                json!({"x-a": "https://example.com/"}),
                json!({"x-a": "not a url"}),
                json!({"y": "https://example.com/"}),
                json!({}),
            ],
        ),
        (
            json!({"$defs": {"u": {"type": "string", "format": "uri"}},
                "type": "object", "properties": {"r": {"$ref": "#/$defs/u"}}}),
            vec![
                json!({"r": "https://example.com/"}),
                json!({"r": "gopher://x/"}),
            ],
        ),
        (
            deep,
            vec![json!({"a": {"a": "https://example.com/"}}), json!({})],
        ),
        (
            json!({"type": "object"}),
            vec![json!({"a": ["https://example.com/", {"b": "http://\x310.0.0.1/"}]})],
        ),
    ];
    for (schema, arguments) in cases {
        let schema_raw = crate::raw::Raw::of(&schema);
        let schema_raw = schema_raw.as_bytes();
        let plan = super::SchemaPlan::new(schema_raw);
        for _ in 0..3 {
            for args in &arguments {
                assert_eq!(
                    super::guard_planned(&plan, schema_raw, &crate::raw::Raw::of(args), public()),
                    guard(&schema, args, public()),
                    "{schema} / {args}"
                );
                assert_eq!(
                    super::guard_planned(
                        &plan,
                        schema_raw,
                        &crate::raw::Raw::of(args),
                        private_ok()
                    ),
                    guard(&schema, args, private_ok()),
                    "{schema} / {args}"
                );
            }
        }
    }
}

/// A FRAGMENT'S ESCAPES ARE STRICT: `%` must be followed by two hex digits (either case), the
/// decoding must be UTF-8, and anything else refuses the whole fragment. A sign is not a hex digit,
/// so `%+F` is malformed rather than the byte 0x0F.
#[test]
fn fragment_escapes_are_strict_hex_pairs() {
    let table: &[(&str, Option<&str>)] = &[
        ("", Some("")),
        ("/$defs/h", Some("/$defs/h")),
        ("h%6fst", Some("host")),
        ("%2F%2f", Some("//")),
        ("%E2%9C%93", Some("✓")),
        ("%", None),
        ("%4", None),
        ("a%", None),
        ("%G1", None),
        ("%%41", None),
        ("%+F", None),
        ("%-1", None),
        ("%FF", None),
        ("%C3%28", None),
    ];
    for (raw, want) in table {
        assert_eq!(super::percent_decoded(raw).as_deref(), *want, "{raw:?}");
    }
}
