// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator trust verbs (`connect`, `changes`, `health`), the sighting a listing becomes, the kernel's
//! trust state read back, and the hiding of quarantined tools: the old door's wanted behaviour, stated over
//! the pure functions the `Plane` impl drives.

use busbar_plugin_sdk::json::JsonValueTrait as _;
use busbar_plugin_sdk::json::{json, Value};
use busbar_plugin_sdk::plane::{self, tag, TrustAns, TrustItemState};
use busbar_plugin_sdk::records::{Reply, Writer};

use crate::admin::{
    contact_failure, contact_value, digest_bytes, hides, read_contact, sight_catalogue,
    sight_items, subject, verb_of, view, ContactKey, StateRead, Verb,
};
use crate::describe::id;
use crate::trust::{observe, Items, Sighting};

fn def() -> crate::tools_config::McpServerDefCfg {
    busbar_plugin_sdk::json::from_value(&json!({
        "url": "https://fs.example/rpc",
        "pin": { "mechanism": "cert_spki", "key": "sha256/47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" },
        "tools_allow": { "read": {}, "write": {} }
    }))
    .expect("a registration")
}

type StateItem<'a> = (&'a str, u32, Option<[u8; 32]>, Option<[u8; 32]>);

/// One TRUST_ANS record for TRUST_STATE: its items as core writes them.
/// The trust answer for `check` read in place, as the session reads it.
fn read_state(bytes: &[u8], check: u32) -> Option<StateRead<'_>> {
    crate::admin::read_state(bytes, check).map(|(verdict, tail)| StateRead::new(verdict, tail))
}

fn state_answer(verdict: u32, items: &[StateItem<'_>]) -> Vec<u8> {
    let mut nested = Reply::new();
    for (name, item_verdict, approved, sighted) in items {
        let mut flags = 0;
        let mut tail = name.as_bytes().to_vec();
        if let Some(d) = approved {
            flags |= plane::TS_APPROVED;
            tail.extend_from_slice(d);
        }
        if let Some(d) = sighted {
            flags |= plane::TS_SIGHTED;
            tail.extend_from_slice(d);
        }
        nested
            .put_pod_tail(
                tag::TR_ITEM_STATE,
                &TrustItemState {
                    verdict: *item_verdict,
                    flags,
                    name_len: name.len() as u32,
                    _r: 0,
                },
                &tail,
            )
            .unwrap();
    }
    let mut out = Reply::new();
    out.put_pod_tail(
        tag::TRUST_ANS,
        &TrustAns { check: 0, verdict },
        nested.as_bytes(),
    )
    .unwrap();
    out.as_bytes().to_vec()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_three_admin_routes_are_the_three_verbs() {
    assert_eq!(verb_of(id::ADMIN_CONNECT), Some(Verb::Connect));
    assert_eq!(verb_of(id::ADMIN_CHANGES), Some(Verb::Changes));
    assert_eq!(verb_of(id::ADMIN_HEALTH), Some(Verb::Health));
    assert_eq!(verb_of(id::MCP), None);
}

#[test]
fn the_verb_names_its_server_in_the_path_before_it() {
    assert_eq!(subject("/v1/mcp/tools/files/connect"), Some("files"));
    assert_eq!(subject("/tools/files/health"), Some("files"));
    assert_eq!(subject("/tools//health"), None);
    assert_eq!(subject("/health"), None);
}

#[test]
fn a_digest_is_its_sha256_hex_and_nothing_else() {
    let hex = "ab".repeat(32);
    assert_eq!(digest_bytes(&format!("sha256:{hex}")), Some([0xab; 32]));
    assert_eq!(
        digest_bytes(&hex),
        None,
        "the prefix is part of the spelling"
    );
    assert_eq!(digest_bytes("sha256:abcd"), None);
    assert_eq!(digest_bytes(&format!("sha256:{}", "zz".repeat(32))), None);
    assert_eq!(digest_bytes(&format!("sha256:+f{}", "aa".repeat(31))), None);
}

#[test]
fn the_kernels_state_reads_back_as_items_and_the_last_sighting() {
    let approved = [1u8; 32];
    let seen = [2u8; 32];
    let bytes = state_answer(
        plane::DISTRUST_NONE,
        &[
            ("read", plane::DISTRUST_NONE, Some(approved), Some(approved)),
            ("write", plane::DISTRUST_CHANGED, Some(approved), Some(seen)),
            ("extra", plane::DISTRUST_NOT_APPROVED, None, Some(seen)),
            ("idle", plane::DISTRUST_UNSIGHTED, None, None),
        ],
    );
    let state = read_state(&bytes, 0).expect("an answer to check 0");
    let words: Vec<(&str, &str, Option<String>)> = state
        .items()
        .map(|i| {
            let hex = i.approved.map(|d| format!("sha256:{}", hex_of(d)));
            (i.item, i.word, hex)
        })
        .collect();
    let first = format!("sha256:{}", "01".repeat(32));
    assert_eq!(
        words,
        vec![
            ("read", "approved", Some(first.clone())),
            ("write", "drifted", Some(first)),
            ("extra", "new", None),
            ("idle", "new", None),
        ]
    );
    let Sighting::Seen(obs) = state.sighting() else {
        panic!("three items carry a sighted digest");
    };
    use crate::trust::Offers as _;
    assert_eq!(obs.len(), 3);
    assert!(obs.has("extra") && !obs.has("idle"));
    assert!(
        read_state(&bytes, 1).is_none(),
        "another check's answer is not ours"
    );
}

#[test]
fn a_quarantined_counterparty_demotes_every_approved_item() {
    let d = [3u8; 32];
    let bytes = state_answer(
        plane::DISTRUST_QUARANTINED,
        &[("read", plane::DISTRUST_NONE, Some(d), Some(d))],
    );
    let state = read_state(&bytes, 0).unwrap();
    assert_eq!(state.items().next().expect("an item").word, "quarantined");
}

#[test]
fn nothing_sighted_is_never_contacted() {
    let bytes = state_answer(
        plane::DISTRUST_UNSIGHTED,
        &[("read", plane::DISTRUST_UNSIGHTED, Some([4u8; 32]), None)],
    );
    let state = read_state(&bytes, 0).unwrap();
    assert_eq!(state.sighting(), Sighting::Never);
}

#[test]
fn an_empty_observed_digest_is_distinct_from_no_contact() {
    let mut nested = Reply::new();
    let empty = crate::trust::catalogue_digest(&crate::trust::Observation::default());
    nested.put(tag::TR_CATALOG, &empty).unwrap();
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::TRUST_ANS,
            &TrustAns {
                check: 0,
                verdict: plane::DISTRUST_NONE,
            },
            nested.as_bytes(),
        )
        .unwrap();
    let state = read_state(answer.as_bytes(), 0).unwrap();
    assert!(
        matches!(state.sighting(), Sighting::Seen(names) if crate::trust::Offers::len(&names) == 0)
    );
}

#[test]
fn a_listing_becomes_the_observation_or_the_reason_it_is_not() {
    use crate::admin::{Page, Pages};

    let body = busbar_plugin_sdk::json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1,
        "result": { "tools": [ { "name": "read", "description": "reads" } ] }
    }))
    .unwrap();
    let listing = |status, raw: &[u8], sse| Pages::default().take(status, raw, sse, &json!(1));
    let Page::Done(Sighting::Seen(obs)) = listing(200, &body, false) else {
        panic!("a tool list");
    };
    assert_eq!(obs.capabilities.keys().collect::<Vec<_>>(), vec!["read"]);

    let sse = format!(
        "event: message\ndata: {}\n\n",
        String::from_utf8(body.clone()).unwrap()
    );
    assert!(matches!(
        listing(200, sse.as_bytes(), true),
        Page::Done(Sighting::Seen(_))
    ));

    let failed = |status: u32, raw: &[u8]| match listing(status, raw, false) {
        Page::Done(Sighting::Failed(reason)) => reason,
        other => panic!("not a failure: {other:?}"),
    };
    assert!(failed(200, b"not json").contains("not a JSON-RPC response"));
    let err = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no such method"}}"#;
    let reason = failed(200, err);
    assert!(reason.contains("-32601") && !reason.contains("no such method"));
    let wrong_id = br#"{"jsonrpc":"2.0","id":"private member correlation","result":{"tools":[]}}"#;
    let wrong = failed(200, wrong_id);
    assert!(wrong.contains("cannot correlate") && !wrong.contains("private member correlation"));
    assert!(failed(503, err).contains("-32601"));
    assert!(failed(302, b"").contains("redirect"));
    assert!(failed(503, &body).contains("HTTP 503"));
    let mut pages = Pages::default();
    assert!(matches!(
        pages.take(503, &body, false, &json!(1)),
        Page::Done(Sighting::Failed(reason)) if reason.contains("HTTP 503")
    ));
    assert_eq!(pages.read(), 0);
    let duplicate = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"},{"name":"a"}]}}"#;
    assert!(failed(200, duplicate).contains("repeats"));
    let paged =
        br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"nextCursor":"page-2"}}"#;
    let mut pages = Pages::default();
    assert!(matches!(
        pages.take(200, paged, false, &json!(1)),
        Page::More
    ));
    assert_eq!(pages.cursor(), "page-2");
    let empty = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":""}}"#;
    let mut pages = Pages::default();
    assert!(matches!(
        pages.take(200, empty, false, &json!(1)),
        Page::More
    ));
    assert!(pages.cursor().is_empty());
}

#[test]
fn a_sighting_reaches_the_trust_book_as_32_byte_digests_and_a_catalogue_hash() {
    let obs = observe(&json!({ "tools": [ { "name": "read" }, { "name": "write" } ] })).unwrap();
    let catalogue = sight_catalogue(&obs).expect("every digest is sha256:<64 hex>");
    let items: Vec<(&str, [u8; 32])> = sight_items(&obs).collect();
    let names: Vec<&str> = items.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, vec!["read", "write"]);
    assert_eq!(
        format!("sha256:{}", hex_of(&items[0].1)),
        obs.capabilities["read"]
    );
    assert_eq!(
        format!("sha256:{}", hex_of(&catalogue)),
        crate::trust::catalogue_hash(&obs)
    );
}

#[test]
fn the_views_are_the_served_engines() {
    let digest = format!("sha256:{}", "05".repeat(32));
    let bytes = state_answer(
        plane::DISTRUST_NONE,
        &[(
            "read",
            plane::DISTRUST_NONE,
            Some([5u8; 32]),
            Some([5u8; 32]),
        )],
    );
    let state = read_state(&bytes, 0).unwrap();
    let sighting = state.sighting();
    let trust: Value =
        busbar_plugin_sdk::json::parse(&view(Verb::Changes, "fs", &def(), &sighting, &state))
            .unwrap();
    assert_eq!(trust["state"], "approved");
    assert_eq!(trust["observed_tools"], 1);
    assert_eq!(trust["capabilities"][0]["approved_digest"], json!(digest));
    let health: Value = busbar_plugin_sdk::json::parse(&view(
        Verb::Health,
        "fs",
        &def(),
        &Sighting::<crate::trust::Observation>::Never,
        &Vec::<crate::trust::KernelItem<'_>>::new(),
    ))
    .unwrap();
    assert_eq!(health["contacted"], false);
    assert_eq!(health["serving"], false);
    assert!(
        health.get("capabilities").is_none(),
        "health is the smaller view"
    );
}

#[test]
fn only_a_quarantined_or_changed_verdict_hides_a_tool() {
    for hidden in [plane::DISTRUST_QUARANTINED, plane::DISTRUST_CHANGED] {
        assert!(hides(u64::from(hidden)));
    }
    for shown in [
        plane::DISTRUST_NONE,
        plane::DISTRUST_UNKNOWN,
        plane::DISTRUST_UNSIGHTED,
        plane::DISTRUST_NOT_APPROVED,
        plane::DISTRUST_UNKNOWN_ITEM,
    ] {
        assert!(
            !hides(u64::from(shown)),
            "{shown} is refused at the call, not hidden"
        );
    }
}

/// A LOOKUP answer holding `value` at `key`, as core writes a hit.
fn contact_hit(key: &str, value: &[u8]) -> Vec<u8> {
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(value);
    let mut reply = Reply::new();
    reply
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &plane::LookupHit {
                lookup: 0,
                key_len: key.len() as u32,
            },
            &tail,
        )
        .expect("a hit");
    reply.as_bytes().to_vec()
}

#[test]
fn a_failed_contact_is_the_plane_s_own_record_and_the_latest_word() {
    assert_eq!(ContactKey("fs").to_string(), "contact/fs");
    let reason = "the upstream answered HTTP 302, a redirect";
    let record = contact_value(reason);
    assert_eq!(contact_failure(record), Some(reason));
    assert_eq!(contact_failure(b""), None, "an empty record is no failure");

    let hit = contact_hit(&ContactKey("fs").to_string(), record);
    assert_eq!(read_contact(&hit, "fs"), Some(reason));
    assert_eq!(
        read_contact(&hit, "other"),
        None,
        "another server's record is not this one's"
    );
    assert_eq!(read_contact(&[], "fs"), None);

    // The trust book saw the server once; the failure since is the latest word.
    let bytes = state_answer(
        plane::DISTRUST_NONE,
        &[(
            "read",
            plane::DISTRUST_NONE,
            Some([6u8; 32]),
            Some([6u8; 32]),
        )],
    );
    let state = read_state(&bytes, 0).unwrap();
    assert!(matches!(state.sighting_after(None), Sighting::Seen(_)));
    assert_eq!(
        state.sighting_after(Some(reason.to_owned())),
        Sighting::Failed(reason.to_owned())
    );
    for verb in [Verb::Changes, Verb::Health] {
        let body: Value = busbar_plugin_sdk::json::parse(&view(
            verb,
            "fs",
            &def(),
            &state.sighting_after(Some(reason.to_owned())),
            &state,
        ))
        .unwrap();
        assert_eq!(body["state"], "error", "{verb:?}: {body}");
        assert!(
            body.to_string().contains(reason),
            "{verb:?} reports why: {body}"
        );
    }
}

#[test]
fn a_failure_record_is_bounded_on_a_character_boundary() {
    let prefix = "a".repeat(2_047);
    let long = format!("{prefix}é");
    assert_eq!(contact_value(&long), prefix.as_bytes());
}

/// A PAGINATED LISTING IS READ WHOLE: each page's tools are gathered and the next page is asked for with the
/// member's own cursor, under the next id; the sighting is the whole list, never its first page. A page that is
/// not a tool list fails the listing in the single page's words, and a member that keeps paging past the bound
/// is not sighted at all.
#[test]
fn a_paginated_listing_is_read_page_by_page_and_sighted_whole() {
    use crate::admin::{Page, Pages, LISTING_ID, MAX_LISTING_PAGES};
    let page = |id: u64, tools: Value, next: Option<&str>| {
        let mut result = json!({ "tools": tools });
        if let Some(next) = next {
            result["nextCursor"] = json!(next);
        }
        busbar_plugin_sdk::json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": result}))
            .unwrap()
    };
    let mut pages = Pages::default();
    assert_eq!(pages.next_id(), LISTING_ID);
    assert_eq!(
        pages.take(
            200,
            &page(1, json!([{"name": "a"}]), Some("p2")),
            false,
            &json!(1)
        ),
        Page::More
    );
    assert_eq!(pages.cursor(), "p2");
    assert_eq!((pages.read(), pages.next_id()), (1, 2));
    assert_eq!(
        pages.take(
            200,
            &page(2, json!([{"name": "b"}]), Some("p3")),
            false,
            &json!(2)
        ),
        Page::More
    );
    assert_eq!(pages.cursor(), "p3");
    let Page::Done(Sighting::Seen(obs)) = pages.take(
        200,
        &page(3, json!([{"name": "c"}]), None),
        false,
        &json!(3),
    ) else {
        panic!("the last page makes the listing whole");
    };
    assert_eq!(
        obs.capabilities.keys().collect::<Vec<_>>(),
        vec!["a", "b", "c"]
    );

    // A tool named on two pages is the same repeat a single page refuses.
    let mut pages = Pages::default();
    pages.take(
        200,
        &page(1, json!([{"name": "a"}]), Some("p2")),
        false,
        &json!(1),
    );
    let Page::Done(Sighting::Failed(reason)) = pages.take(
        200,
        &page(2, json!([{"name": "a"}]), None),
        false,
        &json!(2),
    ) else {
        panic!("a repeat across pages fails");
    };
    assert!(reason.contains("repeats"));

    // A later page that errs, or answers under another id, fails the whole listing.
    let mut pages = Pages::default();
    pages.take(
        200,
        &page(1, json!([{"name": "a"}]), Some("p2")),
        false,
        &json!(1),
    );
    let err = br#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"bad cursor"}}"#;
    assert!(matches!(
        pages.take(200, err, false, &json!(2)),
        Page::Done(Sighting::Failed(reason)) if reason.contains("-32602")
    ));
    let mut pages = Pages::default();
    pages.take(
        200,
        &page(1, json!([{"name": "a"}]), Some("p2")),
        false,
        &json!(1),
    );
    assert!(matches!(
        pages.take(200, &page(9, json!([]), None), false, &json!(2)),
        Page::Done(Sighting::Failed(_))
    ));

    // Past the bound: not sighted, never a part of the catalogue taken for all of it.
    let mut pages = Pages::default();
    let mut last = Page::More;
    for n in 1..=u64::from(MAX_LISTING_PAGES) {
        let name = format!("t{n}");
        last = pages.take(
            200,
            &page(n, json!([{"name": name}]), Some("again")),
            false,
            &json!(n),
        );
    }
    assert!(matches!(last, Page::Done(Sighting::Failed(reason)) if reason.contains("paginated")));
    // A present empty string is an opaque cursor and retains the preceding page.
    let mut pages = Pages::default();
    assert!(matches!(
        pages.take(
            200,
            &page(1, json!([{"name": "a"}]), Some("")),
            false,
            &json!(1)
        ),
        Page::More
    ));
    assert!(pages.cursor().is_empty());
    assert!(matches!(
        pages.take(200, &page(2, json!([{"name":"b"}]), None), false, &json!(2)),
        Page::Done(Sighting::Seen(obs)) if obs.capabilities.contains_key("a") && obs.capabilities.contains_key("b")
    ));
}
