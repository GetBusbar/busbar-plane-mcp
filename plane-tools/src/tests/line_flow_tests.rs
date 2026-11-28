// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a line is before and after the one dispatch: written as one line, and lowered into the revision its
//! carrier negotiated (C-LINE-CARRIER (a): the revision is kept across lines).

use busbar_plugin_sdk::json::json;

use super::*;

/// A body that spans lines is written compact; one that does not is written as it is, not copied.
#[test]
fn a_body_is_one_line() {
    let single = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    assert!(matches!(one_line(single), Cow::Borrowed(_)));
    let spread = b"{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"result\": {}\n}\n";
    let compact = one_line(spread);
    assert!(!compact.contains(&b'\n'));
    let value: Value = busbar_plugin_sdk::json::parse(&compact).expect("still JSON");
    assert_eq!(value["id"], 1);
    assert!(matches!(one_line(b"not json\nat all"), Cow::Borrowed(_)));
    assert!(matches!(one_line(b""), Cow::Borrowed(_)));
}

#[test]
fn a_full_carrier_table_refuses_initialize_under_the_request_id() {
    let carriers = Carriers::default();
    let capacity = crate::carrier::MAX_CARRIERS as u64;
    for carrier in 1..=capacity {
        assert!(carriers.set_revision(carrier, Revision::R2025_06_18));
    }
    let carrier = capacity + 1;
    let request = json!({
        "jsonrpc": "2.0",
        "id": "initialize-1",
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18" },
    });

    let refused = line_era_reply(&carriers, carrier, &request).expect("initialization reply");
    assert_eq!(refused["jsonrpc"], "2.0");
    assert_eq!(refused["id"], request["id"]);
    assert_eq!(refused["error"]["code"], crate::codec::CODE_INTERNAL);
    assert!(refused.get("result").is_none());

    carriers.end(1);
    let opened = line_era_reply(&carriers, carrier, &request).expect("initialization reply");
    assert_eq!(opened["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(carriers.revision(carrier), Some(Revision::R2025_06_18));
}

/// The stateless revision's answer is its own bytes; a session revision's lacks the members only the
/// stateless revision defines, and an answer it cannot express (an ask, a task) is an error under the id.
#[test]
fn an_answer_is_lowered_into_the_carriers_revision() {
    let complete = br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","content":[]}}"#;
    assert_eq!(
        lowered(
            complete,
            Revision::R2026_07_28,
            &crate::raw::Raw::of(&json!(3)),
            true
        ),
        complete.to_vec()
    );
    let lowered_to = lowered(
        complete,
        Revision::R2025_06_18,
        &crate::raw::Raw::of(&json!(3)),
        true,
    );
    let value: Value = busbar_plugin_sdk::json::parse(&lowered_to).expect("JSON");
    assert!(value["result"].get("resultType").is_none());
    assert_eq!(value["result"]["content"], json!([]));

    let asking = br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required"}}"#;
    let refused: Value = busbar_plugin_sdk::json::parse(&lowered(
        asking,
        Revision::R2025_11_25,
        &crate::raw::Raw::of(&json!(3)),
        true,
    ))
    .expect("JSON");
    assert_eq!(refused["id"], 3);
    assert_eq!(refused["error"]["code"], crate::codec::CODE_INTERNAL);
}

#[test]
fn tool_content_is_lowered_for_the_negotiated_revision_on_both_transports() {
    let id = crate::raw::Raw::of(&3);
    for (result, fits_2024, fits_2025) in [
        (json!(null), false, false),
        (json!({"content":[{"type":"text","text":"ok"}]}), true, true),
        (
            json!({"content":[{"type":"audio","data":"YQ==","mimeType":"audio/wav"}]}),
            false,
            true,
        ),
        (
            json!({"content":[{"type":"resource_link","uri":"file:///a","name":"a"}]}),
            false,
            true,
        ),
        (
            json!({"content":[],"structuredContent":{"x":1}}),
            false,
            true,
        ),
        (json!({"content":[],"structuredContent":[1]}), false, false),
    ] {
        let answer = crate::codec::json(&json!({"jsonrpc":"2.0","id":3,"result":&result}));
        for (revision, fits) in [
            (Revision::R2024_11_05, fits_2024),
            (Revision::R2025_06_18, fits_2025),
            (Revision::R2025_11_25, fits_2025),
        ] {
            let line = lowered(&answer, revision, &id, true);
            let (status, http) = crate::sessions::lowered(200, &answer, Some(revision));
            assert_eq!(status, 200);
            for bytes in [line.as_ref(), http.as_slice()] {
                let reply: Value = busbar_plugin_sdk::json::parse(bytes).unwrap();
                assert_eq!(reply["id"], 3);
                if fits {
                    assert_eq!(reply["result"], result);
                } else {
                    assert_eq!(reply["error"]["code"], crate::codec::CODE_INTERNAL);
                }
            }
        }
    }
}

#[test]
fn lowering_rejects_ambiguous_protocol_members_before_splicing() {
    for answer in [
        r#"{"jsonrpc":"2.0","id":3,"result":null,"result":{"content":[]}}"#,
        r#"{"jsonrpc":"2.0","id":3,"result":{"content":null,"content":[],"resultType":"complete"}}"#,
        r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"audio","type":"text","text":"ok"}]}}"#,
        r#"{"jsonrpc":"2.0","id":3,"result":{"content":[],"structuredContent":null,"structuredContent":{}}}"#,
    ] {
        let mut out = Vec::new();
        assert_eq!(
            adapt::lower_answer(answer.as_bytes(), Some(Revision::R2025_11_25), &mut out),
            Some(Lowered::Inexpressible)
        );
        assert!(out.is_empty());
    }
}

#[test]
fn resource_link_fields_follow_the_destination_schema() {
    let link = |extra: &str| {
        format!(
            r#"{{"content":[{{"type":"resource_link","uri":"file:///a","name":"a",{extra}}}]}}"#
        )
    };
    for (extra, june, november) in [
        (
            r#""title":"A","mimeType":"text/plain","description":"A","size":10e-1"#,
            true,
            true,
        ),
        (r#""title":5"#, false, false),
        (r#""description":false"#, false, false),
        (r#""mimeType":null"#, false, false),
        (r#""size":1.5"#, false, false),
        (r#""size":"1""#, false, false),
        (
            r#""annotations":{"priority":1.0000000000000000001}"#,
            false,
            false,
        ),
        (
            r#""annotations":{"priority":1.0,"audience":["user"],"lastModified":"2025-11-25"}"#,
            true,
            true,
        ),
        (
            r#""icons":[{"src":"file:///icon","sizes":["16x16"],"theme":"light"}]"#,
            true,
            true,
        ),
        (r#""icons":{}"#, true, false),
        (r#""icons":[{}]"#, true, false),
        (
            r#""icons":[{"src":"file:///icon","sizes":[1]}]"#,
            true,
            false,
        ),
        (
            r#""icons":[{"src":"file:///icon","theme":"other"}]"#,
            true,
            false,
        ),
    ] {
        let result = link(extra);
        for (revision, accepted) in [
            (Revision::R2025_06_18, june),
            (Revision::R2025_11_25, november),
            (Revision::R2026_07_28, november),
        ] {
            assert_eq!(
                crate::registry::validate_complete(revision, result.as_bytes()).is_ok(),
                accepted,
                "{revision:?}: {extra}"
            );
        }
    }
}
