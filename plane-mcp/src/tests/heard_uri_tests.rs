// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Which upstream `notifications/resources/updated` messages a held stream hears, and the uri it hears:
//! exactly the documents the contract's reader accepts, the last of a duplicate key, the string
//! decoded. Written before the read moved from a tree to the span readers; it passes before and after.

use super::heard_uri;

fn nested(depth: usize) -> Vec<u8> {
    let mut doc = br#"{"params":{"uri":"file:///deep"},"x":"#.to_vec();
    doc.extend(std::iter::repeat_n(b'[', depth));
    doc.extend(std::iter::repeat_n(b']', depth));
    doc.push(b'}');
    doc
}

#[test]
fn the_uri_is_heard_from_an_accepted_document() {
    let cases: &[(&[u8], Option<&str>)] = &[
        (
            br#"{"method":"notifications/resources/updated","params":{"uri":"file:///a"}}"#,
            Some("file:///a"),
        ),
        (
            br#"  {"params" : { "uri" : "file:///spaced" } }  "#,
            Some("file:///spaced"),
        ),
        (
            br#"{"params":{"uri":"file:\/\/\/esc\u0041ped"}}"#,
            Some("file:///escAped"),
        ),
        (
            br#"{"params":{"uri":"file:///first","uri":"file:///last"}}"#,
            Some("file:///last"),
        ),
        (
            br#"{"params":{"uri":"x"},"params":{"uri":"file:///later"}}"#,
            Some("file:///later"),
        ),
        (br#"{"params":{"uri":"\ud83d\ude00"}}"#, Some("\u{1F600}")),
    ];
    for (doc, want) in cases {
        assert_eq!(
            heard_uri(doc).as_deref(),
            *want,
            "{}",
            String::from_utf8_lossy(doc)
        );
    }
}

#[test]
fn nothing_is_heard_from_a_document_the_reader_refuses_or_without_a_string_uri() {
    let refused: &[&[u8]] = &[
        b"",
        b"not json",
        br#"{"params":{"uri":"file:///a"}"#,
        br#"{"params":{"uri":"file:///a"}} trailing"#,
        br#"{"params":{"uri":"file:///a"}}{}"#,
        br#"{"params":{"uri":"bad \x escape"}}"#,
        br#"{"params":{"uri":"\ud800"}}"#,
        b"{\"params\":{\"uri\":\"\xff\"}}",
        br#"{"params":{"uri":"file:///a"},}"#,
        br#"{"params":{"uri":7}}"#,
        br#"{"params":{"uri":null}}"#,
        br#"{"params":["file:///a"]}"#,
        br#"{"params":"file:///a"}"#,
        br#"{"uri":"file:///top"}"#,
        br#"["file:///a"]"#,
    ];
    for doc in refused {
        assert_eq!(heard_uri(doc), None, "{}", String::from_utf8_lossy(doc));
    }
}

#[test]
fn the_depth_the_reader_accepts_bounds_what_is_heard() {
    let max = busbar_contract::spans::MAX_JSON_DEPTH;
    let accepted = crate::codec::wire_json::parse(&nested(max - 2)).is_ok();
    assert_eq!(heard_uri(&nested(max - 2)).is_some(), accepted);
    let too_deep = crate::codec::wire_json::parse(&nested(max + 8)).is_ok();
    assert_eq!(heard_uri(&nested(max + 8)).is_some(), too_deep);
    assert!(!too_deep, "a document past the reader's depth is refused");
}

#[test]
fn resumed_escaped_updates_keep_the_original_uri_and_reconstruct_the_exact_bytes() {
    let uri = "\u{1}".repeat(crate::sessions::MAX_URI_BYTES);
    let record = crate::held::event_record(&uri, "abcd", 3, 91).unwrap();
    assert!(record.len() > 12_000);
    for (raw, legacy) in [(record.as_slice(), false), (&record[8..], true)] {
        let snapshot = super::Snapshot::from_wire(raw, "abcd", 3, legacy);
        let super::Snapshot::Update(ref compact) = snapshot else {
            panic!("the current resource notification has a compact representation");
        };
        assert_eq!(compact.uri, uri);
        snapshot
            .with_bytes("abcd", legacy, |bytes| {
                assert_eq!(bytes, raw);
                Ok(())
            })
            .unwrap();
    }
}
