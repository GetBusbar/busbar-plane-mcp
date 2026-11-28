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
    let max = busbar_plugin_sdk::spans::MAX_JSON_DEPTH;
    let accepted = crate::codec::wire_json::parse(&nested(max - 2)).is_ok();
    assert_eq!(heard_uri(&nested(max - 2)).is_some(), accepted);
    let too_deep = crate::codec::wire_json::parse(&nested(max + 8)).is_ok();
    assert_eq!(heard_uri(&nested(max + 8)).is_some(), too_deep);
    assert!(!too_deep, "a document past the reader's depth is refused");
}
