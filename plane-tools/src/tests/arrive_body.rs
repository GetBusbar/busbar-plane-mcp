// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Differential tests verifying single-pass `arrive_body` matches parsed `Value` tree arrival.

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";

fn oracle(
    session: Option<&str>,
    version: Option<&str>,
    body: &[u8],
) -> (Arrival, Option<Raw>, Option<Value>) {
    let value: Option<Value> = if body.is_empty() {
        None
    } else {
        crate::codec::wire_json::parse(body).ok()
    };
    let arrival = arrive(
        "POST",
        "",
        Some("application/json"),
        session,
        version,
        value.as_ref(),
    );
    (arrival, value.as_ref().map(Raw::of), value)
}

fn corpus() -> Vec<Vec<u8>> {
    // `@u` stands for a backslash and `u`, so a unicode escape is written in these byte strings.
    let texts = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"roots":{}},"clientInfo":{"name":"c","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#,
        r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"capabilities":{}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        r#"{"jsonrpc":"2.0","method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi","n":1}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}"#,
        r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
        r#"[]"#,
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"a":1,"a":2,"b":{"c":1,"c":null}}}"#,
        r#"{"id":1e2,"params":{"a":1.0,"b":-0,"c":1E+2,"d":0.10,"e":-0.0e-0,"f":123456789012345678901234567890}}"#,
        r#"{"id":1.0,"method":"tools/list"}"#,
        r#"{"id":-0,"method":"tools/list"}"#,
        r#"{"id":"x@u00e9@ud83d@ude00@n@/@"","method":"tools/list","params":{"k@u0041":"v@t"}}"#,
        r#"{"id":"@ud800","method":"tools/list"}"#,
        r#"{"z":1,"a":2,"m":{"y":1,"b":2}}"#,
        r#"  { "id" : 1 , "method" : "ping" }  "#,
        r#"{"id":null,"method":"ping"}"#,
        r#"{"id":1,"method":"ping"} x"#,
        r#"{"id":1,"method":"ping"}{"id":2}"#,
        r#"{"id":1,"method":"ping""#,
        r#"{"id":1,"method":"ping",}"#,
        r#"{"id":01}"#,
        r#"{"id":1.}"#,
        r#"{"id":.5}"#,
        r#"{'id':1}"#,
        r#"{"id":NaN}"#,
        r#"{"a":"@x"}"#,
        r#"{"a":"tab	inside"}"#,
        "null",
        "true",
        "7",
        r#""text""#,
        "{",
        "}",
        "",
        "   ",
        "\u{feff}{\"id\":1}",
    ];
    let mut bodies: Vec<Vec<u8>> = texts
        .iter()
        .map(|t| {
            t.replace("@u", "\\u")
                .replace("@n", "\\n")
                .replace("@t", "\\t")
                .replace("@/", "\\/")
                .replace("@x", "\\x")
                .replace("@\"", "\\\"")
                .into_bytes()
        })
        .collect();
    bodies.push(vec![0xff, 0xfe, b'{', b'}']);
    bodies.push(b"{\"id\":\"\xc3\x28\"}".to_vec());
    for depth in [8, 64, 128, 129, 512, 5000] {
        let mut deep = "[".repeat(depth);
        deep.push_str(&"]".repeat(depth));
        bodies.push(deep.into_bytes());
    }
    let big = format!(
        "{{\"id\":1,\"method\":\"tools/call\",\"params\":{{\"text\":\"{}\"}}}}",
        "x".repeat(300_000)
    );
    bodies.push(big.into_bytes());
    let wide: Vec<String> = (0..2000)
        .map(|i| format!("\"k{}\":{}", 2000 - i, i))
        .collect();
    bodies.push(format!("{{{}}}", wide.join(",")).into_bytes());
    bodies
}

fn is_number_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
}

fn normalize_serde_exponent(num: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(num.len() + 1);
    let mut i = 0;
    while i < num.len() {
        let b = num[i];
        if b == b'e' || b == b'E' {
            out.push(b'e');
            i += 1;
            if let Some(&sign) = num.get(i) {
                if sign == b'+' || sign == b'-' {
                    out.push(sign);
                    i += 1;
                } else {
                    out.push(b'+');
                }
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

fn same_number_lexeme(ours: &[u8], theirs: &[u8]) -> bool {
    ours == theirs || (ours == b"-0" && theirs == b"0") || normalize_serde_exponent(ours) == theirs
}

fn same_canonical_bytes(ours: &[u8], theirs: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < ours.len() && j < theirs.len() {
        if ours[i] == b'"' {
            if theirs[j] != b'"' {
                return false;
            }
            i += 1;
            j += 1;
            while i < ours.len() && j < theirs.len() {
                if ours[i] != theirs[j] {
                    return false;
                }
                let b = ours[i];
                i += 1;
                j += 1;
                if b == b'\\' {
                    if i >= ours.len() || j >= theirs.len() || ours[i] != theirs[j] {
                        return false;
                    }
                    i += 1;
                    j += 1;
                } else if b == b'"' {
                    break;
                }
            }
        } else if ours[i] == b'-' || ours[i].is_ascii_digit() {
            let a_start = i;
            while i < ours.len() && is_number_byte(ours[i]) {
                i += 1;
            }
            let b_start = j;
            while j < theirs.len() && is_number_byte(theirs[j]) {
                j += 1;
            }
            if !same_number_lexeme(&ours[a_start..i], &theirs[b_start..j]) {
                return false;
            }
        } else {
            if ours[i] != theirs[j] {
                return false;
            }
            i += 1;
            j += 1;
        }
    }
    i == ours.len() && j == theirs.len()
}

#[test]
fn the_arrival_reads_a_body_as_the_tree_it_replaced() {
    let mut read = 0;
    for body in corpus() {
        for session in [None, Some(ID)] {
            for version in [None, Some("2025-06-18"), Some("2024-11-05"), Some("bogus")] {
                let (arrival, written) = arrive_body(
                    "POST",
                    "",
                    Some("application/json"),
                    session,
                    version,
                    &body,
                );
                let (expected, expected_written, value) = oracle(session, version, &body);
                let shown = String::from_utf8_lossy(&body[..body.len().min(80)]).into_owned();
                assert_eq!(
                    arrival, expected,
                    "arrival of {shown:?} {session:?} {version:?}"
                );
                match (&written, &expected_written) {
                    (Some(ours), Some(theirs)) => {
                        assert!(
                            same_canonical_bytes(ours.as_bytes(), theirs.as_bytes()),
                            "message of {shown:?}\n  ours:   {}\n  theirs: {}",
                            ours.as_text(),
                            theirs.as_text()
                        );
                    }
                    (None, None) => {}
                    _ => panic!(
                        "message presence mismatch of {shown:?}: ours={}, theirs={}",
                        written.is_some(),
                        expected_written.is_some()
                    ),
                }
                if let (Some(written), Some(value)) = (&written, &value) {
                    assert_eq!(&written.to_value(), value, "tree of {shown:?}");
                    read += 1;
                }
            }
        }
    }
    assert!(read > 0);
}

#[test]
fn a_message_read_from_the_written_bytes_names_what_the_tree_names() {
    for body in corpus() {
        let Some(value) = crate::codec::wire_json::parse(&body).ok() else {
            continue;
        };
        let written = Raw::of(&value);
        assert_eq!(initialize_caps_written(&written), initialize_caps(&value));
        let id = json::pointer(&value, "/id").filter(|id| !id.is_null());
        let at = written.at("/id").filter(|id| id.as_bytes() != b"null");
        assert_eq!(at, id.map(Raw::of));
    }
}
