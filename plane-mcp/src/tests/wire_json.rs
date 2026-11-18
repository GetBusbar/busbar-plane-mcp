// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::wire_json::{parse, parse_str};
use crate::client::jsonrpc::{parse_response_id, RpcOutcome};
use busbar_contract::json::JsonValueTrait as _;
use busbar_contract::json::Value;
use busbar_contract::spans::MAX_JSON_DEPTH;

#[test]
fn marker_object_ids_are_rejected_after_actual_wire_parse() {
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
        r"$serde_json::private::Num\u0062er",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":{{"{key}":"27"}},"result":{{}}}}"#);
        let parsed = parse(body.as_bytes()).unwrap();
        assert!(parsed["id"].is_object());
        assert!(busbar_contract::jsonrpc::read_response(&parsed, &Value::from(27)).is_err());
        assert!(matches!(
            parse_response_id(body.as_bytes(), &Value::from(27)),
            RpcOutcome::Malformed(_) | RpcOutcome::Uncorrelated(_)
        ));
    }
}

#[test]
fn valid_numeric_and_string_ids_remain_exact_and_distinct() {
    for raw in [
        "27",
        "9007199254740993",
        "18446744073709551617",
        r#""27""#,
        r#""9007199254740993""#,
    ] {
        let sent = parse_str(raw).unwrap();
        assert_eq!(busbar_contract::json::to_string(&sent).unwrap(), raw);
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{raw},"result":{{"count":27.0000000000000001}}}}"#);
        let RpcOutcome::Result(result) = parse_response_id(body.as_bytes(), &sent) else {
            panic!("valid matching id {raw}")
        };
        assert_eq!(result["count"].to_string(), "27.0000000000000001");
    }
    assert!(matches!(
        parse_response_id(
            br#"{"jsonrpc":"2.0","id":"27","result":{}}"#,
            &Value::from(27)
        ),
        RpcOutcome::Uncorrelated(_)
    ));
}

#[test]
fn initialization_rejects_marker_object_id() {
    use crate::client::compat::{offered_revision, INITIALIZE_ID};
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":{{"{key}":"{INITIALIZE_ID}"}},"result":{{"protocolVersion":"2025-06-18"}}}}"#
        );
        assert_eq!(offered_revision(body.as_bytes()), None);
    }
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":{INITIALIZE_ID},"result":{{"protocolVersion":"2025-06-18"}}}}"#
    );
    assert!(offered_revision(body.as_bytes()).is_some());
}

#[test]
fn opaque_marker_objects_and_numbers_keep_their_wire_types() {
    let body = br#"{"jsonrpc":"2.0","id":27,"result":{"nested":[{"\u0024serde_json::private::Number":"27"},1e+400,9007199254740993]}}"#;
    let RpcOutcome::Result(result) = parse_response_id(body, &Value::from(27)) else {
        panic!("valid response")
    };
    assert!(result["nested"][0].is_object());
    assert_eq!(result["nested"][0]["$serde_json::private::Number"], "27");
    assert_eq!(result["nested"][1].to_string(), "1e+400");
    assert_eq!(result["nested"][2].to_string(), "9007199254740993");
    assert!(busbar_contract::json::to_string(&result)
        .unwrap()
        .contains(r#"{"$serde_json::private::Number":"27"}"#));
}

#[test]
fn malformed_or_excessively_nested_wire_documents_are_rejected() {
    for body in ["", "[1,]", r#"{"id":27}false"#, r#"{"x":"\uD800"}"#] {
        assert!(parse_str(body).is_err());
    }
    let body = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert!(parse_str(&body).is_err());
}

/// THE ONE-PASS READER IS THE CONTRACT'S READER. `parse` answers exactly what
/// `busbar_contract::spans::parse_value` answers (accepted or refused; when accepted, the same
/// value and the same serialized bytes, so number lexemes and key order are the contract's),
/// over a hand corpus of the edges and a generated corpus of structural pieces.
#[test]
fn the_one_pass_reader_answers_what_the_contract_reader_answers() {
    fn same(body: &[u8]) {
        let ours = parse(body);
        let theirs = busbar_contract::spans::parse_value(body);
        match (&ours, &theirs) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a, b, "{}", String::from_utf8_lossy(body));
                assert_eq!(
                    busbar_contract::json::to_vec(a).unwrap(),
                    busbar_contract::json::to_vec(b).unwrap(),
                    "{}",
                    String::from_utf8_lossy(body)
                );
            }
            (Err(_), Err(_)) => {}
            _ => panic!(
                "{}: ours {:?}, contract {:?}",
                String::from_utf8_lossy(body),
                ours.is_ok(),
                theirs.is_ok()
            ),
        }
    }
    let hand: &[&[u8]] = &[
        b"",
        b" ",
        b"null",
        b" true ",
        b"false x",
        b"0",
        b"-0",
        b"-0.0",
        b"1e400",
        b"1E+3",
        b"0.1000",
        b"18446744073709551615",
        b"18446744073709551616",
        b"-9223372036854775809",
        b"27.0000000000000001",
        b"01",
        b"1.",
        b".5",
        b"\"\"",
        b"\"a\\u0000b\"",
        b"\"\\ud83d\\ude00\"",
        b"\"\\ud800\"",
        b"\"\\udc00\\ud800\"",
        b"\"\xff\"",
        b"\"\xc3\xa9\"",
        b"[]",
        b"[1,]",
        b"[,1]",
        b"[1 2]",
        b"[[[]]]",
        b"{}",
        b"{\"a\":1,\"a\":2}",
        b"{\"b\":1,\"a\":2,\"b\":3}",
        b"{\"a\":1,}",
        b"{\"a\"1}",
        b"{1:2}",
        br#"{"$serde_json::private::Number":"123"}"#,
        br#"{"$serde_json::private::Number":123}"#,
        br#"{"$serde_json::private::Number":"x"}"#,
        br#"{"\u0024serde_json::private::Number":"27"}"#,
        br#"{"$serde_json::private::RawValue":"[1]"}"#,
        br#"{"$serde_json::private::RawValue":"[1]","x":1}"#,
        br#"{"x":1,"$serde_json::private::Number":"5"}"#,
        br#"{"$serde_json::private::Number":"1","$serde_json::private::Number":"2"}"#,
        br#"[{"$serde_json::private::Number":"27"},1e+400,9007199254740993]"#,
        br#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"fs_read_file","arguments":{"path":"/a"}}}"#,
        b"{\"a\":\"\\\"}\"}",
        b"{\"a\":\"\\\\\"}",
        b"{\"a\":\"]]]]\"}",
        b"\"unterminated",
        b"{\"a\":[1,2,{\"b\":null}]} ",
        b"{\"a\":[1,2,{\"b\":null}]}}",
        b"]",
        b"}{",
    ];
    for body in hand {
        same(body);
    }
    for depth in [1, 126, 127, 128, 129, 200] {
        for (open, close) in [("[", "]"), ("{\"k\":", "}")] {
            let body = format!("{}0{}", open.repeat(depth), close.repeat(depth));
            same(body.as_bytes());
            let body = format!("{}{}", open.repeat(depth), close.repeat(depth));
            same(body.as_bytes());
        }
    }
    // Generated: every sequence of up to four structural pieces, wrapped and bare.
    let pieces: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        "\"k\"",
        "\"k\":",
        "1",
        "-1.5e3",
        "null",
        "\"\\\"\"",
        "\"$serde_json::private::Number\"",
        "\"7\"",
        "18446744073709551617",
        " ",
    ];
    let mut body = String::new();
    let mut idx = [0_usize; 4];
    for len in 1..=4 {
        idx[..len].fill(0);
        loop {
            body.clear();
            for &i in &idx[..len] {
                body.push_str(pieces[i]);
            }
            same(body.as_bytes());
            same(format!("[{body}]").as_bytes());
            same(format!("{{\"a\":{body}}}").as_bytes());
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
}

/// THE RESULT MOVED OUT IS THE RESULT THE CONTRACT ANSWERS. `parse_response_id` takes the
/// `result` member out of the document before the contract's envelope reader judges it (instead
/// of letting the reader clone it); every outcome is the one the earlier code (the reader's own
/// clone) answered, over the envelope's edge cases.
#[test]
fn the_moved_result_is_the_outcome_the_contract_reader_answers() {
    fn oracle(body: &[u8], sent_id: &Value) -> RpcOutcome {
        use busbar_contract::jsonrpc::{read_response, NotAnAnswerKind, Reply};
        let Ok(value) = parse(body) else {
            return RpcOutcome::Malformed("upstream response is not valid JSON".to_string());
        };
        let reply = match read_response(&value, sent_id) {
            Ok(reply) => reply,
            Err(e) => {
                return match e.kind {
                    NotAnAnswerKind::Uncorrelated => RpcOutcome::Uncorrelated(e.reason),
                    NotAnAnswerKind::NotAResponse => RpcOutcome::Malformed(e.reason),
                };
            }
        };
        match reply {
            Reply::Error { code, message } => match code.as_ref().and_then(Value::as_i64) {
                Some(code) => RpcOutcome::Error { code, message },
                None => RpcOutcome::Malformed(format!(
                    "upstream error object has no integer `code` (message: {message})"
                )),
            },
            Reply::Result(result) => match crate::client::jsonrpc::input_required_kind(&result) {
                Some(ask) => RpcOutcome::InputRequired { kind: ask },
                None => RpcOutcome::Result(result),
            },
        }
    }
    let bodies: &[&str] = &[
        r#"{"jsonrpc":"2.0","id":7,"result":{"content":[]}}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":null}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":null,"error":null}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":{"a":1},"error":{"code":1,"message":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":null,"error":{"code":1,"message":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"nope"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"error":{"code":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":7}"#,
        r#"{"jsonrpc":"2.0","id":8,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
        r#"{"jsonrpc":"2.0","result":{}}"#,
        r#"{"jsonrpc":"1.0","id":7,"result":{}}"#,
        r#"{"id":7,"result":{}}"#,
        r#"[{"jsonrpc":"2.0","id":7,"result":{}}]"#,
        r#"{"jsonrpc":"2.0","id":7,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"roots/list"},"b":{"method":"sampling/createMessage"}}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":{"type":"input_required"}}"#,
        r#"{"jsonrpc":"2.0","id":7.0,"result":[1,"two",{"three":3}]}"#,
        r#"{"jsonrpc":"2.0","id":7,"result":"text","result":{"second":true}}"#,
        "not json",
        "",
    ];
    for body in bodies {
        for sent in [Value::from(7), Value::from("7"), Value::from(8)] {
            assert_eq!(
                parse_response_id(body.as_bytes(), &sent),
                oracle(body.as_bytes(), &sent),
                "{body} under {sent}"
            );
        }
    }
}
