// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::wire_json::{parse, parse_str};
use crate::client::jsonrpc::{parse_response_id, RpcOutcome};
crate::use_json_traits!(JsonValueTrait);
use busbar_plugin_sdk::json::Value;
use busbar_plugin_sdk::spans::MAX_JSON_DEPTH;

#[test]
fn marker_object_ids_are_rejected_after_actual_wire_parse() {
    for key in [
        "$serde_json::private::Number",
        r"\u0024serde_json::private::Number",
        r"$serde_json::private::Num\u0062er",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":{{"{key}":"27"}},"result":{{}}}}"#);
        let id_span = super::wire_json::at(body.as_bytes(), "/id").expect("id span");
        assert!(super::wire_json::is_object(body.as_bytes(), id_span));
        let canonical_id = super::wire_json::raw_at(body.as_bytes(), id_span).expect("raw id");
        assert_eq!(
            canonical_id.as_text(),
            r#"{"$serde_json::private::Number":"27"}"#
        );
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
        assert_eq!(busbar_plugin_sdk::json::to_string(&sent).unwrap(), raw);
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{raw},"result":{{"count":27.0000000000000001}}}}"#);
        let RpcOutcome::Result(result) = parse_response_id(body.as_bytes(), &sent) else {
            panic!("valid matching id {raw}")
        };
        let result = result.to_value();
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
    let first_span = super::wire_json::at(result.as_bytes(), "/nested/0").expect("nested/0");
    assert!(super::wire_json::is_object(result.as_bytes(), first_span));
    assert_eq!(
        result
            .text_at("/nested/0/$serde_json::private::Number")
            .as_deref(),
        Some("27")
    );
    assert_eq!(
        result.at("/nested/1").expect("nested/1").as_text(),
        "1e+400"
    );
    assert_eq!(
        result.at("/nested/2").expect("nested/2").as_text(),
        "9007199254740993"
    );
    assert!(busbar_plugin_sdk::json::to_string(&result)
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

fn same_as_contract(body: &[u8]) {
    let ours = parse(body);
    let theirs = busbar_plugin_sdk::spans::parse_value(body);
    match (&ours, &theirs) {
        (Ok(a), Ok(b)) => {
            assert_eq!(a, b, "{}", String::from_utf8_lossy(body));
            assert_eq!(
                busbar_plugin_sdk::json::to_vec(a).unwrap(),
                busbar_plugin_sdk::json::to_vec(b).unwrap(),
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

#[test]
fn the_one_pass_reader_answers_what_the_contract_reader_answers() {
    documents(same_as_contract);
}

fn documents(mut same: impl FnMut(&[u8])) {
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

#[test]
fn the_moved_result_is_the_outcome_the_contract_reader_answers() {
    fn oracle(body: &[u8], sent_id: &Value) -> RpcOutcome<'static> {
        use busbar_plugin_sdk::jsonrpc::{read_response, NotAnAnswerKind, Reply};
        let Ok(value) = parse(body) else {
            return RpcOutcome::Malformed("upstream response is not valid JSON".into());
        };
        let reply = match read_response(&value, sent_id) {
            Ok(reply) => reply,
            Err(e) => {
                return match e.kind {
                    NotAnAnswerKind::Uncorrelated => RpcOutcome::Uncorrelated(e.reason.into()),
                    NotAnAnswerKind::NotAResponse => RpcOutcome::Malformed(e.reason.into()),
                };
            }
        };
        match reply {
            Reply::Error { code, message } => match code.as_ref().and_then(Value::as_i64) {
                Some(code) => RpcOutcome::Error {
                    code,
                    message: message.into(),
                },
                None => RpcOutcome::Malformed(
                    format!("upstream error object has no integer `code` (message: {message})")
                        .into(),
                ),
            },
            Reply::Result(result) => match crate::client::jsonrpc::input_required_kind(
                &busbar_plugin_sdk::json::to_vec(&result).unwrap(),
            ) {
                Some(ask) => RpcOutcome::InputRequired { kind: ask },
                None => RpcOutcome::Result(crate::raw::Raw::of(&result)),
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

fn tree_bytes(body: &[u8]) -> Option<Vec<u8>> {
    busbar_plugin_sdk::spans::parse_value(body)
        .ok()
        .map(|value| busbar_plugin_sdk::json::to_vec(&value).unwrap())
}

fn canonical_of(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let wrote = super::wire_json::canonical(body, &mut out).is_ok();
    wrote.then_some(out)
}

fn has_serde_private_marker(body: &[u8]) -> bool {
    body.windows(b"serde_json::private::".len())
        .any(|w| w == b"serde_json::private::")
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
fn canonical_writes_the_bytes_the_facade_writes_of_the_tree() {
    use super::wire_json::valid;
    let check = |body: &[u8]| {
        let ours = canonical_of(body);
        if has_serde_private_marker(body) {
            assert_eq!(
                ours.is_some(),
                valid(body),
                "marker valid: {}",
                String::from_utf8_lossy(body)
            );
            if let Some(ref bytes) = ours {
                assert_eq!(
                    canonical_of(bytes).as_deref(),
                    Some(bytes.as_slice()),
                    "marker idempotent: {}",
                    String::from_utf8_lossy(body)
                );
            }
            return;
        }
        let theirs = tree_bytes(body);
        assert_eq!(
            valid(body),
            theirs.is_some(),
            "valid: {}",
            String::from_utf8_lossy(body)
        );
        match (ours, theirs) {
            (Some(ours), Some(theirs)) => {
                assert!(
                    same_canonical_bytes(&ours, &theirs),
                    "canonical: {}\n  ours:   {}\n  theirs: {}",
                    String::from_utf8_lossy(body),
                    String::from_utf8_lossy(&ours),
                    String::from_utf8_lossy(&theirs),
                );
                assert_eq!(
                    tree_bytes(&ours).as_deref(),
                    Some(theirs.as_slice()),
                    "canonical tree parity: {}",
                    String::from_utf8_lossy(body)
                );
            }
            (None, None) => {}
            (ours, theirs) => panic!(
                "canonical presence mismatch for {}: ours={}, theirs={}",
                String::from_utf8_lossy(body),
                ours.is_some(),
                theirs.is_some()
            ),
        }
    };
    documents(check);
    let written: &[&str] = &[
        r#"{"b":1,"a":2}"#,
        r#"{"\u0062":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"\u00e9":1,"e":2,"z":3,"é":4}"#,
        r#"{"a":1,"A":2,"":3,"10":4,"9":5,"a b":6,"a_b":7,"a/b":8}"#,
        r#"{"b":{"y":1,"x":[{"d":1,"c":2}]},"a":{"x":1,"x":2},"a":3}"#,
        r#"{"a":{"x":1,"x":2},"a":{"y":1}}"#,
        r#"{"k":1,"k":{"z":1,"y":2},"k":[{"b":1,"a":1}]}"#,
        r#"{"\ud83d\ude00":1,"\u00ff":2,"z":3}"#,
        r#"{"\u0000":1,"\u001f":2," ":3}"#,
        "\"\\u0001\\b\\f\\n\\r\\t\\\"\\\\\\/\\u007f\\u00ff\\u2028\\u2029\\ud83d\\ude00\"",
        "\"\u{7f}\u{2028}\u{e9}/\"",
        r#"[1E5,1e+5,1e-5,-0,0.0,1.5e-7,-1E+2,0.1000,18446744073709551617,1e400,0e0]"#,
        r#"[true,false,null,"a",[],{},[[]],[{}],{"a":[]}]"#,
        " \t\r\n{ \"b\" : [ 1 , 2 ] , \"a\" : { } }\n ",
        r#"{"a":1}"#,
        "  7  ",
        r#"  "x"  "#,
        r#"{"$serde_json::private::Number":"27","a":1}"#,
        r#"{"a":"\u0024","b":{"\u0024serde_json::private::Number":"1"}}"#,
    ];
    for body in written {
        check(body.as_bytes());
    }
    assert_eq!(canonical_of(b"-0"), Some(b"-0".to_vec()));
    assert_eq!(canonical_of(b"1e400"), Some(b"1e400".to_vec()));
    assert_eq!(canonical_of(b"1E+3"), Some(b"1E+3".to_vec()));
    assert_eq!(
        canonical_of(br#"{"\u0024serde_json::private::Number":"27"}"#),
        Some(br#"{"$serde_json::private::Number":"27"}"#.to_vec())
    );
    assert_eq!(
        canonical_of(br#"{"$serde_json::private::Number":"27","a":1}"#),
        Some(br#"{"$serde_json::private::Number":"27","a":1}"#.to_vec())
    );
    assert_eq!(
        canonical_of(br#"{"a":"\u0024","b":{"\u0024serde_json::private::Number":"1"}}"#),
        Some(br#"{"a":"$","b":{"$serde_json::private::Number":"1"}}"#.to_vec())
    );
    let mut wide = String::from("{");
    for i in (0..300).rev() {
        wide.push_str(&format!("\"k{i}\":{i},"));
    }
    wide.push_str("\"k5\":\"last\"}");
    check(wide.as_bytes());
    let deep = format!("{}1{}", "[{\"b\":1,\"a\":".repeat(60), "}]".repeat(60));
    check(deep.as_bytes());
}

#[test]
fn an_object_whose_keys_arrive_in_descending_order_is_sorted_in_reasonable_time() {
    const MEMBERS: usize = 200_000;
    let mut body = String::with_capacity(MEMBERS * 12);
    body.push('{');
    for i in (0..MEMBERS).rev() {
        body.push_str(&format!("\"{i:06}\":0"));
        body.push(if i == 0 { '}' } else { ',' });
    }
    let started = std::time::Instant::now();
    let written = canonical_of(body.as_bytes()).expect("a well formed object");
    let took = started.elapsed();
    assert!(written.starts_with(br#"{"000000":0,"000001":0,"#));
    assert!(written.ends_with(br#","199999":0}"#));
    assert!(
        took < std::time::Duration::from_secs(10),
        "{MEMBERS} descending keys took {took:?}: each insertion moves every member before it"
    );
}

#[test]
fn the_member_readers_read_what_a_tree_reads() {
    use super::wire_json::{at, int, text};
    for lexeme in [
        "0",
        "-0",
        "7",
        "-7",
        "100",
        "1e2",
        "1E2",
        "100.0",
        "-0.0",
        "0.5",
        "9223372036854775807",
        "9223372036854775808",
        "-9223372036854775808",
        "-9223372036854775809",
        "18446744073709551615",
        "1e400",
    ] {
        let doc = format!(r#"{{"x":{lexeme}}}"#);
        let tree = busbar_plugin_sdk::spans::parse_value(doc.as_bytes()).unwrap();
        let span = at(doc.as_bytes(), "/x").unwrap();
        assert_eq!(
            int(doc.as_bytes(), span),
            tree["x"].as_i64(),
            "the integer {lexeme}"
        );
    }
    for body in [
        r#"{"x":"plain"}"#,
        r#"{"x":"a\u0062\n\"\\\/\u00e9\ud83d\ude00"}"#,
        r#"{"x":""}"#,
        r#"{"x":5}"#,
        r#"{"x":null}"#,
        r#"{"x":["a"]}"#,
        r#"{"x":"first","x":"second"}"#,
        r#"{"x":"first","x":5}"#,
        r#"{"x":5,"x":"later"}"#,
        r#"{"y":{"x":"deep"},"x":"top"}"#,
        r#"{"x":"é"}"#,
    ] {
        let tree = busbar_plugin_sdk::spans::parse_value(body.as_bytes()).unwrap();
        let ours = at(body.as_bytes(), "/x").and_then(|span| text(body.as_bytes(), span));
        assert_eq!(ours.as_deref(), tree["x"].as_str(), "{body}");
    }
    for (body, pointer) in [
        (r#"{"a":{"b":{"c":1}}}"#, "/a/b/c"),
        (r#"{"a":{"b":1},"a":{"c":2}}"#, "/a/b"),
        (r#"{"a":{"b":1},"a":{"c":2}}"#, "/a/c"),
        (r#"{"a/b":{"c":1}}"#, "/a~1b/c"),
        (r#"{"a":[10,20]}"#, "/a/1"),
        (r#"{"a":5}"#, "/a/b"),
        (r#"{"a":null}"#, "/a"),
        (r#"{"a\u0062":1}"#, "/ab"),
        (r#"[1]"#, "/a"),
    ] {
        let tree = busbar_plugin_sdk::spans::parse_value(body.as_bytes()).unwrap();
        let ours = at(body.as_bytes(), pointer).is_some();
        let theirs = busbar_plugin_sdk::json::pointer(&tree, pointer).is_some();
        assert_eq!(ours, theirs, "{body} at {pointer}");
    }
}

#[test]
fn integer_values_keep_exact_decimal_and_exponent_semantics() {
    use super::wire_json::is_integer;

    for integer in [
        "1844674407370955161700",
        "-32601.0",
        "9e0",
        "1200e-2",
        "0.012e3",
        "-0.000e-9999999999999999999999999999999999999",
        "0.1e9999999999999999999999999999999999999",
    ] {
        assert!(is_integer(integer.as_bytes()), "{integer}");
    }
    for other in [
        "1200e-3",
        "18446744073709551617.0000000000000000001",
        "1e-9999999999999999999999999999999999999",
        "null",
        "true",
        "[]",
        r#""1""#,
    ] {
        assert!(!is_integer(other.as_bytes()), "{other}");
    }
}

#[test]
fn the_same_id_is_the_one_the_contract_correlates() {
    use busbar_plugin_sdk::jsonrpc::{read_response, NotAnAnswerKind};
    let ids: &[&str] = &[
        "0",
        "-0",
        "0.0",
        "0e5",
        "-0e-5",
        "0e99999999999999999999999999999999999999999",
        "1",
        "1.0",
        "1.00",
        "10e-1",
        "0.1e1",
        "1e0",
        "1E0",
        "1e+0",
        "100",
        "1e2",
        "1E2",
        "10e1",
        "0.01e4",
        "-1",
        "-1.0",
        "-1e0",
        "27",
        "27.0000000000000001",
        "270e-1",
        "2.7e1",
        "18446744073709551615",
        "18446744073709551617",
        "18446744073709551616.0",
        "184467440737095516160e-1",
        "9007199254740993",
        "9007199254740992",
        "1e400",
        "1e+400",
        "10e+399",
        "0.1e401",
        "1e99999999999999999999999999999999999999999",
        "1e-99999999999999999999999999999999999999999",
        "\"a\"",
        "\"\\u0061\"",
        "\"1\"",
        "\"\"",
        "\"é\"",
        "\"\\u00e9\"",
        "true",
        "null",
        "{\"a\":1}",
    ];
    for got in ids {
        for sent in ids {
            let body = format!(r#"{{"jsonrpc":"2.0","id":{got},"result":null}}"#);
            let (Ok(tree), Ok(sent_tree)) = (
                busbar_plugin_sdk::spans::parse_value(body.as_bytes()),
                busbar_plugin_sdk::spans::parse_value(sent.as_bytes()),
            ) else {
                panic!("{got} {sent}")
            };
            let contract = match read_response(&tree, &sent_tree) {
                Ok(_) => true,
                Err(e) => {
                    assert!(
                        got.starts_with("null") && e.kind == NotAnAnswerKind::Uncorrelated
                            || e.kind == NotAnAnswerKind::Uncorrelated,
                        "{got} {sent}: {e}"
                    );
                    false
                }
            };
            let (a, b) = (
                canonical_of(got.as_bytes()).unwrap(),
                canonical_of(sent.as_bytes()).unwrap(),
            );
            let legible = |id: &[u8]| {
                id.first()
                    .is_some_and(|b| *b == b'"' || *b == b'-' || b.is_ascii_digit())
            };
            assert_eq!(
                legible(&a) && legible(&b) && super::wire_json::same_id(&a, &b),
                contract,
                "the id {got} against {sent}"
            );
        }
    }
}
