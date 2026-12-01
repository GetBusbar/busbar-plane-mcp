// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A kept value is written as the `Value` it replaces was written.

use super::Raw;
use busbar_plugin_sdk::json::json;

#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
struct Holder {
    #[serde(rename = "w")]
    wait: Raw,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    state: Option<Raw>,
}

/// In a struct, a `Raw` member is written as its bytes, exactly where the `Value` member was.
#[test]
fn a_raw_member_is_written_as_the_value_member_was() {
    let as_value =
        busbar_plugin_sdk::json::to_vec(&json!({"w": {"b": 1, "a": [2]}, "s": "x"})).unwrap();
    let held = Holder {
        wait: Raw::of(&json!({"b": 1, "a": [2]})),
        state: Some(Raw::of(&json!("x"))),
    };
    let as_raw = busbar_plugin_sdk::json::to_vec(&held).unwrap();
    assert_eq!(
        String::from_utf8(as_raw).unwrap(),
        r#"{"w":{"a":[2],"b":1},"s":"x"}"#
    );
    assert_eq!(
        String::from_utf8(as_value).unwrap(),
        r#"{"s":"x","w":{"a":[2],"b":1}}"#
    );
}

/// Read back, a member's bytes are the ones a `Value` member would be written as: compact, keys in
/// order, escapes decoded; so a record read and written again is unchanged.
#[test]
fn a_raw_member_reads_back_as_the_facade_writes_it() {
    let read: Holder =
        busbar_plugin_sdk::json::parse(br#"{"w": { "z" : 1, "a" : "A" }, "s": 7}"#).unwrap();
    assert_eq!(read.wait.as_bytes(), br#"{"a":"A","z":1}"#);
    assert_eq!(read.state.as_ref().map(Raw::as_bytes), Some(&b"7"[..]));
    let again = busbar_plugin_sdk::json::to_vec(&read).unwrap();
    assert_eq!(again, br#"{"w":{"a":"A","z":1},"s":7}"#.to_vec());
    let absent: Holder = busbar_plugin_sdk::json::parse(br#"{"w":null}"#).unwrap();
    assert!(absent.wait.as_bytes() == b"null" && absent.state.is_none());
}

#[test]
fn the_byte_writer_matches_the_facade_for_escaped_duplicates_and_numbers() {
    let document =
        br#"{"w":{"z":1e+02,"\u0061":0,"a":"last","n":[123456789012345678901234567890]}}"#;
    let typed: Holder = busbar_plugin_sdk::json::parse(document).unwrap();
    let tree = busbar_plugin_sdk::json::parse_value(document).unwrap();
    assert_eq!(typed.wait, Raw::of(&tree["w"]));
    assert_eq!(
        typed.wait.as_bytes(),
        br#"{"a":"last","n":[123456789012345678901234567890],"z":1e+02}"#
    );
}

/// Equal values are equal `Raw`s, and the tree it came from is the tree it gives back.
#[test]
fn raw_compares_by_bytes_and_gives_back_its_tree() {
    let value = json!({"k": [1, "two", null]});
    assert_eq!(Raw::of(&value), Raw::of(&value.clone()));
    assert_ne!(Raw::of(&json!(1)), Raw::of(&json!("1")));
    assert_eq!(Raw::of(&value).to_value(), value);
    assert_eq!(Raw::default(), Raw::null());
}
