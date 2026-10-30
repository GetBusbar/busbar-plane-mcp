// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::{matching_key, PatternSlot, Work};
use super::ArgWhy;
use busbar_plugin_sdk::json::SchemaCheck;

#[test]
fn a_real_pattern_engine_error_is_refused_while_an_ordinary_nonmatch_is_not() {
    let validator =
        SchemaCheck::new(br##"{"$ref":"#"}"##).expect("a recursive ref schema compiles");
    let (_, schema_path) = validator
        .validation_paths(br#""abc""#)
        .expect_err("the configured test matcher hits the evaluation depth limit");
    assert_eq!(schema_path, "/limit");
    let work = Work::default();
    let matches = matching_key(&work, "abc");
    let limited = std::sync::Arc::new(std::sync::OnceLock::from(Some(validator)));
    let invalid = PatternSlot::default();
    assert_eq!(matches("abc", &limited), Err(ArgWhy::SchemaPattern));
    assert_eq!(matches("z", &PatternSlot::default()), Ok(false));
    assert_eq!(matches("abc", &PatternSlot::default()), Ok(true));
    assert_eq!(
        matches(r"(?<=ab)c", &PatternSlot::default()),
        Err(ArgWhy::SchemaPattern),
        "a lookbehind pattern is outside the linear-time subset and refuses"
    );
    assert_eq!(
        matches("(", &invalid),
        Err(ArgWhy::SchemaPattern),
        "an expression that does not compile refuses"
    );
    assert_eq!(
        matches("(", &invalid),
        Err(ArgWhy::SchemaPattern),
        "and keeps refusing from the plan"
    );
    assert_eq!(
        matches(r"\u{61}", &PatternSlot::default()),
        Err(ArgWhy::SchemaPattern),
        "Unicode brace escapes fail closed instead of matching literal u"
    );
    assert_eq!(
        matches(r"\\u{61}", &PatternSlot::default()),
        Ok(false),
        "an escaped backslash before u{{61}} is not a Unicode brace escape"
    );
    let literal_work = Work::default();
    let literal_matches = matching_key(&literal_work, r"\u{x}");
    assert_eq!(
        literal_matches(r"\\u{x}", &PatternSlot::default()),
        Ok(true)
    );
}
