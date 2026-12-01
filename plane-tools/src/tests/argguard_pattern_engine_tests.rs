// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::{matching_key, PatternSlot, Work};
use super::ArgWhy;
use busbar_plugin_sdk::json::{self, json};

#[test]
fn a_real_pattern_engine_error_is_refused_while_an_ordinary_nonmatch_is_not() {
    let pattern = r"(?<=ab)c";
    // jsonschema reads its own tree: both documents enter through the facade's foreign door.
    let schema = json::parse_foreign(&json::to_vec(&json!({"pattern": pattern})).unwrap()).unwrap();
    let validator = jsonschema::options()
        .with_pattern_options(jsonschema::PatternOptions::fancy_regex().backtrack_limit(1))
        .build(&schema)
        .expect("a valid ECMA lookbehind pattern");
    let key = json::parse_foreign(br#""abc""#).unwrap();
    let error = validator
        .validate(&key)
        .expect_err("the configured test matcher encounters a real engine error");
    assert!(matches!(
        error.kind(),
        jsonschema::error::ValidationErrorKind::BacktrackLimitExceeded { .. }
    ));
    let work = Work::default();
    let matches = matching_key(&work, "abc");
    let limited = std::sync::Arc::new(std::sync::OnceLock::from(Some(validator)));
    let invalid = PatternSlot::default();
    assert_eq!(matches(pattern, &limited), Err(ArgWhy::SchemaPattern));
    assert_eq!(matches("z", &PatternSlot::default()), Ok(false));
    assert_eq!(matches("abc", &PatternSlot::default()), Ok(true));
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
}
