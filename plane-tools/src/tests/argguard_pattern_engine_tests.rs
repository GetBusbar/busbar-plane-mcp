// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::Patterns;

/// A pattern against a key, with a scratch of the test's own.
fn pattern_matches(
    pattern: &str,
    key: &str,
    patterns: &Patterns,
) -> Result<bool, super::super::ArgWhy> {
    super::super::pattern_matches(pattern, key, patterns, &Default::default())
}
use super::ArgWhy;
use busbar_contract::json::{self, json};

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
    let patterns = Patterns::default();
    patterns
        .0
        .lock()
        .unwrap()
        .insert(pattern.to_string(), Some(std::sync::Arc::new(validator)));
    assert_eq!(
        pattern_matches(pattern, "abc", &patterns),
        Err(ArgWhy::SchemaPattern)
    );
    assert_eq!(pattern_matches("z", "abc", &patterns), Ok(false));
    assert_eq!(pattern_matches("abc", "abc", &patterns), Ok(true));
    assert_eq!(
        pattern_matches("(", "abc", &patterns),
        Err(ArgWhy::SchemaPattern),
        "an expression that does not compile refuses"
    );
    assert_eq!(
        pattern_matches("(", "abc", &patterns),
        Err(ArgWhy::SchemaPattern),
        "and keeps refusing from the plan"
    );
}
