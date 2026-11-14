// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::{pattern_matches, Patterns};
use super::ArgWhy;
use serde_json::json;

#[test]
fn a_real_pattern_engine_error_is_refused_while_an_ordinary_nonmatch_is_not() {
    let pattern = r"(?<=ab)c";
    let validator = jsonschema::options()
        .with_pattern_options(jsonschema::PatternOptions::fancy_regex().backtrack_limit(1))
        .build(&json!({"pattern": pattern}))
        .expect("a valid ECMA lookbehind pattern");
    let key = json!("abc");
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
