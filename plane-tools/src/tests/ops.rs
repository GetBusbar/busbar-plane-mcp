use super::{method_row_for, Sender, METHODS, OP_CLASSES};

#[test]
fn every_method_names_a_declared_class() {
    for row in METHODS {
        assert!(
            OP_CLASSES.contains(&row.op),
            "method {} names an undeclared class {}",
            row.method,
            row.op
        );
    }
}

#[test]
fn no_method_name_is_repeated() {
    for (i, row) in METHODS.iter().enumerate() {
        assert!(
            !METHODS[..i].iter().any(|r| r.method == row.method),
            "method {} is listed twice",
            row.method
        );
    }
}

#[test]
fn no_class_is_produced_twice() {
    for (i, row) in METHODS.iter().enumerate() {
        assert!(
            !METHODS[..i].iter().any(|r| r.op == row.op),
            "class {} is produced by two methods",
            row.op
        );
    }
}

#[test]
fn the_lookup_answers_the_table_and_nothing_else() {
    for row in METHODS {
        assert_eq!(method_row_for(row.method), Some(row));
    }
    assert_eq!(method_row_for("this/method/does/not/exist"), None);
    assert_eq!(method_row_for(""), None);
}

#[test]
fn every_dispatched_method_is_carried() {
    let mut seen = 0usize;
    for method in crate::codec::IMPLEMENTED_METHODS {
        if method.contains('/') {
            assert!(
                method_row_for(method).is_some(),
                "the codec dispatches {method} and this plane does not carry it"
            );
            seen += 1;
        }
    }
    assert!(
        seen >= 12,
        "only {seen} methods were read out of the codec's table"
    );
}

#[test]
fn the_provider_methods_are_the_three() {
    let provider: Vec<&str> = METHODS
        .iter()
        .filter(|r| r.sender == Sender::Provider)
        .map(|r| r.method)
        .collect();
    assert_eq!(
        provider,
        vec!["sampling/createMessage", "roots/list", "elicitation/create"]
    );
}
