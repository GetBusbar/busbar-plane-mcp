use super::*;

#[test]
fn a_later_rounds_key_cannot_complete_or_preempt_an_earlier_round() {
    let rounds = vec![
        round(&[("first", crate::tools_config::ASK_ELICITATION)]),
        round(&[("later", crate::tools_config::ASK_ELICITATION)]),
    ];
    let mut seal = Plain::default();
    let AskDecision::Ask {
        request_state: first,
        ..
    } = decide(
        &rounds,
        3,
        &caps(),
        Retry::default(),
        bind("k"),
        "d",
        Some(&mut seal),
    )
    else {
        panic!("first ask")
    };
    let premature = Raw::of(&json!({"later":"premature"}));
    assert!(matches!(
        decide(
            &rounds,
            3,
            &caps(),
            Retry {
                responses: Some(&premature),
                state: Some(&first)
            },
            bind("k"),
            "d",
            Some(&mut seal)
        ),
        AskDecision::Refuse(AskRefusal::Unanswered { .. })
    ));
    let mixed =
        Raw::of(&json!({"first":{"action":"accept","content":"accepted"}, "later":"premature"}));
    let AskDecision::Ask {
        request_state: second,
        ..
    } = decide(
        &rounds,
        3,
        &caps(),
        Retry {
            responses: Some(&mixed),
            state: Some(&first),
        },
        bind("k"),
        "d",
        Some(&mut seal),
    )
    else {
        panic!("next ask")
    };
    let final_answer = Raw::of(&json!({"later":{"action":"accept","content":"current"}}));
    let AskDecision::Answered(answers, None) = decide(
        &rounds,
        3,
        &caps(),
        Retry {
            responses: Some(&final_answer),
            state: Some(&second),
        },
        bind("k"),
        "d",
        Some(&mut seal),
    ) else {
        panic!("answered")
    };
    let answers = answers.to_value();
    assert_eq!(answers["first"]["content"], "accepted");
    assert_eq!(answers["later"]["content"], "current");
}
