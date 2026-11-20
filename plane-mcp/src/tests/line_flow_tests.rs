// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a line is before and after the one dispatch: written as one line, and lowered into the revision its
//! carrier negotiated (C-LINE-CARRIER (a): the revision is kept across lines).

use busbar_contract::json::json;

use super::*;

/// A body that spans lines is written compact; one that does not is written as it is, not copied.
#[test]
fn a_body_is_one_line() {
    let single = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    assert!(matches!(one_line(single), Cow::Borrowed(_)));
    let spread = b"{\n  \"jsonrpc\": \"2.0\",\n  \"id\": 1,\n  \"result\": {}\n}\n";
    let compact = one_line(spread);
    assert!(!compact.contains(&b'\n'));
    let value: Value = busbar_contract::json::parse(&compact).expect("still JSON");
    assert_eq!(value["id"], 1);
    assert!(matches!(one_line(b"not json\nat all"), Cow::Borrowed(_)));
    assert!(matches!(one_line(b""), Cow::Borrowed(_)));
}

/// The stateless revision's answer is its own bytes; a session revision's lacks the members only the
/// stateless revision defines, and an answer it cannot express (an ask, a task) is an error under the id.
#[test]
fn an_answer_is_lowered_into_the_carriers_revision() {
    let complete = br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","content":[]}}"#;
    assert_eq!(
        lowered(
            complete,
            Revision::R2026_07_28,
            &crate::raw::Raw::of(&json!(3))
        ),
        complete.to_vec()
    );
    let lowered_to = lowered(
        complete,
        Revision::R2025_06_18,
        &crate::raw::Raw::of(&json!(3)),
    );
    let value: Value = busbar_contract::json::parse(&lowered_to).expect("JSON");
    assert!(value["result"].get("resultType").is_none());
    assert_eq!(value["result"]["content"], json!([]));

    let asking = br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required"}}"#;
    let refused: Value = busbar_contract::json::parse(&lowered(
        asking,
        Revision::R2025_11_25,
        &crate::raw::Raw::of(&json!(3)),
    ))
    .expect("JSON");
    assert_eq!(refused["id"], 3);
    assert_eq!(refused["error"]["code"], crate::codec::CODE_INTERNAL);
}
