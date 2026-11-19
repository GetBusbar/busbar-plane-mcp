// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ALLOCATIONS THAT ARE NEEDED ARE RELEASED (RULING-allocation.md, addendum): each value a
//! by-name site builds once is kept by an owner; when the owner ends, the bytes the work allocated
//! return to where they started. The engine's watch allocator counts them: every block allocated
//! in the scope is freed by its end.

use busbar_contract::abi::sdk::test_support::watch::Watch;
use busbar_contract::json::json;

#[global_allocator]
static ALLOCATOR: Watch = Watch::new();

/// Run `owner` (which builds, keeps and then drops what it owns) and assert nothing it allocated is
/// still held.
pub(crate) fn released(what: &str, owner: impl FnOnce()) {
    let freed = ALLOCATOR.armed_here(b"", owner);
    assert!(
        freed.allocs > 0,
        "{what}: the work allocated nothing, so it proves nothing"
    );
    assert_eq!(
        freed.alloc_bytes, freed.bytes,
        "{what}: bytes allocated and bytes freed differ"
    );
}

#[test]
fn a_value_built_by_codec_json_is_released_with_its_owner() {
    released("codec::json", || {
        let owner = crate::raw::Raw::of(&json!({"a": [1, 2, {"b": "text"}], "c": null}));
        assert!(!owner.as_bytes().is_empty());
    });
}

#[test]
fn the_text_normalise_builds_is_released_with_its_owner() {
    released("sanitize::normalise", || {
        let owner = crate::sanitize::normalise("<b>bold</b> and <i>italic</i> text");
        assert_eq!(owner, "bold and italic text");
    });
}

#[test]
fn the_answer_relayed_builds_is_released_with_the_call() {
    released("call::relayed", || {
        let id = crate::raw::Raw::of(&7);
        let answer =
            crate::call::relayed_for_test(&id, br#"{"jsonrpc":"2.0","id":1,"result":{"a":1}}"#);
        assert!(answer.starts_with(b"{\"id\":7"));
    });
}

#[test]
fn a_subscription_releases_its_frames_when_it_ends() {
    released("subscribe::Listen", || {
        let params = crate::raw::Raw::of(&json!({"notifications": {"toolsListChanged": true}}));
        let id = crate::raw::Raw::of(&json!("sub"));
        let mut listen =
            crate::subscribe::Listen::open(Some(&params), &id, 0, |_| true).expect("opened");
        let catalogue = crate::catalogue::Catalogue::build(
            1,
            &crate::statement::test_support::read_tools_section(b"{}").expect("empty section"),
        );
        let step = listen.step(
            &catalogue,
            &crate::tests::everyone,
            &crate::subscribe::Standing::Live,
            &[],
            1,
        );
        assert!(matches!(step, crate::subscribe::Stepped::Frames(_)));
    });
}
