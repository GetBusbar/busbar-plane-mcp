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
fn classifying_a_completed_result_does_not_build_a_typed_vector_of_its_blocks() {
    let blocks = vec![r#"{"type":"text","text":"a"}"#; 1024].join(",");
    let result = format!(r#"{{"content":[{blocks}]}}"#);
    let measured = ALLOCATOR.armed_here(b"", || {
        assert!(!crate::registry::is_input_required(result.as_bytes()));
        assert!(crate::registry::input_required_kind(result.as_bytes()).is_none());
    });
    assert!(
        measured.alloc_bytes < result.len(),
        "classifier allocated {} bytes for {} wire bytes",
        measured.alloc_bytes,
        result.len()
    );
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

/// A hook projection writes the call's arguments as conversation text. That text belongs to the
/// call: it is released (and, held in a wiping buffer, wiped) when the projection ends, never kept
/// by the thread for the next caller's request to find.
#[test]
fn a_projection_releases_its_conversation_with_the_call() {
    released("projection::project", || {
        let params = crate::raw::Raw::of(
            &json!({"name": "files_read", "arguments": {"path": "/secret/a", "token": "t-123"}}),
        );
        let len = crate::projection::project(&params, |_, conversation| Ok(conversation.len()));
        assert!(len.unwrap().is_some_and(|len| len > 0));
    });
}

/// An event framed for a stream is the answer's bytes: its buffer is made for the event and
/// released with it.
#[test]
fn a_framed_event_is_released_once_it_is_written() {
    released("adapt::with_frame", || {
        let written = crate::adapt::with_frame(None, Some("message"), r#"{"a":1}"#, <[u8]>::len);
        assert!(written > 0);
        let opening = crate::adapt::with_endpoint_event("/mcp", "session-1", <[u8]>::len);
        assert!(opening > 0);
    });
}

/// The argument guard's working text (the pointer it descends by, the URL readings it judges) is
/// made of the call's own arguments: it is released with the guard call.
#[test]
fn the_argument_guard_releases_its_working_text_with_the_call() {
    const SECTION: &str = r#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
      "tools_allow": {"fetch": {"schema_hash": "sha256:aa"}}}}"#;
    released("argguard", || {
        let section = crate::statement::test_support::read_tools_section(SECTION.as_bytes())
            .expect("the section reads");
        let catalogue = crate::catalogue::Catalogue::build(1, &section);
        let params = crate::raw::Raw::of(&json!({"name": "fs_fetch", "arguments": {
            "nested": {"target": "http://public.example/x", "peer": "https://[2001:db8::1]:8443/"}
        }}));
        let admission = crate::call::admit_trusted(
            |name| catalogue.tool_seen(name, |_| false),
            &json!(7),
            Some(&params),
            &|_: &str| None,
            &crate::tests::everyone,
            &mut |_| {
                crate::call::Trust::Verdict(u64::from(busbar_plugin_abi::plane::DISTRUST_NONE))
            },
            &mut |_, _| crate::ask::AskDecision::Proceed,
        );
        let judged = crate::call::judge_arguments(admission, &mut |_, _| {
            Some(u64::from(busbar_plugin_abi::plane::DEST_ALLOWED))
        });
        assert!(
            matches!(judged, crate::call::Admission::Go(_)),
            "{judged:?}"
        );
    });
}
