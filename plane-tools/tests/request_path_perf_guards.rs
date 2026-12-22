// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression guards for Loop 10 Pass 1 request-path performance invariants (P17 + P18):
//! - Request-path lint enforcement across all hot modules and removal of `cold::lower` bypasses.
//! - Zero-allocation `read_head` header filtering before value decoding.
//! - Single-pass `Mcp::request` header ingestion.
//! - Single-copy wiped `SecureVec` custody in `projection` and pre-sized `SecureVec` in `output`.
//! - `RwLock` for read-heavy `Freshness` and `Patterns` caches.
//! - Single monotonic clock read per synchronous call path.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

fn src(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(relative)
}

fn read_src(relative: &str) -> String {
    std::fs::read_to_string(src(relative)).expect("source file")
}

/// Extract the brace-balanced body of the function whose signature starts with `needle`.
fn fn_body<'a>(source: &'a str, needle: &str) -> &'a str {
    let start = source
        .find(needle)
        .unwrap_or_else(|| panic!("missing function `{needle}`"));
    let bytes = source.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    assert!(i < bytes.len(), "missing body for `{needle}`");
    let body_start = i;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                i = (i + 3).min(bytes.len());
                if bytes.get(i) == Some(&b'\'') {
                    i += 1;
                }
                continue;
            } else if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[body_start..=i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("unterminated body for `{needle}`");
}

#[test]
fn cold_module_has_no_lower_wrapper_and_request_path_never_calls_it() {
    let cold = read_src("cold.rs");
    assert!(
        !cold.contains("fn lower("),
        "cold.rs must not expose a #[cold] wrapper around to_ascii_lowercase"
    );
    let session = read_src("session.rs");
    assert!(
        !session.contains("cold::lower("),
        "session.rs must not route request-path header lowercasing through cold::lower"
    );
}

#[test]
fn request_path_modules_carry_the_request_path_marker() {
    let lib = read_src("lib.rs");
    let lines: Vec<&str> = lib.lines().collect();
    for decl in [
        "pub mod ir;",
        "mod digest;",
        "mod ledger;",
        "mod projection;",
        "mod sdk;",
        "mod identity;",
        "mod sanitize;",
        "mod statement;",
    ] {
        let idx = lines
            .iter()
            .position(|line| line.trim() == decl)
            .unwrap_or_else(|| panic!("missing module declaration `{decl}` in lib.rs"));
        let start = idx.saturating_sub(20);
        let window = &lines[start..idx];
        let after_prev_mod = window
            .iter()
            .rposition(|line| line.trim().ends_with(';') && line.contains("mod "))
            .map_or(0, |pos| pos + 1);
        let preamble = window[after_prev_mod..].join("\n");
        assert!(
            preamble.contains("// busbar:request-path"),
            "`{decl}` in lib.rs is missing `// busbar:request-path` marker"
        );
        assert!(
            preamble.contains("clippy::disallowed_methods"),
            "`{decl}` in lib.rs is missing the request-path clippy deny block"
        );
    }
}

#[test]
fn read_head_checks_header_name_before_decoding_value_bytes() {
    let session = read_src("session.rs");
    let body = fn_body(&session, "fn read_head(");
    assert!(
        body.contains(r#"eq_ignore_ascii_case("content-type")"#),
        "read_head must check content-type case-insensitively"
    );
    assert!(
        body.contains(r#"eq_ignore_ascii_case("retry-after")"#),
        "read_head must check retry-after case-insensitively"
    );
    assert!(
        !body.contains("cold::lower"),
        "read_head must not call cold::lower"
    );
    assert!(
        !body.contains("String::from_utf8_lossy"),
        "read_head must not allocate via String::from_utf8_lossy before or during header matching"
    );
}

#[test]
fn request_header_ingestion_is_single_pass() {
    let session = read_src("session.rs");
    let body = fn_body(&session, "fn request(");
    assert!(
        !body.contains("for mirrors in [false, true]"),
        "Mcp::request must not traverse req.headers twice"
    );
}

#[test]
fn hook_projection_borrows_arguments_without_redundant_secure_copy_and_preserves_custody() {
    let projection = read_src("projection.rs");
    assert!(
        projection.contains("SecretJson::from_canonical(arguments)"),
        "projection::project must borrow arguments into SecretJson without a redundant SecureVec copy"
    );
    assert!(
        !projection.contains("let mut custody"),
        "projection::project must not allocate a redundant custody SecureVec"
    );
    assert!(
        projection.contains("SecureVec::with_capacity("),
        "projection::project must keep conversation in a pre-sized wiped SecureVec"
    );

    let secret_json = read_src("sdk/secret_json.rs");
    assert!(
        secret_json.contains("pub(crate) struct SecretJson<'a>"),
        "SecretJson must borrow canonical argument bytes for the duration of projection"
    );
    assert!(
        secret_json.contains("wipe_stack("),
        "SecretJson must retain stack wiping on every exit"
    );
}

#[test]
fn output_state_presizes_secure_vec_while_preserving_custody() {
    let output = read_src("output.rs");
    let body = fn_body(&output, "pub(crate) fn state(");
    assert!(
        body.contains("SecureVec::with_capacity("),
        "output::state must pre-size SecureVec to avoid repeated grow+wipe reallocations"
    );
    assert!(
        !body.contains("SecureVec::default()"),
        "output::state must not start SecureVec at capacity 0"
    );
}

#[test]
fn read_heavy_freshness_and_pattern_caches_use_rwlock() {
    let lib = read_src("lib.rs");
    assert!(
        lib.contains("observation: std::sync::RwLock<RecentObservation>"),
        "Freshness must use RwLock for concurrent read-heavy digest checks"
    );
    let argguard = read_src("argguard.rs");
    assert!(
        argguard.contains("struct Patterns(std::sync::RwLock<BTreeMap<String, PatternSlot>>)"),
        "Patterns must use RwLock for concurrent read-heavy pattern slot lookups"
    );
}

#[test]
fn synchronous_paths_do_not_duplicate_mono_ns_reads() {
    let flows = read_src("session/flows.rs");
    let open_stream = fn_body(&flows, "fn open_stream(");
    assert_eq!(
        open_stream.matches("h.mono_ns()").count(),
        1,
        "open_stream must read h.mono_ns() once and reuse it"
    );

    let session = read_src("session.rs");
    let upstream = fn_body(&session, "fn upstream(");
    assert!(
        upstream.matches("h.mono_ns()").count() <= 1,
        "Plane::upstream must read h.mono_ns() at most once"
    );
    let look_judged = fn_body(&session, "fn look_judged(");
    assert!(
        look_judged.matches("h.mono_ns()").count() <= 1,
        "look_judged must read h.mono_ns() at most once"
    );

    let task_flow = read_src("task_flow.rs");
    let task_forward = fn_body(&task_flow, "pub(crate) fn task_forward(");
    assert_eq!(
        task_forward.matches("h.mono_ns()").count(),
        1,
        "task_forward must read h.mono_ns() once and reuse it"
    );
}

#[test]
fn single_ask_abi_is_advertised_and_wired_across_request_and_upstream_piece_paths() {
    let describe = read_src("describe.rs");
    assert!(
        describe.contains("plane::single_ask(d);"),
        "describe.rs must advertise D_SINGLE_ASK"
    );

    let wire = read_src("wire.rs");
    for helper in [
        "pub(crate) fn candidate_target<'a>(",
        "pub(crate) fn split_head_body(",
        "pub(crate) fn up_body_unchanged(",
        "pub(crate) fn body_unchanged(",
        "pub(crate) fn finish_closed(",
    ] {
        assert!(wire.contains(helper), "wire.rs missing {helper}");
    }

    let session = read_src("session.rs");
    assert!(
        session.contains("wire::candidate_target(req)"),
        "session.rs must inspect inline CANDIDATE_TARGET in request"
    );
    assert!(
        session.contains("wire::up_body_unchanged(out)"),
        "session.rs must emit UP_BODY_UNCHANGED on unmodified request bodies"
    );
    assert!(
        session.contains("wire::finish_closed(out)"),
        "session.rs must emit FINISH_CLOSED on terminal non-streaming exchanges"
    );
    assert!(
        session.matches("wire::split_head_body(").count() >= 4,
        "session.rs must handle coalesced P_HEAD | P_BODY across upstream piece handlers"
    );

    let rungs = read_src("session/rungs.rs");
    assert!(
        rungs.contains("wire::split_head_body("),
        "session/rungs.rs must handle coalesced P_HEAD | P_BODY in piece_from_rung"
    );
}
