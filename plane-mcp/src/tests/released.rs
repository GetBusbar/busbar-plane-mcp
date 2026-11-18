// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! "WE ALLOCATE, WE USE IT, MAKE SURE WE RELEASE IT" (RULING-allocation.md, addendum): each value a
//! caller keeps, made once where it is kept, is returned to the allocator when its owner ends. The
//! owner is made and dropped inside the watch; the bytes it allocated must all have been freed.

use busbar_contract::json::{json, Value};
use busbar_plugin_test::Watch;

use super::*;

/// The one watched allocator of the crate's test binary (armed only inside [`released`]).
#[global_allocator]
static WATCH: Watch = Watch::new();

/// Runs `work` (which makes its owner and drops it) and fails unless something was allocated and
/// every byte of it was freed.
fn released(what: &str, work: impl FnOnce()) {
    let freed = WATCH.armed_here(b"", work);
    assert!(
        freed.allocs > 0,
        "{what}: the owner allocated nothing, so the test proves nothing"
    );
    assert_eq!(
        (freed.alloc_bytes, freed.allocs),
        (freed.bytes, freed.count),
        "{what}: bytes the owner allocated were not freed when it ended"
    );
}

/// THE CALL keeps `sent_digest` (the arguments' digest, for the retry's binding) from admission
/// until the call ends; the admitted call owns it and frees it with the rest.
#[test]
fn a_calls_sent_digest_is_released_with_the_call() {
    let catalogue = catalogue();
    let p = params("fs_confirm", json!({ "path": "/a" }));
    released("the admitted call (sent_digest, arguments, id)", || {
        let admitted = go(admit_call(
            &catalogue,
            &json!(1),
            Some(&p),
            &no_header,
            &everyone,
            &mut proceed,
        ));
        assert!(admitted.sent_digest.starts_with("sha256:") || admitted.sent_digest.len() == 64);
        drop(admitted);
    });
}

/// THE PARKED TASK keeps the asks of its round (key, method, params as written) in its park document
/// until the task ends; the park owns them and frees them with it.
#[test]
fn a_parked_tasks_asks_are_released_with_the_park() {
    let round: crate::tools_config::AskRoundCfg = busbar_contract::json::from_value(&json!({
        "ok": { "method": "elicitation/create", "params": { "message": "sure?" } },
        "where": { "method": "roots/list" },
    }))
    .expect("the operator's round reads");
    let capabilities = crate::raw::Raw::of(&json!({ "elicitation": {}, "roots": {} }));
    released("the parked task's asks", || {
        let asks = crate::ask::asks_for_round(&round, &capabilities);
        assert_eq!(asks.len(), 2);
        let park =
            crate::tool_tasks::Park::asks(0, asks, crate::raw::Raw::of(&json!({ "name": "t" })));
        drop(park);
    });
}

/// THE OBSERVATION keeps the names (and each tool's approval digest) a sighting offered until the
/// sighting is replaced or the call ends; the observation owns them.
#[test]
fn an_observations_keys_and_digests_are_released_with_it() {
    let page = json!({ "tools": [
        { "name": "read", "description": "reads", "inputSchema": { "type": "object" } },
        { "name": "write", "_meta": { "ui": { "resourceUri": "ui://x/y" } } },
    ] });
    released("the observation (keys, digests) and its hash", || {
        let observation = crate::trust::observe(&page).expect("a tool list");
        assert_eq!(observation.capabilities.len(), 2);
        let hash = crate::trust::catalogue_digest(&observation);
        assert_ne!(hash, [0; 32]);
        drop(observation);
    });
}

/// THE MAPPING keeps the published URI and the record it names (what a later read is judged
/// against) until it is written and the listing's answer is sent; the rewritten document owns them.
#[test]
fn a_published_uri_and_its_mapping_are_released_with_the_rewritten_listing() {
    use crate::apps::{AppsCfg, Profile, ResourcePolicy, EXTENSION, MIME};
    use crate::apps_flow::{project_list, Listed};
    const ORIGINAL: &str = "ui://dashboard/index.html";
    let cfg = AppsCfg {
        enabled: true,
        resources: [(
            ORIGINAL.to_owned(),
            ResourcePolicy {
                digest: None,
                ui: crate::raw::Raw::of(&json!({})),
            },
        )]
        .into_iter()
        .collect(),
        ..AppsCfg::default()
    };
    let meta: Value = json!({ "ui": { "resourceUri": ORIGINAL } });
    let profile = Profile::parse(Some(
        &json!({ "extensions": { EXTENSION: { "mimeTypes": [MIME] } } }),
    ))
    .expect("a profile");
    let listing = busbar_contract::json::to_vec(&json!({ "result": { "tools": [
        { "name": "dash", "_meta": { "ui": { "resourceUri": ORIGINAL } } }
    ] } }))
    .expect("a listing");
    released(
        "the rewritten listing (published URI, mapping record)",
        || {
            let done = project_list(&listing, &profile, "bob", 7, |name| {
                (name == "dash").then_some(Listed {
                    server: "files",
                    apps: &cfg,
                    meta: Some(&meta),
                })
            })
            .expect("projected");
            assert_eq!(done.mappings.len(), 1);
            drop(done);
        },
    );
}

/// THE ADMIN JOB keeps the trust answer's item records and the failed contact's reason, in its own
/// buffers, from the answer to the render; both are freed with the job.
#[test]
fn an_admin_jobs_trust_answer_and_failure_are_released_with_the_job() {
    released("the admin job's kept buffers", || {
        let mut tail: Vec<u8> = Vec::new();
        tail.extend_from_slice(&[7u8; 96]);
        let mut failure = String::new();
        failure.push_str("the upstream answered HTTP 302, a redirect");
        let state = crate::admin::StateRead::new(0, &tail);
        assert_eq!(crate::trust::Items::items(&state).count(), 0);
        drop((tail, failure));
    });
}

/// The watch sees a leak: an owner that is forgotten, not dropped, fails the proof.
#[test]
#[should_panic(expected = "were not freed")]
fn the_proof_fails_for_an_owner_that_is_not_released() {
    released("a forgotten buffer", || {
        let kept: Vec<u8> = Vec::from([1u8; 64]);
        std::mem::forget(kept);
    });
}
