// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plane keeps per line carrier (IF 12.23, C-LINE-CARRIER): the negotiated revision kept across
//! lines, busbar's own asks as live requests with the retry at the end, an ask nobody answers lapsed by the
//! tick, a subscription stepped by the tick, and everything dropped when the carrier ends.

use busbar_plugin_sdk::json::{json, JsonValueTrait as _, Value};

use super::*;
use crate::line::ASK_TIMEOUT_NS;
use crate::subscribe::{Stepped, KEEPALIVE_NS, MAX_LIFETIME_NS};

const SECTION: &[u8] = br#"{
  "fs": {
    "url": "https://mcp.example/fs",
    "pin": {"mechanism": "unpinned"},
    "tools_allow": {"read_file": {"schema_hash": "sha256:aa"}}
  }
}"#;

const SECTION_MORE: &[u8] = br#"{
  "fs": {
    "url": "https://mcp.example/fs",
    "pin": {"mechanism": "unpinned"},
    "tools_allow": {"read_file": {"schema_hash": "sha256:aa"}, "stat": {"schema_hash": "sha256:cc"}}
  }
}"#;

fn catalogue(generation: u64, section: &[u8]) -> Catalogue {
    Catalogue::build(
        generation,
        &crate::statement::test_support::read_tools_section(section).expect("the section reads"),
    )
}

fn original() -> Value {
    json!({
        "jsonrpc": "2.0", "id": "call-0", "method": "tools/call",
        "params": { "name": "fs_read_file", "_meta": {} }
    })
}

fn input_required() -> Value {
    json!({
        "resultType": "input_required",
        "inputRequests": {
            "a": { "method": "elicitation/create", "params": { "message": "first" } },
            "b": { "method": "roots/list", "params": {} }
        },
        "requestState": "sealed"
    })
}

fn fallback() -> Vec<u8> {
    br#"{"jsonrpc":"2.0","id":"call-0","result":{"resultType":"input_required"}}"#.to_vec()
}

fn line_of(bytes: &[u8]) -> Value {
    busbar_plugin_sdk::json::parse(bytes).expect("a line is JSON")
}

/// (b) A call answered `input_required`: busbar writes its own request (`busbar:<n>`), the caller's answer
/// leads to the next ask, and the last answer leads to the retry under the caller's own id.
#[test]
fn a_livened_ask_runs_its_rounds_and_ends_in_the_retry_under_the_callers_id() {
    let carriers = Carriers::default();
    let first = carriers
        .liven(
            7,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            100,
        )
        .expect("a round busbar can write");
    let first = line_of(&first);
    assert_eq!(first["method"], "elicitation/create");
    let n1 = first["id"].as_str().expect("an id").to_owned();
    assert!(n1.starts_with("busbar:"));

    let answered = |n: &str, result: Value| {
        line::reply(
            crate::registry::Revision::R2026_07_28,
            &json!({ "jsonrpc": "2.0", "id": n, "result": result }),
        )
        .expect("an answer")
    };
    let Live::Ask(second) = carriers.replied(
        7,
        answered(&n1, json!({ "action": "accept" })),
        100 + ASK_TIMEOUT_NS - 1,
    ) else {
        panic!("the round has a second ask");
    };
    let second = line_of(&second);
    assert_eq!(second["method"], "roots/list");
    let n2 = second["id"].as_str().expect("an id").to_owned();
    assert_ne!(n1, n2, "every ask of busbar's is a fresh number");

    let Live::Retry(retry, round) = carriers.replied(
        7,
        answered(&n2, json!({ "roots": [] })),
        100 + ASK_TIMEOUT_NS,
    ) else {
        panic!("the last answer leads to the retry");
    };
    assert_eq!(round, 1);
    assert_eq!(
        retry["id"], "call-0",
        "the retry's answer is the caller's answer"
    );
    assert_eq!(retry["params"]["requestState"], "sealed");
    assert_eq!(retry["params"]["inputResponses"]["a"]["action"], "accept");
    assert_eq!(
        carriers.replied(7, answered(&n2, json!({})), 100 + ASK_TIMEOUT_NS + 1),
        Live::Nothing
    );
}

/// An ask the caller answers with an error hands it the `input_required` result itself.
#[test]
fn a_failed_ask_hands_the_caller_the_result_itself() {
    let carriers = Carriers::default();
    let first = carriers
        .liven(
            1,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            0,
        )
        .expect("a round");
    let n = line_of(&first)["id"].as_str().expect("an id").to_owned();
    let failed = line::reply(
        crate::registry::Revision::R2026_07_28,
        &json!({
            "jsonrpc": "2.0", "id": n, "error": { "code": -1, "message": "no" }
        }),
    )
    .expect("an answer");
    assert_eq!(carriers.replied(1, failed, 1), Live::Fallback(fallback()));
}

/// An ask left unanswered past its timeout is lapsed by the tick, and its caller handed the result itself.
#[test]
fn an_ask_left_unanswered_is_lapsed_by_the_tick() {
    let carriers = Carriers::default();
    carriers
        .liven(
            2,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            1_000,
        )
        .expect("a round");
    let cat = catalogue(1, SECTION);
    assert!(carriers
        .tick(1_000 + ASK_TIMEOUT_NS - 1, &cat, &|_| false)
        .is_empty());
    let owed = carriers.tick(1_000 + ASK_TIMEOUT_NS, &cat, &|_| false);
    assert_eq!(owed, vec![(2, fallback())]);
    assert!(
        carriers.tick(u64::MAX, &cat, &|_| false).is_empty(),
        "lapsed once"
    );
}

#[test]
fn an_answer_at_the_deadline_releases_the_fallback_once() {
    let carriers = Carriers::default();
    let issued = 1_000;
    let first = carriers
        .liven(
            2,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            issued,
        )
        .expect("a round");
    let id = line_of(&first)["id"].clone();
    let answer = json!({"jsonrpc": "2.0", "id": id, "result": {"action": "accept"}});
    let deadline = issued + ASK_TIMEOUT_NS;

    assert_eq!(
        carriers.replied(
            2,
            line::reply(crate::registry::Revision::R2026_07_28, &answer).expect("an answer"),
            deadline,
        ),
        Live::Fallback(fallback()),
    );
    assert!(carriers
        .tick(deadline, &catalogue(1, SECTION), &|_| false)
        .is_empty());
    assert_eq!(
        carriers.replied(
            2,
            line::reply(crate::registry::Revision::R2026_07_28, &answer).expect("an answer"),
            deadline,
        ),
        Live::Nothing,
    );
}

/// A request is livened at most `MAX_LIVE_ASK_ROUNDS` times, and a carrier holds at most `MAX_LIVE_ASKS`.
#[test]
fn a_carrier_drives_a_bounded_number_of_asks() {
    let carriers = Carriers::default();
    assert!(carriers
        .liven(
            3,
            (
                crate::raw::Raw::of(&original()),
                fallback(),
                line::MAX_LIVE_ASK_ROUNDS,
            ),
            &input_required(),
            0
        )
        .is_none());
    for _ in 0..MAX_LIVE_ASKS {
        assert!(carriers
            .liven(
                3,
                (crate::raw::Raw::of(&original()), fallback(), 0),
                &input_required(),
                0
            )
            .is_some());
    }
    assert!(carriers
        .liven(
            3,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            0
        )
        .is_none());
    let no_state =
        json!({ "resultType": "input_required", "inputRequests": { "a": { "method": "m" } } });
    assert!(Carriers::default()
        .liven(
            4,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &no_state,
            0
        )
        .is_none());
}

/// `notifications/cancelled` drops the asks its request was waiting on, and only those.
#[test]
fn a_cancel_drops_the_asks_of_its_request() {
    let carriers = Carriers::default();
    assert!(carriers
        .liven(
            5,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            0
        )
        .is_some());
    let mut other = original();
    other["id"] = json!("call-1");
    assert!(carriers
        .liven(
            5,
            (crate::raw::Raw::of(&other), fallback(), 0),
            &input_required(),
            0
        )
        .is_some());
    assert!(carriers.cancel(5, &json!("call-0")));
    assert!(!carriers.cancel(5, &json!("call-0")), "once");
    assert!(
        !carriers.cancel(5, &json!(0)),
        "the number 0 is not the string"
    );
    assert!(carriers.cancel(5, &json!("call-1")));
}

/// (a) The revision a carrier negotiated is kept across its lines; another carrier has none.
#[test]
fn a_carrier_keeps_the_revision_it_negotiated() {
    let carriers = Carriers::default();
    assert_eq!(carriers.revision(9), None);
    assert!(carriers.set_revision(9, Revision::R2025_06_18));
    assert_eq!(carriers.revision(9), Some(Revision::R2025_06_18));
    assert_eq!(carriers.revision(10), None);
}

/// (c) A subscription: acknowledged by its opening, then the tick emits the change when the catalogue its caller
/// can see moved, a `ping` when it has been quiet for its keepalive, and its last frame at its bound.
#[test]
fn a_held_subscription_emits_its_changes_its_keepalive_and_its_end_on_the_tick() {
    let carriers = Carriers::default();
    let first = catalogue(1, SECTION);
    let everything: std::collections::BTreeMap<String, bool> = first
        .grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect();
    let admit = |kind: &str, name: &str| {
        everything
            .get(&format!("{kind}:{name}"))
            .copied()
            .unwrap_or(false)
    };
    let params = json!({ "notifications": { "toolsListChanged": true } });
    let mut listen = Box::new(
        Listen::open(
            Some(&crate::raw::Raw::of(&params)),
            &crate::raw::Raw::of(&json!("sub")),
            0,
            |_| false,
        )
        .expect("opens"),
    );
    let Stepped::Frames(ack) = listen.stepped(&first, &admit, &|_| false, &Standing::Live, &[], 0)
    else {
        panic!("the acknowledgement is first");
    };
    assert_eq!(ack[0].to_value()["method"], crate::subscribe::ACKNOWLEDGED);
    assert!(carriers
        .subscribe_watched(
            1,
            listen,
            std::sync::Arc::new(by_kind(&everything)),
            Default::default()
        )
        .is_some());

    assert!(
        carriers.tick(1, &first, &|_| false).is_empty(),
        "nothing moved, nothing is written"
    );
    let more = catalogue(2, SECTION_MORE);
    let more_grants: std::collections::BTreeMap<String, bool> = more
        .grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect();
    // The grants a subscription watches under are the ones it opened with: the new tool is not among them.
    assert!(more_grants.len() > everything.len());
    assert!(carriers.tick(2, &more, &|_| false).is_empty());

    let owed = carriers.tick(KEEPALIVE_NS + 3, &first, &|_| false);
    assert_eq!(owed.len(), 1);
    let ping = line_of(&owed[0].1);
    assert_eq!(ping["method"], "ping");
    assert!(ping["id"].as_str().expect("an id").starts_with("busbar:"));

    let owed = carriers.tick(MAX_LIFETIME_NS + 1, &first, &|_| false);
    let last = line_of(&owed[0].1);
    assert_eq!(
        last["id"], "sub",
        "the bound ends it with the request's own result"
    );
    assert_eq!(last["result"]["resultType"], "complete");
    assert!(
        carriers
            .tick(MAX_LIFETIME_NS + 2, &first, &|_| false)
            .is_empty(),
        "ended once"
    );
}

/// A carrier holds a bounded number of subscriptions; one past the bound is refused and evicts nothing.
#[test]
fn a_carrier_holds_a_bounded_number_of_subscriptions() {
    let carriers = Carriers::default();
    let mut held = Vec::new();
    let params = json!({ "notifications": { "toolsListChanged": true } });
    for n in 0..MAX_SUBSCRIPTIONS {
        let listen = Box::new(
            Listen::open(
                Some(&crate::raw::Raw::of(&params)),
                &crate::raw::Raw::of(&json!(n)),
                0,
                |_| false,
            )
            .expect("opens"),
        );
        held.push(
            carriers
                .subscribe_watched(1, listen, Default::default(), Default::default())
                .expect("within the subscription limit"),
        );
    }
    let listen = Box::new(
        Listen::open(
            Some(&crate::raw::Raw::of(&params)),
            &crate::raw::Raw::of(&json!("late")),
            0,
            |_| false,
        )
        .expect("opens"),
    );
    assert!(carriers
        .subscribe_watched(1, listen, Default::default(), Default::default())
        .is_none());
    for sub in held {
        assert!(carriers.regrant(
            1,
            sub,
            Default::default(),
            Default::default(),
            Standing::Live
        ));
    }
}

/// (d) The end of a carrier drops everything it held, and only its own; the instance holds a bounded number
/// of carriers.
#[test]
fn the_end_of_a_carrier_drops_its_state_and_the_instance_bounds_its_carriers() {
    let carriers = Carriers::default();
    assert!(carriers.set_revision(1, Revision::R2024_11_05));
    assert!(carriers.set_revision(2, Revision::R2025_11_25));
    carriers.end(1);
    assert_eq!(carriers.revision(1), None);
    assert_eq!(carriers.revision(2), Some(Revision::R2025_11_25));
    carriers.end(1);
    for id in 100..(100 + (MAX_CARRIERS - 1) as u64) {
        assert!(carriers.set_revision(id, Revision::R2025_06_18));
    }
    assert!(!carriers.set_revision(1_000_000, Revision::R2025_06_18));
    assert!(carriers.set_revision(2, Revision::R2025_06_18));
    assert_eq!(carriers.revision(2), Some(Revision::R2025_06_18));
    assert_eq!(
        carriers.revision(1_000_000),
        None,
        "past the bound a carrier is given no state"
    );
    assert!(carriers
        .liven(
            1_000_000,
            (crate::raw::Raw::of(&original()), fallback(), 0),
            &input_required(),
            0
        )
        .is_none());
    carriers.end(100);
    assert!(carriers.set_revision(1_000_000, Revision::R2025_06_18));
    assert_eq!(carriers.revision(1_000_000), Some(Revision::R2025_06_18));
}

/// A subscription's change detection reads the catalogue as `tools/list` does: a tool the trust book hides is
/// not in it, so hiding one that was listed is a change and a tool hidden before and after is not.
#[test]
fn the_tick_hides_what_the_trust_book_hides_from_change_detection() {
    let cat = catalogue(1, SECTION_MORE);
    let everything: std::collections::BTreeMap<String, bool> = cat
        .grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect();
    let admit = |kind: &str, name: &str| {
        everything
            .get(&format!("{kind}:{name}"))
            .copied()
            .unwrap_or(false)
    };
    let hide_stat = |entry: &crate::catalogue::ToolEntry| &*entry.tool == "stat";
    let params = json!({ "notifications": { "toolsListChanged": true } });
    let open = |hidden: &dyn Fn(&crate::catalogue::ToolEntry) -> bool| {
        let mut listen = Box::new(
            Listen::open(
                Some(&crate::raw::Raw::of(&params)),
                &crate::raw::Raw::of(&json!("sub")),
                0,
                |_| false,
            )
            .expect("opens"),
        );
        listen.stepped(&cat, &admit, &hidden, &Standing::Live, &[], 0);
        listen
    };

    // Hidden when it opened and hidden on the tick: nothing changed.
    let carriers = Carriers::default();
    assert!(carriers
        .subscribe_watched(
            1,
            open(&hide_stat),
            std::sync::Arc::new(by_kind(&everything)),
            Default::default()
        )
        .is_some());
    assert!(carriers.tick(1, &cat, &hide_stat).is_empty());

    // Listed when it opened and hidden on the tick: the list the caller can read changed.
    let carriers = Carriers::default();
    assert!(carriers
        .subscribe_watched(
            1,
            open(&|_| false),
            std::sync::Arc::new(by_kind(&everything)),
            Default::default()
        )
        .is_some());
    let owed = carriers.tick(1, &cat, &hide_stat);
    assert_eq!(owed.len(), 1);
    assert_eq!(
        line_of(&owed[0].1)["method"],
        "notifications/tools/list_changed"
    );
}

/// THE WATCHER (the line subscription's own session, which can ask core what the tick cannot): what it read
/// in its last round is what the tick steps on. A tool the trust book now quarantines is hidden from change
/// detection (a change, written), grants it re-read stand in for the opening's, and once the subscription is
/// gone the watcher is told to stop.
#[test]
fn a_watched_subscription_steps_on_what_its_watcher_last_read() {
    let cat = catalogue(1, SECTION_MORE);
    let everything: std::collections::BTreeMap<String, bool> = cat
        .grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect();
    let admit = |kind: &str, name: &str| {
        everything
            .get(&format!("{kind}:{name}"))
            .copied()
            .unwrap_or(false)
    };
    let params = json!({ "notifications": { "toolsListChanged": true } });
    let mut listen = Box::new(
        Listen::open(
            Some(&crate::raw::Raw::of(&params)),
            &crate::raw::Raw::of(&json!("sub")),
            0,
            |_| false,
        )
        .expect("opens"),
    );
    listen.stepped(&cat, &admit, &|_| false, &Standing::Live, &[], 0);
    let carriers = Carriers::default();
    let sub = carriers
        .subscribe_watched(
            1,
            listen,
            std::sync::Arc::new(by_kind(&everything)),
            Default::default(),
        )
        .expect("held");
    assert!(
        carriers.tick(1, &cat, &|_| false).is_empty(),
        "nothing moved"
    );

    // The watcher's round: the trust book now quarantines `stat`.
    let hidden = quarantined(&cat, "fs", "stat");
    assert!(carriers.regrant(
        1,
        sub,
        std::sync::Arc::new(by_kind(&everything)),
        hidden,
        Standing::Live
    ));
    let owed = carriers.tick(2, &cat, &|_| false);
    assert_eq!(owed.len(), 1, "hiding a listed tool is a change");
    assert_eq!(
        line_of(&owed[0].1)["method"],
        "notifications/tools/list_changed"
    );

    let mut reduced = everything.clone();
    assert_eq!(reduced.remove("mcp_server:fs"), Some(true));
    let hidden = quarantined(&cat, "fs", "stat");
    assert!(carriers.regrant(
        1,
        sub,
        std::sync::Arc::new(by_kind(&reduced)),
        hidden,
        Standing::Live
    ));
    let owed = carriers.tick(3, &cat, &|_| false);
    assert_eq!(
        owed.len(),
        1,
        "changing only the grants changes the visible catalogue"
    );
    assert_eq!(
        line_of(&owed[0].1)["method"],
        "notifications/tools/list_changed"
    );
    // Another carrier's number, or a subscription that is not held, is not re-granted.
    assert!(!carriers.regrant(
        2,
        sub,
        std::sync::Arc::new(by_kind(&everything)),
        Default::default(),
        Standing::Live
    ));
    assert!(!carriers.regrant(
        1,
        sub + 100,
        std::sync::Arc::new(by_kind(&everything)),
        Default::default(),
        Standing::Live
    ));
    carriers.end(1);
    assert!(
        !carriers.regrant(
            1,
            sub,
            std::sync::Arc::new(by_kind(&everything)),
            Default::default(),
            Standing::Live
        ),
        "the carrier ended: the watcher stops"
    );
}

/// A caller whose permission lapsed (its watcher found it holds no grant any more) is ended on the next
/// tick, with the request's own last frame, and the watcher's next round finds the subscription gone.
#[test]
fn a_lapsed_caller_is_ended_on_the_next_tick() {
    let cat = catalogue(1, SECTION);
    let everything: std::collections::BTreeMap<String, bool> = cat
        .grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect();
    let admit = |kind: &str, name: &str| {
        everything
            .get(&format!("{kind}:{name}"))
            .copied()
            .unwrap_or(false)
    };
    let params = json!({ "notifications": { "toolsListChanged": true } });
    let mut listen = Box::new(
        Listen::open(
            Some(&crate::raw::Raw::of(&params)),
            &crate::raw::Raw::of(&json!("sub")),
            0,
            |_| false,
        )
        .expect("opens"),
    );
    listen.stepped(&cat, &admit, &|_| false, &Standing::Live, &[], 0);
    let carriers = Carriers::default();
    let sub = carriers
        .subscribe_watched(
            1,
            listen,
            std::sync::Arc::new(by_kind(&everything)),
            Default::default(),
        )
        .expect("held");
    let lapsed = crate::held::standing(true, "alice", &std::collections::BTreeMap::new());
    assert_ne!(lapsed, Standing::Live);
    assert!(carriers.regrant(1, sub, Default::default(), Default::default(), lapsed));
    let owed = carriers.tick(1, &cat, &|_| false);
    assert_eq!(owed.len(), 1, "it says why it ends");
    assert_eq!(line_of(&owed[0].1)["id"], "sub");
    assert!(carriers.tick(2, &cat, &|_| false).is_empty(), "ended once");
    assert!(!carriers.regrant(
        1,
        sub,
        std::sync::Arc::new(by_kind(&everything)),
        Default::default(),
        Standing::Live
    ));
}

/// The grants `kind:name -> granted` as a call keeps them (by kind, then name).
fn by_kind(flat: &std::collections::BTreeMap<String, bool>) -> crate::session::Grants {
    let mut grants = crate::session::Grants::new();
    for (grant, granted) in flat {
        let (kind, name) = grant.split_once(':').expect("kind:name");
        grants
            .entry(match kind {
                "mcp_server" => crate::statement::SCOPE,
                _ => crate::statement::SCOPE_TOOL,
            })
            .or_default()
            .insert(name.to_owned(), *granted);
    }
    grants
}

/// The trust book's verdicts holding `server`'s `tool` quarantined.
fn quarantined(cat: &Catalogue, server: &str, tool: &str) -> crate::catalogue::Verdicts {
    let entry = cat
        .tool_entries()
        .find(|entry| entry.key() == (server, tool))
        .expect("listed");
    std::sync::Arc::new(std::collections::BTreeMap::from([(
        crate::catalogue::TrustKey::of(entry),
        u64::from(busbar_plugin_sdk::plane::DISTRUST_QUARANTINED),
    )]))
}
