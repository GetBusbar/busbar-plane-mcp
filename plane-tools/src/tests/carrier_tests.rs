// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{json, Value};
crate::use_json_traits!(JsonValueTrait);

use super::*;
use crate::catalogue::Catalogue;
use crate::line::ASK_TIMEOUT_NS;
use crate::subscribe::{Standing, Step, KEEPALIVE_NS, MAX_LIFETIME_NS};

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

fn fallback() -> crate::raw::Raw {
    fallback_of(&input_required())
}

fn fallback_of(result: &Value) -> crate::raw::Raw {
    crate::raw::Raw::of(&json!({ "jsonrpc": "2.0", "id": "call-0", "result": result }))
}

fn line_of(bytes: &[u8]) -> Value {
    busbar_plugin_sdk::json::parse(bytes).expect("a line is JSON")
}

#[test]
fn a_livened_ask_runs_its_rounds_and_ends_in_the_retry_under_the_callers_id() {
    let carriers = Carriers::default();
    let first = carriers
        .liven(7, (crate::raw::Raw::of(&original()), fallback(), 0), 100)
        .expect("a round busbar can write");
    let first = line_of(&first);
    assert_eq!(first["method"], "elicitation/create");
    let n1 = first["id"].as_str().expect("an id").to_owned();
    assert!(n1.starts_with("busbar:"));

    let answered = |n: &str, result: Value| {
        line::reply(
            crate::registry::Revision::R2026_07_28,
            &Raw::of(&json!({ "jsonrpc": "2.0", "id": n, "result": result })),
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
    let retry = retry.to_value();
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

#[test]
fn a_failed_ask_hands_the_caller_the_result_itself() {
    let carriers = Carriers::default();
    let first = carriers
        .liven(1, (crate::raw::Raw::of(&original()), fallback(), 0), 0)
        .expect("a round");
    let n = line_of(&first)["id"].as_str().expect("an id").to_owned();
    let failed = line::reply(
        crate::registry::Revision::R2026_07_28,
        &Raw::of(&json!({
            "jsonrpc": "2.0", "id": n, "error": { "code": -1, "message": "no" }
        })),
    )
    .expect("an answer");
    assert_eq!(
        carriers.replied(1, failed, 1),
        Live::Fallback(fallback().into_bytes())
    );
}

/// P1-22: the line session that waits on an ask is handed the fallback once its time is up.
#[test]
fn an_ask_left_unanswered_lapses_for_the_session_that_waits_on_it() {
    let carriers = Carriers::default();
    let first = carriers
        .liven(2, (crate::raw::Raw::of(&original()), fallback(), 0), 1_000)
        .expect("a round");
    let n = line::ask_number(&first).expect("busbar's own ask");
    let deadline = 1_000 + ASK_TIMEOUT_NS;
    assert_eq!(carriers.waited(2, n, deadline - 1), Waited::Pending);
    assert_eq!(
        carriers.waited(2, n, deadline),
        Waited::Lapsed(fallback().into_bytes())
    );
    assert_eq!(carriers.waited(2, n, deadline), Waited::Over, "lapsed once");
    assert_eq!(carriers.waited(3, n, 0), Waited::Over, "no such carrier");
}

/// An ask whose line session core ended is never waited on: its place is given back.
#[test]
fn abandoned_asks_do_not_hold_their_places() {
    let carriers = Carriers::default();
    for _ in 0..MAX_LIVE_ASKS {
        assert!(carriers
            .liven(3, (crate::raw::Raw::of(&original()), fallback(), 0), 0)
            .is_some());
    }
    let liven = |now| {
        carriers
            .liven(3, (crate::raw::Raw::of(&original()), fallback(), 0), now)
            .is_some()
    };
    assert!(!liven(ASK_TIMEOUT_NS));
    assert!(liven(ASK_TIMEOUT_NS + ABANDONED_NS));
}

#[test]
fn an_answer_at_the_deadline_releases_the_fallback_once() {
    let carriers = Carriers::default();
    let issued = 1_000;
    let first = carriers
        .liven(2, (crate::raw::Raw::of(&original()), fallback(), 0), issued)
        .expect("a round");
    let id = line_of(&first)["id"].clone();
    let answer = Raw::of(&json!({"jsonrpc": "2.0", "id": id, "result": {"action": "accept"}}));
    let deadline = issued + ASK_TIMEOUT_NS;

    assert_eq!(
        carriers.replied(
            2,
            line::reply(crate::registry::Revision::R2026_07_28, &answer).expect("an answer"),
            deadline,
        ),
        Live::Fallback(fallback().into_bytes()),
    );
    let n = line::ask_number(&first).expect("busbar's own ask");
    assert_eq!(carriers.waited(2, n, deadline), Waited::Over);
    assert_eq!(
        carriers.replied(
            2,
            line::reply(crate::registry::Revision::R2026_07_28, &answer).expect("an answer"),
            deadline,
        ),
        Live::Nothing,
    );
}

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
            0
        )
        .is_none());
    for _ in 0..MAX_LIVE_ASKS {
        assert!(carriers
            .liven(3, (crate::raw::Raw::of(&original()), fallback(), 0), 0)
            .is_some());
    }
    assert!(carriers
        .liven(3, (crate::raw::Raw::of(&original()), fallback(), 0), 0)
        .is_none());
    let no_state =
        json!({ "resultType": "input_required", "inputRequests": { "a": { "method": "m" } } });
    assert!(Carriers::default()
        .liven(
            4,
            (crate::raw::Raw::of(&original()), fallback_of(&no_state), 0),
            0
        )
        .is_none());
}

#[test]
fn a_cancel_drops_the_asks_of_its_request() {
    let carriers = Carriers::default();
    assert!(carriers
        .liven(5, (crate::raw::Raw::of(&original()), fallback(), 0), 0)
        .is_some());
    let mut other = original();
    other["id"] = json!("call-1");
    assert!(carriers
        .liven(5, (crate::raw::Raw::of(&other), fallback(), 0), 0)
        .is_some());
    assert!(carriers.cancel(5, &Raw::of(&json!("call-0"))));
    assert!(!carriers.cancel(5, &Raw::of(&json!("call-0"))), "once");
    assert!(
        !carriers.cancel(5, &Raw::of(&json!(0))),
        "the number 0 is not the string"
    );
    assert!(carriers.cancel(5, &Raw::of(&json!("call-1"))));
}

#[test]
fn a_carrier_keeps_the_revision_it_negotiated() {
    let carriers = Carriers::default();
    assert_eq!(carriers.revision(9), None);
    assert!(carriers.set_revision(9, Revision::R2025_06_18));
    assert_eq!(carriers.revision(9), Some(Revision::R2025_06_18));
    assert_eq!(carriers.revision(10), None);
}

fn granted_all(cat: &Catalogue) -> std::collections::BTreeMap<String, bool> {
    cat.grants()
        .into_iter()
        .map(|(kind, name)| (format!("{kind}:{name}"), true))
        .collect()
}

fn listen(id: &Value) -> Box<Listen> {
    let params = json!({ "notifications": { "toolsListChanged": true } });
    Box::new(
        Listen::open(
            Some(&crate::raw::Raw::of(&params)),
            &crate::raw::Raw::of(id),
            0,
            |_| false,
        )
        .expect("opens"),
    )
}

/// What a line session last read of its caller.
struct Read<'a> {
    cat: &'a Catalogue,
    grants: crate::session::Grants,
    hidden: crate::catalogue::Verdicts,
    standing: Standing,
}

impl<'a> Read<'a> {
    fn of(cat: &'a Catalogue) -> Self {
        Read {
            cat,
            grants: by_kind(&granted_all(cat)),
            hidden: Default::default(),
            standing: Standing::Live,
        }
    }

    fn step(&self, listen: &mut Listen, now: u64) -> Step {
        let admit = |kind: &str, name: &str| crate::session::granted(&self.grants, kind, name);
        let hidden = |entry: &crate::catalogue::ToolEntry| {
            self.hidden
                .get(&entry.key() as &dyn crate::catalogue::ToolPair)
                .is_some_and(|verdict| crate::admin::hides(*verdict))
        };
        listen.step_visible(self.cat, &admit, &hidden, &self.standing, &[], now)
    }

    /// One step of `sub` as its line session takes it: the lines it writes, and whether it is over.
    fn advance(&self, carriers: &Carriers, sub: u64, now: u64) -> Option<(Vec<Value>, bool)> {
        carriers.advance(1, sub, now, |listen, n| {
            let step = self.step(listen, now);
            let mut lines: Vec<Value> = Vec::new();
            if matches!(step, Step::Frames | Step::End) {
                lines.extend(listen.frames().iter().map(crate::raw::Raw::to_value));
            }
            if step == Step::Keepalive {
                let mut ping = b"stale".to_vec();
                ping_into(&mut ping, n);
                lines.push(line_of(&ping));
            }
            let over = matches!(step, Step::End | Step::Closed);
            (over, (lines, over))
        })
    }
}

/// A subscription whose acknowledgement has gone, held on carrier 1.
fn held(carriers: &Carriers, read: &Read<'_>) -> u64 {
    let mut listen = listen(&json!("sub"));
    assert_eq!(read.step(&mut listen, 0), Step::Frames);
    assert_eq!(
        listen.frames()[0].to_value()["method"],
        crate::subscribe::ACKNOWLEDGED
    );
    carriers.subscribe(1, listen, 0).expect("held")
}

#[test]
fn a_held_subscription_writes_its_keepalive_and_its_end_as_single_lines() {
    let cat = catalogue(1, SECTION);
    let read = Read::of(&cat);
    let carriers = Carriers::default();
    let sub = held(&carriers, &read);
    assert_eq!(read.advance(&carriers, sub, 1), Some((vec![], false)));

    let (lines, over) = read
        .advance(&carriers, sub, KEEPALIVE_NS + 3)
        .expect("held");
    assert_eq!((lines.len(), over), (1, false));
    assert_eq!(lines[0]["method"], "ping");
    assert!(lines[0]["id"]
        .as_str()
        .expect("an id")
        .starts_with("busbar:"));

    let (lines, over) = read
        .advance(&carriers, sub, MAX_LIFETIME_NS + 1)
        .expect("held");
    assert!(over);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[0]["id"], "sub",
        "the bound ends it with the request's own result"
    );
    assert_eq!(lines[0]["result"]["resultType"], "complete");
    assert_eq!(read.advance(&carriers, sub, MAX_LIFETIME_NS + 2), None);
}

#[test]
fn a_carrier_holds_a_bounded_number_of_subscriptions() {
    let carriers = Carriers::default();
    for n in 0..MAX_SUBSCRIPTIONS {
        assert!(carriers.subscribe(1, listen(&json!(n)), 0).is_some());
    }
    assert!(carriers.subscribe(1, listen(&json!("late")), 0).is_none());
    assert!(
        carriers
            .subscribe(1, listen(&json!("late")), ABANDONED_NS)
            .is_some(),
        "one nobody steps any more gives its place back"
    );
}

/// P1-26: `notifications/cancelled` ends the subscription opened under that id, and no other.
#[test]
fn a_cancel_ends_the_subscription_of_its_request() {
    let cat = catalogue(1, SECTION);
    let read = Read::of(&cat);
    let carriers = Carriers::default();
    let named = carriers.subscribe(1, listen(&json!(7)), 0).expect("held");
    let other = carriers.subscribe(1, listen(&json!("7")), 0).expect("held");
    assert!(carriers.cancel(1, &Raw::of(&json!(7))));
    assert!(!carriers.cancel(1, &Raw::of(&json!(7))), "once");
    assert_eq!(read.advance(&carriers, named, 1), None, "its watcher stops");
    assert!(read.advance(&carriers, other, 1).is_some());
}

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
            0
        )
        .is_none());
    carriers.end(100);
    assert!(carriers.set_revision(1_000_000, Revision::R2025_06_18));
    assert_eq!(carriers.revision(1_000_000), Some(Revision::R2025_06_18));
}

#[test]
fn a_subscription_steps_on_what_its_line_session_last_read() {
    let cat = catalogue(1, SECTION_MORE);
    let mut read = Read::of(&cat);
    let carriers = Carriers::default();
    let sub = held(&carriers, &read);
    assert_eq!(read.advance(&carriers, sub, 1), Some((vec![], false)));

    read.hidden = quarantined(&cat, "fs", "stat");
    let (lines, _) = read.advance(&carriers, sub, 2).expect("held");
    assert_eq!(lines.len(), 1, "hiding a listed tool is a change");
    assert_eq!(lines[0]["method"], "notifications/tools/list_changed");

    let mut reduced = granted_all(&cat);
    assert_eq!(reduced.remove("mcp_server:fs"), Some(true));
    read.grants = by_kind(&reduced);
    let (lines, _) = read.advance(&carriers, sub, 3).expect("held");
    assert_eq!(
        lines.len(),
        1,
        "changing only the grants changes the visible catalogue"
    );
    assert_eq!(read.advance(&carriers, sub + 100, 4), None);
    carriers.end(1);
    assert_eq!(
        read.advance(&carriers, sub, 5),
        None,
        "the carrier ended: the watcher stops"
    );
}

#[test]
fn a_lapsed_caller_is_told_why_its_subscription_ends() {
    let cat = catalogue(1, SECTION);
    let mut read = Read::of(&cat);
    let carriers = Carriers::default();
    let sub = held(&carriers, &read);
    read.standing = crate::held::standing(true, "alice", &std::collections::BTreeMap::new());
    assert_ne!(read.standing, Standing::Live);
    let (lines, over) = read.advance(&carriers, sub, 1).expect("held");
    assert!(over);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["id"], "sub");
    assert_eq!(read.advance(&carriers, sub, 2), None, "ended once");
}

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

fn quarantined(cat: &Catalogue, server: &str, tool: &str) -> crate::catalogue::Verdicts {
    let entry = cat
        .all_tools()
        .find(|entry| entry.key() == (server, tool))
        .expect("listed");
    std::sync::Arc::new(std::collections::BTreeMap::from([(
        crate::catalogue::TrustKey::of(entry),
        u64::from(busbar_plugin_sdk::plane::DISTRUST_QUARANTINED),
    )]))
}
