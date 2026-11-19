// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The caller-connection verbs (`connections/authorize`, `connections/discover`, `connections/revoke`): the
//! old door's wanted behaviour (what a caller must hold and say, what each verb answers), stated over the pure
//! functions the `Plane` impl drives between its `CONNECT` intents. The grant itself is core's custody.

use busbar_contract::json::json;
use busbar_contract::json::JsonValueTrait as _;
use busbar_plugin_abi::plane::{self, tag, ConnectAns};
use busbar_plugin_abi::records::{Records, Reply, Writer};

use crate::connect::{after_grant, precheck, read_answer, request_tail, verb_of, Denied, Verb};
use crate::tool_ops::{
    OP_CONNECTION_AUTHORIZE, OP_CONNECTION_CALLBACK, OP_CONNECTION_DISCOVER, OP_CONNECTION_REFRESH,
    OP_CONNECTION_REVOKE, OP_TOOL_CALL,
};

fn oauth() -> crate::tools_config::McpOAuthCfg {
    busbar_contract::json::from_value(&json!({
        "issuer": "https://auth.example",
        "resource": "https://fs.example/rpc",
        "client_id": "public-client",
        "redirect_uri": "https://busbar.example/cb",
        "authorization_endpoint": "https://auth.example/authorize",
        "token_endpoint": "https://auth.example/token",
        "scopes": ["read"]
    }))
    .expect("an oauth registration")
}

fn answer_record(check: u32, state: u32, url: &str) -> Vec<u8> {
    let mut out = Reply::new();
    out.put_pod_tail(
        tag::CONNECT_ANS,
        &ConnectAns { check, state },
        url.as_bytes(),
    )
    .unwrap();
    out.as_bytes().to_vec()
}

#[test]
fn the_three_connection_verbs_are_the_three_connect_operations() {
    assert_eq!(verb_of(OP_CONNECTION_AUTHORIZE), Some(Verb::Begin));
    assert_eq!(verb_of(OP_CONNECTION_DISCOVER), Some(Verb::Status));
    assert_eq!(verb_of(OP_CONNECTION_REVOKE), Some(Verb::Revoke));
    assert_eq!(verb_of(OP_TOOL_CALL), None);
    assert_eq!(Verb::Begin.op(), plane::CONNECT_BEGIN);
    assert_eq!(Verb::Status.op(), plane::CONNECT_STATUS);
    assert_eq!(Verb::Revoke.op(), plane::CONNECT_REVOKE);
}

#[test]
fn a_verb_needs_a_server_a_per_user_member_and_an_authenticated_caller() {
    let params = json!({"server": "fs"});
    assert_eq!(
        precheck(Some(&crate::raw::Raw::of(&params)), true, "bob"),
        Ok("fs".into())
    );
    assert_eq!(precheck(None, true, "bob"), Err(Denied::NoServer));
    assert_eq!(
        precheck(
            Some(&crate::raw::Raw::of(&json!({"server": 7}))),
            true,
            "bob"
        ),
        Err(Denied::NoServer)
    );
    assert_eq!(
        precheck(Some(&crate::raw::Raw::of(&params)), false, "bob"),
        Err(Denied::NotConnectable)
    );
    assert_eq!(
        precheck(Some(&crate::raw::Raw::of(&params)), true, ""),
        Err(Denied::NoCaller)
    );
    assert_eq!(
        Denied::NotConnectable.message(),
        "This member does not use per-user connections."
    );
    assert_eq!(
        Denied::NoServer.message(),
        "A configured server is required."
    );
}

#[test]
fn authorizing_needs_the_grant_and_explicit_consent_the_other_verbs_only_the_grant() {
    let consented = json!({"server": "fs", "consent": true});
    let silent = json!({"server": "fs"});
    let no = json!({"server": "fs", "consent": false});
    assert_eq!(
        after_grant(Verb::Begin, Some(&crate::raw::Raw::of(&consented)), false),
        Err(Denied::NotGranted)
    );
    assert_eq!(
        after_grant(Verb::Begin, Some(&crate::raw::Raw::of(&consented)), true),
        Ok(())
    );
    assert_eq!(
        after_grant(Verb::Begin, Some(&crate::raw::Raw::of(&silent)), true),
        Err(Denied::NoConsent)
    );
    assert_eq!(
        after_grant(Verb::Begin, Some(&crate::raw::Raw::of(&no)), true),
        Err(Denied::NoConsent)
    );
    assert_eq!(
        after_grant(Verb::Revoke, Some(&crate::raw::Raw::of(&silent)), true),
        Ok(())
    );
    assert_eq!(
        after_grant(Verb::Status, Some(&crate::raw::Raw::of(&silent)), true),
        Ok(())
    );
    assert_eq!(
        after_grant(Verb::Status, Some(&crate::raw::Raw::of(&silent)), false),
        Err(Denied::NotGranted)
    );
}

#[test]
fn the_request_names_only_the_configured_upstream() {
    // A caller-supplied client_id or user never reaches core: the tail is the server name alone.
    let tail = request_tail("fs").unwrap();
    let recs: Vec<_> = Records::new(tail.as_bytes()).flatten().collect();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].tag, tag::CN_UPSTREAM);
    assert_eq!(recs[0].text().unwrap(), "fs");
}

#[test]
fn core_s_answer_reads_back_by_its_check() {
    let bytes = answer_record(
        3,
        plane::CONN_PENDING,
        "https://auth.example/authorize?state=s",
    );
    let read = read_answer(&bytes, 3).expect("an answer to check 3");
    assert_eq!(read.state, plane::CONN_PENDING);
    assert_eq!(read.url, Some("https://auth.example/authorize?state=s"));
    assert!(read_answer(&bytes, 4).is_none());
    let ready = answer_record(0, plane::CONN_READY, "");
    let bare = read_answer(&ready, 0).unwrap();
    assert_eq!(bare.url, None);
}

fn read(state: u32, url: &str) -> crate::connect::Answered<'static> {
    let bytes: &'static [u8] = Box::leak(answer_record(0, state, url).into_boxed_slice());
    read_answer(bytes, 0).unwrap()
}

/// A verb's result as a tree, for the assertions.
fn outcome(
    verb: Verb,
    answered: &crate::connect::Answered<'_>,
    oauth: Option<&crate::tools_config::McpOAuthCfg>,
) -> Result<busbar_contract::json::Value, Denied> {
    crate::connect::outcome(verb, answered, oauth).map(|result| result.to_value())
}

#[test]
fn authorize_answers_the_redirect_core_built_with_the_consent_the_user_saw() {
    let cfg = oauth();
    let url = "https://auth.example/authorize?state=s&code_challenge_method=S256";
    let result =
        outcome(Verb::Begin, &read(plane::CONN_PENDING, url), Some(&cfg)).expect("a redirect");
    assert_eq!(result["authorization_url"], url);
    assert_eq!(result["issuer"], "https://auth.example");
    assert_eq!(result["resource"], "https://fs.example/rpc");
    assert_eq!(result["scopes"], json!(["read"]));
    // Already connected: the old words, revoke first.
    assert_eq!(
        outcome(Verb::Begin, &read(plane::CONN_READY, ""), Some(&cfg)),
        Err(Denied::Connected)
    );
    assert_eq!(
        outcome(Verb::Begin, &read(plane::CONN_REFUSED, ""), Some(&cfg)),
        Err(Denied::HostRefused)
    );
    // No redirect from core is a refusal, never an empty authorization_url.
    assert_eq!(
        outcome(Verb::Begin, &read(plane::CONN_PENDING, ""), Some(&cfg)),
        Err(Denied::HostRefused)
    );
}

#[test]
fn discover_and_revoke_answer_in_the_old_words() {
    assert_eq!(
        outcome(Verb::Status, &read(plane::CONN_READY, ""), None),
        Ok(json!({"discovered": true}))
    );
    for state in [plane::CONN_NONE, plane::CONN_PENDING, plane::CONN_REFUSED] {
        assert_eq!(
            outcome(Verb::Status, &read(state, ""), None),
            Err(Denied::Absent)
        );
    }
    assert_eq!(
        Denied::Absent.message(),
        "The upstream connection is absent, expired, or revoked."
    );
    assert_eq!(
        outcome(Verb::Revoke, &read(plane::CONN_NONE, ""), None),
        Ok(json!({"revoked": true}))
    );
    assert_eq!(
        outcome(Verb::Revoke, &read(plane::CONN_REFUSED, ""), None),
        Err(Denied::HostRefused)
    );
}

/// `connections/callback` and `connections/refresh` are no longer 501: core consumed the callback at its own
/// URL and keeps the credential fresh, so both are `CONNECT_STATUS`, read back in the old door's answers.
#[test]
fn the_callback_and_the_refresh_are_core_custody_read_back_as_status() {
    assert_eq!(verb_of(OP_CONNECTION_CALLBACK), Some(Verb::Callback));
    assert_eq!(verb_of(OP_CONNECTION_REFRESH), Some(Verb::Refresh));
    assert_eq!(Verb::Callback.op(), plane::CONNECT_STATUS);
    assert_eq!(Verb::Refresh.op(), plane::CONNECT_STATUS);
    // Neither needs consent again; both need the member's grant.
    let silent = json!({"server": "fs", "state": "s", "code": "c"});
    assert_eq!(
        after_grant(Verb::Callback, Some(&crate::raw::Raw::of(&silent)), true),
        Ok(())
    );
    assert_eq!(
        after_grant(Verb::Refresh, Some(&crate::raw::Raw::of(&silent)), true),
        Ok(())
    );
    assert_eq!(
        after_grant(Verb::Callback, Some(&crate::raw::Raw::of(&silent)), false),
        Err(Denied::NotGranted)
    );
    // The caller's code and state never reach core: the tail is the server name alone, whatever was sent.
    let tail = request_tail("fs").unwrap();
    let recs: Vec<_> = Records::new(tail.as_bytes()).flatten().collect();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].text().unwrap(), "fs");
}

#[test]
fn a_callback_is_confirmed_when_core_holds_the_connection_and_told_to_wait_while_it_does_not() {
    let cfg = oauth();
    let confirmed =
        outcome(Verb::Callback, &read(plane::CONN_READY, ""), Some(&cfg)).expect("held");
    assert_eq!(confirmed["status"], "active");
    assert_eq!(confirmed["issuer"], "https://auth.example");
    assert_eq!(confirmed["scopes"], json!(["read"]));
    assert!(confirmed.get("access_token").is_none() && confirmed.get("code").is_none());
    assert_eq!(
        outcome(Verb::Callback, &read(plane::CONN_READY, ""), None),
        Ok(json!({"status": "active"}))
    );
    assert_eq!(
        outcome(Verb::Callback, &read(plane::CONN_PENDING, ""), Some(&cfg)),
        Err(Denied::CallbackPending)
    );
    for state in [plane::CONN_NONE, plane::CONN_REFUSED] {
        assert_eq!(
            outcome(Verb::Callback, &read(state, ""), Some(&cfg)),
            Err(Denied::CallbackUnknown)
        );
    }
    assert_eq!(
        Denied::CallbackUnknown.message(),
        "Invalid, expired, or consumed authorization callback."
    );
}

#[test]
fn a_refresh_answers_the_live_connection_or_authorize_again() {
    assert_eq!(
        outcome(Verb::Refresh, &read(plane::CONN_READY, ""), None),
        Ok(json!({"status": "active"}))
    );
    for state in [plane::CONN_NONE, plane::CONN_PENDING, plane::CONN_REFUSED] {
        assert_eq!(
            outcome(Verb::Refresh, &read(state, ""), None),
            Err(Denied::NoRefresh)
        );
    }
    assert_eq!(
        Denied::NoRefresh.message(),
        "No refresh credential is retained; authorize again."
    );
}
