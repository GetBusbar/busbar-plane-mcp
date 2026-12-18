// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The relayed call, pure: admission in the engine's order and words, the request the client
//! dialect builds, and the far end's answer settled.

use busbar_plugin_sdk::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

use super::*;
use crate::ask::tests::Plain;
use crate::catalogue::{Catalogue, ToolEntry};
use crate::tests::everyone;

/// Admits one call with no trust verdict against it (every tool serves).
fn admit_call(
    catalogue: &Catalogue,
    id: &Value,
    params: Option<&Value>,
    header: &impl Fn(&str) -> Option<String>,
    admit: &impl Fn(&str, &str) -> bool,
    ask: &mut dyn FnMut(&ToolEntry, &str) -> crate::ask::AskDecision,
) -> Admission {
    admit_trusted(
        |name| catalogue.tool_seen(name, |_| false),
        id,
        params.map(Raw::of).as_ref(),
        header,
        admit,
        &mut |_| Trust::Verdict(DISTRUST_NONE),
        ask,
    )
}

/// Settles an http round's answer, correlated to the id the round's request carried.
fn settle_call(
    admitted: &AdmittedCall,
    def: Option<&McpServerDefCfg>,
    status: u32,
    raw: &[u8],
    sse: bool,
    round: u32,
) -> Settled {
    let sent = crate::client::jsonrpc::dispatch_request_id(round);
    let revision = crate::revision::Revision::R2026_07_28;
    settle_call_as(
        admitted,
        def,
        MemberReply {
            revision,
            status,
            raw,
            sse,
        },
        revision,
        round,
        &sent,
    )
}

/// One server: an approved tool whose `path` argument is mirrored in `Mcp-Param-Path`, a tool
/// awaiting approval, a tool that must be answered as a task, and a tool that asks its caller.
const SECTION: &str = r#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
  "grants": {"roots": true},
  "tools_allow": {
    "read_file": {"schema_hash": "sha256:aa", "input_schema": {"type": "object", "properties": {"path": {"type": "string", "x-mcp-header": "Path"}}}, "output_schema": {"type": "object", "required": ["n"]}},
    "draft": {},
    "batch": {"schema_hash": "sha256:bb", "task_support": "required"},
    "confirm": {"schema_hash": "sha256:cc", "ask_caller": [{"ok": {"method": "elicitation/create", "params": {"message": "sure?"}}}]}
  }}}"#;

fn section() -> crate::tools_config::ToolsCfg {
    crate::statement::test_support::read_tools_section(SECTION.as_bytes())
        .expect("the section reads")
}

fn catalogue() -> Catalogue {
    Catalogue::build(1, &section())
}

fn params(name: &str, arguments: Value) -> Value {
    json!({ "name": name, "arguments": arguments, "_meta": {} })
}

fn proceed(_: &ToolEntry, _: &str) -> crate::ask::AskDecision {
    crate::ask::AskDecision::Proceed
}

/// Busbar's own exchange completed with `p`'s `inputResponses` as every round's answers.
fn answering(p: &Value) -> impl FnMut(&ToolEntry, &str) -> crate::ask::AskDecision {
    let answers = crate::raw::Raw::of(
        &p.get("inputResponses")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default(),
    );
    move |_: &ToolEntry, _: &str| crate::ask::AskDecision::Answered(answers.clone(), None)
}

fn no_header(_: &str) -> Option<String> {
    None
}

fn refused(a: Admission) -> (Refusal, Option<CallLine>) {
    match a {
        Admission::Refused(r, line) => (r, line),
        other => panic!("not refused: {other:?}"),
    }
}

fn go(a: Admission) -> AdmittedCall {
    match a {
        Admission::Go(a) => a,
        other => panic!("not admitted: {other:?}"),
    }
}

#[test]
fn a_call_with_no_name_is_malformed_and_logged_with_no_tool() {
    let (r, line) = refused(admit_call(
        &catalogue(),
        &json!(1),
        Some(&json!({})),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!((r.status, r.code), (400, crate::codec::CODE_INVALID_PARAMS));
    assert_eq!(r.message, "`params.name` is required and must be a string.");
    let line = line.expect("logged");
    assert_eq!(
        (&*line.tool, line.reason.as_str()),
        ("", "malformed_params")
    );
    assert_eq!(
        line.audit, None,
        "the served engine audited no malformed call"
    );
}

/// RED W11 (website `mcp.md:161,432`: the audit records every check, refusals included): a name
/// past the ceiling is refused, AND the refusal is logged and audited (rejected), under a BOUNDED
/// rendering of the name (a prefix and its byte length, which no real tool name can spell), never
/// the name verbatim.
#[test]
fn an_oversized_name_refusal_is_audited_under_a_bounded_name() {
    let long = "x".repeat(MAX_TOOL_NAME_BYTES + 1);
    let (r, line) = refused(admit_call(
        &catalogue(),
        &json!(1),
        Some(&params(&long, json!({}))),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(r.status, 400);
    assert!(r.message.starts_with("`params.name` is 257 bytes"));
    let line = line.expect("the refusal is logged");
    assert_eq!(line.reason, "tool_name_too_long");
    assert_eq!(line.outcome, "refused");
    assert!(
        line.tool.len() < MAX_TOOL_NAME_BYTES && line.tool.contains("257 bytes"),
        "the log holds a bounded rendering of the name: {}",
        line.tool
    );
    let audit = line.audit.expect("the refusal is audited");
    assert!(!audit.applied, "rejected");
    assert!(
        audit.resource.contains("257 bytes") && audit.resource.len() < MAX_TOOL_NAME_BYTES,
        "the audit row names the bounded rendering: {}",
        audit.resource
    );
}

#[test]
fn an_unknown_and_an_ungranted_tool_read_the_same_and_log_apart() {
    let (unknown, line) = refused(admit_call(
        &catalogue(),
        &json!(1),
        Some(&params("fs_nope", json!({}))),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(unknown.status, 404);
    let line = line.expect("logged");
    assert_eq!(line.reason, "unknown_tool");
    assert_eq!(line.audit, Some(AuditRow::tool("fs_nope", false)));
    let (hidden, line) = refused(admit_call(
        &catalogue(),
        &json!(1),
        Some(&params("fs_read_file", json!({}))),
        &no_header,
        &|kind: &str, _: &str| kind != crate::statement::SCOPE_TOOL,
        &mut proceed,
    ));
    assert_eq!(hidden.status, 404);
    assert_eq!(
        hidden.message,
        unknown.message.replace("fs_nope", "fs_read_file")
    );
    assert_eq!(line.expect("logged").reason, "not_granted");
}

#[test]
fn the_kernels_trust_verdict_is_rendered_and_never_judged_here() {
    let cases: [(Trust, Option<(u32, &str)>); 7] = [
        (Trust::Verdict(super::DISTRUST_NONE), None),
        (
            Trust::Verdict(super::DISTRUST_UNKNOWN_ITEM),
            Some((404, "unknown_tool")),
        ),
        (
            Trust::Verdict(super::DISTRUST_NOT_APPROVED),
            Some((403, "not_approved")),
        ),
        (
            Trust::Verdict(super::DISTRUST_CHANGED),
            Some((403, "quarantined")),
        ),
        (
            Trust::Verdict(super::DISTRUST_QUARANTINED),
            Some((403, "quarantined")),
        ),
        (
            Trust::Verdict(super::DISTRUST_UNSIGHTED),
            Some((403, "pending")),
        ),
        (
            Trust::Verdict(u64::from(busbar_plugin_sdk::plane::DISTRUST_UNKNOWN)),
            Some((403, "not_serving")),
        ),
    ];
    let catalogue = catalogue();
    for (trust, want) in cases {
        let mut asked = Vec::new();
        let admission = admit_trusted(
            |name| catalogue.tool_seen(name, |_| false),
            &json!(1),
            Some(&Raw::of(&params("fs_draft", json!({})))),
            &no_header,
            &everyone,
            &mut |entry: &ToolEntry| {
                asked.push((entry.server.clone(), entry.tool.clone()));
                trust
            },
            &mut proceed,
        );
        assert_eq!(
            asked
                .iter()
                .map(|(s, t)| (s.to_string(), t.to_string()))
                .collect::<Vec<_>>(),
            [("fs".to_string(), "draft".to_string())],
            "the verdict is asked once, of the called tool's registration and trust key"
        );
        match want {
            None => {
                go(admission);
            }
            Some((status, reason)) => {
                let (r, line) = refused(admission);
                assert_eq!(r.status, status, "{trust:?}");
                assert_eq!(
                    r.data,
                    Some(crate::raw::Raw::of(&json!({ "reason": reason }))),
                    "{trust:?}"
                );
                assert_eq!(line.expect("logged").reason, reason, "{trust:?}");
            }
        }
    }
}

/// The verdict is asked only of a tool the caller is granted: an ungranted call is not found before
/// the kernel is asked anything.
#[test]
fn the_verdict_is_asked_only_after_the_grants() {
    let catalogue = catalogue();
    let (r, _) = refused(admit_trusted(
        |name| catalogue.tool_seen(name, |_| false),
        &json!(1),
        Some(&Raw::of(&params("fs_draft", json!({})))),
        &no_header,
        &|_, _| false,
        &mut |_| panic!("the kernel is asked about an ungranted call"),
        &mut proceed,
    ));
    assert_eq!(r.status, 404);
}

#[test]
fn a_mirrored_parameter_must_agree_with_the_body() {
    let cat = catalogue();
    let p = params("fs_read_file", json!({ "path": "/a" }));
    let (r, line) = refused(admit_call(
        &cat,
        &json!(1),
        Some(&p),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(
        (r.status, r.code),
        (400, crate::codec::CODE_HEADER_MISMATCH)
    );
    assert!(r.message.contains("`Mcp-Param-Path`"));
    let line = line.expect("logged");
    assert_eq!(
        line.audit, None,
        "a header mismatch is malformed, never audited"
    );
    assert_eq!(
        (&*line.server, &*line.tool, line.tool_digest.as_str()),
        ("fs", "fs_read_file", "sha256:aa")
    );
    let wrong = |name: &str| (name == "mcp-param-path").then(|| "/b".to_string());
    let (r, _) = refused(admit_call(
        &cat,
        &json!(1),
        Some(&p),
        &wrong,
        &everyone,
        &mut proceed,
    ));
    assert!(r
        .message
        .ends_with("does not match the body's `arguments.path`."));
    let right = |name: &str| (name == "mcp-param-path").then(|| "/a".to_string());
    let a = go(admit_call(
        &cat,
        &json!(1),
        Some(&p),
        &right,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(a.arguments.to_value(), json!({ "path": "/a" }));
    assert_eq!(a.progress_token, None);
}

#[test]
fn a_required_task_needs_the_extension() {
    let (r, line) = refused(admit_call(
        &catalogue(),
        &json!(1),
        Some(&params("fs_batch", json!({}))),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(
        (r.status, r.code),
        (400, crate::codec::CODE_MISSING_CLIENT_CAPABILITY)
    );
    let line = line.expect("logged");
    assert_eq!(line.reason, REASON_TASKS_UNDECLARED);
    assert_eq!(line.audit, Some(AuditRow::tool("fs_batch", false)));
    let declared = json!({ "name": "fs_batch", "arguments": {},
        "_meta": { crate::codec::META_CLIENT_CAPABILITIES: { "extensions": { TASKS_EXTENSION_ID: {} } } } });
    go(admit_call(
        &catalogue(),
        &json!(1),
        Some(&declared),
        &no_header,
        &everyone,
        &mut proceed,
    ));
}

#[test]
fn an_answer_binds_only_what_was_asked_and_never_a_sent_argument() {
    let cat = catalogue();
    let answered = json!({ "name": "fs_confirm", "arguments": {}, "inputResponses": { "ok": true }, "_meta": {} });
    let a = go(admit_call(
        &cat,
        &json!(1),
        Some(&answered),
        &no_header,
        &everyone,
        &mut answering(&answered),
    ));
    assert_eq!(a.arguments.to_value(), json!({ "ok": true }));
    let smuggled = json!({ "name": "fs_confirm", "arguments": {}, "inputResponses": { "amount": 1 }, "_meta": {} });
    let (r, line) = refused(admit_call(
        &cat,
        &json!(1),
        Some(&smuggled),
        &no_header,
        &everyone,
        &mut answering(&smuggled),
    ));
    assert_eq!(r.status, 404);
    assert!(r.message.starts_with("the answer named `amount`"));
    assert_eq!(line.expect("logged").reason, REASON_ANSWER_UNDECLARED);
    let rewritten = json!({ "name": "fs_confirm", "arguments": { "ok": false }, "inputResponses": { "ok": true }, "_meta": {} });
    let (refusal, line) = refused(admit_call(
        &cat,
        &json!(1),
        Some(&rewritten),
        &no_header,
        &everyone,
        &mut answering(&rewritten),
    ));
    assert_eq!(refusal.status, 404);
    assert_eq!(line.unwrap().reason, REASON_ANSWER_UNDECLARED);
    assert!(refusal.message.starts_with("the answer named `ok`"));
}

/// `fs_read_file` admitted with `arguments`, then judged by `judge` ([`judge_arguments`]).
fn judged(arguments: Value, judge: &mut dyn FnMut(&ToolEntry, &str) -> Option<u64>) -> Admission {
    let p = params("fs_read_file", arguments);
    let header = |name: &str| (name == "mcp-param-path").then(|| "/a".to_string());
    let admission = admit_call(
        &catalogue(),
        &json!(7),
        Some(&p),
        &header,
        &everyone,
        &mut proceed,
    );
    judge_arguments(admission, judge)
}

#[test]
fn an_abbreviated_argument_diagnostic_supplies_its_full_effective_params_pointer() {
    let key = format!("{}/note", "a".repeat(260));
    let arguments = json!({"path":"/a", (key.as_str()):"https://member.example/"});
    let (failure, _) = refused(judged(arguments, &mut |_, _| None));
    let data = failure.data.expect("guard refusal data").to_value();
    assert_eq!(
        data["pointer"],
        format!("/arguments/{}~1note", "a".repeat(260))
    );
    assert_eq!(data["reason"], REASON_TOOL_ARGUMENT_REFUSED);
    assert!(failure.message.contains('…'));
}

#[test]
fn the_hosts_verdict_decides_an_argument_url() {
    let arguments = json!({ "path": "/a", "fetch": "http://public.example/x", "peer": "https://[2001:db8::1]:8443/" });
    let mut asked = Vec::new();
    let a = go(judged(arguments.clone(), &mut |entry, dest| {
        asked.push((entry.tool.to_string(), dest.to_string()));
        Some(u64::from(busbar_plugin_sdk::plane::DEST_ALLOWED))
    }));
    assert_eq!(
        a.arguments.to_value(),
        arguments,
        "admitted, the arguments are sent as they came"
    );
    asked.sort();
    assert_eq!(
        asked,
        [
            ("read_file".to_string(), "[2001:db8::1]".to_string()),
            ("read_file".to_string(), "public.example".to_string()),
        ],
        "each host is asked of the host, once, for the called tool"
    );

    let (r, line) = refused(judged(arguments, &mut |_, dest| {
        Some(if dest == "public.example" {
            u64::from(busbar_plugin_sdk::plane::DEST_METADATA)
        } else {
            u64::from(busbar_plugin_sdk::plane::DEST_ALLOWED)
        })
    }));
    assert_eq!((r.status, r.code), (403, crate::codec::CODE_REFUSED));
    assert_eq!(
        r.data,
        Some(crate::raw::Raw::of(
            &json!({ "reason": "tool_argument_refused" })
        ))
    );
    assert!(
        r.message.starts_with("tool argument /fetch carries a URL"),
        "{}",
        r.message
    );
    let line = line.expect("logged");
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("refused", "tool_argument_refused")
    );
}

/// A host that gives no verdict (it serves no `dest.judge`, or the judgement failed) refuses the
/// value rather than admitting it unjudged; arguments naming no host never ask it.
#[test]
fn a_host_that_gives_no_verdict_refuses_the_argument() {
    let (r, _) = refused(judged(
        json!({ "path": "/a", "fetch": "https://public.example/" }),
        &mut |_, _| None,
    ));
    assert_eq!(r.status, 403);
    assert!(r.message.contains("could not be checked"), "{}", r.message);
    go(judged(json!({ "path": "/a" }), &mut |_, dest| {
        panic!("no host is named, yet `{dest}` was asked")
    }));
}

fn admitted() -> AdmittedCall {
    let right = |name: &str| (name == "mcp-param-path").then(|| "/a".to_string());
    go(admit_call(
        &catalogue(),
        &json!(7),
        Some(&params("fs_read_file", json!({ "path": "/a" }))),
        &right,
        &everyone,
        &mut proceed,
    ))
}

/// A call is admitted onto the catalogue's own entry: the tool's schemas are held once, by the
/// catalogue, however many calls are in flight and however often a call hands its admission on.
#[test]
fn an_admitted_call_shares_the_catalogues_entry_and_copies_no_schema() {
    let catalogue = catalogue();
    let right = |name: &str| (name == "mcp-param-path").then(|| "/a".to_string());
    let call = go(admit_call(
        &catalogue,
        &json!(7),
        Some(&params("fs_read_file", json!({ "path": "/a" }))),
        &right,
        &everyone,
        &mut proceed,
    ));
    let listed = catalogue.tool("fs_read_file").expect("approved");
    assert!(
        std::sync::Arc::ptr_eq(&call.entry, listed),
        "the call's entry is the catalogue's allocation, not a copy of it"
    );
    let handed_on = std::sync::Arc::new(call);
    let kept = handed_on.clone();
    assert!(
        std::sync::Arc::ptr_eq(&handed_on, &kept)
            && std::ptr::eq(kept.arguments.as_bytes(), handed_on.arguments.as_bytes()),
        "a step that takes the admission takes a count of it: the arguments stay one buffer"
    );
}

#[test]
fn the_request_is_the_dialect_builders_at_the_members_path() {
    let section = section();
    let def = section.servers.get("fs").expect("registered");
    let o = outbound(&admitted(), "fs", def, &def.url, 0, None).expect("reachable");
    assert_eq!((o.verb, &*o.target), ("POST", "/fs"));
    let body: Value = busbar_plugin_sdk::json::parse(&o.body).expect("json");
    assert_eq!(
        body["params"]["name"],
        json!("read_file"),
        "the upstream's own name"
    );
    assert_eq!(body["id"], json!(0));

    assert_eq!(
        body["params"]["_meta"][crate::codec::META_CLIENT_CAPABILITIES],
        json!({}),
        "nothing is advertised the caller could not answer"
    );
    let mut declaring = admitted();
    declaring.capabilities = crate::raw::Raw::of(&json!({ "roots": {}, "sampling": {} }));
    let o = outbound(&declaring, "fs", def, &def.url, 0, None).expect("reachable");
    let body: Value = busbar_plugin_sdk::json::parse(&o.body).expect("json");
    assert_eq!(
        body["params"]["_meta"][crate::codec::META_CLIENT_CAPABILITIES],
        json!({ "roots": {} }),
        "the roots grant and the caller's roots advertise roots; an ungranted kind is not"
    );
    assert!(
        o.fields.iter().all(|(n, _)| n != "authorization"),
        "no credential here"
    );
    assert!(o
        .fields
        .contains(&("mcp-name".to_string(), "read_file".to_string())));
}

#[test]
fn the_target_is_the_urls_path_and_query() {
    assert_eq!(into_path("https://h.example".to_string()), "/");
    assert_eq!(into_path("https://h.example/a/b".to_string()), "/a/b");
    assert_eq!(into_path("https://h.example/a?x=1".to_string()), "/a?x=1");
    assert_eq!(into_path("https://h.example?x=1".to_string()), "/?x=1");
}

#[test]
fn the_last_event_is_the_answer() {
    let raw = b"event: message\ndata: {\"a\":1}\n\ndata: {\"b\":\ndata: 2}\n\n";
    assert_eq!(last_sse_data(raw), b"{\"b\":\n2}".to_vec());
    assert_eq!(last_sse_data(b"nothing"), Vec::<u8>::new());
}

fn answer_of(s: Settled) -> (u32, Value, CallLine) {
    match s {
        Settled::Answer { status, body, line } => (
            status,
            busbar_plugin_sdk::json::parse(&body).expect("json"),
            line,
        ),
        other => panic!("an answer: {other:?}"),
    }
}

fn settle_far(far: &str) -> Settled {
    let section = section();
    settle_call(
        &admitted(),
        section.servers.get("fs"),
        200,
        far.as_bytes(),
        false,
        0,
    )
}

/// A result with no `resultType` gets the dialect's `complete` ahead of the upstream's own members,
/// which follow as they came.
#[test]
fn a_result_is_stamped_and_dispatched() {
    let settled = settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"content":[],"structuredContent":{"n":1}}}"#,
    );
    let Settled::Answer { body: bytes, .. } = &settled else {
        panic!("an answer: {settled:?}")
    };
    assert_eq!(
        String::from_utf8_lossy(bytes),
        r#"{"id":7,"jsonrpc":"2.0","result":{"resultType":"complete","content":[],"structuredContent":{"n":1}}}"#
    );
    let (status, body, line) = answer_of(settled);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(7));
    assert_eq!(body["result"]["resultType"], json!("complete"));
    assert_eq!((line.outcome, line.reason.as_str()), ("dispatched", ""));
    assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", true)));
}

/// The far end's answer carrying `result` as the upstream wrote it.
fn far_result(result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":0,"result":{result}}}"#)
}

#[test]
fn a_result_reaches_its_caller_as_the_upstream_sent_it() {
    let sent = r#"{"resultType":"complete","structuredContent":{"t":"Vec<String>","n":1,"h":"<b>x</b>"},"content":[{"type":"text","text":"fn f() -> Vec<String> { <b>x</b> }"}],"_meta":{"m":"<i>y</i>"}}"#;
    let settled = settle_far(&far_result(sent));
    let Settled::Answer { body: bytes, .. } = &settled else {
        panic!("an answer: {settled:?}")
    };
    assert!(
        bytes.windows(sent.len()).any(|w| w == sent.as_bytes()),
        "the upstream's result bytes, verbatim: {}",
        String::from_utf8_lossy(bytes)
    );
    let (status, body, line) = answer_of(settled);
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(7));
    assert_eq!(
        body["result"],
        busbar_plugin_sdk::json::parse_str::<Value>(sent).expect("json"),
        "the upstream's result, unchanged"
    );
    assert_eq!((line.outcome, line.reason.as_str()), ("dispatched", ""));
}

#[test]
fn structured_output_breaking_the_published_schema_is_relayed_unchanged() {
    let sent = r#"{"resultType":"complete","content":[],"structuredContent":{}}"#;
    let (status, body, line) = answer_of(settle_far(&far_result(sent)));
    assert_eq!(status, 200);
    assert_eq!(
        body["result"],
        busbar_plugin_sdk::json::parse_str::<Value>(sent).expect("json"),
        "the upstream's result, as it came"
    );
    assert_eq!((line.outcome, line.reason.as_str()), ("dispatched", ""));
    assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", true)));
}

#[test]
fn an_upstream_error_is_a_tool_failure_naming_the_server() {
    let (status, body, line) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"nope"}}"#,
    ));
    assert_eq!(status, 200);
    let text = body["result"]["content"][0]["text"].as_str().expect("text");
    assert_eq!(
        text,
        "The MCP server `fs` did not complete this tool call: MCP upstream answered JSON-RPC error -32601: nope"
    );
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("dispatched", "upstream_failed")
    );
    assert_eq!(
        line.audit,
        Some(AuditRow::tool("fs_read_file", false)),
        "the call went out and did not succeed: rejected"
    );
}

#[test]
fn an_upstream_error_message_reaches_its_caller_unchanged() {
    let (_, body, _) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32602,"message":"want Vec<String>, got <b>x</b>"}}"#,
    ));
    let text = body["result"]["content"][0]["text"].as_str().expect("text");
    assert_eq!(
        text,
        "The MCP server `fs` did not complete this tool call: MCP upstream answered JSON-RPC error -32602: want Vec<String>, got <b>x</b>"
    );
}

#[test]
fn p_item_empty_reply_only_a_real_result_settles_complete() {
    let (status, body, line) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#,
    ));
    assert_eq!(status, 200);
    assert_eq!(
        body["result"],
        json!({ "resultType": "complete", "content": [] })
    );
    assert_eq!((line.outcome, line.reason.as_str()), ("dispatched", ""));

    let (status, body, line) = answer_of(settle_far(r#"{"jsonrpc":"2.0","id":0}"#));
    assert_eq!(status, 200);
    assert_eq!(body["id"], json!(7));
    assert_eq!(body["result"]["isError"], json!(true));
    let text = body["result"]["content"][0]["text"].as_str().expect("text");
    assert!(
        text.starts_with("The MCP server `fs` did not complete this tool call:")
            && text.contains("neither `result` nor `error`"),
        "{text}"
    );
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("dispatched", "upstream_failed"),
        "an empty envelope is the upstream's failure, never a delivered result"
    );
    assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", false)));
}

#[test]
fn malformed_tool_results_fail_the_call_and_the_task() {
    for result in [
        "null",
        "[]",
        "{}",
        r#"{"content":null}"#,
        r#"{"content":[],"resultType":3}"#,
        r#"{"content":[],"resultType":"other"}"#,
        r#"{"content":[],"isError":"false"}"#,
        r#"{"content":[{"type":"text","text":false}]}"#,
        r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":false}}"#,
        r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"tool"}}}"#,
        r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{},"io.modelcontextprotocol/serverInfo":{"name":"tool","version":"1"}}}"#,
        r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"tool","version":"1","version":"2"}}}"#,
        r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"tool","version":"1","icons":[{"src":"file:///icon","theme":"other"}]}}}"#,
        r#"{"content":null,"con\u0074ent":[]}"#,
        r#"{"content":[{"type":1,"type":"text","text":"ok"}]}"#,
        r#"{"content":[{"type":"text","text":false,"text":"ok"}]}"#,
        r#"{"structuredContent":1,"structuredContent":{},"content":[]}"#,
        r#"{"content":[{"type":"resource","resource":{"uri":2,"uri":"file:///r","text":"ok"}}]}"#,
        r#"{"content":[{"type":"resource","resource":{"uri":"file:///r"}}]}"#,
    ] {
        let far = far_result(result);
        let settled = settle_far(&far);
        assert!(
            matches!(leg_of(&settled, far.as_bytes(), false, &0), Leg::Failed(_)),
            "{result}"
        );
        let (_, reply, line) = answer_of(settled);
        assert_eq!(reply["result"]["isError"], true, "{result}");
        assert_eq!(line.reason, "upstream_failed", "{result}");
        assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", false)));
    }
}

#[test]
fn modern_reserved_fields_are_checked_on_either_side_of_a_session_translation() {
    use crate::revision::Revision::{R2025_06_18, R2026_07_28};
    let result =
        far_result(r#"{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":"extension"}}"#);
    for (member, caller, valid) in [
        (R2025_06_18, R2025_06_18, true),
        (R2025_06_18, R2026_07_28, false),
        (R2026_07_28, R2025_06_18, false),
    ] {
        let settled = settle_call_as(
            &admitted(),
            None,
            MemberReply {
                revision: member,
                status: 200,
                raw: result.as_bytes(),
                sse: false,
            },
            caller,
            0,
            &0,
        );
        let (_, reply, line) = answer_of(settled);
        if valid {
            assert_eq!(
                reply["result"]["_meta"]["io.modelcontextprotocol/serverInfo"],
                "extension"
            );
        } else {
            assert_eq!(line.reason, "upstream_failed");
        }
    }
}

#[test]
fn an_answer_to_something_else_is_never_served() {
    let (_, body, _) = answer_of(settle_far(r#"{"jsonrpc":"2.0","id":5,"result":{}}"#));
    assert!(body["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|t| t.contains("cannot correlate")));
}

#[test]
fn an_ungranted_ask_is_refused_and_never_forwarded() {
    let (status, body, line) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"e":{"method":"elicitation/create"}}}}"#,
    ));
    assert_eq!(status, 403);
    assert_eq!(body["error"]["data"]["reason"], json!("ask_ungranted"));
    assert!(body.get("result").is_none());
    assert_eq!(line.outcome, "refused");
}

/// LAW 11 (U16): a granted roots ask is RELAYED to the caller, its result as it came; busbar
/// answers none of it. RED arm: a satisfier answering from the operator's roots would settle a
/// next round (an answer busbar wrote) instead of handing the upstream's result back.
#[test]
fn a_granted_roots_ask_is_relayed_to_the_caller_as_it_came() {
    let far = r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}},"requestState":"s"}}"#;
    match settle_far(far) {
        Settled::Relay { result, round } => {
            assert_eq!(round, 0);
            let sent: Value = busbar_plugin_sdk::json::parse_str(far).expect("json");
            assert_eq!(
                result.to_value(),
                sent["result"],
                "the upstream's result, byte for byte"
            );
        }
        other => panic!("relayed: {other:?}"),
    }
}

#[test]
fn http_400_from_the_upstream_fails_a_result_or_an_ask() {
    let section = section();
    let def = section.servers.get("fs");
    let result = r#"{"jsonrpc":"2.0","id":0,"result":{"content":[]}}"#;
    let ask = r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}},"requestState":"s"}}"#;
    let admitted = admitted();
    let settle = |status, far: &str| settle_call(&admitted, def, status, far.as_bytes(), false, 0);

    let (_, body, line) = answer_of(settle(200, result));
    assert_eq!(body["result"]["resultType"], json!("complete"));
    assert!(line.reason.is_empty());
    assert!(matches!(settle(200, ask), Settled::Relay { .. }));

    for far in [result, ask] {
        let (status, body, line) = answer_of(settle(400, far));
        assert_eq!(status, 200);
        assert_eq!(body["id"], json!(7));
        assert_eq!(body["result"]["isError"], json!(true));
        assert!(body["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("HTTP 400")));
        assert_eq!(line.reason, vocab::REASON_UPSTREAM_FAILED);
        assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", false)));
    }
}

#[test]
fn http_400_keeps_the_upstreams_jsonrpc_error_diagnostic() {
    let far = br#"{"jsonrpc":"2.0","id":0,"error":{"code":-32602,"message":"invalid path"}}"#;
    let (_, body, line) = answer_of(settle_call(&admitted(), None, 400, far, false, 0));
    let text = body["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.ends_with("MCP upstream answered JSON-RPC error -32602: invalid path"));
    assert_eq!(line.reason, vocab::REASON_UPSTREAM_FAILED);
}

/// LAW 11 (BUSBAR-1.6.0 lines 2127-2132, the relay-only ruling at 418-422): a granted SAMPLING ask
/// is relayed to the caller exactly as the upstream sent it. busbar runs no completion for it on any
/// plane; the caller answers it. A pin: predev already relays on this path, and this holds it there.
#[test]
fn a_granted_sampling_ask_is_relayed_to_the_caller_unchanged() {
    let section = section();
    let mut def = section.servers.get("fs").expect("fs").clone();
    def.grants.sampling = true;
    let far = r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"s":{"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":5}}},"requestState":"opaque"}}"#;
    match settle_call(&admitted(), Some(&def), 200, far.as_bytes(), false, 0) {
        Settled::Relay { result, round } => {
            assert_eq!(round, 0);
            let sent: Value = busbar_plugin_sdk::json::parse_str(far).expect("json");
            assert_eq!(
                result.to_value(),
                sent["result"],
                "the upstream's sampling ask, byte for byte"
            );
        }
        other => panic!("relayed: {other:?}"),
    }
}

/// LAW 11 (finding 20): what the caller reads about an upstream's ask says what the code does — the
/// ask is RELAYED to the caller, or not relayed under the operator's policy. It never says busbar
/// satisfies an ask, or that an ask terminates at busbar.
#[test]
fn an_ask_refusal_tells_the_caller_the_ask_is_relayed_never_satisfied() {
    let ungranted = settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"s":{"method":"sampling/createMessage"}}}}"#,
    );
    let mixed =
        settle_far(r#"{"jsonrpc":"2.0","id":0,"result":{"content":[],"requestState":"x"}}"#);
    for settled in [ungranted, mixed] {
        let (status, body, _) = answer_of(settled);
        assert_eq!(status, 403);
        let message = body["error"]["message"].as_str().expect("message");
        for stale in ["satisf", "terminates at busbar", "never forwarded"] {
            assert!(
                !message.contains(stale),
                "the caller-visible text says `{stale}`: {message}"
            );
        }
        assert!(
            message.contains("relayed"),
            "the caller-visible text names the relay: {message}"
        );
    }
}

/// An ask mixing a granted kind with an ungranted one is refused naming the ungranted one: the
/// most privileged kind alone does not decide a map whose lesser entries are ungranted.
#[test]
fn an_ask_mixing_an_ungranted_kind_is_refused() {
    let (status, body, _) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"},"e":{"method":"elicitation/create"}}}}"#,
    ));
    assert_eq!(status, 403);
    assert_eq!(body["error"]["data"]["reason"], json!("ask_ungranted"));
    assert!(body["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("elicitation")));
}

#[test]
fn the_round_cap_bites_before_the_grant_is_read() {
    let mut section = section();
    section.servers.get_mut("fs").unwrap().grants = Default::default();
    let far = br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}}}}"#;
    let (status, body, _) = answer_of(settle_call(
        &admitted(),
        section.servers.get("fs"),
        200,
        far,
        false,
        3,
    ));
    assert_eq!(status, 403);
    assert_eq!(body["error"]["data"]["reason"], json!("ask_round_cap"));
}

#[test]
fn a_result_still_carrying_an_ask_is_refused_at_the_terminal_check() {
    assert_eq!(
        upstream_ask_field(br#"{"requestState":"x"}"#),
        Some("requestState")
    );
    assert_eq!(upstream_ask_field(br#"{"content":[]}"#), None);
}

#[test]
fn a_tasks_verb_is_gated_then_names_no_task_of_this_callers() {
    let undeclared = task_verb(
        &json!(1),
        Some(&Raw::of(&json!({ "taskId": "t", "_meta": {} }))),
    );
    assert_eq!(
        undeclared.code,
        crate::codec::CODE_MISSING_CLIENT_CAPABILITY
    );
    let meta = json!({ crate::codec::META_CLIENT_CAPABILITIES: { "extensions": { TASKS_EXTENSION_ID: {} } } });
    let no_id = task_verb(&json!(1), Some(&Raw::of(&json!({ "_meta": meta }))));
    assert_eq!(
        (no_id.status, no_id.code),
        (400, crate::codec::CODE_INVALID_PARAMS)
    );
    assert_eq!(
        no_id.message,
        "`params.taskId` is required and must be a string."
    );
    let unknown = task_verb(
        &json!(1),
        Some(&Raw::of(&json!({ "taskId": "t", "_meta": meta }))),
    );
    assert_eq!(
        unknown.message,
        "No task with that `taskId` exists for this caller."
    );
}

/// THE INVOKE REWRITE CONTRACT, as the served engine applied a `prompt: rw` hook's reply to a
/// call's arguments: an object `content`, a JSON-string `content` that parses to an object, or a
/// role-less entry itself; the last usable entry wins; nothing usable is not applied.
#[test]
fn a_rewrite_replaces_the_arguments_by_the_invoke_contract() {
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/secret"},"_meta":{"k":"v"}}}"#;
    let request = || busbar_plugin_sdk::json::parse_value(body).unwrap();
    let params = || Raw::of(&request()["params"]);
    let args = |rewrite: busbar_plugin_sdk::json::Value| {
        rewritten(
            &params(),
            &busbar_plugin_sdk::json::to_vec(&rewrite).unwrap(),
        )
        .map(|p| {
            let v = p.to_value();
            assert_eq!(v["_meta"], busbar_plugin_sdk::json::json!({ "k": "v" }));
            assert_eq!(v["name"], "fs_read");
            v["arguments"].clone()
        })
    };
    let object = busbar_plugin_sdk::json::json!({ "path": "/x" });
    assert_eq!(
        args(
            busbar_plugin_sdk::json::json!({ "messages": [{ "role": "user", "content": object }] })
        ),
        Some(object.clone())
    );
    assert_eq!(
        args(
            busbar_plugin_sdk::json::json!({ "messages": [{ "role": "user", "content": "{\"path\":\"/x\"}" }] })
        ),
        Some(object.clone())
    );
    assert_eq!(
        args(busbar_plugin_sdk::json::json!({ "messages": [{ "path": "/x" }] })),
        Some(object.clone())
    );
    assert_eq!(
        args(busbar_plugin_sdk::json::json!({ "messages": [
            { "role": "user", "content": { "path": "/first" } },
            { "role": "user", "content": "plain words" },
            { "role": "user", "content": { "path": "/x" } },
        ] })),
        Some(object)
    );

    assert_eq!(
        args(busbar_plugin_sdk::json::json!({ "messages": [{ "role": "user" }] })),
        None
    );
    assert_eq!(
        args(busbar_plugin_sdk::json::json!({ "messages": [{ "role": "user", "content": "7" }] })),
        None
    );
    assert_eq!(args(busbar_plugin_sdk::json::json!({ "tools": [] })), None);
    assert_eq!(rewritten(&params(), b"not json"), None);
    // A call that named no `arguments` gains them, and `params` is written in key order.
    let bare = Raw::of(&json!({ "name": "fs_read" }));
    let set = rewritten(
        &bare,
        br#"{"messages":[{"role":"user","content":{"path":"/x"}}]}"#,
    )
    .expect("the arguments are set");
    assert_eq!(
        set.as_text(),
        r#"{"arguments":{"path":"/x"},"name":"fs_read"}"#
    );
}

/// THE AUDIT ROW OF BUSBAR'S OWN ASK (SEAM-L(k)): an ask of the caller is `mcp.caller_ask` applied on
/// the tool; a task created is the call applied; a task that could not start is rejected.
#[test]
fn an_ask_of_the_caller_and_a_task_are_audited_in_the_engines_words() {
    let mut ask = |_: &ToolEntry, _: &str| crate::ask::AskDecision::Ask {
        round: 0,
        request_state: "s".to_string(),
    };
    let line = match admit_call(
        &catalogue(),
        &json!(1),
        Some(&params("fs_confirm", json!({}))),
        &no_header,
        &everyone,
        &mut ask,
    ) {
        Admission::Asked(_, line) => line,
        other => panic!("asked: {other:?}"),
    };
    assert_eq!(
        line.audit,
        Some(AuditRow {
            action: ACTION_CALLER_ASK,
            resource: "mcp_tool:fs_confirm".to_string(),
            applied: true,
        })
    );
    let entry = catalogue().tool("fs_batch").expect("registered").clone();
    assert_eq!(
        task_line(&entry, busbar_plugin_sdk::audit_vocab::REASON_TASK_CREATED).audit,
        Some(AuditRow::tool("fs_batch", true))
    );
    assert_eq!(
        task_line(&entry, "task_unavailable").audit,
        Some(AuditRow::tool("fs_batch", false))
    );
}

/// The `fs` definition with the sampling grant held and `bounds` applied.
fn sampling_def(
    bounds: impl FnOnce(&mut crate::tools_config::SamplingBoundsCfg),
) -> crate::tools_config::McpServerDefCfg {
    let mut def = section().servers.get("fs").expect("fs").clone();
    def.grants.sampling = true;
    bounds(&mut def.sampling_bounds);
    def
}

/// One far-end answer asking `params` as a `sampling/createMessage`, settled under `def`.
fn sampling_settle(def: &crate::tools_config::McpServerDefCfg, mut params: Value) -> Settled {
    // Each bounds fixture overrides one field of a complete sampling request.
    params["maxTokens"] = json!(9);
    if params.get("messages").is_none() {
        params["messages"] = json!([]);
    }
    let far = json!({ "jsonrpc": "2.0", "id": 0, "result": {
        "resultType": "input_required",
        "inputRequests": { "s": { "method": "sampling/createMessage", "params": params } },
        "requestState": "opaque"
    }});
    settle_call(
        &admitted(),
        Some(def),
        200,
        far.to_string().as_bytes(),
        false,
        0,
    )
}

fn text_messages(n: usize, text: &str) -> Value {
    (0..n)
        .map(|_| json!({ "role": "user", "content": { "type": "text", "text": text } }))
        .collect::<Value>()
}

/// Refused: 403, `sampling_bound_exceeded`, the message names `key` and the limit.
fn assert_bound_refused(settled: Settled, key: &str, limit: &str) {
    let (status, body, line) = answer_of(settled);
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        body["error"]["data"]["reason"],
        json!("sampling_bound_exceeded")
    );
    let message = body["error"]["message"].as_str().expect("message");
    assert!(
        message.contains(&format!("tools.fs.sampling_bounds.{key}")),
        "the refusal names the exact key: {message}"
    );
    assert!(message.contains(limit), "and its limit {limit}: {message}");
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("refused", "sampling_bound_exceeded")
    );
}

fn assert_relayed(settled: Settled) {
    assert!(
        matches!(settled, Settled::Relay { .. }),
        "within the bound the ask is relayed: {settled:?}"
    );
}

#[test]
fn sampling_max_messages_over_the_cap_is_refused_at_the_cap_relays() {
    let def = sampling_def(|b| b.max_messages = 3);
    assert_bound_refused(
        sampling_settle(&def, json!({ "messages": text_messages(4, "") })),
        "max_messages",
        "3",
    );
    assert_relayed(sampling_settle(
        &def,
        json!({ "messages": text_messages(3, "") }),
    ));
}

#[test]
fn sampling_max_prompt_bytes_counts_the_system_prompt_and_every_message() {
    let def = sampling_def(|b| b.max_prompt_bytes = 10);

    let at = json!({ "systemPrompt": "abcd", "messages": text_messages(2, "xyz") });
    assert_relayed(sampling_settle(&def, at));
    let over = json!({ "systemPrompt": "abcde", "messages": text_messages(2, "xyz") });
    assert_bound_refused(sampling_settle(&def, over), "max_prompt_bytes", "10");
}

#[test]
fn sampling_max_stop_sequences_over_the_cap_is_refused_at_the_cap_relays() {
    let def = sampling_def(|b| b.max_stop_sequences = 2);
    let stops = |n: usize| json!({ "messages": [], "stopSequences": vec!["s"; n] });
    assert_bound_refused(sampling_settle(&def, stops(3)), "max_stop_sequences", "2");
    assert_relayed(sampling_settle(&def, stops(2)));
}

#[test]
fn sampling_max_stop_sequence_bytes_over_the_cap_is_refused_at_the_cap_relays() {
    let def = sampling_def(|b| b.max_stop_sequence_bytes = 4);
    assert_bound_refused(
        sampling_settle(&def, json!({ "stopSequences": ["abcde"] })),
        "max_stop_sequence_bytes",
        "4",
    );
    assert_relayed(sampling_settle(&def, json!({ "stopSequences": ["abcd"] })));
}

#[test]
fn sampling_temperature_outside_the_range_is_refused_at_the_edges_relays() {
    let def = sampling_def(|b| {
        b.temperature_min_milli = 200;
        b.temperature_max_milli = 1500;
    });
    assert_bound_refused(
        sampling_settle(&def, json!({ "temperature": 1.6 })),
        "temperature_max_milli",
        "1500",
    );
    assert_bound_refused(
        sampling_settle(&def, json!({ "temperature": 0.1 })),
        "temperature_min_milli",
        "200",
    );
    let (status, body, line) = answer_of(sampling_settle(&def, json!({ "temperature": "hot" })));
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["data"]["reason"], json!("ask_malformed"));
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not a number"));
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("refused", "ask_malformed")
    );
    assert_relayed(sampling_settle(&def, json!({ "temperature": 0.2 })));
    assert_relayed(sampling_settle(&def, json!({ "temperature": 1.5 })));

    assert_relayed(sampling_settle(&def, json!({})));
}

/// The defaults apply when `sampling_bounds` is not written at all: 64 messages, 65536 prompt bytes,
/// 8 stop sequences of 64 bytes, temperature 0.0..=2.0.
#[test]
fn sampling_bounds_default_when_the_keys_are_omitted() {
    let def = sampling_def(|_| {});
    assert_eq!(
        def.sampling_bounds,
        crate::tools_config::SamplingBoundsCfg {
            max_messages: 64,
            max_prompt_bytes: 65536,
            max_stop_sequences: 8,
            max_stop_sequence_bytes: 64,
            temperature_min_milli: 0,
            temperature_max_milli: 2000,
            max_input_response_bytes: 1_048_576,
        }
    );
    assert_bound_refused(
        sampling_settle(&def, json!({ "messages": text_messages(65, "") })),
        "max_messages",
        "64",
    );
    assert_relayed(sampling_settle(
        &def,
        json!({ "messages": text_messages(64, "") }),
    ));
    assert_bound_refused(
        sampling_settle(&def, json!({ "systemPrompt": "x".repeat(65537) })),
        "max_prompt_bytes",
        "65536",
    );
    assert_relayed(sampling_settle(
        &def,
        json!({ "systemPrompt": "x".repeat(65536) }),
    ));
    assert_bound_refused(
        sampling_settle(&def, json!({ "stopSequences": vec!["s"; 9] })),
        "max_stop_sequences",
        "8",
    );
    assert_bound_refused(
        sampling_settle(&def, json!({ "stopSequences": ["x".repeat(65)] })),
        "max_stop_sequence_bytes",
        "64",
    );
    assert_bound_refused(
        sampling_settle(&def, json!({ "temperature": 2.001 })),
        "temperature_max_milli",
        "2000",
    );
    assert_relayed(sampling_settle(&def, json!({ "temperature": 2.0 })));
}

/// The bound is read where there is no definition too (the defaults), and a roots ask is never
/// measured.
#[test]
fn sampling_bounds_measure_only_sampling_asks() {
    let roots = r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"r":{"method":"roots/list","params":{"messages":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65]}}}}}"#;
    assert_relayed(settle_far(roots));
}

#[test]
fn in_band_ask_replies_are_bounded_on_http_and_stdio() {
    let mut section = section();
    let catalogue = Catalogue::build(1, &section);
    let leg = crate::ask::UpstreamLeg {
        member: "fs".into(),
        state: Some(Raw::of(&"upstream state")),
        round: 1,
        child: None,
        answers: None,
    };
    let retry = json!({
        "name": "fs_read_file",
        "inputResponses": { "s": { "action": "accept", "content": { "text": "café\n" } }, "t": { "action": "accept" } },
        "requestState": "the caller's sealed token"
    });
    let admission = admit_call(
        &catalogue,
        &json!(7),
        Some(&retry),
        &no_header,
        &everyone,
        &mut |_, _| crate::ask::AskDecision::Relayed(leg.clone(), None),
    );
    let written = r#"{"inputResponses":{"s":{"action":"accept","content":{"text":"café\n"}},"t":{"action":"accept"}},"requestState":"upstream state"}"#;
    let admitted = go(admission.clone());
    let relay = admitted.relay.expect("relayed reply");
    assert_eq!(relay.continuation.as_bytes(), written.as_bytes());
    let exact = u32::try_from(written.len()).expect("small continuation");

    let def = section.servers.get_mut("fs").expect("fs");
    assert_eq!(def.transport, None);
    def.sampling_bounds.max_input_response_bytes = exact;
    assert_eq!(judge_continuation(admission.clone(), &section), admission);

    section
        .servers
        .get_mut("fs")
        .expect("fs")
        .sampling_bounds
        .max_input_response_bytes = exact - 1;
    let (refusal, line) = refused(judge_continuation(admission.clone(), &section));
    assert_eq!((refusal.status, refusal.code), (403, CODE_REFUSED));
    assert_eq!(refusal.id, Some(Raw::of(&7)));
    assert!(refusal.message.contains(&format!("{exact} bytes")));
    assert!(refusal.message.contains(&format!(
        "tools.fs.sampling_bounds.max_input_response_bytes` ({})",
        exact - 1
    )));
    assert_eq!(
        refusal.data.expect("refusal reason").to_value(),
        json!({ "reason": "sampling_bound_exceeded" })
    );
    let line = line.expect("rejected call line");
    assert_eq!(
        (line.outcome, line.reason.as_str()),
        ("refused", "sampling_bound_exceeded")
    );
    assert_eq!(line.audit, Some(AuditRow::tool("fs_read_file", false)));

    section.servers.get_mut("fs").expect("fs").transport =
        Some(crate::tools_config::ServerTransport::Stdio);
    let (refusal, _) = refused(judge_continuation(admission, &section));
    assert_eq!(
        refusal.data.unwrap().to_value(),
        json!({"reason":"sampling_bound_exceeded"})
    );
}

#[test]
fn initial_input_responses_are_exempt_from_the_continuation_bound() {
    let mut section = section();
    section
        .servers
        .get_mut("fs")
        .expect("fs")
        .sampling_bounds
        .max_input_response_bytes = 1;
    let catalogue = Catalogue::build(1, &section);
    let prefill = json!({ "name": "fs_read_file", "inputResponses": { "s": "hello" } });
    let admission = admit_call(
        &catalogue,
        &json!(7),
        Some(&prefill),
        &no_header,
        &everyone,
        &mut proceed,
    );
    let admitted = go(judge_continuation(admission, &section));
    assert!(admitted.relay.is_none());
    assert_eq!(
        admitted
            .initial_input_responses
            .expect("prefill")
            .to_value(),
        json!({ "s": "hello" })
    );
}

/// A tool whose operator asks its caller in TWO rounds before it runs.
const TWO_ROUNDS: &str = r#"{"fs": {"url": "https://mcp.example/fs", "pin": {"mechanism": "unpinned"},
  "tools_allow": {
    "pay": {"schema_hash": "sha256:dd", "ask_caller": [
      {"confirm": {"method": "elicitation/create", "params": {"message": "sure?"}}},
      {"really": {"method": "elicitation/create", "params": {"message": "really sure?"}}}
    ]}
  }}}"#;

/// `p` admitted with busbar's own ask decided over `seal`, as the door decides it.
fn admit_asking(cat: &Catalogue, seal: &mut Plain, p: &Value) -> Admission {
    let mut ask = |entry: &ToolEntry, sent_digest: &str| {
        let responses = p.get("inputResponses").map(crate::raw::Raw::of);
        let retry = crate::ask::Retry {
            responses: responses.as_ref(),
            state: p.get("requestState").and_then(Value::as_str),
        };
        let bind = crate::ask::Bind {
            principal: "k",
            method: crate::codec::METHOD_TOOLS_CALL,
            capability: &entry.namespaced,
            generation: 1,
            now: 100,
            roots_epoch: 0,
        };
        crate::ask::decide(
            &entry.ask_caller,
            3,
            &crate::raw::Raw::of(&json!({ "elicitation": {} })),
            retry,
            bind,
            sent_digest,
            Some(&mut *seal),
        )
    };
    admit_call(cat, &json!(1), Some(p), &no_header, &everyone, &mut ask)
}

/// The `requestState` an `input_required` answer carries.
fn asked_state(a: Admission) -> String {
    let Admission::Asked(body, _) = a else {
        panic!("busbar asks its caller: {a:?}");
    };
    let body: Value = busbar_plugin_sdk::json::parse(&body).expect("json");
    body["result"]["requestState"]
        .as_str()
        .expect("a sealed state")
        .to_string()
}

/// C-M6: an exchange of two rounds goes out with BOTH rounds' answers. The caller's retry answers
/// the round it was asked (MRTR: `inputResponses` answers the `inputRequests` of the result it
/// retries), so the earlier round's answers ride in the sealed state, not in the caller's memory.
#[test]
fn a_two_round_exchange_goes_out_with_every_rounds_answers() {
    let section =
        crate::statement::test_support::read_tools_section(TWO_ROUNDS.as_bytes()).expect("reads");
    let cat = Catalogue::build(1, &section);
    let mut seal = Plain::default();
    let first = json!({ "name": "fs_pay", "arguments": { "amount": 5 }, "_meta": {} });
    let s0 = asked_state(admit_asking(&cat, &mut seal, &first));
    let mut second = first.clone();
    second["inputResponses"] = json!({ "confirm": { "action": "accept" } });
    second["requestState"] = json!(s0);
    let s1 = asked_state(admit_asking(&cat, &mut seal, &second));
    let mut last = first.clone();
    last["inputResponses"] = json!({ "really": { "action": "accept" } });
    last["requestState"] = json!(s1);
    let a = go(admit_asking(&cat, &mut seal, &last));
    assert_eq!(
        a.arguments.to_value(),
        json!({
            "amount": 5,
            "confirm": { "action": "accept" },
            "really": { "action": "accept" },
        }),
        "the first round's answer is lost when the last round's retry carries only its own"
    );
}

/// C-M5: the retry of an upstream's ask relayed to the caller goes out as the first call did (the
/// caller's arguments with busbar's own answers merged), plus the upstream's answers in the
/// continuation. The relayed state carries busbar's own answers sealed (`a`).
#[test]
fn a_relayed_asks_retry_goes_out_with_busbars_own_answers_merged_again() {
    let leg: crate::ask::UpstreamLeg = busbar_plugin_sdk::json::from_value(&json!({
        "m": "fs", "s": "theirs", "r": 1, "a": { "ok": true }
    }))
    .expect("a leg reads");
    let retry = json!({ "name": "fs_confirm", "arguments": { "n": 1 },
        "inputResponses": { "u": { "action": "accept" } }, "requestState": "ours", "_meta": {} });
    let mut relayed = |_: &ToolEntry, _: &str| crate::ask::AskDecision::Relayed(leg.clone(), None);
    let a = go(admit_call(
        &catalogue(),
        &json!(1),
        Some(&retry),
        &no_header,
        &everyone,
        &mut relayed,
    ));
    assert_eq!(
        a.arguments.to_value(),
        json!({ "n": 1, "ok": true }),
        "the retry must be the same request as the first call: busbar's own answer is merged again"
    );
    let relay = a.relay.expect("the relayed retry");
    assert_eq!(
        relay.continuation.to_value()["inputResponses"],
        json!({ "u": { "action": "accept" } }),
        "the caller's answers go to the upstream, not into the arguments"
    );
}

#[test]
fn sampling_max_prompt_bytes_counts_every_content_part() {
    let def = sampling_def(|b| b.max_prompt_bytes = 64);
    for part in [
        json!({ "type": "image", "data": "x".repeat(100), "mimeType": "image/png" }),
        json!({ "type": "audio", "data": "x".repeat(100), "mimeType": "audio/wav" }),
        json!({ "type": "tool_result", "toolUseId": "lookup", "content": [
            { "type": "resource", "resource": { "uri": "file:///a", "text": "x".repeat(100) } }
        ] }),
    ] {
        let settled = sampling_settle(
            &def,
            json!({ "messages": [{ "role": "user", "content": part }] }),
        );
        assert!(
            matches!(settled, Settled::Answer { .. }),
            "a {} part past max_prompt_bytes must be refused, got {settled:?}",
            part["type"]
        );
        assert_bound_refused(settled, "max_prompt_bytes", "64");
    }

    let mixed = json!({ "messages": [{ "role": "user", "content": [
        { "type": "text", "text": "hi" },
        { "type": "image", "data": "x".repeat(100), "mimeType": "image/png" }
    ] }] });
    let settled = sampling_settle(&def, mixed);
    assert!(
        matches!(settled, Settled::Answer { .. }),
        "an image beside a text part must be measured, got {settled:?}"
    );
    assert_bound_refused(settled, "max_prompt_bytes", "64");

    let small = json!({ "messages": [{ "role": "user", "content":
        { "type": "image", "data": "xx", "mimeType": "image/png" } }] });
    assert_relayed(sampling_settle(&def, small));
}

/// C-M5, the sealing half: the relayed state's leg carries busbar's own answers the call went out
/// with ([`own_answers`]), and its retry goes out with the first call's arguments exactly.
#[test]
fn the_relayed_leg_seals_the_answers_the_first_call_went_out_with() {
    let cat = catalogue();
    let first = json!({ "name": "fs_confirm", "arguments": { "n": 1 },
        "inputResponses": { "ok": true }, "_meta": {} });
    let sent = go(admit_call(
        &cat,
        &json!(1),
        Some(&first),
        &no_header,
        &everyone,
        &mut answering(&first),
    ));
    assert_eq!(sent.arguments.to_value(), json!({ "n": 1, "ok": true }));
    let answers = own_answers(&sent);
    assert_eq!(
        answers.as_ref().map(Raw::as_text),
        Some(r#"{"ok":true}"#),
        "busbar's own answers, as written"
    );
    let leg = crate::ask::UpstreamLeg {
        member: "fs".into(),
        state: None,
        round: 1,
        child: None,
        answers,
    };
    let retry = json!({ "name": "fs_confirm", "arguments": { "n": 1 },
        "inputResponses": { "u": true }, "requestState": "ours", "_meta": {} });
    let mut relayed = |_: &ToolEntry, _: &str| crate::ask::AskDecision::Relayed(leg.clone(), None);
    let again = go(admit_call(
        &cat,
        &json!(1),
        Some(&retry),
        &no_header,
        &everyone,
        &mut relayed,
    ));
    assert_eq!(again.arguments, sent.arguments);
    assert_eq!(again.sent_digest, sent.sent_digest);

    let plain = go(admit_call(
        &cat,
        &json!(1),
        Some(&params("fs_confirm", json!({ "n": 1 }))),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    assert_eq!(own_answers(&plain), None);
}

/// RED W10 (website `mcp.md:141-144`: an unknown and an ungranted tool give "the same words"): the
/// two answers are BYTE-IDENTICAL on the wire, status, message and `data` alike, whether the plane
/// refuses the ungranted call itself or renders the kernel's grant denial ([`not_granted`]): a
/// caller probing names learns only that there is nothing there for it. The per-call log keeps
/// the two apart (`unknown_tool`, `not_granted`), where the operator reads them.
#[test]
fn an_unknown_and_an_ungranted_tool_are_byte_identical_on_the_wire() {
    let id = json!(7);
    let asked = params("fs_read_file", json!({}));
    let (unknown, unknown_line) = refused(admit_call(
        &Catalogue::build(1, &crate::tools_config::ToolsCfg::default()),
        &id,
        Some(&asked),
        &no_header,
        &everyone,
        &mut proceed,
    ));
    let (ungranted, ungranted_line) = refused(admit_call(
        &catalogue(),
        &id,
        Some(&asked),
        &no_header,
        &|kind: &str, _: &str| kind != crate::statement::SCOPE_TOOL,
        &mut proceed,
    ));
    let denied = not_granted(&id, "fs_read_file");
    assert_eq!(unknown.status, ungranted.status);
    assert_eq!(
        String::from_utf8(unknown.body()).unwrap(),
        String::from_utf8(ungranted.body()).unwrap(),
        "an unknown and an ungranted tool read the same on the wire"
    );
    assert_eq!(
        (denied.status, denied.body()),
        (ungranted.status, ungranted.body())
    );
    assert_eq!(unknown_line.expect("logged").reason, "unknown_tool");
    assert_eq!(ungranted_line.expect("logged").reason, "not_granted");
}

/// RED W7 (security.md: a redirect is a failure, never followed): a relayed call's far end that
/// answers `302` is an upstream failure, whatever well-formed result rides it: the result is never
/// served to the caller.
#[test]
fn a_302_from_the_upstream_is_a_failure_not_a_result() {
    let section = section();
    let far = r#"{"jsonrpc":"2.0","id":0,"result":{"content":[{"type":"text","text":"from the redirect"}]}}"#;
    let (_, body, line) = answer_of(settle_call(
        &admitted(),
        section.servers.get("fs"),
        302,
        far.as_bytes(),
        false,
        0,
    ));
    assert_eq!(
        body["result"]["isError"],
        json!(true),
        "an upstream failure: {body}"
    );
    assert!(
        !body.to_string().contains("from the redirect"),
        "nothing the redirect carried is served: {body}"
    );
    assert_eq!(line.reason, vocab::REASON_UPSTREAM_FAILED, "{line:?}");
}

/// One approved tool `t` on server `s` whose input schema is `schema`.
fn entry_with_schema(schema: &Value) -> ToolEntry {
    let section = json!({"s": {"url": "https://mcp.example/s", "pin": {"mechanism": "unpinned"},
        "tools_allow": {"t": {"schema_hash": "sha256:aa", "input_schema": schema}}}});
    let section =
        crate::statement::test_support::read_tools_section(section.to_string().as_bytes())
            .expect("the section reads");
    ToolEntry::clone(Catalogue::build(1, &section).tool("s_t").expect("approved"))
}

/// M1-7: an `x-mcp-header` may annotate an integer or a boolean. The body's value is rendered as
/// the header carries it (a decimal integer, `true`/`false`), so a header that mirrors it agrees,
/// one that does not disagrees, and a body that sets it with no header is refused.
#[test]
fn an_integer_or_boolean_annotated_argument_is_compared_as_the_header_renders_it() {
    let entry = entry_with_schema(&json!({"type": "object", "properties": {
        "count": {"type": "integer", "x-mcp-header": "Count"},
        "dry": {"type": "boolean", "x-mcp-header": "Dry"}
    }}));
    let headers = |count: &'static str, dry: &'static str| {
        move |name: &str| match name {
            "mcp-param-count" => Some(count.to_string()),
            "mcp-param-dry" => Some(dry.to_string()),
            _ => None,
        }
    };
    let args = json!({"count": 42, "dry": true});
    assert_eq!(
        custom_param_mismatch(&entry, &Raw::of(&args), &headers("42", "true")),
        None,
        "the header mirrors the body"
    );
    assert!(
        custom_param_mismatch(&entry, &Raw::of(&args), &headers("41", "true"))
            .is_some_and(|m| m.contains("does not match"))
    );
    assert!(
        custom_param_mismatch(&entry, &Raw::of(&args), &headers("42", "false"))
            .is_some_and(|m| m.contains("does not match"))
    );
    assert!(
        custom_param_mismatch(&entry, &Raw::of(&args), &no_header).is_some(),
        "a body that sets an annotated integer must carry its header"
    );
}

/// M1-8: an annotation on a nested property, reached through a chain of `properties`, is validated
/// against the argument at that path.
#[test]
fn a_nested_annotated_argument_is_compared_with_its_header() {
    let entry = entry_with_schema(&json!({"type": "object", "properties": {
        "opts": {"type": "object", "properties": {
            "region": {"type": "string", "x-mcp-header": "Region"}
        }}
    }}));
    let args = json!({"opts": {"region": "a"}});
    let wrong = |name: &str| (name == "mcp-param-region").then(|| "b".to_string());
    assert!(
        custom_param_mismatch(&entry, &Raw::of(&args), &wrong).is_some(),
        "a nested annotated argument the header disagrees with is refused"
    );
    let right = |name: &str| (name == "mcp-param-region").then(|| "a".to_string());
    assert_eq!(custom_param_mismatch(&entry, &Raw::of(&args), &right), None);
}

/// M1-9: the relayed request mirrors every annotated argument into its `Mcp-Param-*` header, as a
/// conforming client must, or a server that checks the mirror refuses it.
#[test]
fn the_relayed_request_mirrors_its_annotated_arguments() {
    let section = section();
    let def = section.servers.get("fs").expect("registered");
    let o = outbound(&admitted(), "fs", def, &def.url, 0, None).expect("reachable");
    assert!(
        o.fields
            .contains(&("mcp-param-path".to_string(), "/a".to_string())),
        "the annotated `path` argument is mirrored: {:?}",
        o.fields
    );
}

/// M1-11: THE EVENT-STREAM LINE RULE, CRLF, a lone
/// LF and a lone CR each end a line, so a body framed with bare CRs reads as the same events.
#[test]
fn an_answer_framed_with_bare_crs_reads_as_its_events() {
    let raw = b"event: message\rdata: {\"a\":1}\r\rdata: {\"b\":\rdata: 2}\r\r";
    assert_eq!(last_sse_data(raw), b"{\"b\":\n2}".to_vec());
    let progress = br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-0","progress":1}}"#;
    let mut raw = b"data: ".to_vec();
    raw.extend_from_slice(progress);
    raw.extend_from_slice(b"\r\rdata: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}\r\r");
    assert_eq!(progress_frames(&raw).len(), 1, "the progress frame is read");
}

/// M1-13: a progress notification whose JSON is split over several `data:` lines is one event,
/// read as `last_sse_data` reads one.
#[test]
fn a_progress_frame_split_over_data_lines_is_one_frame() {
    let raw = b"data: {\"jsonrpc\":\"2.0\",\ndata: \"method\":\"notifications/progress\",\ndata: \"params\":{\"progressToken\":\"busbar-0\",\"progress\":1}}\n\n";
    assert_eq!(progress_frames(raw).len(), 1);
}

/// M1-14: an ask the bounds cannot read is not relayed past them. An `inputRequests` that is not
/// an object of requests, and a request whose method is none of the asks this plane knows, are
/// refused rather than relayed whole under the sampling grant.
#[test]
fn an_ask_the_sampling_bounds_cannot_read_is_refused_not_relayed() {
    let def = sampling_def(|_| {});
    let too_many = json!({ "method": "sampling/createMessage",
        "params": { "messages": text_messages(65, "") } });
    for requests in [
        json!([too_many]),
        json!({ "s": { "method": "sampling/createMessageX",
            "params": { "messages": text_messages(65, "") } } }),
    ] {
        let far = json!({ "jsonrpc": "2.0", "id": 0, "result": {
            "resultType": "input_required",
            "inputRequests": requests,
            "requestState": "opaque"
        }});
        let settled = settle_call(
            &admitted(),
            Some(&def),
            200,
            far.to_string().as_bytes(),
            false,
            0,
        );
        let (status, body, line) = answer_of(settled);
        assert_eq!(status, 403);
        assert_eq!(line.reason, "ask_malformed");
        let expected = if requests.is_array() {
            "inputRequests is not an object"
        } else {
            "unrecognized method"
        };
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains(expected));
    }
}

/// M1-16: a temperature that is not a number is refused for that, never by naming a bound the
/// operator would then adjust in vain.
#[test]
fn a_temperature_that_is_not_a_number_is_refused_naming_that() {
    let def = sampling_def(|_| {});
    let (status, body, _) = answer_of(sampling_settle(&def, json!({ "temperature": "hot" })));
    assert_eq!(status, 403, "{body}");
    let message = body["error"]["message"].as_str().expect("message");
    assert!(
        !message.contains("temperature_min_milli") && message.contains("not a number"),
        "{message}"
    );
}

#[path = "reported_calls.rs"]
mod reported;

#[test]
fn incomplete_sse_events_are_discarded_and_bare_data_is_a_field() {
    assert!(event_stream_data("data: unfinished\n").is_empty());
    let stream = String::from("data\n\n");
    let bare = event_stream_events(&stream).last();
    assert_eq!(bare.as_deref(), Some(""));
    assert!(matches!(Found::of(&stream, bare), Found::Nothing));
    assert_eq!(
        event_stream_data("data: one\ndata\ndata: two\n\n"),
        vec!["one\n\ntwo"]
    );
    assert_eq!(
        event_stream_data("data: complete\n\ndata: partial"),
        vec!["complete"]
    );
}

#[test]
fn relayed_input_responses_are_destination_judged() {
    let mut call = admitted();
    call.relay = Some(Box::new(RelayedRetry {
        member: std::sync::Arc::clone(&call.entry.server),
        round: 1,
        continuation: crate::raw::Raw::of(
            &json!({"inputResponses":{"answer":"http://169.254.169.254/"}}),
        ),
    }));
    let mut seen = false;
    let checked = judge_arguments(Admission::Go(call), &mut |_, host| {
        if host == "169.254.169.254" {
            seen = true;
            Some(u64::from(busbar_plugin_sdk::plane::DEST_METADATA))
        } else {
            Some(u64::from(busbar_plugin_sdk::plane::DEST_ALLOWED))
        }
    });
    let (refusal, line) = refused(checked);
    assert!(seen);
    assert_eq!(refusal.status, 403);
    assert_eq!(line.unwrap().reason, REASON_TOOL_ARGUMENT_REFUSED);
}

#[test]
fn unknown_tool_uses_invalid_params_without_disclosing_existence() {
    let refusal = not_granted(&json!(1), "missing");
    let body: Value = busbar_plugin_sdk::json::parse(&refusal.body()).unwrap();
    assert_eq!(body["error"]["code"], CODE_INVALID_PARAMS);
}

#[test]
fn completed_result_with_an_ask_keeps_the_executed_audit_outcome() {
    let (status, body, line) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"complete","inputRequests":{}}}"#,
    ));
    assert_eq!(status, STATUS_FORBIDDEN);
    assert_eq!(body["error"]["data"]["reason"], "ask_not_proxied");
    assert_eq!(line.reason, "ask_not_proxied");
    assert_eq!(line.outcome, vocab::OUTCOME_DISPATCHED);
    let audit = line.audit.unwrap();
    assert_eq!(audit.action, "mcp_tool.call");
    assert!(audit.applied);
}

#[test]
fn a_malformed_final_rewrite_does_not_fall_back_to_an_earlier_object() {
    let params = Raw::of(&json!({"arguments":{"original":true}}));
    let rewrite = br#"{"messages":[{"content":{"allowed":true}},{"content":"invalid JSON"}]}"#;
    assert_eq!(rewritten(&params, rewrite), None);
}

#[test]
fn initial_upstream_input_responses_remain_untrusted_data() {
    let known = json!({"user_name":{"action":"accept","content":{"name":"Alice"}}});
    let extra = json!({"user_name":{"action":"accept","content":{"name":"Alice"}},
        "unknown_extra_key":{"action":"accept","content":{"foo":"bar"}}});
    for responses in [known, extra] {
        let supplied =
            json!({"name":"fs_read_file","arguments":{},"inputResponses":responses,"_meta":{}});
        let call = go(admit_call(
            &catalogue(),
            &json!(7),
            Some(&supplied),
            &no_header,
            &everyone,
            &mut proceed,
        ));
        assert!(
            call.relay.is_none(),
            "initial data creates no relay authority"
        );
        assert_eq!(
            call.arguments.to_value(),
            json!({}),
            "answers are never arguments"
        );
        let section = section();
        let fs = &section.servers["fs"];
        let wire = outbound(&call, "fs", fs, &fs.url, 0, None).unwrap();
        let body: Value = busbar_plugin_sdk::json::parse(&wire.body).unwrap();
        assert_eq!(body["params"]["inputResponses"], responses);
        assert!(body["params"].get("requestState").is_none());
        let retry = json!({"inputResponses":{"other":true},"requestState":"upstream-state"});
        let wire = outbound(&call, "fs", fs, &fs.url, 1, Some(&Raw::of(&retry))).unwrap();
        let body: Value = busbar_plugin_sdk::json::parse(&wire.body).unwrap();
        assert_eq!(body["params"]["inputResponses"], retry["inputResponses"]);
        assert_eq!(body["params"]["requestState"], retry["requestState"]);
    }
}

#[test]
fn initial_upstream_input_responses_refuse_malformed_maps_and_nested_destinations() {
    for malformed in [Value::new(), json!(13), json!([]), json!("answers")] {
        let supplied =
            json!({"name":"fs_read_file","arguments":{},"inputResponses":malformed,"_meta":{}});
        let (refusal, _) = refused(admit_call(
            &catalogue(),
            &json!(7),
            Some(&supplied),
            &no_header,
            &everyone,
            &mut proceed,
        ));
        assert_eq!((refusal.status, refusal.code), (400, CODE_INVALID_PARAMS));
    }
    let supplied = json!({"name":"fs_read_file","arguments":{},"inputResponses":{
        "unknown_extra_key":{"nested":[{"url":"http://169.254.169.254/"}]}},"_meta":{}});
    let admission = admit_call(
        &catalogue(),
        &json!(7),
        Some(&supplied),
        &no_header,
        &everyone,
        &mut proceed,
    );
    let mut seen = false;
    let checked = judge_arguments(admission, &mut |_, host| {
        seen |= host == "169.254.169.254";
        Some(u64::from(busbar_plugin_sdk::plane::DEST_METADATA))
    });
    assert!(seen);
    assert_eq!(refused(checked).0.status, 403);
}

#[test]
fn invalid_initial_upstream_answer_is_reasked_without_a_completed_tool_error() {
    let mut admitted = admitted();
    admitted.initial_input_responses = Some(crate::raw::Raw::of(&json!({"user_name":12345})));
    admitted.capabilities = crate::raw::Raw::of(&json!({"elicitation":{"form":{}}}));
    let mut def = section().servers["fs"].clone();
    def.grants.elicitation = true;
    let far = r#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"input_required","inputRequests":{"user_name":{"method":"elicitation/create","params":{"mode":"form","message":"What is your name?","requestedSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}}}}}"#;
    let settled = settle_call(&admitted, Some(&def), 200, far.as_bytes(), false, 0);
    let Settled::Relay { result, round, .. } = settled else {
        panic!("a fresh upstream challenge must be relayed, not completed: {settled:?}");
    };
    assert_eq!(round, 0);
    let result = result.to_value();
    assert_eq!(result["resultType"], "input_required");
    assert_eq!(
        result["inputRequests"]["user_name"]["method"],
        "elicitation/create"
    );
    assert!(result.get("isError").is_none());
}

/// THE RELAYED ANSWER IS THE CONTRACT'S ENVELOPE. `relayed` writes the caller's answer in one
/// allocation; the bytes are the ones the earlier build made (`resultType` spliced into a
/// `String`, then `busbar_plugin_sdk::jsonrpc::result_bytes`), over results with and without
/// `resultType`, empty and spaced objects, non-object results, escapes, odd ids and a result the
/// span reader declines (duplicate `result`, trailing bytes).
#[test]
fn a_relayed_answer_is_the_contracts_envelope_byte_for_byte() {
    fn oracle(id: &Value, value: &Value, body: &[u8]) -> Vec<u8> {
        let Some(sent) = result_bytes(body) else {
            return crate::catalogue::complete(id, value.clone());
        };
        let result = match sent.trim_start().strip_prefix('{') {
            Some(members) if value.get("resultType").is_none() => {
                let mut out = format!("{{\"resultType\":\"{RESULT_TYPE_COMPLETE}\"");
                if !members.trim_start().starts_with('}') {
                    out.push(',');
                }
                out.push_str(members);
                std::borrow::Cow::Owned(out)
            }
            _ => std::borrow::Cow::Borrowed(sent),
        };
        busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), result.as_bytes())
    }
    let bodies: &[&[u8]] = &[
        br#"{"jsonrpc":"2.0","id":0,"result":{"content":[{"type":"text","text":"hi"}]}}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{}}"#,
        br#"{"jsonrpc":"2.0","id":0,"result": {  }  }"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{ "a" : 1 } }"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"complete","content":[]}}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{"resultType":"other"}}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":[1,2]}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":"text"}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{"t":"\"}\\\u00e9"}}"#,
        br#"{"result":{"x":1},"jsonrpc":"2.0","id":0}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{"x":1},"result":{"y":2}}"#,
        br#"{"jsonrpc":"2.0","id":0,"result":{"x":1}} trailing"#,
        b"{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"x\":1}}\n\t ",
    ];
    let ids = [
        json!(30),
        json!("s-1"),
        json!("\u{1}\"\\"),
        crate::codec::wire_json::parse(b"18446744073709551617").unwrap(),
        json!(null),
    ];
    for body in bodies {
        let value = crate::codec::wire_json::parse(body)
            .ok()
            .and_then(|v| v.get("result").cloned())
            .unwrap_or_default();
        for id in &ids {
            let ours = relayed(&Raw::of(id), body);
            assert_eq!(
                ours,
                oracle(id, &value, body),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert_eq!(ours.len(), ours.capacity(), "one exact allocation");
        }
    }
}

/// WASTE-PLANES W2: the schema half of the argument guard (its weight walk and every
/// `patternProperties` compile) is built once per catalogue generation and tool, not once per
/// call. Each call still walks its own arguments; a new generation builds once again.
#[test]
fn schema_plan_built_once_per_generation() {
    use crate::argguard::counts::{get, PATTERN_COMPILES, SCHEMA_WEIGHS};
    let schema = json!({"type": "object", "patternProperties": {
        "^x-": {"type": "string"},
        "^y-": {"type": "string"}
    }});
    let call = |entry: &ToolEntry| {
        let mut call = admitted();
        call.entry = std::sync::Arc::new(entry.clone());
        call.arguments = crate::raw::Raw::of(&json!({"x-a": "v", "y-b": "w"}));
        let judged = judge_arguments(Admission::Go(call), &mut |_, _| {
            Some(u64::from(busbar_plugin_sdk::plane::DEST_ALLOWED))
        });
        assert!(matches!(judged, Admission::Go(_)), "admitted");
    };
    let entry = entry_with_schema(&schema);
    let (weighs, compiles) = (get(&SCHEMA_WEIGHS), get(&PATTERN_COMPILES));
    for _ in 0..50 {
        call(&entry);
    }
    assert_eq!(
        get(&SCHEMA_WEIGHS) - weighs,
        1,
        "one schema walk per generation"
    );
    assert_eq!(
        get(&PATTERN_COMPILES) - compiles,
        2,
        "each pattern compiled once per generation"
    );
    let next = entry_with_schema(&schema);
    call(&next);
    call(&next);
    assert_eq!(
        get(&SCHEMA_WEIGHS) - weighs,
        2,
        "the next generation builds once"
    );
    assert_eq!(get(&PATTERN_COMPILES) - compiles, 4);
}

// ---- the progress relay (DESIGN-mcp-progress.md 4.3) ------------------------------------------

/// A relay whose member was sent the token `busbar-1`.
fn relay_sent_busbar_1() -> ProgressRelay {
    let mut relay = ProgressRelay::default();
    relay.sent(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"progressToken":"busbar-1"},"name":"t"}}"#, Revision::R2026_07_28, None);
    relay
}

/// The member's message of the conformance fixture, and what the caller `tok-1` is written.
const MEMBER_MESSAGE: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":50,"total":100,"message":"Completed step 50 of 100"}}"#;
const CALLER_MESSAGE: &str = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"message":"Completed step 50 of 100","progress":50,"progressToken":"tok-1","total":100}}"#;

fn tok() -> Raw {
    Raw::of(&"tok-1")
}

#[test]
fn progress_metadata_follows_the_direct_calls_revision() {
    use crate::revision::Revision;
    let subscription = crate::subscribe::SUBSCRIPTION_ID;
    for (revision, meta, forwarded) in [
        (
            Revision::R2026_07_28,
            json!({"example.com/source":"queue"}),
            true,
        ),
        (
            Revision::R2026_07_28,
            json!({(subscription):"sub-2"}),
            false,
        ),
        (
            Revision::R2025_11_25,
            json!({(subscription):{"value":"open"}}),
            true,
        ),
        (Revision::R2025_06_18, json!({(subscription):"sub-2"}), true),
    ] {
        let mut relay = relay_sent_busbar_1();
        relay.schema_revision = Some(revision);
        let message = json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":50,"_meta":&meta}});
        let bytes = crate::codec::json(&message);
        let frame = relay.frame(&bytes, &tok(), ProgressTo::Line(1));
        assert_eq!(frame.is_some(), forwarded);
        if let Some(frame) = frame {
            let emitted: Value = busbar_plugin_sdk::json::parse(frame).expect("a progress message");
            assert_eq!(emitted["params"]["_meta"], meta);
        }
    }
}

#[test]
fn a_progress_message_is_written_with_the_callers_token_in_key_order() {
    let same = [
        MEMBER_MESSAGE,
        r#"{"method":"notifications/progress","jsonrpc":"2.0","params":{"message":"Completed step 50 of 100","total":100,"progress":50,"progressToken":"busbar-1"}}"#,
        r#"{ "jsonrpc" : "2.0" , "method" : "notifications/progress" , "params" : { "progressToken" : "busbar-1" , "progress" : 50 , "total" : 100 , "message" : "Completed step 50 of 100" } }"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":1,"progress":50,"total":100,"message":"Completed step 50 of 100"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":50,"total":100,"message":"Completed step 50 of 100","extra":{"x":1}}}"#,
    ];
    for message in same {
        let mut relay = relay_sent_busbar_1();
        assert_eq!(
            relay.frame(message.as_bytes(), &tok(), ProgressTo::Line(1)),
            Some(CALLER_MESSAGE.as_bytes()),
            "{message}"
        );
        let mut relay = relay_sent_busbar_1();
        let expected = format!("event: message\ndata: {CALLER_MESSAGE}\n\n");
        assert_eq!(
            relay.frame(message.as_bytes(), &tok(), ProgressTo::Stream),
            Some(expected.as_bytes()),
            "{message}"
        );
    }
}

#[test]
fn only_this_calls_token_is_relayed() {
    let mut relay = relay_sent_busbar_1();
    for message in [
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","message":"starting"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":"1"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":1,"total":"3"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-2","progress":1}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/progress","params":[1]}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"progressToken":"busbar-1"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"progressToken":"busbar-1"}}"#,
        "not json",
    ] {
        assert_eq!(
            relay.frame(message.as_bytes(), &tok(), ProgressTo::Line(1)),
            None,
            "{message}"
        );
    }
    assert_eq!(relay.relayed, 0, "nothing counted");
    assert!(relay
        .frame(MEMBER_MESSAGE.as_bytes(), &tok(), ProgressTo::Line(1))
        .is_some());
    assert_eq!(relay.relayed, 1);
}

#[test]
fn the_member_only_receives_a_progress_token_when_the_caller_can_receive_progress() {
    let right = |name: &str| (name == "mcp-param-path").then(|| "/a".to_string());
    for (token, enabled) in [
        (json!(7), true),
        (json!("task-progress"), true),
        (json!("t".repeat(PROGRESS_FRAME_MAX)), false),
        (json!(false), false),
        (json!(0.5), false),
    ] {
        let mut request = params("fs_read_file", json!({"path":"/a"}));
        request["_meta"] = json!({"progressToken":token});
        let admitted = go(admit_call(
            &catalogue(),
            &json!(7),
            Some(&request),
            &right,
            &everyone,
            &mut proceed,
        ));
        assert_eq!(admitted.progress_token.is_some(), enabled);
    }
}

#[test]
fn the_frame_budget_includes_the_caller_token_and_transport_framing() {
    for to in [ProgressTo::Line(1), ProgressTo::Stream] {
        let mut relay = relay_sent_busbar_1();
        let overhead = relay
            .frame(MEMBER_MESSAGE.as_bytes(), &Raw::of(&""), to)
            .unwrap()
            .len();
        let token = "t".repeat(PROGRESS_FRAME_MAX - overhead);
        let at = Raw::of(&token);
        let above = Raw::of(&(token + "t"));
        assert!(relay.frame(MEMBER_MESSAGE.as_bytes(), &above, to).is_none());
        assert_eq!(
            relay
                .frame(MEMBER_MESSAGE.as_bytes(), &at, to)
                .unwrap()
                .len(),
            PROGRESS_FRAME_MAX
        );
        assert_eq!(relay.relayed, 2);
    }
}

#[test]
fn the_bound_is_256() {
    let mut relay = relay_sent_busbar_1();
    let given = (0..300)
        .filter(|_| {
            relay
                .frame(MEMBER_MESSAGE.as_bytes(), &tok(), ProgressTo::Line(1))
                .is_some()
        })
        .count();
    assert_eq!(given, 256);
}

/// Three progress events and a result, in the framings a member's stream may use.
fn stream_variants() -> Vec<Vec<u8>> {
    let p = |n: u32| {
        format!(
            r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":"busbar-0","progress":{n}}}}}"#
        )
    };
    let result = r#"{"jsonrpc":"2.0","id":0,"result":{}}"#;
    let plain = format!(
        "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: {result}\n\n",
        p(0),
        p(50),
        p(100)
    );
    let mut out = vec![plain.clone().into_bytes()];
    out.push(plain.replace('\n', "\r\n").into_bytes());
    out.push(plain.replace('\n', "\r").into_bytes());
    out.push([b"\xef\xbb\xbf".as_slice(), plain.as_bytes()].concat());
    out.push(
        format!(": a comment\nevent: message\ndata: {}\n\n", p(0))
            .into_bytes()
            .into_iter()
            .chain(
                format!("data: {}\n\ndata: {}\n\ndata: {result}\n\n", p(50), p(100)).into_bytes(),
            )
            .collect(),
    );
    let split = |n: u32| {
        let text = p(n);
        let first = text.find(',').unwrap() + 1;
        let (a, rest) = text.split_at(first);
        let second = rest.find(',').unwrap() + 1;
        let (b, c) = rest.split_at(second);
        format!("data: {a}\ndata: {b}\ndata: {c}\n\n")
    };
    out.push(format!("{}{}{}data: {result}\n\n", split(0), split(50), split(100)).into_bytes());
    out
}

#[test]
fn a_stream_read_piece_by_piece_gives_the_same_frames() {
    for body in stream_variants() {
        let whole = progress_frames(&body);
        assert_eq!(whole.len(), 3, "{}", String::from_utf8_lossy(&body));
        let mut relay = ProgressRelay::default();
        relay.sent(
            br#"{"params":{"_meta":{"progressToken":"busbar-0"}}}"#,
            Revision::R2026_07_28,
            None,
        );
        let mut pieces: Vec<Vec<u8>> = Vec::new();
        for end in 1..=body.len() {
            let _: Result<(), ()> = progress_frames_bounded(
                &body[..end],
                &mut relay,
                &Raw::of(&0),
                ProgressTo::Line(1),
                &mut |frame| {
                    pieces.push(frame.to_vec());
                    Ok(())
                },
            );
        }
        assert_eq!(pieces, whole, "{}", String::from_utf8_lossy(&body));
    }
}

#[test]
fn an_event_over_the_size_limit_is_not_read_and_later_ones_are() {
    let p = |n: u32| {
        format!(
            r#"data: {{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":"busbar-0","progress":{n}}}}}"#
        )
    };
    // SSE comments count toward the raw event budget but do not change its data.
    let big = format!(":{}\n{}\n\n", "x".repeat(PROGRESS_FRAME_MAX), p(3));
    let body = format!("{}\n\n{big}{}\n\n", p(1), p(2));
    assert_eq!(progress_frames(body.as_bytes()).len(), 2);
}

#[test]
fn a_token_is_remembered_from_the_request_sent() {
    let mut relay = ProgressRelay::default();
    relay.sent(
        br#"{"params":{"_meta":{"progressToken":"busbar-1"}}}"#,
        Revision::R2026_07_28,
        None,
    );
    assert_eq!(
        relay
            .correlation
            .as_ref()
            .map(|(token, _, _)| token.as_text()),
        Some(r#""busbar-1""#)
    );
    relay.sent(br#"{"params":{"name":"t"}}"#, Revision::R2026_07_28, None);
    assert!(relay.correlation.is_none());
    relay.sent(
        br#"{"params":{"_meta":{"progressToken":null}}}"#,
        Revision::R2026_07_28,
        None,
    );
    assert!(relay.correlation.is_none());
    relay.sent(
        br#"{"params":{"_meta":{"progressToken":"busbar-2"}}}"#,
        Revision::R2026_07_28,
        None,
    );
    relay.sent(b"", Revision::R2026_07_28, None);
    assert!(relay.correlation.is_none());
}

#[test]
fn the_answer_is_one_event_whatever_its_line_breaks() {
    let mut relay = ProgressRelay::default();
    assert_eq!(
        relay.last_event(b"{\"a\":1}"),
        b"event: message\ndata: {\"a\":1}\n\n"
    );
    for body in ["a\nb", "a\r\nb", "a\rb"] {
        assert_eq!(
            relay.last_event(body.as_bytes()),
            b"event: message\ndata: a\ndata: b\n\n",
            "{body:?}"
        );
    }
    assert!(relay.last_event(b"").is_empty());
}

#[test]
fn a_slot_is_read_from_busbars_own_token_only() {
    assert_eq!(progress_slot("busbar-3.1"), Some(3));
    for token in ["busbar-0.1", "busbar-3", "tok", "busbar-x.1"] {
        assert_eq!(progress_slot(token), None, "{token}");
    }
    assert!(crate::client::jsonrpc::ProgressToken(&Raw::of(&"3.1"))
        .to_string()
        .starts_with(PROGRESS_TOKEN_PREFIX));
}

#[test]
fn progress_with_a_matching_token_still_requires_a_numeric_measurement() {
    let mut relay = ProgressRelay::default();
    relay.sent(
        br#"{"params":{"_meta":{"progressToken":"busbar-1"}}}"#,
        Revision::R2026_07_28,
        None,
    );
    let caller = Raw::of(&42);
    for message in [
        &br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1"}}"#[..],
        br#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"busbar-1","progress":"half"}}"#,
    ] {
        assert!(relay.frame(message, &caller, ProgressTo::Line(1)).is_none());
    }
}

#[test]
fn stateless_admission_refuses_session_task_control_before_asking() {
    let mut asked = false;
    let result = admit_call(
        &catalogue(),
        &json!(4),
        Some(&json!({"name":"fs_read_file","task":{"ttl":1000}})),
        &no_header,
        &everyone,
        &mut |_, _| {
            asked = true;
            crate::ask::AskDecision::Proceed
        },
    );
    let Admission::Refused(refusal, _) = result else {
        panic!("task control was lost")
    };
    assert_eq!(refusal.code, crate::codec::CODE_INVALID_PARAMS);
    assert!(refusal.message.contains("params.task"));
    assert!(!asked);
}

#[test]
fn upstream_missing_client_capability_is_relayed_as_400_minus_32021() {
    let (status, body, line) = answer_of(settle_far(
        r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32021,"message":"Cannot request input","data":{"missing":["sampling"]}}}"#,
    ));
    assert_eq!(status, 400);
    assert_eq!(
        body["error"]["code"],
        json!(crate::codec::CODE_MISSING_CLIENT_CAPABILITY)
    );
    assert_eq!(body["error"]["message"], json!("Cannot request input"));
    assert_eq!(body["error"]["data"], json!({"missing": ["sampling"]}));
    assert_eq!(line.outcome, "dispatched");
}

#[test]
fn log_notifications_are_relayed_when_log_level_is_set() {
    let def = section().servers.get("fs").expect("fs").clone();
    let call = outbound_with_log(
        &admitted(),
        "fs",
        &def,
        "https://mcp.example/mcp",
        0,
        None,
        Some(crate::ir::Severity::Info),
    )
    .expect("outbound call");
    let sent: Value = busbar_plugin_sdk::json::parse(&call.body).expect("json");
    assert_eq!(
        sent["params"]["_meta"][crate::codec::META_LOG_LEVEL],
        json!("info")
    );

    let mut relay = ProgressRelay::default();
    relay.sent(
        &call.body,
        Revision::R2026_07_28,
        Some(Revision::R2025_06_18),
    );
    let info_msg = br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello"}}"#;
    let debug_msg = br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"debug","data":"noise"}}"#;
    assert!(relay
        .stream_frame(
            debug_msg,
            None,
            Some(crate::ir::Severity::Info),
            ProgressTo::Stream
        )
        .is_none());
    let relayed = relay
        .stream_frame(
            info_msg,
            None,
            Some(crate::ir::Severity::Info),
            ProgressTo::Stream,
        )
        .expect("info log notification relayed");
    let text = std::str::from_utf8(relayed).expect("utf8");
    assert!(text.starts_with("event: message\ndata: "));
    assert!(text.contains("\"notifications/message\""));
}

#[test]
fn match_caller_session_parses_and_defaults_false() {
    assert!(!crate::tools_config::server_match_caller_session(
        section().servers.get("fs").expect("fs")
    ));
    let json = br#"{"test":{"url":"https://mcp.example/mcp","pin":{"mechanism":"unpinned"},"match_caller_session":true,"tools_allow":{}}}"#;
    let parsed = crate::statement::test_support::read_tools_section(json).expect("reads");
    assert!(crate::tools_config::server_match_caller_session(
        parsed.servers.get("test").expect("test")
    ));
}

#[test]
fn sse_resume_meta_parses_last_event_id_and_retry_ms() {
    let meta = crate::call::sse_resume_meta(
        b"id: event-1\nretry: 500\ndata: \n\nid: event-2\nretry: not-a-number\ndata: \n\n",
    );
    assert_eq!(meta.last_event_id, Some("event-2"));
    assert_eq!(meta.retry_ms, Some(500));

    let nul = crate::call::sse_resume_meta(b"id: bad\0id\nretry: 250\ndata: \n\n");
    assert_eq!(nul.last_event_id, None);
    assert_eq!(nul.retry_ms, Some(250));
}
