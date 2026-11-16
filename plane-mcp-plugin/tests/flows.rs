// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The flows of ABI-MIN3-INTERFACE section 14's plane cases for this plane (C-MCP-ASK, C-MCP-ARGGUARD,
//! C-MCP-CHANNEL, C-LINE-CARRIER, and the C-MCP-TASKS and C-MCP-CONNECT arms), driven through the SDK's safe test
//! host (`busbar_plugin_test::suites::plane` over a `PlaneCase`: one request, the kernel answers `FakeNeeds`
//! scripts, the records present before it, the member's scripted pieces, the status the client sees). No `unsafe`.
//!
//! The 1.5 tests these replace asserted the same results through the loader-driven door (TST-1/TST-4: same
//! assertions, new mechanics); the engine-level assertions that need no host (the child's asks, the argument
//! guard's verdict table, the ask state machine) stay beside the code in `plane-mcp/src/tests`.
//!
//! A `PlaneCase` states one request and its client-visible status. What the host's ledger holds afterwards
//! (the records a flow wrote, DETACH/SIGNAL counts, the bytes written to a channel) is core's side of the same
//! cases (`busbar-plugin-test/tests/c_mcp_*.rs`); an arm that only that ledger can show is named in its test.

use busbar_plugin_abi::plane::{AUTH_PRINCIPAL, DISTRUST_NONE};
use busbar_plugin_abi::records::{tag as generic, Reply, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_loader::ports::plane::PlaneIn;
use busbar_plugin_test::fake_needs::{ConnScript, FakeNeeds};
use busbar_plugin_test::suites::{self, PlaneCase};
use serde_json::{json, Value};

/// `describe::id` (the ids `PlaneReq.route` carries): the endpoint and the process's line carrier.
const ROUTE_MCP: u32 = 2;
const ROUTE_LINE: u32 = 4;

/// Two members: `fs` over http (core's upstream), and `kid`, a stdio program granted `sampling`.
const CONFIG: &[u8] = br#"{"format": 2, "servers": {
  "fs": {"core_upstream": true, "pin": {"mechanism": "unpinned"}, "grants": {"roots": true},
    "tools_allow": {
      "read_file": {"schema_hash": "sha256:aa", "input_schema": {"type": "object", "properties": {"url": {"type": "string", "format": "uri"}}}},
      "confirm": {"schema_hash": "sha256:cc", "ask_caller": [{"ok": {"method": "elicitation/create", "params": {"message": "sure?"}}}]}}},
  "kid": {"core_upstream": true, "transport": "stdio", "pin": {"mechanism": "unpinned"}, "grants": {"sampling": true},
    "tools_allow": {"work": {"schema_hash": "sha256:ee"}}}}}"#;

/// The kernel for one subject entitled to both members and every tool, with every tool trusted.
fn kernel(subject: &str) -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    for grant in [
        "mcp_server:fs",
        "mcp_server:kid",
        "mcp_tool:fs_read_file",
        "mcp_tool:fs_confirm",
        "mcp_tool:kid_work",
    ] {
        needs.grant(subject, grant);
    }
    for (party, item) in [("fs", "read_file"), ("fs", "confirm"), ("kid", "work")] {
        needs.trust(party, item, DISTRUST_NONE);
    }
    needs
}

fn identity(subject: &str) -> Vec<u8> {
    let mut who = Reply::new();
    who.put_text(generic::ID_SUBJECT, subject)
        .expect("the identity fits");
    who.as_bytes().to_vec()
}

fn meta(capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
    })
}

fn tools_call(name: &str, arguments: Value, extra: Value, capabilities: Value) -> Vec<u8> {
    let mut params = json!({"name": name, "arguments": arguments, "_meta": meta(capabilities)});
    if let (Some(into), Some(from)) = (params.as_object_mut(), extra.as_object()) {
        for (key, value) in from {
            into.insert(key.clone(), value.clone());
        }
    }
    serde_json::to_vec(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}),
    )
    .expect("a document")
}

/// One POST to the endpoint (route 2) or one line of the line carrier (route 4, `carrier` != 0), as `subject`.
fn arrival<'a>(
    route: u32,
    carrier: u64,
    identity: &'a [u8],
    headers: &'a [Pair<'a>],
) -> PlaneIn<'a> {
    PlaneIn {
        route,
        flags: 0,
        auth: AUTH_PRINCIPAL,
        method: "POST",
        path: "/mcp",
        query: "",
        headers,
        identity,
        request_id: 1,
        carrier,
        work: "",
        ticket_record: &[],
    }
}

fn headers() -> [Pair<'static>; 2] {
    [
        Pair {
            name: Str::new("content-type"),
            value: Bytes::new(b"application/json"),
        },
        Pair {
            name: Str::new("mcp-protocol-version"),
            value: Bytes::new(b"2026-07-28"),
        },
    ]
}

fn run(
    needs: FakeNeeds,
    who: &[u8],
    route: u32,
    carrier: u64,
    body: &[u8],
    upstream: &[&[&[u8]]],
    lookups: &[(&[u8], &[u8])],
    status: u16,
) {
    let heads = headers();
    suites::plane(
        &busbar_plane_mcp::PLUGIN,
        CONFIG,
        needs,
        &[PlaneCase {
            req: arrival(route, carrier, who, &heads),
            body,
            upstream,
            lookups,
            expect_status: status,
        }],
    );
}

fn post(
    needs: FakeNeeds,
    body: &[u8],
    upstream: &[&[&[u8]]],
    lookups: &[(&[u8], &[u8])],
    status: u16,
) {
    run(
        needs,
        &identity("alice"),
        ROUTE_MCP,
        0,
        body,
        upstream,
        lookups,
        status,
    );
}

// ---- C-MCP-ASK (IF section 14, round 15; a-g) ----

/// (a) an elicitation ask answers `InputRequiredResult` with a requestState (200: the ask is the answer).
#[test]
fn c_mcp_ask_a_an_elicitation_ask_answers_input_required() {
    let body = tools_call(
        "fs_confirm",
        json!({}),
        json!({}),
        json!({"elicitation": {}}),
    );
    post(kernel("alice"), &body, &[], &[], 200);
}

/// (b) and (d) a retry whose state is spent (COMMIT CONFLICT) or expired after 300 s misses the LOOKUP: the
/// state is unknown, spent or expired, one refusal (400, -32602) whichever it was.
/// (f) a tampered or unknown requestState is refused the same way, without a store write.
#[test]
fn c_mcp_ask_b_d_f_a_state_that_misses_is_refused() {
    for state in ["spent", "expired", "dGFtcGVyZWQ"] {
        let body = tools_call(
            "fs_confirm",
            json!({}),
            json!({"requestState": state, "inputResponses": {"ok": {"action": "accept"}}}),
            json!({"elicitation": {}}),
        );
        post(kernel("alice"), &body, &[], &[], 400);
    }
}

// (c) a retry by another verified subject misses (LK_CALLER) and (e) two concurrent retries resume exactly one
// are the host ledger's (`busbar-plugin-test/tests/c_mcp_ask.rs`: the record store's scoping and the COMMIT
// race are core's); (g) the image declares no signing domain: describe has none (`describe_tests`).

// ---- C-MCP-ARGGUARD (IF section 14, round 16) ----

/// A call whose arguments name a metadata endpoint, an internal host and an obfuscated address never reaches the
/// member: the plane states one JUDGE per destination and the verdicts refuse the call (the tool error, 200 of
/// the JSON-RPC result carrying `isError` with today's text; the member's scripted answer stays unread).
#[test]
fn c_mcp_argguard_a_refused_destination_never_reaches_the_member() {
    for url in [
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5:8080/x",
        "http://0x7f000001/x",
    ] {
        let body = tools_call("fs_read_file", json!({"url": url}), json!({}), json!({}));
        let mut needs = kernel("alice");
        needs.deny(url);
        post(
            needs,
            &body,
            &[&[br#"{"jsonrpc":"2.0","id":1,"result":{}}"#]],
            &[],
            200,
        );
    }
}

/// A public destination passes: the call reaches the member and its answer is the client's.
#[test]
fn c_mcp_argguard_b_a_public_destination_reaches_the_member() {
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/readme"}),
        json!({}),
        json!({}),
    );
    post(
        kernel("alice"),
        &body,
        &[&[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#]],
        &[],
        200,
    );
}

// ---- C-MCP-CHANNEL (IF section 14, round 18) ----

/// (b) a stdio member's `sampling/createMessage` while call A is outstanding reaches A's session and does not
/// complete A: the plane answers the caller `input_required` with the child's request verbatim under its own id
/// and a requestState (200), and the session waits for the caller's retry. The kernel's channel script is the
/// child: it answers the greeting, takes the call, then asks.
#[test]
fn c_mcp_channel_b_a_childs_sampling_ask_is_relayed_to_the_caller() {
    let mut needs = kernel("alice");
    needs.channel(
        "kid",
        "kid",
        ConnScript::new()
            .expect(br#"{"jsonrpc":"2.0","id":"1.0","method":"initialize","params":{}}"#)
            .reply(br#"{"jsonrpc":"2.0","id":"1.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#)
            .reply(br#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":9}}"#),
    );
    let body = tools_call("kid_work", json!({}), json!({}), json!({"sampling": {}}));
    post(needs, &body, &[], &[], 200);
}

/// (c) the same ask with no call outstanding writes the plane's fallback to the child (core's side); an ask
/// the operator never granted is refused on the child's input and the call goes on to its answer.
#[test]
fn c_mcp_channel_c_an_ungranted_ask_is_refused_on_the_childs_input() {
    let mut needs = kernel("alice");
    needs.channel(
        "kid",
        "kid",
        ConnScript::new()
            .expect(br#"{"jsonrpc":"2.0","id":"1.0","method":"initialize","params":{}}"#)
            .reply(br#"{"jsonrpc":"2.0","id":"1.0","result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#)
            .reply(br#"{"jsonrpc":"2.0","id":8,"method":"roots/list"}"#)
            .reply(br#"{"jsonrpc":"2.0","id":"1.1","result":{"content":[]}}"#),
    );
    let body = tools_call("kid_work", json!({}), json!({}), json!({"sampling": {}}));
    post(needs, &body, &[], &[], 200);
}

// (a) DX_BROADCAST fan-out over listening sessions needs `subscriptions/listen` (Left 3, not ported);
// (d) the decode FAULT arms are core's decode of this plane's DEMUX (`c_mcp_channel.rs` core arms).

// ---- C-LINE-CARRIER (section 12.23): the stateless dispatch the port serves ----

/// (a, stateless) a `tools/call` line on the carrier is answered as one line (no HTTP status beyond 200).
#[test]
fn c_line_carrier_a_a_tools_call_line_is_one_answer_line() {
    let body = tools_call(
        "fs_read_file",
        json!({"url": "https://example.com/a"}),
        json!({}),
        json!({}),
    );
    run(
        kernel("alice"),
        &identity("alice"),
        ROUTE_LINE,
        7,
        &body,
        &[&[br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#]],
        &[],
        200,
    );
}

// ---- C-MCP-TASKS, C-MCP-CONNECT: not ported (handoff Left 2 and 6) ----

#[test]
#[ignore = "owner: W1-P-PLANE-MCP tasks slice (Left 2): SEP-2663 verbs onto records, the run claim, the runner"]
fn c_mcp_tasks_a_cancel_on_another_node_stops_the_runner() {
    todo!("owner: W1-P-PLANE-MCP tasks slice (C-MCP-TASKS two-replica arm (a)-(f))")
}

#[test]
#[ignore = "owner: W1-P-PLANE-MCP connect slice (Left 6): the oauth connection routes and the connect redirect"]
fn c_mcp_connect_a_a_granted_caller_reaches_the_member_with_its_token() {
    todo!("owner: W1-P-PLANE-MCP connect slice (C-MCP-CONNECT)")
}
