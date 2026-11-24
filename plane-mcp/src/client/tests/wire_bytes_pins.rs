// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BYTES LANE O1e's FILES WRITE AND THE ANSWERS THEY READ (the JSON-value swap: STATUS-o1
//! "O1b lanes"). Every writer in `client/` and `codec` is pinned by its exact output, and every
//! reader by what it makes of the awkward documents (a duplicate key, a number's spelling, an
//! escape, an id of another type). The expected text is what the code wrote and read BEFORE the
//! swap; a replacement that changes one byte fails here. Only the small adapters at the top know
//! the signatures, so a type change edits them and never an expected value.

use crate::client::compat::{offered_revision, probe_outcome, stateless_outcome};
use crate::client::jsonrpc::{
    parse_response_id, tools_list, tools_list_id, tools_list_page, AdvertisedCaps, OutboundRequest,
    RpcOutcome,
};
use crate::client::peer::ServerRequestVerb;
use crate::client::peer::{answer, classify, method_not_found, refused, ServerMessage};
use crate::raw::Raw;
use crate::revision::Revision;
use busbar_contract::json::Value;

// ---- adapters: the only lines that name a signature ------------------------------------------

fn initialize_request(
    template: &OutboundRequest,
    url: &str,
    asked: Revision,
    client_version: &str,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    crate::client::compat::initialize_request(&mut out, template, url, asked, client_version);
    out
}

fn initialized_notification(
    template: &OutboundRequest,
    url: &str,
    revision: Revision,
    session: Option<&str>,
) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    crate::client::compat::initialized_notification(&mut out, template, url, revision, session);
    out
}

fn raw(text: &str) -> Raw {
    Raw::of(&crate::codec::wire_json::parse(text.as_bytes()).expect("the fixture is JSON"))
}

fn key(tool: &str) -> crate::identity::ToolKey<'_> {
    let server = crate::identity::ServerId::new("fs").expect("server id");
    crate::identity::ToolKey::new(server, tool).expect("tool key")
}

fn call(
    arguments: &str,
    id: &str,
    advertise: AdvertisedCaps,
    continuation: Option<&str>,
) -> OutboundRequest {
    let continuation = continuation.map(raw);
    let mut out = OutboundRequest::default();
    crate::client::jsonrpc::tools_call_id(
        &mut out,
        &crate::client::jsonrpc::ToolsCall {
            url: "https://mcp.example/fs",
            key: &key("read_file"),
            arguments: &raw(arguments),
            request_id: &raw(id),
            authorization: Some("tok"),
            advertise,
            continuation: continuation.as_ref(),
        },
    );
    out
}

fn id_value(id: &str) -> Value {
    crate::codec::wire_json::parse(id.as_bytes()).unwrap()
}

fn list(id: &str) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    tools_list_id(
        &mut out,
        "https://mcp.example/fs",
        &id_value(id),
        Some("tok"),
    );
    out
}

fn numbered_list(id: u64) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    tools_list(&mut out, "https://mcp.example/fs", id, Some("tok"));
    out
}

fn page(id: &str, cursor: &str) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    tools_list_page(&mut out, "https://mcp.example/fs", &id_value(id), cursor);
    out
}

fn response(body: &str, sent: &str) -> String {
    match parse_response_id(body.as_bytes(), &id_value(sent)) {
        RpcOutcome::Result(result) => format!("Result {}", text(&result)),
        RpcOutcome::Error { code, message } => format!("Error {code} {message}"),
        RpcOutcome::InputRequired { kind } => format!("InputRequired {kind:?}"),
        RpcOutcome::Malformed(reason) => format!("Malformed {reason}"),
        RpcOutcome::Uncorrelated(reason) => format!("Uncorrelated {reason}"),
    }
}

fn classified(line: &str) -> String {
    match classify(line.as_bytes()) {
        None => "None".to_string(),
        Some(ServerMessage::Notification(n)) => format!("Notification {n:?}"),
        Some(ServerMessage::UnknownNotification(m)) => format!("UnknownNotification {m}"),
        Some(ServerMessage::Request { id, verb }) => {
            format!("Request {} {verb:?}", text(&id))
        }
        Some(ServerMessage::UnknownRequest { id, method }) => {
            format!("UnknownRequest {} {method}", text(&id))
        }
    }
}

fn answered(id: &str, verb: ServerRequestVerb, sampling: bool) -> Option<String> {
    let grants = crate::client::jsonrpc::ServerRequestGrants {
        sampling,
        elicitation: false,
        roots: false,
    };
    answer(&raw(id), verb, &grants, "fs").map(|reply| String::from_utf8_lossy(&reply).into_owned())
}

fn refusal(id: &str) -> String {
    String::from_utf8_lossy(&refused(&raw(id), "ask_unattributed", "no \"call\"\n")).into_owned()
}

fn unknown(id: &str) -> String {
    String::from_utf8_lossy(&method_not_found(&raw(id), "x/\u{e9}")).into_owned()
}

fn mirror(body: &str) -> String {
    let mut fields = crate::client::jsonrpc::Headers::default();
    crate::codec::mirrored(body.as_bytes(), &mut fields);
    fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn lowered(request: &OutboundRequest, id: Option<u64>, revision: Revision) -> String {
    let mut out = OutboundRequest::default();
    crate::client::compat::lower_request(
        &mut out,
        request,
        "https://mcp.example/m",
        revision,
        Some("sid"),
        id,
    );
    format!(
        "{} {:?} {}",
        out.url,
        out.headers.iter().collect::<Vec<_>>(),
        String::from_utf8_lossy(&out.body)
    )
}

fn shown(request: &OutboundRequest) -> String {
    format!(
        "{} {:?} {}",
        request.url,
        request.headers.iter().collect::<Vec<_>>(),
        String::from_utf8_lossy(&request.body)
    )
}

fn stateless(body: &str) -> OutboundRequest {
    let mut out = OutboundRequest::default();
    crate::client::jsonrpc::envelope(
        &mut out,
        "https://mcp.example/fs",
        "tools/call",
        Some("read_file"),
        crate::codec::wire_json::parse(body.as_bytes())
            .map(|v| crate::codec::json(&v))
            .unwrap_or_else(|_| body.as_bytes().to_vec()),
        Some("tok"),
    );
    out
}

const GOLDEN: &str = include_str!("wire_bytes_pins.golden");

fn text(value: &impl serde::Serialize) -> String {
    String::from_utf8_lossy(&crate::codec::json(value)).into_owned()
}

/// The cases of one test, and the ones that differ from the golden file.
#[derive(Default)]
struct Pins(Vec<String>);

impl Pins {
    fn check(&mut self, what: &str, actual: &str) {
        let line = format!("{what} => {actual:?}");
        if !GOLDEN.lines().any(|golden| golden == line) {
            self.0.push(line);
        }
    }

    fn done(self) {
        assert!(
            self.0.is_empty(),
            "differs from the golden file:\n{}",
            self.0.join("\n")
        );
    }
}

// ---- the pins --------------------------------------------------------------------------------

const ALL: AdvertisedCaps = AdvertisedCaps {
    roots: true,
    sampling: true,
    elicitation: true,
    progress: true,
};

#[test]
fn pin_tools_call_bytes() {
    let mut p = Pins::default();
    let args = r#"{ "z": 1, "a": [true, null, 2.5], "m": {"q": "\"\\\n\u0001\u00e9\/"}, "a": 9 }"#;
    p.check(
        "all capabilities, a progress token, both continuation members, a number id",
        &shown(&call(
            args,
            "7",
            ALL,
            Some(r#"{"requestState":"s","inputResponses":{"x":1e+400,"a":"b"},"other":1}"#),
        )),
    );
    p.check(
        "no capabilities, a string id, a progress token, no continuation",
        &shown(&call(
            args,
            r#""t-\u00e9\"1""#,
            AdvertisedCaps {
                progress: true,
                ..AdvertisedCaps::default()
            },
            None,
        )),
    );
    p.check(
        "roots only, requestState only",
        &shown(&call(
            "{}",
            "0",
            AdvertisedCaps {
                roots: true,
                ..AdvertisedCaps::default()
            },
            Some(r#"{"requestState":"sealed"}"#),
        )),
    );
    p.check(
        "an object id, a non-object argument, an empty continuation",
        &shown(&call(r#""text""#, r#"{"b":1,"a":2}"#, ALL, Some("{}"))),
    );
    p.check(
        "a big integer id and exact number arguments",
        &shown(&call(
            r#"{"n":18446744073709551617,"e":1e+400,"f":0.1000}"#,
            "18446744073709551615",
            AdvertisedCaps::default(),
            None,
        )),
    );
    p.done();
}

#[test]
fn pin_tools_list_bytes() {
    let mut p = Pins::default();
    p.check("a number id", &shown(&numbered_list(3)));
    p.check("a string id", &shown(&list(r#""a\"b""#)));
    p.check(
        "a page after the first",
        &shown(&page("4", "cur\"sor\n\u{e9}")),
    );
    p.done();
}

#[test]
fn pin_initialize_and_lowering_bytes() {
    let mut p = Pins::default();
    let template = stateless(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"z":1,"a":{"y":2,"x":[1,2]}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"roots":{},"extensions":{"io.modelcontextprotocol/ui":{"mimeTypes":["text/html;profile=mcp-app","x/y"]}}},"progressToken":3}}}"#,
    );
    p.check(
        "initialize carrying the apps extension the template declares",
        &shown(&initialize_request(
            &template,
            "https://mcp.example/i",
            Revision::R2025_11_25,
            "1.6.0",
        )),
    );
    let plain = stateless(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"x","_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}}"#,
    );
    p.check(
        "initialize with no apps extension",
        &shown(&initialize_request(
            &plain,
            "https://mcp.example/i",
            Revision::R2025_06_18,
            "1.6.0",
        )),
    );
    p.check(
        "initialize over a body that is not JSON",
        &shown(&initialize_request(
            &stateless("nope"),
            "https://mcp.example/i",
            Revision::R2024_11_05,
            "1.6.0",
        )),
    );
    p.check(
        "initialized notification",
        &shown(&initialized_notification(
            &template,
            "https://mcp.example/i",
            Revision::R2025_11_25,
            Some("s1"),
        )),
    );
    p.check(
        "lowered with a new id",
        &lowered(&template, Some(9), Revision::R2025_06_18),
    );
    p.check(
        "lowered, id kept",
        &lowered(&template, None, Revision::R2024_11_05),
    );
    p.check(
        "lowered, a null progress token stays and an empty _meta goes",
        &lowered(
            &stateless(r#"{"jsonrpc":"2.0","id":5,"method":"m","params":{"_meta":{"progressToken":null,"io.modelcontextprotocol/protocolVersion":"v"}}}"#),
            Some(2),
            Revision::R2025_11_25,
        ),
    );
    p.check(
        "lowered, an _meta that is not an object stays",
        &lowered(
            &stateless(r#"{"jsonrpc":"2.0","id":5,"method":"m","params":{"_meta":"x"}}"#),
            Some(2),
            Revision::R2025_11_25,
        ),
    );
    p.check(
        "lowered, unsorted and duplicated keys are written sorted, the last duplicate winning",
        &lowered(
            &stateless(r#"{"params":{"b":1,"a":2},"method":"m","id":1,"id":4,"jsonrpc":"2.0"}"#),
            None,
            Revision::R2025_11_25,
        ),
    );
    p.check(
        "lowered, a body that is not JSON is written as null",
        &lowered(&stateless("nope"), Some(2), Revision::R2025_11_25),
    );
    p.check(
        "lowered, an array body is untouched",
        &lowered(&stateless("[1,2]"), Some(2), Revision::R2025_11_25),
    );
    p.check(
        "lowered, a request without an id gains one",
        &lowered(
            &stateless(r#"{"jsonrpc":"2.0","method":"m","params":{"a":1}}"#),
            Some(6),
            Revision::R2025_11_25,
        ),
    );
    p.done();
}

#[test]
fn pin_what_the_answers_make_of_awkward_documents() {
    let mut p = Pins::default();
    for (what, body, sent) in [
        (
            "a result with unsorted keys, a duplicate, escapes and exact numbers",
            r#"{"jsonrpc":"2.0","id":1,"result":{"z":1,"a":[{"y":1,"x":2}],"a":"\u00e9\/\n","n":18446744073709551617,"e":1e+400,"f":0.1000}}"#,
            "1",
        ),
        (
            "a null result",
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            "1",
        ),
        (
            "a duplicate result member",
            r#"{"jsonrpc":"2.0","id":1,"result":{"a":1},"result":{"b":2}}"#,
            "1",
        ),
        (
            "a spaced result",
            "{ \"jsonrpc\" : \"2.0\" , \"id\" : 1 , \"result\" : [ 1 , 2 ] }",
            "1",
        ),
        (
            "the id 1.0 answers 1",
            r#"{"jsonrpc":"2.0","id":1.0,"result":{}}"#,
            "1",
        ),
        (
            "the id 1e0 answers 1",
            r#"{"jsonrpc":"2.0","id":1e0,"result":{}}"#,
            "1",
        ),
        (
            "the id 10e-1 answers 1",
            r#"{"jsonrpc":"2.0","id":10e-1,"result":{}}"#,
            "1",
        ),
        (
            "the id 0.0 answers 0",
            r#"{"jsonrpc":"2.0","id":0.0,"result":{}}"#,
            "0",
        ),
        (
            "the id -0 answers 0",
            r#"{"jsonrpc":"2.0","id":-0,"result":{}}"#,
            "0",
        ),
        (
            "a zero with a huge exponent answers 0",
            r#"{"jsonrpc":"2.0","id":0e99999999999999999999999999999999999999999,"result":{}}"#,
            "0",
        ),
        (
            "a huge id answers itself",
            r#"{"jsonrpc":"2.0","id":1e99999999999999999999999999999999999999999,"result":{}}"#,
            "1e99999999999999999999999999999999999999999",
        ),
        (
            "a huge id is not 1",
            r#"{"jsonrpc":"2.0","id":1e99999999999999999999999999999999999999999,"result":{}}"#,
            "1",
        ),
        (
            "the id 27 is not 28",
            r#"{"jsonrpc":"2.0","id":27,"result":{}}"#,
            "28",
        ),
        (
            "a string id answers its string",
            r#"{"jsonrpc":"2.0","id":"a\u0062","result":{}}"#,
            r#""ab""#,
        ),
        (
            "a string id is not a number",
            r#"{"jsonrpc":"2.0","id":"1","result":{}}"#,
            "1",
        ),
        (
            "a number id is not a string",
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            r#""1""#,
        ),
        (
            "a null id",
            r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
            "1",
        ),
        ("no id", r#"{"jsonrpc":"2.0","result":{}}"#, "1"),
        (
            "a boolean id",
            r#"{"jsonrpc":"2.0","id":true,"result":{}}"#,
            "1",
        ),
        (
            "a duplicate id, the last wins",
            r#"{"jsonrpc":"2.0","id":2,"id":1,"result":{}}"#,
            "1",
        ),
        (
            "an object id",
            r#"{"jsonrpc":"2.0","id":{"a":1},"result":{}}"#,
            "1",
        ),
        (
            "jsonrpc 1.0",
            r#"{"jsonrpc":"1.0","id":1,"result":{}}"#,
            "1",
        ),
        ("no jsonrpc", r#"{"id":1,"result":{}}"#, "1"),
        (
            "jsonrpc escaped",
            r#"{"jsonrpc":"2\u002e0","id":1,"result":{}}"#,
            "1",
        ),
        (
            "both result and error",
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"m"}}"#,
            "1",
        ),
        (
            "result and a null error",
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#,
            "1",
        ),
        ("neither", r#"{"jsonrpc":"2.0","id":1}"#, "1"),
        ("not an object", "[1]", "1"),
        ("not JSON", "nope", "1"),
        (
            "trailing bytes",
            r#"{"jsonrpc":"2.0","id":1,"result":{}} x"#,
            "1",
        ),
        (
            "an error",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no \"such\""}}"#,
            "1",
        ),
        (
            "an error code 1e2",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":1e2,"message":"m"}}"#,
            "1",
        ),
        (
            "an error code 100.0",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":100.0,"message":"m"}}"#,
            "1",
        ),
        (
            "an error code a string",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":"x","message":"m"}}"#,
            "1",
        ),
        (
            "an error code missing",
            r#"{"jsonrpc":"2.0","id":1,"error":{"message":"m"}}"#,
            "1",
        ),
        (
            "an error code beyond i64",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775808,"message":"m"}}"#,
            "1",
        ),
        (
            "an error code i64 min",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-9223372036854775808,"message":"m"}}"#,
            "1",
        ),
        (
            "an error without a message",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":5,"data":{"b":1,"a":[1]}}}"#,
            "1",
        ),
        (
            "an error whose message is a number",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":5,"message":7}}"#,
            "1",
        ),
        (
            "an error that is not an object",
            r#"{"jsonrpc":"2.0","id":1,"error":"boom"}"#,
            "1",
        ),
        (
            "a non-conforming error object past 512 characters",
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":5,"message":null,"data":"{}"}}}}"#,
                "x".repeat(600)
            ),
            "1",
        ),
        (
            "an error message past 512 characters",
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":5,"message":"{}"}}}}"#,
                "x".repeat(600)
            ),
            "1",
        ),
        (
            "an input-required result by resultType",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"roots/list"},"b":{"method":"elicitation/create"}}}}"#,
            "1",
        ),
        (
            "an input-required result by type, sampling",
            r#"{"jsonrpc":"2.0","id":1,"result":{"type":"input_required","inputRequests":{"a":{"method":"sampling/createMessage"}}}}"#,
            "1",
        ),
        (
            "an input-required result naming nothing",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required"}}"#,
            "1",
        ),
        (
            "an input-required result with an unknown method",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"x"},"b":{}}}}"#,
            "1",
        ),
        (
            "an input-required result whose requests are not an object",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":[1]}}"#,
            "1",
        ),
        (
            "a result of another resultType",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}"#,
            "1",
        ),
        (
            "a duplicate resultType, the last wins",
            r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","resultType":"x"}}"#,
            "1",
        ),
    ] {
        p.check(what, &response(body, sent));
    }
    p.done();
}

#[test]
fn pin_what_a_child_sends() {
    let mut p = Pins::default();
    for (what, line) in [
        ("a response", r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
        (
            "an error response",
            r#"{"jsonrpc":"2.0","id":1,"error":{}}"#,
        ),
        (
            "an error null still a response",
            r#"{"jsonrpc":"2.0","id":1,"error":null,"method":"ping"}"#,
        ),
        (
            "a notification",
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
        ),
        (
            "a notification with a null id",
            r#"{"jsonrpc":"2.0","id":null,"method":"notifications/message"}"#,
        ),
        (
            "an unknown notification",
            r#"{"jsonrpc":"2.0","method":"x/y"}"#,
        ),
        (
            "an escaped method",
            r#"{"jsonrpc":"2.0","id":3,"method":"pi\u006eg"}"#,
        ),
        (
            "ping with a number id",
            r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
        ),
        (
            "ping with the id 1.0",
            r#"{"jsonrpc":"2.0","id":1.0,"method":"ping"}"#,
        ),
        (
            "ping with a string id",
            r#"{"jsonrpc":"2.0","id":"a\u0041\n\/","method":"ping"}"#,
        ),
        (
            "ping with a null id",
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        ),
        (
            "ping with an object id",
            r#"{"jsonrpc":"2.0","id":{"b":1,"a":[2,1e+400]},"method":"ping"}"#,
        ),
        (
            "a duplicate id, the last wins",
            r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"roots/list"}"#,
        ),
        (
            "a duplicate method, the last wins",
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"x/y"}"#,
        ),
        (
            "an unknown request",
            r#"{"jsonrpc":"2.0","id":5,"method":"totally/unknown","params":{}}"#,
        ),
        (
            "sampling",
            r#"{"jsonrpc":"2.0","id":"s","method":"sampling/createMessage","params":{"a":1}}"#,
        ),
        (
            "elicitation",
            r#"{"jsonrpc":"2.0","id":2,"method":"elicitation/create"}"#,
        ),
        (
            "a method that is not a string",
            r#"{"jsonrpc":"2.0","id":2,"method":5}"#,
        ),
        ("no method", r#"{"jsonrpc":"2.0","id":2}"#),
        ("not an object", "[1]"),
        ("not JSON", "nope"),
    ] {
        p.check(what, &classified(line));
    }
    for (what, id, verb, sampling) in [
        ("ping, number", "9", ServerRequestVerb::Ping, false),
        (
            "ping, string with escapes",
            r#""a\u0041\n""#,
            ServerRequestVerb::Ping,
            false,
        ),
        (
            "ping, an object id",
            r#"{"b":1,"a":2}"#,
            ServerRequestVerb::Ping,
            false,
        ),
        ("ping, null", "null", ServerRequestVerb::Ping, false),
        ("ungranted roots", "3", ServerRequestVerb::RootsList, false),
        (
            "ungranted sampling",
            r#""q""#,
            ServerRequestVerb::SamplingCreateMessage,
            false,
        ),
        (
            "granted sampling",
            "3",
            ServerRequestVerb::SamplingCreateMessage,
            true,
        ),
        (
            "ungranted elicitation",
            "1.0",
            ServerRequestVerb::ElicitationCreate,
            false,
        ),
    ] {
        p.check(what, &format!("{:?}", answered(id, verb, sampling)));
    }
    for id in ["5", r#""x\"y""#, "null", r#"{"b":1,"a":2}"#, "1e+400"] {
        p.check(&format!("a refusal under {id}"), &refusal(id));
        p.check(&format!("method not found under {id}"), &unknown(id));
    }
    p.done();
}

#[test]
fn pin_what_the_body_implies() {
    let mut p = Pins::default();
    for (what, body) in [
        (
            "a call",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#,
        ),
        (
            "a logging level asks for a stream",
            r#"{"method":"tools/list","params":{"_meta":{"io.busbar/loggingLevel":"debug"}}}"#,
        ),
        (
            "a progress token asks for a stream",
            r#"{"method":"tools/list","params":{"_meta":{"progressToken":0}}}"#,
        ),
        (
            "a null progress token does not",
            r#"{"method":"tools/list","params":{"_meta":{"progressToken":null}}}"#,
        ),
        (
            "an empty version is not stated",
            r#"{"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":""}}}"#,
        ),
        (
            "a version that is not a string",
            r#"{"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":7}}}"#,
        ),
        (
            "a resource",
            r#"{"method":"resources/read","params":{"uri":"ui://a b/é"}}"#,
        ),
        (
            "a task",
            r#"{"method":"tasks/get","params":{"taskId":"t=1?"}}"#,
        ),
        (
            "a name that is not a string",
            r#"{"method":"tools/call","params":{"name":5}}"#,
        ),
        (
            "a method that is not a string",
            r#"{"method":5,"params":{"name":"x"}}"#,
        ),
        ("no params", r#"{"method":"tools/call"}"#),
        (
            "a duplicate method, the last wins",
            r#"{"method":"tools/list","method":"tools/call","params":{"name":"n"}}"#,
        ),
        (
            "a duplicate params, the last wins",
            r#"{"method":"tools/call","params":{"name":"a"},"params":{"name":"b"}}"#,
        ),
        (
            "an escaped key",
            r#"{"method":"tools/call","params":{"n\u0061me":"esc"}}"#,
        ),
        (
            "an unknown method",
            r#"{"method":"x/y","params":{"name":"n"}}"#,
        ),
        ("not an object", "[1]"),
    ] {
        p.check(what, &mirror(body));
    }
    p.done();
}

#[test]
fn pin_the_ladder_readings() {
    let mut p = Pins::default();
    for (what, status, body) in [
        ("empty 400", 400_u16, ""),
        (
            "404 method not found",
            404,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"m"}}"#,
        ),
        (
            "404 with a duplicate error",
            404,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m"},"error":{"code":-32601,"message":"m"}}"#,
        ),
        (
            "404 with the code as -32601.0",
            404,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601.0,"message":"m"}}"#,
        ),
        (
            "404 with the code as -3.2601e4",
            404,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-3.2601e4,"message":"m"}}"#,
        ),
        (
            "404 with a result too",
            404,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32601,"message":"m"}}"#,
        ),
        (
            "404 with no message",
            404,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601}}"#,
        ),
        (
            "404 with jsonrpc 1.0",
            404,
            r#"{"jsonrpc":"1.0","id":1,"error":{"code":-32601,"message":"m"}}"#,
        ),
        (
            "200 header mismatch",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"m"}}"#,
        ),
        (
            "200 unsupported version",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"m"}}"#,
        ),
        (
            "200 invalid request",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"m"}}"#,
        ),
        (
            "200 invalid params",
            200,
            r#"{"error":{"code":-32602,"message":"m"}}"#,
        ),
        (
            "200 a named session",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":" Server not initialized. "}}"#,
        ),
        (
            "200 a named session, escaped",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"missing\u0020session id"}}"#,
        ),
        (
            "200 an error that is not an object",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":5}"#,
        ),
        (
            "200 a duplicate error, the last wins",
            200,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"x"},"error":{"code":-32000,"message":"not initialized"}}"#,
        ),
        (
            "200 a result",
            200,
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        ),
        ("200 not JSON", 200, "nope"),
        ("500", 500, ""),
        ("401", 401, ""),
    ] {
        p.check(
            what,
            &format!(
                "{:?} {:?}",
                stateless_outcome(status, body.as_bytes()),
                probe_outcome(status, body.as_bytes())
            ),
        );
    }
    for (what, body) in [
        (
            "an offer",
            r#"{"jsonrpc":"2.0","id":9007199254740991,"result":{"protocolVersion":"2025-06-18"}}"#,
        ),
        (
            "an offer under the id 9007199254740991.0",
            r#"{"jsonrpc":"2.0","id":9007199254740991.0,"result":{"protocolVersion":"2025-06-18"}}"#,
        ),
        (
            "an escaped version",
            r#"{"jsonrpc":"2.0","id":9007199254740991,"result":{"protocolVersion":"2025\u002d06-18"}}"#,
        ),
        (
            "a version that is not a string",
            r#"{"jsonrpc":"2.0","id":9007199254740991,"result":{"protocolVersion":20250618}}"#,
        ),
        (
            "a duplicate result, the last wins",
            r#"{"jsonrpc":"2.0","id":9007199254740991,"result":{"protocolVersion":"x"},"result":{"protocolVersion":"2024-11-05"}}"#,
        ),
        (
            "no result",
            r#"{"jsonrpc":"2.0","id":9007199254740991,"error":{"code":1,"message":"m"}}"#,
        ),
    ] {
        p.check(what, &format!("{:?}", offered_revision(body.as_bytes())));
    }
    p.done();
}
