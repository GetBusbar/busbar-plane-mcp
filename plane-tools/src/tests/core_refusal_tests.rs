// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `render(RENDER_REFUSAL)` (CF8-MCP-ERRID): core's refusal of a request whose session the plane
//! opened is rendered as the error answering that request, its id echoed (JSON-RPC 2.0 section 5;
//! the MCP kit's `wire-schema-valid` and `sep-2575-http-server-error-jsonrpc-id`). The id is null
//! only where it could not be read.

use super::*;
use busbar_plugin_abi::records::Reply;

/// RENDER_REFUSAL's arg as core writes it: one REFUSAL (502, the request failed), then the request
/// body core lends, when it lends one.
fn arg(body: Option<&[u8]>) -> Vec<u8> {
    let mut arg = Reply::new();
    arg.put_pod_tail(
        tag::REFUSAL,
        &RefusalRec {
            status: 502,
            code: busbar_plugin_abi::fail::failed::F_INTERNAL,
        },
        b"the request failed",
    )
    .unwrap();
    if let Some(body) = body {
        arg.put(tag::BODY, body).unwrap();
    }
    arg.as_bytes().to_vec()
}

/// The rendered error's status and body text.
fn rendered(body: Option<&[u8]>) -> (u32, String) {
    let (status, bytes) = core_refusal(&arg(body));
    (status, String::from_utf8(bytes).unwrap())
}

#[test]
fn a_refused_request_is_answered_by_its_own_id() {
    let (status, body) = rendered(Some(
        br#"{"jsonrpc":"2.0","id":401,"method":"tools/call","params":{"name":"t"}}"#,
    ));
    assert_eq!(status, 502);
    assert!(body.contains(r#""id":401"#), "{body}");
    assert!(body.contains(r#""message":"the request failed""#), "{body}");

    // A string id, as written, from a body with whitespace in it.
    let (_, body) = rendered(Some(
        b"{ \"method\" : \"prompts/get\",\n \"id\" : \"r-7\", \"jsonrpc\":\"2.0\" }",
    ));
    assert!(body.contains(r#""id":"r-7""#), "{body}");
}

#[test]
fn the_id_is_null_only_where_it_cannot_be_read() {
    for body in [
        None,
        Some(&br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#[..]),
        Some(&br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#[..]),
        Some(&br#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#[..]),
        Some(&br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#[..]),
        Some(&b"not json"[..]),
    ] {
        let (_, rendered) = rendered(body);
        assert!(rendered.contains(r#""id":null"#), "{body:?}: {rendered}");
    }
}
