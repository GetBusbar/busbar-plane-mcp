// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Actual Root → MCP trust failures. The CA is configured only on the named member.

use crate::root::door_steps::tests::{isolated_fixture_cases, isolated_fixture_done};
use crate::root::serve::plane_mcp_door::tool_door::{
    send, send_as, try_rig_tools, Rig, TlsToolServer, CALL,
};
use axum::http::StatusCode;
use busbar_contract::yaml::Value;
use busbar_contract::yaml::ValueExt as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

fn member(server: &TlsToolServer) -> Value {
    let mut tools = server.section();
    *tools.at_mut("fs").at_mut("allow_private") = Value::Bool(true);
    *tools.at_mut("fs").at_mut("tls") = busbar_contract::yaml::to_value(serde_json::json!({
        "ca_cert_pem": server.ca_pem,
    }))
    .unwrap();
    tools
}

async fn root_rig(instance: &'static str, port: u16, tools: Value) -> Result<Rig, String> {
    let rig = try_rig_tools(instance, port, tools).await?;
    assert!(
        rig.live.served_facts.need_trust.contains(&"settings.*.tls"),
        "the actual MCP descriptor must select member TLS settings"
    );
    Ok(rig)
}

async fn call(rig: &Rig, name: &str) -> serde_json::Value {
    let request = CALL.replace("fs_read_file", name);
    let (status, bytes) = tokio::time::timeout(
        Duration::from_secs(5),
        send_as(
            &rig.router,
            Some(&rig.bound_token()),
            &request,
            "tools/call",
            Some(name),
        ),
    )
    .await
    .expect("the actual MCP call settles within its existing request budget");
    assert_eq!(
        status,
        StatusCode::OK,
        "the tool result keeps its JSON-RPC response"
    );
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("a JSON-RPC answer");
    assert_eq!(body["id"], 30);
    assert!(rig.all_ended(), "the actual admitted unit retires");
    body
}

async fn refused_before_http(rig: &Rig, server: &mut TlsToolServer, name: &str) {
    let before = server.http_bytes.load(Ordering::SeqCst);
    let body = call(rig, name).await;
    assert_eq!(
        body["result"]["isError"], true,
        "TLS failure is a tool error: {body}"
    );
    assert_eq!(
        server.http_bytes.load(Ordering::SeqCst),
        before,
        "the rejected TLS policy must not send even partial HTTP bytes"
    );
    assert!(
        server.heard.try_recv().is_err(),
        "the rejected TLS policy must fail before any HTTP reaches the real server"
    );
}

async fn served(rig: &Rig) {
    let (status, bytes) = send(&rig.router, Some(&rig.bound_token()), CALL).await;
    assert_eq!(status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("a tool answer");
    assert_eq!(body["id"], 30);
    assert_eq!(body["result"]["content"][0]["text"], "from the server");
    assert!(rig.all_ended());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_ca_does_not_allow_missing_wrong_roots_or_a_wrong_spki() {
    const TEST: &str = concat!(
        module_path!(),
        "::member_ca_does_not_allow_missing_wrong_roots_or_a_wrong_spki"
    );
    let Some(case) = isolated_fixture_cases(TEST, &["missing", "wrong-root", "wrong-spki"]) else {
        return;
    };
    let _one = crate::root::PUBLISHING.lock().await;
    let mut server = TlsToolServer::member_ca_fixture("127.0.0.1", false, false).await;
    let other = TlsToolServer::member_ca_fixture("127.0.0.1", false, false).await;
    let (instance, tools) = match case.as_str() {
        "missing" => {
            let mut tools = server.section();
            *tools.at_mut("fs").at_mut("allow_private") = Value::Bool(true);
            ("member-ca-missing-root", tools)
        }
        "wrong-root" => {
            let mut tools = member(&server);
            *tools.at_mut("fs").at_mut("tls").at_mut("ca_cert_pem") =
                Value::Text(other.ca_pem.clone());
            ("member-ca-wrong-root", tools)
        }
        "wrong-spki" => {
            let mut tools = member(&server);
            *tools.at_mut("fs").at_mut("pin").at_mut("key") = Value::Text(other.pin.clone());
            ("member-ca-wrong-spki", tools)
        }
        _ => unreachable!(),
    };
    let rig = root_rig(instance, server.port, tools).await.unwrap();
    refused_before_http(&rig, &mut server, "fs_read_file").await;
    server.close().await;
    other.close().await;
    isolated_fixture_done(TEST, &case);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_ca_keeps_certificate_name_and_time_validation() {
    const TEST: &str = concat!(
        module_path!(),
        "::member_ca_keeps_certificate_name_and_time_validation"
    );
    let Some(case) = isolated_fixture_cases(TEST, &["wrong-name", "expired"]) else {
        return;
    };
    let _one = crate::root::PUBLISHING.lock().await;
    let (name, expired, instance) = match case.as_str() {
        "wrong-name" => ("wrong.invalid", false, "member-ca-wrong-name"),
        "expired" => ("127.0.0.1", true, "member-ca-expired-cert"),
        _ => unreachable!(),
    };
    let mut server = TlsToolServer::member_ca_fixture(name, expired, false).await;
    let rig = root_rig(instance, server.port, member(&server))
        .await
        .unwrap();
    refused_before_http(&rig, &mut server, "fs_read_file").await;
    server.close().await;
    isolated_fixture_done(TEST, &case);
}

/// A `cert_spki` PIN DOES NOT STAND IN FOR A CHAIN, AND THE CALL SAYS SO (design mcp-issuer §3.1,
/// §3.2, §4): a server serving a self-signed `CA:FALSE` leaf, pinned to that leaf's key, with no
/// `tls.ca_cert_pem`, is refused at its handshake. The tool error says busbar could not VERIFY the
/// tool list (the server answered the handshake; "could not reach" would be false) and carries the
/// connector's explanation that the certificate does not chain to a trusted root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_self_signed_server_without_its_root_is_refused_as_unverified_not_unreached() {
    let _one = crate::root::PUBLISHING.lock().await;
    let mut server = TlsToolServer::self_signed_fixture().await;
    let mut tools = server.section();
    tools["fs"]["allow_private"] = Value::Bool(true);
    let rig = root_rig("member-self-signed-no-root", server.port, tools)
        .await
        .unwrap();
    let before = server.http_bytes.load(Ordering::SeqCst);
    let body = call(&rig, "fs_read_file").await;
    assert_eq!(
        body["result"]["isError"], true,
        "TLS failure is a tool error: {body}"
    );
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.contains("could not verify its tool list"), "{body}");
    assert!(text.contains("does not chain"), "{body}");
    assert!(!text.contains("could not reach"), "{body}");
    assert_eq!(
        server.http_bytes.load(Ordering::SeqCst),
        before,
        "no HTTP byte reached the refused server"
    );
    server.close().await;
}

struct IdentityEnv {
    certificate: String,
    key: String,
}

impl IdentityEnv {
    fn new(server: &TlsToolServer) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let certificate = format!(
            "BUSBAR_MEMBER_TLS_NEGATIVE_CERT_{}_{}",
            std::process::id(),
            id
        );
        let key = format!(
            "BUSBAR_MEMBER_TLS_NEGATIVE_KEY_{}_{}",
            std::process::id(),
            id
        );
        std::env::set_var(&certificate, &server.client_cert_pem);
        std::env::set_var(&key, &server.client_key_pem);
        Self { certificate, key }
    }

    fn configure(&self, tools: &mut Value) {
        *tools.at_mut("fs").at_mut("client_identity") =
            busbar_contract::yaml::to_value(serde_json::json!({
                "cert": super::fill_reference(&self.certificate),
                "key": super::fill_reference(&self.key),
            }))
            .expect("ordinary identity secret references");
    }
}

impl Drop for IdentityEnv {
    fn drop(&mut self) {
        std::env::remove_var(&self.certificate);
        std::env::remove_var(&self.key);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_ca_preserves_mutual_tls_and_rejects_missing_or_untrusted_identity() {
    const TEST: &str = concat!(
        module_path!(),
        "::member_ca_preserves_mutual_tls_and_rejects_missing_or_untrusted_identity"
    );
    let Some(case) = isolated_fixture_cases(TEST, &["missing", "wrong", "valid"]) else {
        return;
    };
    let _one = crate::root::PUBLISHING.lock().await;
    let mut server = TlsToolServer::member_ca_fixture("127.0.0.1", false, true).await;
    let other = TlsToolServer::member_ca_fixture("127.0.0.1", false, true).await;
    let identity = match case.as_str() {
        "missing" => None,
        "wrong" => Some(IdentityEnv::new(&other)),
        "valid" => Some(IdentityEnv::new(&server)),
        _ => unreachable!(),
    };
    let mut tools = member(&server);
    if let Some(identity) = &identity {
        identity.configure(&mut tools);
    }
    let instance = match case.as_str() {
        "missing" => "member-ca-mtls-missing-identity",
        "wrong" => "member-ca-mtls-wrong-identity",
        "valid" => "member-ca-mtls-valid-companion",
        _ => unreachable!(),
    };
    let rig = root_rig(instance, server.port, tools).await.unwrap();
    if case == "valid" {
        served(&rig).await;
        assert!(server.client_presented.load(Ordering::SeqCst));
        assert!(
            server.heard.try_recv().is_ok(),
            "the live TLS peer observed actual HTTP"
        );
    } else {
        refused_before_http(&rig, &mut server, "fs_read_file").await;
        assert!(!server.client_presented.load(Ordering::SeqCst));
    }
    server.close().await;
    other.close().await;
    isolated_fixture_done(TEST, &case);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_ca_is_scoped_to_members_and_separately_built_root_owners() {
    const TEST: &str = concat!(
        module_path!(),
        "::member_ca_is_scoped_to_members_and_separately_built_root_owners"
    );
    if std::env::var("BUSBAR_TLS_OTHER_TEST").as_deref() == Ok(TEST) {
        let _one = crate::root::PUBLISHING.lock().await;
        let port = std::env::var("BUSBAR_TLS_OTHER_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let tools =
            busbar_contract::yaml::from_str(&std::env::var("BUSBAR_TLS_OTHER_TOOLS").unwrap())
                .unwrap();
        let other = root_rig("member-ca-isolation-other-owner", port, tools)
            .await
            .unwrap();
        let body = call(&other, "fs_read_file").await;
        assert_eq!(
            body["result"]["isError"], true,
            "TLS failure is a tool error: {body}"
        );
        println!("TLS-OTHER-OWNER-DONE {TEST}");
        return;
    }
    let _one = crate::root::PUBLISHING.lock().await;
    let mut server = TlsToolServer::member_ca_fixture("127.0.0.1", false, false).await;
    let mut tools = member(&server);
    *tools.at_mut("other") = server.section().at("fs").clone();
    *tools.at_mut("other").at_mut("allow_private") = Value::Bool(true);
    let first = root_rig("member-ca-isolation-first", server.port, tools)
        .await
        .unwrap();
    served(&first).await;
    assert!(server.heard.try_recv().is_ok());
    while server.heard.try_recv().is_ok() {}

    refused_before_http(&first, &mut server, "other_read_file").await;

    let mut untrusted = server.section();
    *untrusted.at_mut("fs").at_mut("allow_private") = Value::Bool(true);

    let before = server.http_bytes.load(Ordering::SeqCst);
    let port = server.port;
    let tools = busbar_contract::yaml::to_string(&untrusted).unwrap();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST.split_once("::").unwrap().1, "--nocapture"])
            .env("BUSBAR_TLS_OTHER_TEST", TEST)
            .env("BUSBAR_TLS_OTHER_PORT", port.to_string())
            .env("BUSBAR_TLS_OTHER_TOOLS", tools)
            .output()
            .expect("run the independent owner against the same live TLS peer")
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains(&format!("TLS-OTHER-OWNER-DONE {TEST}")),
        "the independent owner completed its assertions: {stdout}"
    );
    assert_eq!(
        server.http_bytes.load(Ordering::SeqCst),
        before,
        "the rejected TLS policy must not send even partial HTTP bytes"
    );
    assert!(
        server.heard.try_recv().is_err(),
        "the rejected TLS policy must fail before any HTTP reaches the real server"
    );
    served(&first).await;
    assert!(
        server.heard.try_recv().is_ok(),
        "the original owner remains usable"
    );
    server.close().await;
}

async fn read_host_http_response(
    conns: &dyn busbar_contract::conn::PollConns,
    owner: busbar_contract::conn::InstanceId,
    connection: busbar_contract::conn::ConnId,
) -> Result<(u32, Vec<u8>), busbar_contract::conn::ConnError> {
    use busbar_contract::conn::PieceKind;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut bytes = vec![0; 16 * 1024];
        let mut body = Vec::new();
        let mut status = None;
        loop {
            let piece =
                std::future::poll_fn(|cx| conns.poll_read(owner, connection, cx, &mut bytes))
                    .await?;
            match piece.kind {
                PieceKind::Fields => status = piece.status_code,
                PieceKind::Body => {
                    body.extend_from_slice(&bytes[..piece.len]);
                    if piece.end {
                        return Ok((status.expect("the HTTP head precedes its body"), body));
                    }
                }
                PieceKind::HookReply | PieceKind::Completion => {
                    panic!(
                        "the HTTP carrier delivered a non-HTTP response piece: {:?}",
                        piece.kind
                    );
                }
            }
        }
    })
    .await
    .expect("the real host-boundary HTTP exchange settles")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_ca_is_not_inherited_by_another_declared_need_on_the_same_connector() {
    use busbar_contract::abi::host::conn::connector::CAUSE_SECURITY;
    use busbar_contract::conn::{ConnError, NeedId, OpenDesc};
    use busbar_contract::transport::trust::Anchors;

    let _one = crate::root::PUBLISHING.lock().await;
    let mut server = TlsToolServer::member_ca_fixture("127.0.0.1", false, false).await;
    let tools = member(&server);
    let target = tools.at("fs").at("url").as_str().unwrap().to_string();
    let rig = root_rig("member-ca-need-boundary", server.port, tools)
        .await
        .unwrap();
    served(&rig).await;

    let row = crate::root::loader::dispatch::LinkedRow::of(
        crate::root::serve::plane_mcp_door::tool_door::line_door(),
    )
    .expect("the actual loaded MCP declaration");
    let statement = busbar_contract::abi::mechanism::rendering::read(&row.statement)
        .expect("the real MCP declaration reads");
    let (index, spec) = statement
        .needs
        .iter()
        .enumerate()
        .find(|(_, need)| {
            need.transport == "http"
                && need.target_from == "settings.*.url"
                && need.trust_from == "settings.*.tls"
        })
        .expect("the actual MCP HTTP member Need selects the structured TLS bundle");
    let actual_need = NeedId(u32::try_from(index).unwrap());
    let foreign_need = NeedId(u32::try_from(statement.needs.len()).unwrap());
    assert_ne!(actual_need, foreign_need);

    let binding = rig.plane.connection_binding();
    let owner = binding.owner();
    let declarations = rig
        .plane
        .conn_table()
        .expect("the actual Root connection table");
    let conns = &rig
        .live
        .reach
        .as_ref()
        .expect("the actual member reach")
        .conns;
    assert_eq!(
        std::sync::Arc::as_ptr(&declarations) as *const (),
        std::sync::Arc::as_ptr(conns) as *const (),
        "declarations and host reads use the SAME production Connector"
    );
    assert_eq!(declarations.declared(owner, actual_need), Some(Ok(())));
    assert_eq!(declarations.declared(owner, foreign_need), None);

    let fields: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let request = OpenDesc {
        target: &target,
        member: "fs",
        method: b"POST",
        head_target: b"/rpc",
        fields,
        body: busbar_contract::conn::Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        ),
        timeout_ms: 5_000,
        ..Default::default()
    };
    let actual = declarations
        .open_request(owner, actual_need, &request, true, 5_000)
        .expect("the same valid request opens on the actual configured Need");
    let (status, body) = read_host_http_response(conns.as_ref(), owner, actual)
        .await
        .expect("the member CA verifies the real peer on the actual Need");
    assert_eq!(status, 200);
    let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(answer["result"]["tools"].is_array());
    declarations
        .close(owner, actual)
        .expect("close the positive host exchange");
    assert!(server.heard.try_recv().is_ok());
    while server.heard.try_recv().is_ok() {}

    declarations
        .declare(owner, foreign_need, spec, None, None)
        .expect("the copied actual carrier Need is explicitly declared");
    conns
        .seal_reach(owner, foreign_need, "fs", &target, true)
        .expect("the control is independently authorized to reach loopback");
    conns
        .anchor(
            owner,
            foreign_need,
            "fs",
            &target,
            &Anchors {
                key_pin: Some(server.pin.clone()),
                private_reach: true,
                ..Default::default()
            },
        )
        .expect("the control has the same real peer SPKI but no member CA");
    assert_eq!(declarations.declared(owner, foreign_need), Some(Ok(())));
    let before = server.http_bytes.load(Ordering::SeqCst);
    let foreign = declarations
        .open_request(owner, foreign_need, &request, true, 5_000)
        .expect("the declared, reach-authorized control starts a real TLS exchange");
    assert_eq!(
        read_host_http_response(conns.as_ref(), owner, foreign).await,
        Err(ConnError::Refused),
        "a different Need cannot inherit the configured member's CA"
    );
    let cause = declarations
        .cause(owner, foreign)
        .expect("the real transport refusal");
    assert_eq!(
        cause.stage, CAUSE_SECURITY,
        "the failure is TLS, not undeclared reach"
    );
    assert_eq!(server.http_bytes.load(Ordering::SeqCst), before);
    assert!(server.heard.try_recv().is_err());
    declarations
        .close(owner, foreign)
        .expect("close the refused control");

    served(&rig).await;
    assert_eq!(binding.owner(), owner);
    server.close().await;
}
