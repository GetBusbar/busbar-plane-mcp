// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CALLER-CONNECTION VERBS, PURE: what `connections/authorize`, `connections/discover` and
//! `connections/revoke` require of a caller, the `CONNECT` intent they become, and what each answers from
//! core's reply. The grant itself (consent state, PKCE, the token exchange, refresh, revocation) is core's
//! custody (IF 12.12); the plane names only the configured upstream, never a client id or a user. The callback
//! and the refresh are core's too (`UpstreamAuth.connect_callback`, the caller-mode outbound), so
//! `connections/callback` and `connections/refresh` are not served here. The `Plane` impl (`session`) drives
//! these between its intents.

use busbar_contract::ids::OpClassId;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, ConnectAns};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use serde_json::{json, Value};

use crate::tool_ops::{OP_CONNECTION_AUTHORIZE, OP_CONNECTION_DISCOVER, OP_CONNECTION_REVOKE};
use crate::tools_config::McpOAuthCfg;

/// The three verbs, as the `CONNECT` operations they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    /// `connections/authorize`: begin consent; the answer is the redirect.
    Begin,
    /// `connections/discover`: is the caller's connection held and live.
    Status,
    /// `connections/revoke`: delete it.
    Revoke,
}

impl Verb {
    /// The `CONNECT` operation number.
    pub(crate) fn op(self) -> u32 {
        match self {
            Verb::Begin => plane::CONNECT_BEGIN,
            Verb::Status => plane::CONNECT_STATUS,
            Verb::Revoke => plane::CONNECT_REVOKE,
        }
    }
}

/// The verb an operation class is, if it is one.
pub(crate) fn verb_of(op: OpClassId) -> Option<Verb> {
    if op == OP_CONNECTION_AUTHORIZE {
        Some(Verb::Begin)
    } else if op == OP_CONNECTION_DISCOVER {
        Some(Verb::Status)
    } else if op == OP_CONNECTION_REVOKE {
        Some(Verb::Revoke)
    } else {
        None
    }
}

/// Why a verb is refused, in the old door's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denied {
    NoServer,
    NotConnectable,
    NoCaller,
    NotGranted,
    NoConsent,
    /// A connection is held already: revoke it before authorizing again.
    Connected,
    /// No live connection.
    Absent,
    /// Core refused, or answered a redirect with no URL.
    HostRefused,
}

impl Denied {
    /// The sentence the refusal carries.
    pub(crate) fn message(self) -> &'static str {
        match self {
            Denied::NoServer => "A configured server is required.",
            Denied::NotConnectable => "This member does not use per-user connections.",
            Denied::NoCaller => "An authenticated credential identity is required.",
            Denied::NotGranted => "The member is not granted to this caller.",
            Denied::NoConsent => "Explicit consent=true is required for the configured issuer, resource, client and scopes.",
            Denied::Connected => "Revoke the existing connection before authorizing again.",
            Denied::Absent => "The upstream connection is absent, expired, or revoked.",
            Denied::HostRefused => "The host refused the connection request.",
        }
    }
}

/// The server a verb names, when it is one the plane holds as caller-mode (`connectable`) and the caller is
/// authenticated. Checked before anything is asked of core.
pub(crate) fn precheck<'a>(
    params: Option<&'a Value>,
    connectable: bool,
    principal: &str,
) -> Result<&'a str, Denied> {
    let server = params
        .and_then(|p| p.get("server"))
        .and_then(Value::as_str)
        .ok_or(Denied::NoServer)?;
    if !connectable {
        return Err(Denied::NotConnectable);
    }
    if principal.is_empty() {
        return Err(Denied::NoCaller);
    }
    Ok(server)
}

/// What the grant check and the request leave: the member must be granted to the caller, and authorizing needs
/// the caller's explicit consent.
pub(crate) fn after_grant(verb: Verb, params: Option<&Value>, granted: bool) -> Result<(), Denied> {
    if !granted {
        return Err(Denied::NotGranted);
    }
    let consent = params
        .and_then(|p| p.get("consent"))
        .and_then(Value::as_bool);
    if verb == Verb::Begin && consent != Some(true) {
        return Err(Denied::NoConsent);
    }
    Ok(())
}

/// The `CONNECT` tail: the configured upstream's name, and nothing a caller wrote.
pub(crate) fn request_tail(server: &str) -> Result<Vec<u8>, Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::CN_UPSTREAM, server)?;
    Ok(tail.as_bytes().to_vec())
}

/// Core's answer to one `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    pub state: u32,
    /// BEGIN: where to send the caller.
    pub url: Option<String>,
}

/// The answer to `check` in a `P_CONNECT` piece.
pub(crate) fn read_answer(bytes: &[u8], check: u32) -> Option<Answered> {
    Records::new(bytes).flatten().find_map(|rec| {
        if rec.tag != tag::CONNECT_ANS {
            return None;
        }
        let (head, tail) = rec.pod_tail::<ConnectAns>().ok()?;
        if head.check != check {
            return None;
        }
        let url = std::str::from_utf8(tail)
            .ok()
            .filter(|u| !u.is_empty())
            .map(str::to_owned);
        Some(Answered {
            state: head.state,
            url,
        })
    })
}

/// What a verb answers from core's reply: the result member, or the refusal. `oauth` is the member's
/// registration, whose issuer, resource and scopes are what the redirect's consent names.
pub(crate) fn outcome(
    verb: Verb,
    answered: &Answered,
    oauth: Option<&McpOAuthCfg>,
) -> Result<Value, Denied> {
    match verb {
        Verb::Begin => {
            if answered.state == plane::CONN_REFUSED {
                return Err(Denied::HostRefused);
            }
            if answered.state == plane::CONN_READY {
                return Err(Denied::Connected);
            }
            let url = answered.url.as_deref().ok_or(Denied::HostRefused)?;
            Ok(match oauth {
                Some(o) => json!({
                    "authorization_url": url,
                    "issuer": o.issuer,
                    "resource": o.resource,
                    "scopes": o.scopes,
                }),
                None => json!({ "authorization_url": url }),
            })
        }
        Verb::Status => {
            if answered.state == plane::CONN_READY {
                Ok(json!({ "discovered": true }))
            } else {
                Err(Denied::Absent)
            }
        }
        Verb::Revoke => {
            if answered.state == plane::CONN_REFUSED {
                return Err(Denied::HostRefused);
            }
            Ok(json!({ "revoked": true }))
        }
    }
}
