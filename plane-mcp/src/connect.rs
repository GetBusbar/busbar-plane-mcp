// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CALLER-CONNECTION VERBS, PURE: what the five `connections/*` verbs require of a caller, the `CONNECT`
//! intent each becomes, and what each answers from core's reply. The grant itself (consent state, PKCE, the
//! token exchange, refresh, revocation) is core's custody (IF 12.12); the plane names only the configured
//! upstream, never a client id, a user or a credential.
//!
//! `connections/callback` and `connections/refresh` are the two verbs whose work moved to core: the browser
//! returns to core's own callback (`UpstreamAuth.connect_callback`), which consumes the code and the PKCE
//! verifier, and the caller-mode outbound refreshes the access credential on use. Both verbs are therefore
//! `CONNECT_STATUS` read back in their old answers: a callback is confirmed when core holds the connection (and
//! told to finish consent when core is still waiting for it), a refresh answers the live connection core keeps
//! fresh (or the old "authorize again"). A `code` or `state` a caller sends is never read and never forwarded.
//! The `Plane` impl (`session`) drives these between its intents.

use busbar_contract::ids::OpClassId;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, ConnectAns};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use serde::Serialize;

use crate::raw::Raw;
use crate::tool_ops::{
    OP_CONNECTION_AUTHORIZE, OP_CONNECTION_CALLBACK, OP_CONNECTION_DISCOVER, OP_CONNECTION_REFRESH,
    OP_CONNECTION_REVOKE,
};
use crate::tools_config::McpOAuthCfg;

/// The five verbs, as the `CONNECT` operations they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    /// `connections/authorize`: begin consent; the answer is the redirect.
    Begin,
    /// `connections/discover`: is the caller's connection held and live.
    Status,
    /// `connections/revoke`: delete it.
    Revoke,
    /// `connections/callback`: the caller is back from consent; core consumed the callback at its own URL, so
    /// this confirms core now holds the connection.
    Callback,
    /// `connections/refresh`: core's caller-mode outbound keeps the credential fresh; this answers the live
    /// connection, or that there is none to refresh.
    Refresh,
}

impl Verb {
    /// The `CONNECT` operation number.
    pub(crate) fn op(self) -> u32 {
        match self {
            Verb::Begin => plane::CONNECT_BEGIN,
            Verb::Status | Verb::Callback | Verb::Refresh => plane::CONNECT_STATUS,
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
    } else if op == OP_CONNECTION_CALLBACK {
        Some(Verb::Callback)
    } else if op == OP_CONNECTION_REFRESH {
        Some(Verb::Refresh)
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
    /// A callback with no consent behind it (none begun, it lapsed, or core refused it).
    CallbackUnknown,
    /// A callback while core still waits for the authorization server's redirect.
    CallbackPending,
    /// A refresh with no connection held.
    NoRefresh,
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
            Denied::CallbackUnknown => "Invalid, expired, or consumed authorization callback.",
            Denied::CallbackPending => "The authorization callback has not reached the host yet; finish consent at the authorization server, then call again.",
            Denied::NoRefresh => "No refresh credential is retained; authorize again.",
        }
    }
}

/// The server a verb names, when it is one the plane holds as caller-mode (`connectable`) and the caller is
/// authenticated. Checked before anything is asked of core.
pub(crate) fn precheck<'a>(
    params: Option<&'a crate::raw::Raw>,
    connectable: bool,
    principal: &str,
) -> Result<std::borrow::Cow<'a, str>, Denied> {
    let server = params
        .and_then(|p| p.text_at("/server"))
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
pub(crate) fn after_grant(
    verb: Verb,
    params: Option<&crate::raw::Raw>,
    granted: bool,
) -> Result<(), Denied> {
    if !granted {
        return Err(Denied::NotGranted);
    }
    let consent = params.and_then(|p| p.bool_at("/consent"));
    if verb == Verb::Begin && consent != Some(true) {
        return Err(Denied::NoConsent);
    }
    Ok(())
}

/// The `CONNECT` tail: the configured upstream's name, and nothing a caller wrote.
pub(crate) fn request_tail(server: &str) -> Result<Reply, Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::CN_UPSTREAM, server)?;
    Ok(tail)
}

/// Core's answer to one `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered<'a> {
    pub state: u32,
    /// BEGIN: where to send the caller.
    pub url: Option<&'a str>,
}

/// The answer to `check` in a `P_CONNECT` piece.
pub(crate) fn read_answer(bytes: &[u8], check: u32) -> Option<Answered<'_>> {
    Records::new(bytes).flatten().find_map(|rec| {
        if rec.tag != tag::CONNECT_ANS {
            return None;
        }
        let (head, tail) = rec.pod_tail::<ConnectAns>().ok()?;
        if head.check != check {
            return None;
        }
        let url = std::str::from_utf8(tail).ok().filter(|u| !u.is_empty());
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
    answered: &Answered<'_>,
    oauth: Option<&McpOAuthCfg>,
) -> Result<Raw, Denied> {
    match verb {
        Verb::Begin => {
            if answered.state == plane::CONN_REFUSED {
                return Err(Denied::HostRefused);
            }
            if answered.state == plane::CONN_READY {
                return Err(Denied::Connected);
            }
            let url = answered.url.ok_or(Denied::HostRefused)?;
            Ok(Raw::of(&Authorization {
                authorization_url: url,
                consent: oauth.map(Consent::of),
            }))
        }
        Verb::Status => {
            if answered.state == plane::CONN_READY {
                Ok(Raw::of(&Discovered { discovered: true }))
            } else {
                Err(Denied::Absent)
            }
        }
        Verb::Revoke => {
            if answered.state == plane::CONN_REFUSED {
                return Err(Denied::HostRefused);
            }
            Ok(Raw::of(&Revoked { revoked: true }))
        }
        Verb::Callback => match answered.state {
            plane::CONN_READY => Ok(active(oauth)),
            plane::CONN_PENDING => Err(Denied::CallbackPending),
            _ => Err(Denied::CallbackUnknown),
        },
        Verb::Refresh => {
            if answered.state == plane::CONN_READY {
                Ok(active(oauth))
            } else {
                Err(Denied::NoRefresh)
            }
        }
    }
}

/// The public view of a connection core holds live: its status and, when the member registered one, the
/// consent it was granted under. No credential, expiry or revision: those are core's.
fn active(oauth: Option<&McpOAuthCfg>) -> Raw {
    Raw::of(&Active {
        consent: oauth.map(Consent::of),
        status: "active",
    })
}

/// The consent a connection was granted under: the member's registered issuer, resource and scopes.
#[derive(Serialize)]
struct Consent<'a> {
    issuer: &'a str,
    resource: &'a str,
    scopes: &'a std::collections::BTreeSet<String>,
}

impl<'a> Consent<'a> {
    fn of(oauth: &'a McpOAuthCfg) -> Self {
        Self {
            issuer: &oauth.issuer,
            resource: &oauth.resource,
            scopes: &oauth.scopes,
        }
    }
}

/// `connections/authorize`'s result: the redirect, then the consent (its members flattened in, in
/// key order: `authorization_url` sorts before `issuer`).
#[derive(Serialize)]
struct Authorization<'a> {
    authorization_url: &'a str,
    #[serde(flatten)]
    consent: Option<Consent<'a>>,
}

/// `connections/discover`'s result.
#[derive(Serialize)]
struct Discovered {
    discovered: bool,
}

/// `connections/revoke`'s result.
#[derive(Serialize)]
struct Revoked {
    revoked: bool,
}

/// A live connection's public view: the consent members, then `status` (`status` sorts last).
#[derive(Serialize)]
struct Active<'a> {
    #[serde(flatten)]
    consent: Option<Consent<'a>>,
    status: &'static str,
}
