// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SCOPE A `token_exchange:` REGISTRATION'S TOKEN IS ASKED FOR: derived, never configured — a configured scope list would be a second
//! statement of what a caller may reach, and the wider would win.
//!
//! * [`caller_downscope`]: a relayed call's — exactly the tools the CALLER is granted on the
//!   member's server (its `mcp_tool` grants), and for a caller whose grant is a wildcard, exactly
//!   the one tool being called: a wildcard is the absence of a constraint on the inbound side and
//!   must not become a grant of everything on the outbound one (the previous release's
//!   `egress::downscope`).
//! * [`registration_scope`]: the door's own fetch's (verify-on-call, `connect`), which serves no
//!   caller — every tool the operator approved on the registration (the previous release's
//!   `connect::refresh_scope`).
//!
//! Both are sorted and deduplicated, so one grant asks for one scope string every time (an exchange
//! whose request varied by iteration order could neither be cached nor compared). The plane states
//! the scope on the request it hands the host (`abi::auth::SCOPE_REQUEST_FIELD`); the host carries
//! it into the member binding's auth call and the wire never sees it.

use crate::catalogue::Catalogue;
use crate::tools_config::{McpServerDefCfg, NAMESPACE_SEP};

/// The item of an `mcp_tool` grant that is every tool (`allowed_mcp_tool: ["*"]`). Core's grant
/// grammar admits `*` only as the sole member of a kind's list, so ENTITLE `mcp_tool:*` is granted
/// exactly when the caller's grant is the wildcard, and never for a list of names: the plane asks it
/// to tell the two apart, and a wildcard caller is down-scoped to the one tool it called.
pub const ALL_ITEMS: &str = "*";

/// The down-scope of a call to the tool `called` (its published name on `server`, the member the
/// call is sent to), for a caller whose `mcp_tool` grant `granted` answers per published name, or
/// whose grant is a `wildcard`.
pub fn caller_downscope(
    catalogue: &Catalogue,
    server: &str,
    called: &str,
    wildcard: bool,
    granted: &impl Fn(&str) -> bool,
    out: &mut String,
) {
    let mut scopes: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    if wildcard {
        scopes.insert(called);
    } else {
        for tool in catalogue.tools_for(&|kind: &str, name: &str| {
            if kind == crate::statement::SCOPE {
                name == server
            } else {
                granted(name)
            }
        }) {
            scopes.insert(&*tool.namespaced);
        }
    }
    out.clear();
    for name in scopes {
        push_separator(out);
        out.push_str(name);
    }
}

/// One space between scope names.
fn push_separator(out: &mut String) {
    if !out.is_empty() {
        out.push(' ');
    }
}

/// A published tool name `{server}_{tool}`, or a `publish_as` name as it is, compared and joined
/// as the text it spells without building that text.
#[derive(Clone, Copy)]
struct Published<'a> {
    server: Option<&'a str>,
    name: &'a str,
}

impl Published<'_> {
    fn bytes(&self) -> impl Iterator<Item = u8> + '_ {
        self.server
            .into_iter()
            .flat_map(|server| server.bytes().chain(NAMESPACE_SEP.bytes()))
            .chain(self.name.bytes())
    }
}

impl PartialEq for Published<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes().eq(other.bytes())
    }
}

impl Eq for Published<'_> {}

impl PartialOrd for Published<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Published<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bytes().cmp(other.bytes())
    }
}

/// The scope of the door's own fetch from the registration `server` (`def`): every tool it approves
/// at a digest, under its `publish_as` name or its canonical `{server}_{tool}` default.
pub fn registration_scope(server: &str, def: &McpServerDefCfg, out: &mut String) {
    let mut scopes: std::collections::BTreeSet<Published<'_>> = std::collections::BTreeSet::new();
    for (tool, allow) in &def.tools_allow {
        if allow
            .schema_hash
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
        {
            scopes.insert(match allow.publish_as.as_deref() {
                Some(name) => Published { server: None, name },
                None => Published {
                    server: Some(server),
                    name: tool,
                },
            });
        }
    }
    out.clear();
    for scope in scopes {
        push_separator(out);
        if let Some(server) = scope.server {
            out.push_str(server);
            out.push_str(NAMESPACE_SEP);
        }
        out.push_str(scope.name);
    }
}

/// Whether the registration `def` is bound to the token exchange: it states a `token_exchange:`
/// block and its credentials are not the caller's (a `passthrough` registration lends the caller's
/// own; the grammar refuses the two together).
#[must_use]
pub fn exchanges(
    def: &McpServerDefCfg,
    upstream: Option<busbar_contract::config::UpstreamCreds>,
) -> bool {
    (def.token_exchange.is_some() || def.exchanges_token)
        && upstream != Some(busbar_contract::config::UpstreamCreds::Passthrough)
}

/// [`caller_downscope`] as text, for the tests.
#[cfg(test)]
pub(crate) fn caller_downscope_text(
    catalogue: &Catalogue,
    server: &str,
    called: &str,
    wildcard: bool,
    granted: &impl Fn(&str) -> bool,
) -> String {
    let mut out = String::new();
    caller_downscope(catalogue, server, called, wildcard, granted, &mut out);
    out
}

/// [`registration_scope`] as text, for the tests.
#[cfg(test)]
pub(crate) fn registration_scope_text(server: &str, def: &McpServerDefCfg) -> String {
    let mut out = String::new();
    registration_scope(server, def, &mut out);
    out
}

#[cfg(test)]
#[path = "tests/tool_scope.rs"]
mod tests;
