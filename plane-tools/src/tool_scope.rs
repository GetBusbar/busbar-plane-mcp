// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Derives sorted, deduplicated outbound scopes from caller grants or approved registrations.
//! Wildcard callers are down-scoped to the single called tool rather than granted everything outbound.

use crate::catalogue::Catalogue;
use crate::tools_config::{McpServerDefCfg, NAMESPACE_SEP};

/// Core only admits `*` as a sole wildcard grant, so `ENTITLE mcp_tool:*` distinguishes wildcard callers
/// from explicit grant lists.
pub const ALL_ITEMS: &str = "*";

pub fn caller_downscope(
    catalogue: &Catalogue,
    server: &str,
    called: &str,
    wildcard: bool,
    granted: &impl Fn(&str) -> bool,
    out: &mut String,
) {
    let admit = |kind: &str, name: &str| {
        if kind == crate::statement::SCOPE {
            name == server
        } else {
            granted(name)
        }
    };
    let mut scopes: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    if wildcard {
        scopes.insert(called);
    } else {
        for tool in catalogue.tools_for(&admit) {
            scopes.insert(&*tool.namespaced);
        }
    }
    out.clear();
    for name in scopes {
        push_separator(out);
        out.push_str(name);
    }
}

fn push_separator(out: &mut String) {
    if !out.is_empty() {
        out.push(' ');
    }
}

/// Orders and joins `{server}_{tool}` or `publish_as` names without allocating intermediate strings.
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

#[cfg(test)]
pub(crate) fn registration_scope_text(server: &str, def: &McpServerDefCfg) -> String {
    let mut out = String::new();
    registration_scope(server, def, &mut out);
    out
}

#[cfg(test)]
#[path = "tests/tool_scope.rs"]
mod tests;
