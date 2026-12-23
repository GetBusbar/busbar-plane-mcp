// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
use busbar_plugin_sdk::json::Value;
#[cfg(test)]
crate::use_json_traits!(JsonValueMutTrait, JsonValueTrait);
#[cfg(test)]
use serde::Serialize;

mod listing;
pub(crate) use listing::{ListKind, Projection};

#[cfg(test)]
use crate::codec::RESULT_TYPE_COMPLETE;
use crate::statement::{SCOPE, SCOPE_TOOL};

#[cfg(test)]
use crate::revision::Revision;
use crate::tools_config::{AskRoundCfg, PromptMessageCfg, TaskSupport, ToolsCfg};
#[cfg(test)]
use listing::ListedValue as _;

pub const CACHE_SCOPE: &str = "private";

/// Always 0 because approvals can change at any time.
pub const CACHE_TTL_MS: i64 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEntry {
    pub(crate) list_hash: u64,
    pub(crate) listed_ui: Result<Option<crate::raw::Raw>, String>,
    pub(crate) model_visible: bool,
    pub(crate) app_visible: bool,
    pub(crate) meta: Option<crate::raw::Raw>,
    pub server: std::sync::Arc<str>,
    pub tool: std::sync::Arc<str>,
    pub namespaced: std::sync::Arc<str>,
    pub schema_hash: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) input_schema: Option<crate::raw::Raw>,
    /// Configured schema bytes retained for parked-task bindings and parameter annotations.
    pub(crate) input_raw: Option<crate::raw::Raw>,
    /// Normalized schema bytes when the configured schema omitted its root type.
    pub(crate) normalized_input_raw: Option<crate::raw::Raw>,
    pub(crate) output_schema: Option<crate::raw::Raw>,
    /// Argument-guard schema plan built lazily once per generation.
    pub(crate) plan: PlanCell,
    pub ask_caller: Vec<AskRoundCfg>,
    pub task_support: TaskSupport,
    pub task_ask_caller: Vec<AskRoundCfg>,
}

impl ToolEntry {
    pub(crate) fn visible_to(&self, app_sees: impl FnOnce(&Self) -> bool) -> bool {
        self.model_visible || (app_sees(self) && self.app_visible)
    }

    pub(crate) fn key(&self) -> (&str, &str) {
        (&self.server, &self.tool)
    }
}

/// Enables zero-allocation map lookups on [`TrustKey`] using borrowed `(&str, &str)`.
pub(crate) trait ToolPair {
    fn pair(&self) -> (&str, &str);
}

#[derive(Clone, Debug)]
pub(crate) struct TrustKey {
    server: std::sync::Arc<str>,
    tool: std::sync::Arc<str>,
}

impl TrustKey {
    pub(crate) fn of(entry: &ToolEntry) -> Self {
        Self {
            server: std::sync::Arc::clone(&entry.server),
            tool: std::sync::Arc::clone(&entry.tool),
        }
    }

    fn key(&self) -> (&str, &str) {
        (&self.server, &self.tool)
    }
}

impl PartialEq for TrustKey {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for TrustKey {}

impl PartialOrd for TrustKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TrustKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

pub(crate) type Verdicts = std::sync::Arc<BTreeMap<TrustKey, u64>>;

impl ToolPair for TrustKey {
    fn pair(&self) -> (&str, &str) {
        self.key()
    }
}

impl ToolPair for (&str, &str) {
    fn pair(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl PartialEq for dyn ToolPair + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.pair() == other.pair()
    }
}

impl Eq for dyn ToolPair + '_ {}

impl PartialOrd for dyn ToolPair + '_ {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for dyn ToolPair + '_ {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.pair().cmp(&other.pair())
    }
}

impl<'a> std::borrow::Borrow<dyn ToolPair + 'a> for TrustKey {
    fn borrow(&self) -> &(dyn ToolPair + 'a) {
        self
    }
}

/// Derived schema-plan cache; intentionally ignored in `PartialEq`.
#[derive(Clone, Default)]
pub(crate) struct PlanCell(std::sync::Arc<std::sync::OnceLock<crate::argguard::SchemaPlan>>);

impl PartialEq for PlanCell {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for PlanCell {}

impl std::fmt::Debug for PlanCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlanCell")
    }
}

const UNDECLARED_SCHEMA: &[u8] = br#"{"type":"object"}"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptEntry {
    pub(crate) list_hash: u64,
    pub server: String,
    pub name: String,
    pub namespaced: String,
    pub(crate) description: Option<String>,
    pub(crate) template: Option<String>,
    pub(crate) messages: Vec<PromptMessageCfg>,
    pub ask_caller: Vec<AskRoundCfg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    pub(crate) list_hash: u64,
    pub server: String,
    pub uri: String,
    pub namespaced: String,
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) mime_type: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) blob: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceTemplateEntry {
    pub(crate) list_hash: u64,
    pub server: String,
    pub uri_template: String,
    pub namespaced: String,
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) mime_type: Option<String>,
    pub(crate) text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    pub(crate) generation: u64,
    pub(crate) servers: Vec<String>,
    pub(crate) tools: BTreeMap<String, std::sync::Arc<ToolEntry>>,
    pub(crate) prompts: BTreeMap<String, PromptEntry>,
    pub(crate) resources: BTreeMap<String, ResourceEntry>,
    pub(crate) resource_templates: BTreeMap<String, ResourceTemplateEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    One(T),
    /// Collapsed for both missing and ungranted entries to avoid existence leaks.
    NotFound,
    Ambiguous(BTreeSet<String>),
}

impl<T> Lookup<T> {
    fn of(mut found: impl Iterator<Item = T>, name: impl Fn(&T) -> &str) -> Self {
        let Some(first) = found.next() else {
            return Lookup::NotFound;
        };
        let Some(second) = found.next() else {
            return Lookup::One(first);
        };
        let mut names = BTreeSet::new();
        names.extend(
            std::iter::once(first)
                .chain(std::iter::once(second))
                .chain(found)
                .map(|item| crate::cold::owned!("{}", name(&item))),
        );
        Lookup::Ambiguous(names)
    }
}

pub(crate) const MAX_TEMPLATE_DEPTH: usize = 64;

/// Match a level-1 URI template; bindings are non-empty and forbid `/` so templates never match subtrees.
#[must_use]
pub fn match_uri_template<'a>(
    template: &'a str,
    uri: &'a str,
) -> Option<BTreeMap<&'a str, &'a str>> {
    /// `slash` is where the first `/` of `uri` stands: carried along, never searched for again.
    fn matching<'a>(
        template: &'a str,
        uri: &'a str,
        slash: Option<usize>,
        depth: usize,
        budget: &mut usize,
    ) -> Option<BTreeMap<&'a str, &'a str>> {
        *budget = budget.checked_sub(1)?;
        if depth > MAX_TEMPLATE_DEPTH {
            return None;
        }
        let Some(open) = template.find('{') else {
            return (template == uri).then(BTreeMap::new);
        };
        let uri = uri.strip_prefix(&template[..open])?;
        let slash = match slash {
            Some(at) if at < open => uri.find('/'),
            after => after.map(|at| at - open),
        };
        let after = &template[open + 1..];
        let close = after.find('}')?;
        let name = &after[..close];
        let tail = &after[close + 1..];
        let stop = &tail[..tail.find('{').unwrap_or(tail.len())];
        if stop.is_empty() {
            if uri.is_empty() || slash.is_some() || !tail.is_empty() {
                return None;
            }
            let mut bindings = BTreeMap::new();
            bindings.insert(name, uri);
            return Some(bindings);
        }
        for (at, _) in uri.char_indices() {
            *budget = budget.checked_sub(1)?;
            // A binding never spans a `/`, so nothing past the first one can match.
            if slash.is_some_and(|slash| slash < at) {
                break;
            }
            if !uri[at..].starts_with(stop) {
                continue;
            }
            let value = &uri[..at];
            if value.is_empty() {
                continue;
            }
            let slash = slash.map(|slash| slash - at);
            if let Some(mut bindings) = matching(tail, &uri[at..], slash, depth + 1, budget) {
                bindings.entry(name).or_insert(value);
                return Some(bindings);
            }
        }
        None
    }
    matching(template, uri, uri.find('/'), 0, &mut 100_000)
}

pub(crate) fn granted(admit: &impl Fn(&str, &str) -> bool, server: &str, namespaced: &str) -> bool {
    admit(SCOPE, server) && admit(SCOPE_TOOL, namespaced)
}

fn visible<'a, T>(
    entries: &'a BTreeMap<String, T>,
    admit: &'a impl Fn(&str, &str) -> bool,
    names: impl Fn(&T) -> (&str, &str) + 'a,
) -> impl Iterator<Item = &'a T> + 'a {
    entries.values().filter(move |e| {
        let (server, published) = names(e);
        granted(admit, server, published)
    })
}

#[cfg(test)]
#[must_use]
pub fn complete(id: &impl Serialize, mut value: Value) -> Vec<u8> {
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            String::from("resultType"),
            Value::from(RESULT_TYPE_COMPLETE),
        );
    }
    busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&value))
}

impl Catalogue {
    #[must_use]
    pub fn build(generation: u64, cfg: &ToolsCfg) -> Self {
        crate::cold::catalogue(generation, cfg)
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    #[must_use]
    #[cfg(test)]
    pub fn grants(&self) -> Vec<(&'static str, &str)> {
        self.grant_names().collect()
    }

    pub(crate) fn grant_names(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let servers = self.servers.iter().map(|s| (SCOPE, s.as_str()));
        let tools = self.tools.keys().map(|n| (SCOPE_TOOL, n.as_str()));
        let prompts = self.prompts.keys().map(|n| (SCOPE_TOOL, n.as_str()));
        let resources = self.resources.keys().map(|n| (SCOPE_TOOL, n.as_str()));
        let templates = self
            .resource_templates
            .keys()
            .map(|n| (SCOPE_TOOL, n.as_str()));
        servers
            .chain(tools)
            .chain(prompts)
            .chain(resources)
            .chain(templates)
    }

    #[must_use]
    pub fn tool(&self, published: &str) -> Option<&std::sync::Arc<ToolEntry>> {
        self.tools.get(published)
    }

    pub(crate) fn tool_seen(
        &self,
        published: &str,
        app_sees: impl FnOnce(&ToolEntry) -> bool,
    ) -> Option<&std::sync::Arc<ToolEntry>> {
        self.tool(published)
            .filter(|entry| entry.visible_to(app_sees))
    }

    pub fn tools_of<'a>(&'a self, server: &'a str) -> impl Iterator<Item = &'a ToolEntry> + 'a {
        self.tools
            .values()
            .map(|t| &**t)
            .filter(move |t| &*t.server == server)
    }

    pub(crate) fn all_tools(&self) -> impl Iterator<Item = &ToolEntry> {
        self.tools.values().map(AsRef::as_ref)
    }

    pub fn tools_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ToolEntry> + 'a {
        self.all_tools()
            .filter(move |t| granted(admit, &t.server, &t.namespaced))
    }

    pub fn prompts_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a PromptEntry> + 'a {
        visible(&self.prompts, admit, |p| (&p.server, &p.namespaced))
    }

    pub fn resources_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ResourceEntry> + 'a {
        visible(&self.resources, admit, |r| (&r.server, &r.namespaced))
    }

    pub fn resource_templates_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ResourceTemplateEntry> + 'a {
        visible(&self.resource_templates, admit, |t| {
            (&t.server, &t.namespaced)
        })
    }

    /// Returns `None` for both missing and ungranted prompts to avoid existence leaks.
    pub fn prompt_for(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
        published: &str,
    ) -> Option<&PromptEntry> {
        self.prompts
            .get(published)
            .filter(|p| granted(admit, &p.server, &p.namespaced))
    }

    pub fn resource_by_uri<'a>(
        &'a self,
        admit: &impl Fn(&str, &str) -> bool,
        uri: &str,
    ) -> Lookup<&'a ResourceEntry> {
        let found = self
            .resources
            .values()
            .filter(|r| r.uri == uri)
            .filter(|r| granted(admit, &r.server, &r.namespaced));
        Lookup::of(found, |r| r.server.as_str())
    }

    pub fn resource_template_for<'a>(
        &'a self,
        admit: &impl Fn(&str, &str) -> bool,
        uri: &'a str,
    ) -> Lookup<(&'a ResourceTemplateEntry, BTreeMap<&'a str, &'a str>)> {
        let found = self
            .resource_templates
            .values()
            .filter(|t| granted(admit, &t.server, &t.namespaced))
            .filter_map(|t| match_uri_template(&t.uri_template, uri).map(|b| (t, b)));
        Lookup::of(found, |(t, _)| t.namespaced.as_str())
    }

    #[cfg(test)]
    pub fn tools_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: impl Fn(&ToolEntry) -> bool,
    ) -> Vec<u8> {
        self.tools_list_seen(id, Revision::R2026_07_28, admit, hidden, |_| false)
    }

    /// Lists app-only (`visibility: ["app"]`) tools only when `app_sees` permits them.
    #[cfg(test)]
    pub fn tools_list_seen(
        &self,
        id: &impl Serialize,
        revision: Revision,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: impl Fn(&ToolEntry) -> bool,
        app_sees: impl Fn(&ToolEntry) -> bool,
    ) -> Vec<u8> {
        self.list_reply(
            id,
            ListKind::Tools(revision, &hidden, &app_sees, &|_| Ok(Projection::Original)),
            admit,
        )
        .unwrap_or_else(|refusal| refusal.body())
    }

    #[cfg(test)]
    pub fn prompts_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        self.list_reply(id, ListKind::Prompts, admit)
            .unwrap_or_else(|refusal| refusal.body())
    }

    #[cfg(test)]
    pub fn resources_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        self.list_reply(id, ListKind::Resources, admit)
            .unwrap_or_else(|refusal| refusal.body())
    }

    #[cfg(test)]
    pub fn resource_templates_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        self.list_reply(id, ListKind::Templates, admit)
            .unwrap_or_else(|refusal| refusal.body())
    }
}

impl ToolEntry {
    /// Configured input schema bytes, defaulting an absent schema to `{"type":"object"}`.
    #[must_use]
    pub(crate) fn configured_schema(&self) -> &[u8] {
        self.input_raw
            .as_ref()
            .map_or(UNDECLARED_SCHEMA, crate::raw::Raw::as_bytes)
    }

    #[must_use]
    pub(crate) fn guarded_schema(&self) -> &[u8] {
        self.normalized_input_raw
            .as_ref()
            .map_or_else(|| self.configured_schema(), crate::raw::Raw::as_bytes)
    }

    #[must_use]
    pub(crate) fn schema_plan(&self) -> &crate::argguard::SchemaPlan {
        self.plan
            .0
            .get_or_init(|| crate::argguard::SchemaPlan::new(self.guarded_schema()))
    }

    #[must_use]
    #[cfg(test)]
    pub fn render(&self, revision: Revision) -> Value {
        self.listed(revision).tree()
    }
}

#[cfg(test)]
#[path = "tests/catalogue.rs"]
mod tests;
