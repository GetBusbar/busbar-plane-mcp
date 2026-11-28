// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CATALOGUE THE DOOR ANSWERS FROM: every capability the operator's `tools:` section
//! registers, built once per generation from the section that generation's snapshot was published
//! over.

use std::collections::{BTreeMap, BTreeSet};

use busbar_plugin_sdk::json::{JsonValueMutTrait as _, JsonValueTrait as _, Value};
#[cfg(test)]
use serde::Serialize;

mod listing;
pub(crate) use listing::{ListKind, Projection};

#[cfg(test)]
use crate::codec::RESULT_TYPE_COMPLETE;
use crate::statement::{SCOPE, SCOPE_TOOL};

#[cfg(test)]
use crate::revision::Revision;
use crate::sanitize::normalise;
use crate::tools_config::{namespaced, AskRoundCfg, PromptMessageCfg, TaskSupport, ToolsCfg};
#[cfg(test)]
use listing::ListedValue as _;

/// The caching scope every cacheable result names: a result is scoped to its caller's grant.
pub const CACHE_SCOPE: &str = "private";

/// The caching lifetime every cacheable result names: none, as an approval can move at any time.
pub const CACHE_TTL_MS: i64 = 0;

/// One listed tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEntry {
    list_hash: u64,
    pub(crate) listed_ui: Result<Option<Value>, String>,
    model_visible: bool,
    app_visible: bool,
    pub(crate) meta: Option<Value>,
    /// The registered server id (shared: a call line copies the count, not the text).
    pub server: std::sync::Arc<str>,
    /// The tool's name as the upstream spells it (shared as `server` is).
    pub tool: std::sync::Arc<str>,
    /// The published name: `publish_as`, else `{server}_{tool}` (shared as `server` is).
    pub namespaced: std::sync::Arc<str>,
    /// The approved schema hash; a blank one is none.
    pub schema_hash: Option<String>,
    description: Option<String>,
    /// Set once, when the catalogue is built: the argument guard's plan ([`Self::schema_plan`])
    /// is derived from it for the generation.
    pub(crate) input_schema: Option<Value>,
    /// The configured bytes retained by the v1 parked-task binding and parameter annotations.
    pub(crate) input_raw: Option<crate::raw::Raw>,
    /// The guard's bytes when the configured schema omitted its root type.
    normalized_input_raw: Option<crate::raw::Raw>,
    pub(crate) output_schema: Option<Value>,
    /// The argument guard's plan of the input schema, built on the tool's first call and shared
    /// by every copy of the entry for its generation.
    pub(crate) plan: PlanCell,
    /// The rounds of input asked of the caller before this tool is called; empty = none.
    pub ask_caller: Vec<AskRoundCfg>,
    /// Whether a call may, or must, be answered with a task.
    pub task_support: TaskSupport,
    /// The rounds of input asked of the caller from INSIDE a task, before its upstream call.
    pub task_ask_caller: Vec<AskRoundCfg>,
}

impl ToolEntry {
    /// Whether the caller's projection contains this tool. The authenticated host enforces app origin.
    pub(crate) fn visible_to(&self, app_sees: impl FnOnce(&Self) -> bool) -> bool {
        self.model_visible || (app_sees(self) && self.app_visible)
    }

    /// The `(server, tool)` pair this entry is keyed by in the trust and hide sets, borrowed: look
    /// it up as `&entry.key() as &dyn ToolPair`, so no owned key is built per lookup.
    pub(crate) fn key(&self) -> (&str, &str) {
        (&self.server, &self.tool)
    }
}

/// A `(server, tool)` pair, keyed or borrowed. The trust verdicts are keyed by [`TrustKey`] (the
/// catalogue's shared entry); a key borrows as `dyn ToolPair`, so a lookup by a catalogue entry's
/// names reads them in place. Compared as the tuple of its two names is (server, then tool, each
/// byte by byte).
pub(crate) trait ToolPair {
    /// The two names.
    fn pair(&self) -> (&str, &str);
}

/// A tool as the trust verdicts key it: the catalogue's shared entry (taking one is a reference
/// count, never a copy of its names), ordered by its `(server, tool)` pair. The entry outlives a
/// generation change in the key, and the pair still names the same tool in the next.
/// Cloning one is a reference count (the shared map copies on write, key by key, never the names).
#[derive(Clone, Debug)]
pub(crate) struct TrustKey(pub(crate) std::sync::Arc<ToolEntry>);

impl TrustKey {
    /// The key of `entry`, sharing it.
    pub(crate) fn of(entry: &std::sync::Arc<ToolEntry>) -> Self {
        Self(std::sync::Arc::clone(entry))
    }

    /// Another key of the same entry.
    pub(crate) fn share(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0))
    }
}

impl PartialEq for TrustKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.key() == other.0.key()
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
        self.0.key().cmp(&other.0.key())
    }
}

/// The trust book's verdicts by tool, shared: a reader (a call's gate, a held subscription) takes a
/// reference count, never a copy of the map.
pub(crate) type Verdicts = std::sync::Arc<BTreeMap<TrustKey, u64>>;

impl ToolPair for TrustKey {
    fn pair(&self) -> (&str, &str) {
        self.0.key()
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

/// A tool's [`crate::argguard::SchemaPlan`] cell, shared by every copy of its entry: derived
/// data of the entry's input schema, so it takes no part in comparing two entries.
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

/// The schema an undeclared tool's arguments are guarded against, as written.
const UNDECLARED_SCHEMA: &[u8] = br#"{"type":"object"}"#;

/// One listed prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptEntry {
    list_hash: u64,
    /// The registered server id.
    pub server: String,
    /// The prompt's name as the operator wrote it.
    pub name: String,
    /// `{server}_{name}`.
    pub namespaced: String,
    pub(crate) description: Option<String>,
    pub(crate) template: Option<String>,
    pub(crate) messages: Vec<PromptMessageCfg>,
    /// The rounds of input asked of the caller before this prompt renders; empty = none.
    pub ask_caller: Vec<AskRoundCfg>,
}

/// One listed resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    list_hash: u64,
    /// The registered server id.
    pub server: String,
    /// The resource's own uri, which is what a caller reads it by.
    pub uri: String,
    /// `{server}_{uri}`: the grant value.
    pub namespaced: String,
    name: Option<String>,
    description: Option<String>,
    pub(crate) mime_type: Option<String>,
    pub(crate) text: Option<String>,
    pub(crate) blob: Option<String>,
}

/// One listed resource template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceTemplateEntry {
    list_hash: u64,
    /// The registered server id.
    pub server: String,
    /// The template as the operator wrote it.
    pub uri_template: String,
    /// `{server}_{uri_template}`: the grant value.
    pub namespaced: String,
    name: Option<String>,
    description: Option<String>,
    pub(crate) mime_type: Option<String>,
    pub(crate) text: Option<String>,
}

/// ONE GENERATION'S CATALOGUE. Built whole from one section and never changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalogue {
    generation: u64,
    servers: Vec<String>,
    /// Each entry is shared: a call admitted on a tool holds the entry, never a copy of its schemas.
    tools: BTreeMap<String, std::sync::Arc<ToolEntry>>,
    prompts: BTreeMap<String, PromptEntry>,
    resources: BTreeMap<String, ResourceEntry>,
    resource_templates: BTreeMap<String, ResourceTemplateEntry>,
}

/// Which approval an address names, after the caller's grants narrowed the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    /// Exactly one.
    One(T),
    /// None, or none the caller may see: one answer for both.
    NotFound,
    /// More than one the caller may see, named (and so sorted).
    Ambiguous(BTreeSet<String>),
}

impl<T> Lookup<T> {
    /// What `found` comes to: none, exactly one, or several named (by `name`) and sorted. Only a second
    /// item makes it a refusal, and only then are names built (the set keeps them sorted).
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

/// Maximum recursive suffix matches after the initial template match.
pub(crate) const MAX_TEMPLATE_DEPTH: usize = 64;

/// MATCH one level-1 uri template against a concrete uri. A binding is non-empty and holds no `/`,
/// so one template approves one shape and never a subtree.
#[must_use]
pub fn match_uri_template<'a>(
    template: &'a str,
    uri: &'a str,
) -> Option<BTreeMap<&'a str, &'a str>> {
    fn matching<'a>(
        template: &'a str,
        uri: &'a str,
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
        let after = &template[open + 1..];
        let close = after.find('}')?;
        let name = &after[..close];
        let tail = &after[close + 1..];
        let stop = &tail[..tail.find('{').unwrap_or(tail.len())];
        if stop.is_empty() {
            if uri.is_empty() || uri.contains('/') || !tail.is_empty() {
                return None;
            }
            let mut bindings = BTreeMap::new();
            bindings.insert(name, uri);
            return Some(bindings);
        }
        for (at, _) in uri.char_indices() {
            *budget = budget.checked_sub(1)?;
            if !uri[at..].starts_with(stop) {
                continue;
            }
            let value = &uri[..at];
            if value.contains('/') {
                break;
            }
            if value.is_empty() {
                continue;
            }
            if let Some(mut bindings) = matching(tail, &uri[at..], depth + 1, budget) {
                bindings.entry(name).or_insert(value);
                return Some(bindings);
            }
        }
        None
    }
    matching(template, uri, 0, &mut 100_000)
}

/// Materialize the facade's ordered maps once per generation. Otherwise its serializer
/// sorts the keys of each borrowed DOM object into a temporary vector on every listing.
fn ordered(value: &Value) -> Value {
    fn prepare(value: &mut Value) {
        if let Some(map) = value.as_object_mut() {
            for (_, child) in map.iter_mut() {
                prepare(child);
            }
        } else if let Some(array) = value.as_array_mut() {
            for child in array.iter_mut() {
                prepare(child);
            }
        }
    }
    let mut value = value.clone();
    prepare(&mut value);
    value
}

/// A blank hash is no hash.
fn approved_hash(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
}

/// Both grants a capability needs: the server first, then the capability.
pub(crate) fn granted(admit: &impl Fn(&str, &str) -> bool, server: &str, namespaced: &str) -> bool {
    admit(SCOPE, server) && admit(SCOPE_TOOL, namespaced)
}

/// The entries the caller may see: both grants of each (`names`: its server and published name).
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

/// A successful answer: the result stamped `complete`, the id echoed.
#[cfg(test)]
#[must_use]
pub fn complete(id: &impl Serialize, mut value: Value) -> Vec<u8> {
    if let Some(obj) = value.as_object_mut() {
        obj.insert("resultType", RESULT_TYPE_COMPLETE);
    }
    busbar_plugin_sdk::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&value))
}

impl Catalogue {
    /// BUILD one generation's catalogue from the section it was published over.
    #[must_use]
    pub fn build(generation: u64, cfg: &ToolsCfg) -> Self {
        let mut catalogue = Catalogue {
            generation,
            servers: cfg.servers.keys().cloned().collect(),
            tools: BTreeMap::new(),
            prompts: BTreeMap::new(),
            resources: BTreeMap::new(),
            resource_templates: BTreeMap::new(),
        };
        for (id, def) in &cfg.servers {
            for (tool, allow) in &def.tools_allow {
                let published = allow
                    .publish_as
                    .clone()
                    .unwrap_or_else(|| namespaced(id, tool));
                // Approval hashes use the configured definition. Only the published and guarded
                // schema gains the object type implicit in MCP tool arguments.
                let mut input_schema = allow.input_schema.as_ref().map(ordered);
                let normalized_input_raw = input_schema.as_mut().and_then(|schema| {
                    if schema.get("type").is_some() {
                        return None;
                    }
                    schema.as_object_mut()?.insert("type", "object");
                    Some(crate::raw::Raw::of(schema))
                });
                catalogue.tools.insert(
                    published.clone(),
                    std::sync::Arc::new(ToolEntry {
                        list_hash: 0,
                        listed_ui: if def.apps.enabled {
                            crate::apps::tool_meta(
                                allow.meta.as_ref(),
                                def.apps.allow_legacy_resource_meta,
                            )
                            .and_then(|ui| {
                                ui.map(|ui| {
                                    busbar_plugin_sdk::json::parse_value(ui.as_bytes()).map_err(
                                        |_| crate::cold::text("Invalid Apps tool metadata"),
                                    )
                                })
                                .transpose()
                            })
                        } else {
                            Ok(None)
                        },
                        model_visible: crate::apps::model_visible(allow.meta.as_ref(), true),
                        app_visible: crate::apps::app_visible(allow.meta.as_ref()),
                        meta: allow.meta.as_ref().map(ordered),
                        server: std::sync::Arc::from(id.as_str()),
                        tool: std::sync::Arc::from(tool.as_str()),
                        namespaced: std::sync::Arc::from(published),
                        schema_hash: approved_hash(allow.schema_hash.as_deref()),
                        description: allow.description.as_deref().map(normalise),
                        input_raw: allow.input_schema.as_ref().map(crate::raw::Raw::of),
                        normalized_input_raw,
                        input_schema,
                        output_schema: allow.output_schema.as_ref().map(ordered),
                        ask_caller: allow.ask_caller.clone(),
                        task_support: allow.task_support,
                        task_ask_caller: allow.task_ask_caller.clone(),
                        plan: PlanCell::default(),
                    }),
                );
            }
            for (name, allow) in &def.prompts_allow {
                let key = namespaced(id, name);
                catalogue.prompts.insert(
                    key.clone(),
                    PromptEntry {
                        list_hash: 0,
                        server: id.clone(),
                        name: name.clone(),
                        namespaced: key,
                        description: allow.description.as_deref().map(normalise),
                        template: allow.template.clone(),
                        messages: allow.messages.clone(),
                        ask_caller: allow.ask_caller.clone(),
                    },
                );
            }
            for (uri, allow) in &def.resources_allow {
                let key = namespaced(id, uri);
                catalogue.resources.insert(
                    key.clone(),
                    ResourceEntry {
                        list_hash: 0,
                        server: id.clone(),
                        uri: uri.clone(),
                        namespaced: key,
                        name: Some(normalise(allow.name.as_deref().unwrap_or(uri))),
                        description: allow.description.as_deref().map(normalise),
                        mime_type: allow.mime_type.clone(),
                        text: allow.text.as_deref().map(normalise),
                        blob: allow.blob.clone(),
                    },
                );
            }
            for (template, allow) in &def.resource_templates_allow {
                let key = namespaced(id, template);
                catalogue.resource_templates.insert(
                    key.clone(),
                    ResourceTemplateEntry {
                        list_hash: 0,
                        server: id.clone(),
                        uri_template: template.clone(),
                        namespaced: key,
                        name: Some(normalise(allow.name.as_deref().unwrap_or(template))),
                        description: allow.description.as_deref().map(normalise),
                        mime_type: allow.mime_type.clone(),
                        text: allow.text.clone(),
                    },
                );
            }
        }
        catalogue.hash_list_entries();
        catalogue
    }

    /// The generation this catalogue was built for.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the section registers no server at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// EVERY GRANT A REQUEST ON THIS CATALOGUE CAN ASK, `(scope kind, name)`: each server, then each
    /// capability's published name.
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

    /// The entry a published tool name names, whoever asks.
    #[must_use]
    pub fn tool(&self, published: &str) -> Option<&std::sync::Arc<ToolEntry>> {
        self.tools.get(published)
    }

    /// A published tool in the caller's projection.
    pub(crate) fn tool_seen(
        &self,
        published: &str,
        app_sees: impl FnOnce(&ToolEntry) -> bool,
    ) -> Option<&std::sync::Arc<ToolEntry>> {
        self.tool(published)
            .filter(|entry| entry.visible_to(app_sees))
    }

    /// Every tool registration `server` publishes, whoever asks, in published-name order: the items
    /// a live re-fetch of that server sights on the kernel's trust book.
    pub fn tools_of<'a>(&'a self, server: &'a str) -> impl Iterator<Item = &'a ToolEntry> + 'a {
        self.tools
            .values()
            .map(|t| &**t)
            .filter(move |t| &*t.server == server)
    }

    pub(crate) fn all_tools(&self) -> impl Iterator<Item = &ToolEntry> {
        self.tool_entries().map(AsRef::as_ref)
    }

    /// Every tool, shared (what a trust ask keys its verdict by), in published-name order.
    pub(crate) fn tool_entries(&self) -> impl Iterator<Item = &std::sync::Arc<ToolEntry>> {
        self.tools.values()
    }

    /// The tools this caller may see, in published-name order.
    pub fn tools_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ToolEntry> + 'a {
        self.all_tools()
            .filter(move |t| granted(admit, &t.server, &t.namespaced))
    }

    /// The prompts this caller may see.
    pub fn prompts_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a PromptEntry> + 'a {
        visible(&self.prompts, admit, |p| (&p.server, &p.namespaced))
    }

    /// The resources this caller may see.
    pub fn resources_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ResourceEntry> + 'a {
        visible(&self.resources, admit, |r| (&r.server, &r.namespaced))
    }

    /// The resource templates this caller may see.
    pub fn resource_templates_for<'a>(
        &'a self,
        admit: &'a impl Fn(&str, &str) -> bool,
    ) -> impl Iterator<Item = &'a ResourceTemplateEntry> + 'a {
        visible(&self.resource_templates, admit, |t| {
            (&t.server, &t.namespaced)
        })
    }

    /// The prompt a published name names, under the caller's grants. `None` covers no such prompt
    /// and not the caller's alike, so the answer leaks nothing about what the grant hides.
    pub fn prompt_for(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
        published: &str,
    ) -> Option<&PromptEntry> {
        self.prompts
            .get(published)
            .filter(|p| granted(admit, &p.server, &p.namespaced))
    }

    /// The resource a caller's uri names, among those its grants reach. Two reachable approvals of
    /// one uri are named, sorted by server, never picked between.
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

    /// The template a caller's expanded uri matches, among those its grants reach, with its
    /// bindings.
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

    /// `tools/list`: the caller's tools, minus any the kernel's trust verdict hides (`hidden`).
    #[cfg(test)]
    pub fn tools_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: impl Fn(&ToolEntry) -> bool,
    ) -> Vec<u8> {
        self.tools_list_seen(id, Revision::R2026_07_28, admit, hidden, |_| false)
    }

    /// `tools/list` for a caller whose host renders MCP Apps: a tool whose UI metadata makes it visible to the
    /// app only (`visibility: ["app"]`) is listed when `app_sees` it (its member's Apps are on and the caller
    /// declared the extension), since the host, not the model, calls it and the host keeps it from the model;
    /// to any other caller it stays unlisted. The trust book's `hidden` hides whatever it hides either way.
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

    /// `prompts/list`.
    #[cfg(test)]
    pub fn prompts_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        self.list_reply(id, ListKind::Prompts, admit)
            .unwrap_or_else(|refusal| refusal.body())
    }

    /// `resources/list`.
    #[cfg(test)]
    pub fn resources_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        self.list_reply(id, ListKind::Resources, admit)
            .unwrap_or_else(|refusal| refusal.body())
    }

    /// `resources/templates/list`: the empty list for a caller who reaches none.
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
    /// The input schema written into v1 operator contracts, including the historical absent default.
    #[must_use]
    pub(crate) fn configured_schema(&self) -> &[u8] {
        self.input_raw
            .as_ref()
            .map_or(UNDECLARED_SCHEMA, crate::raw::Raw::as_bytes)
    }

    /// The published input schema used to plan and run the argument guard.
    #[must_use]
    pub(crate) fn guarded_schema(&self) -> &[u8] {
        self.normalized_input_raw
            .as_ref()
            .map_or_else(|| self.configured_schema(), crate::raw::Raw::as_bytes)
    }

    /// The argument guard's plan of [`Self::guarded_schema`], built once for the generation.
    #[must_use]
    pub(crate) fn schema_plan(&self) -> &crate::argguard::SchemaPlan {
        self.plan
            .0
            .get_or_init(|| crate::argguard::SchemaPlan::new(self.guarded_schema()))
    }

    /// The entry as `tools/list` writes it.
    #[must_use]
    #[cfg(test)]
    pub fn render(&self, revision: Revision) -> Value {
        self.listed(revision).tree()
    }
}

#[cfg(test)]
#[path = "tests/catalogue.rs"]
mod tests;
