// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CATALOGUE THE DOOR ANSWERS FROM: every capability the operator's `tools:` section
//! registers, built once per generation from the section that generation's snapshot was published
//! over.

use std::collections::BTreeMap;

use busbar_contract::json::{json, JsonValueMutTrait as _, Map, Value};
use serde::Serialize;

use crate::codec::RESULT_TYPE_COMPLETE;
use crate::statement::{SCOPE, SCOPE_TOOL};

use crate::sanitize::normalise;
use crate::tools_config::{namespaced, AskRoundCfg, PromptMessageCfg, TaskSupport, ToolsCfg};

/// The caching scope every cacheable result names: a result is scoped to its caller's grant.
pub const CACHE_SCOPE: &str = "private";

/// The caching lifetime every cacheable result names: none, as an approval can move at any time.
pub const CACHE_TTL_MS: i64 = 0;

/// One listed tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEntry {
    pub(crate) meta: Option<Value>,
    /// The registered server id (shared: a call line copies the count, not the text).
    pub server: std::sync::Arc<str>,
    /// The tool's name as the upstream spells it.
    pub tool: String,
    /// The published name: `publish_as`, else `{server}_{tool}` (shared as `server` is).
    pub namespaced: std::sync::Arc<str>,
    /// The approved schema hash; a blank one is none.
    pub schema_hash: Option<String>,
    description: Option<String>,
    /// Set once, when the catalogue is built: the argument guard's plan ([`Self::schema_plan`])
    /// is derived from it for the generation.
    pub(crate) input_schema: Option<Value>,
    /// The input schema as written (a seam of the swap, lane D): what the argument guard and the
    /// parameter annotations read without a tree.
    pub(crate) input_raw: Option<crate::raw::Raw>,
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
    /// The `(server, tool)` pair this entry is keyed by in the trust and hide sets, borrowed: look
    /// it up as `&entry.key() as &dyn ToolPair`, so no owned key is built per lookup.
    pub(crate) fn key(&self) -> (&str, &str) {
        (&self.server, &self.tool)
    }
}

/// A `(server, tool)` pair, owned or borrowed. The trust verdicts and the hidden set are keyed by
/// owned `(String, String)` pairs; an owned pair borrows as `dyn ToolPair`, so a lookup by a
/// catalogue entry's names reads them in place. Compared as the tuple of its two names is (server,
/// then tool, each byte by byte), which is how `(String, String)` orders.
pub(crate) trait ToolPair {
    /// The two names.
    fn pair(&self) -> (&str, &str);
}

impl ToolPair for (String, String) {
    fn pair(&self) -> (&str, &str) {
        (&self.0, &self.1)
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

impl<'a> std::borrow::Borrow<dyn ToolPair + 'a> for (String, String) {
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
    /// Derived row fingerprints, initialized only for watched list families.
    list_fingerprints: [RowFingerprints; 4],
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
    /// More than one the caller may see, named and sorted.
    Ambiguous(Vec<String>),
}

impl<T> Lookup<T> {
    /// What `found` comes to: none, exactly one, or several named (by `name`) and sorted.
    fn of(mut found: impl Iterator<Item = T>, name: impl Fn(&T) -> String) -> Self {
        let Some(first) = found.next() else {
            return Lookup::NotFound;
        };
        let Some(second) = found.next() else {
            return Lookup::One(first);
        };
        let mut names = Vec::from([name(&first), name(&second)]);
        names.extend(found.map(|item| name(&item)));
        names.sort_unstable();
        Lookup::Ambiguous(names)
    }
}

/// MATCH one level-1 uri template against a concrete uri. A binding is non-empty and holds no `/`,
/// so one template approves one shape and never a subtree.
#[must_use]
pub fn match_uri_template(template: &str, uri: &str) -> Option<BTreeMap<String, String>> {
    struct Candidate<'a> {
        name: &'a str,
        tail: &'a str,
        stop: &'a str,
        uri: &'a str,
        offsets: std::str::CharIndices<'a>,
        end: usize,
    }

    let mut stack = Vec::<Candidate<'_>>::new();
    let mut remaining = (template, uri);
    let mut budget = 100_000_usize;
    let last = loop {
        budget = budget.checked_sub(1)?;
        let (pattern, input) = remaining;
        if let Some((prefix, after)) = pattern.split_once('{') {
            if let Some((name, tail)) = after.split_once('}') {
                if let Some(value) = input.strip_prefix(prefix) {
                    let stop = &tail[..tail.find('{').unwrap_or(tail.len())];
                    if !stop.is_empty() {
                        stack.push(Candidate {
                            name,
                            tail,
                            stop,
                            uri: value,
                            offsets: value.char_indices(),
                            end: 0,
                        });
                    } else if tail.is_empty() && !value.is_empty() && !value.contains('/') {
                        break Some((name, value));
                    }
                }
            }
        } else if pattern == input {
            break None;
        }

        // Resume the deepest capture at its next possible delimiter. The first slash
        // can start a delimiter, but no later position can end a valid capture.
        loop {
            let candidate = stack.last_mut()?;
            if let Some((at, ch)) = candidate.offsets.next() {
                budget = budget.checked_sub(1)?;
                if ch == '/' {
                    candidate.offsets = "".char_indices();
                }
                if at > 0 && candidate.uri[at..].starts_with(candidate.stop) {
                    candidate.end = at;
                    remaining = (candidate.tail, &candidate.uri[at..]);
                    break;
                }
            } else {
                stack.pop();
            }
        }
    };
    Some(
        stack
            .iter()
            .map(|capture| (capture.name, &capture.uri[..capture.end]))
            .chain(last)
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
    )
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
    admit: &impl Fn(&str, &str) -> bool,
    names: impl Fn(&T) -> (&str, &str),
) -> Vec<&'a T> {
    let seen = |e: &&T| {
        let (server, published) = names(e);
        granted(admit, server, published)
    };
    entries.values().filter(seen).collect()
}

/// A cacheable `*/list` answer: `{key: entries}` with its hints.
fn listing(id: &impl Serialize, key: &str, entries: impl Iterator<Item = Value>) -> Vec<u8> {
    let entries: Vec<Value> = entries.collect();
    complete(id, cache_hints(json!({ key: entries })))
}

/// A cacheable result with its two hints.
pub(crate) fn cache_hints(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut() {
        obj.insert("cacheScope", CACHE_SCOPE);
        obj.insert("ttlMs", CACHE_TTL_MS);
    }
    value
}

/// A successful answer: the result stamped `complete`, the id echoed.
#[must_use]
pub fn complete(id: &impl Serialize, mut value: Value) -> Vec<u8> {
    if let Some(obj) = value.as_object_mut() {
        obj.insert("resultType", RESULT_TYPE_COMPLETE);
    }
    busbar_contract::jsonrpc::result_bytes(&crate::codec::json(id), &crate::codec::json(&value))
}

/// Optional derived storage: a cold catalogue allocates no fingerprint rows. Clones start
/// cold rather than copying hydrated storage, and cache state is irrelevant to equality.
#[derive(Debug, Default)]
struct RowFingerprints(std::sync::OnceLock<Box<[u64]>>);

impl Clone for RowFingerprints {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for RowFingerprints {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RowFingerprints {}

impl RowFingerprints {
    /// Render this family's rows only on its first watch. Later ticks borrow compact hashes.
    fn get<I: Iterator<Item = Value>>(&self, rows: impl FnOnce() -> I) -> &[u64] {
        self.0
            .get_or_init(|| rows().map(|row| row_fingerprint(&row)).collect())
    }
}

/// FNV-1a is only a notification hint, never an authorization decision. As with the old
/// whole-list hash, a collision can cost one notification, not grant access.
fn fingerprint(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Hash precisely the rendered projection, excluding unlisted resource bodies and prompt text.
fn row_fingerprint(row: &Value) -> u64 {
    fingerprint(crate::codec::json(row).into_iter())
}

/// Fixed-width row hashes preserve row boundaries without allocating on the watch path.
fn fold_fingerprints(rows: impl Iterator<Item = u64>) -> u64 {
    fingerprint(rows.flat_map(u64::to_le_bytes))
}

impl Catalogue {
    /// BUILD one generation's catalogue from the section it was published over.
    #[must_use]
    pub fn build(generation: u64, cfg: &ToolsCfg) -> Self {
        let mut catalogue = Catalogue {
            generation,
            list_fingerprints: Default::default(),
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
                catalogue.tools.insert(
                    published.clone(),
                    std::sync::Arc::new(ToolEntry {
                        meta: allow.meta.clone(),
                        server: std::sync::Arc::from(id.as_str()),
                        tool: tool.clone(),
                        namespaced: std::sync::Arc::from(published),
                        schema_hash: approved_hash(allow.schema_hash.as_deref()),
                        description: allow.description.clone(),
                        input_schema: allow.input_schema.clone(),
                        input_raw: allow.input_schema.as_ref().map(crate::raw::Raw::of),
                        output_schema: allow.output_schema.clone(),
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
                        server: id.clone(),
                        name: name.clone(),
                        namespaced: key,
                        description: allow.description.clone(),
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
                        server: id.clone(),
                        uri: uri.clone(),
                        namespaced: key,
                        name: allow.name.clone(),
                        description: allow.description.clone(),
                        mime_type: allow.mime_type.clone(),
                        text: allow.text.clone(),
                        blob: allow.blob.clone(),
                    },
                );
            }
            for (template, allow) in &def.resource_templates_allow {
                let key = namespaced(id, template);
                catalogue.resource_templates.insert(
                    key.clone(),
                    ResourceTemplateEntry {
                        server: id.clone(),
                        uri_template: template.clone(),
                        namespaced: key,
                        name: allow.name.clone(),
                        description: allow.description.clone(),
                        mime_type: allow.mime_type.clone(),
                        text: allow.text.clone(),
                    },
                );
            }
        }
        catalogue
    }

    /// Fold pre-rendered row fingerprints while rechecking this caller's grants and trust on
    /// every tick. Generation alone is insufficient: grants and trust can change within it.
    pub(crate) fn change_keys_visible(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: &impl Fn(&ToolEntry) -> bool,
        watched: [bool; 3],
    ) -> [u64; 3] {
        let mut keys = [0; 3];
        if watched[0] {
            keys[0] = fold_fingerprints(
                self.tools
                    .values()
                    .zip(
                        self.list_fingerprints[0]
                            .get(|| self.tools.values().map(|row| row.render())),
                    )
                    .filter(|(t, _)| {
                        granted(admit, &t.server, &t.namespaced)
                            && !hidden(t)
                            && crate::apps::model_visible(t.meta.as_ref(), true)
                    })
                    .map(|(_, fingerprint)| *fingerprint),
            );
        }
        if watched[1] {
            keys[1] = fold_fingerprints(
                self.prompts
                    .values()
                    .zip(
                        self.list_fingerprints[1]
                            .get(|| self.prompts.values().map(|row| row.render())),
                    )
                    .filter(|(p, _)| granted(admit, &p.server, &p.namespaced))
                    .map(|(_, fingerprint)| *fingerprint),
            );
        }
        if watched[2] {
            let resources = fold_fingerprints(
                self.resources
                    .values()
                    .zip(
                        self.list_fingerprints[2]
                            .get(|| self.resources.values().map(|row| row.render())),
                    )
                    .filter(|(r, _)| granted(admit, &r.server, &r.namespaced))
                    .map(|(_, fingerprint)| *fingerprint),
            );
            let templates = fold_fingerprints(
                self.resource_templates
                    .values()
                    .zip(
                        self.list_fingerprints[3]
                            .get(|| self.resource_templates.values().map(|row| row.render())),
                    )
                    .filter(|(t, _)| granted(admit, &t.server, &t.namespaced))
                    .map(|(_, fingerprint)| *fingerprint),
            );
            // Keep the two lists distinct even when either contains no visible rows.
            keys[2] = fold_fingerprints([resources, templates].into_iter());
        }
        keys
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
    pub fn grants(&self) -> impl Iterator<Item = (&'static str, &str)> {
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

    /// Every tool registration `server` publishes, whoever asks, in published-name order: the items
    /// a live re-fetch of that server sights on the kernel's trust book.
    pub fn tools_of<'a>(&'a self, server: &'a str) -> impl Iterator<Item = &'a ToolEntry> + 'a {
        self.tools
            .values()
            .map(|t| &**t)
            .filter(move |t| &*t.server == server)
    }

    /// The tools this caller may see, in published-name order.
    pub fn tools_for(&self, admit: &impl Fn(&str, &str) -> bool) -> Vec<&ToolEntry> {
        self.tools
            .values()
            .map(|t| &**t)
            .filter(|t| granted(admit, &t.server, &t.namespaced))
            .collect()
    }

    /// The prompts this caller may see.
    pub fn prompts_for(&self, admit: &impl Fn(&str, &str) -> bool) -> Vec<&PromptEntry> {
        visible(&self.prompts, admit, |p| (&p.server, &p.namespaced))
    }

    /// The resources this caller may see.
    pub fn resources_for(&self, admit: &impl Fn(&str, &str) -> bool) -> Vec<&ResourceEntry> {
        visible(&self.resources, admit, |r| (&r.server, &r.namespaced))
    }

    /// Map each readable URI to its publishing server. Two readable registrations for the same
    /// URI leave it ambiguous.
    pub(crate) fn resource_servers(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> BTreeMap<&str, Option<&str>> {
        let mut servers = BTreeMap::new();
        for resource in self.resources.values() {
            if granted(admit, &resource.server, &resource.namespaced) {
                servers
                    .entry(resource.uri.as_str())
                    .and_modify(|server| *server = None)
                    .or_insert(Some(resource.server.as_str()));
            }
        }
        servers
    }

    /// The resource templates this caller may see.
    pub fn resource_templates_for(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<&ResourceTemplateEntry> {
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
    pub fn resource_by_uri(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
        uri: &str,
    ) -> Lookup<&ResourceEntry> {
        let found = self
            .resources
            .values()
            .filter(|r| r.uri == uri)
            .filter(|r| granted(admit, &r.server, &r.namespaced));
        Lookup::of(found, |r| r.server.clone())
    }

    /// The template a caller's expanded uri matches, among those its grants reach, with its
    /// bindings.
    pub fn resource_template_for(
        &self,
        admit: &impl Fn(&str, &str) -> bool,
        uri: &str,
    ) -> Lookup<(&ResourceTemplateEntry, BTreeMap<String, String>)> {
        let found = self
            .resource_templates
            .values()
            .filter(|t| granted(admit, &t.server, &t.namespaced))
            .filter_map(|t| match_uri_template(&t.uri_template, uri).map(|b| (t, b)));
        Lookup::of(found, |(t, _)| t.namespaced.clone())
    }

    /// `tools/list`: the caller's tools, minus any the kernel's trust verdict hides (`hidden`).
    pub fn tools_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: impl Fn(&ToolEntry) -> bool,
    ) -> Vec<u8> {
        self.tools_list_seen(id, admit, hidden, |_| false)
    }

    /// `tools/list` for a caller whose host renders MCP Apps: a tool whose UI metadata makes it visible to the
    /// app only (`visibility: ["app"]`) is listed when `app_sees` it (its member's Apps are on and the caller
    /// declared the extension), since the host, not the model, calls it and the host keeps it from the model;
    /// to any other caller it stays unlisted. The trust book's `hidden` hides whatever it hides either way.
    pub fn tools_list_seen(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: impl Fn(&ToolEntry) -> bool,
        app_sees: impl Fn(&ToolEntry) -> bool,
    ) -> Vec<u8> {
        let tools = self.tools_for(admit).into_iter().filter(|t| {
            !hidden(t)
                && (crate::apps::model_visible(t.meta.as_ref(), true)
                    || (app_sees(t) && crate::apps::app_visible(t.meta.as_ref())))
        });
        listing(id, "tools", tools.map(ToolEntry::render))
    }

    /// `prompts/list`.
    pub fn prompts_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        let prompts = self.prompts_for(admit).into_iter();
        listing(id, "prompts", prompts.map(PromptEntry::render))
    }

    /// `resources/list`.
    pub fn resources_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        let resources = self.resources_for(admit).into_iter();
        listing(id, "resources", resources.map(ResourceEntry::render))
    }

    /// `resources/templates/list`: the empty list for a caller who reaches none.
    pub fn resource_templates_list(
        &self,
        id: &impl Serialize,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Vec<u8> {
        let templates = self.resource_templates_for(admit).into_iter();
        listing(
            id,
            "resourceTemplates",
            templates.map(ResourceTemplateEntry::render),
        )
    }
}

impl ToolEntry {
    /// The pinned schema the argument guard walks a call's arguments against, as written: the
    /// approved input schema, else an undeclared tool's `{"type":"object"}`.
    #[must_use]
    pub(crate) fn guarded_schema(&self) -> &[u8] {
        self.input_raw
            .as_ref()
            .map_or(UNDECLARED_SCHEMA, crate::raw::Raw::as_bytes)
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
    pub fn render(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("name", &*self.namespaced);
        if let Some(d) = self.description.as_deref().map(normalise) {
            obj.insert("description", d.as_str());
        }
        obj.insert(
            "inputSchema",
            self.input_schema
                .clone()
                .unwrap_or_else(|| json!({ "type": "object" })),
        );
        if let Some(s) = &self.output_schema {
            obj.insert("outputSchema", s.clone());
        }
        if let Some(meta) = &self.meta {
            obj.insert("_meta", meta.clone());
        }
        if let Some(h) = &self.schema_hash {
            obj.entry("_meta").or_insert_with(Value::new_object)["io.busbar/schemaHash"] =
                Value::from(h.as_str());
        }
        Value::from(obj)
    }
}

/// A listed entry: its key member, then its name and description (normalised) and media type.
fn listed(
    key: (&str, &str),
    name: Option<&str>,
    description: Option<&str>,
    mime_type: Option<&String>,
) -> Value {
    let mut obj = Map::new();
    obj.insert(key.0, key.1);
    if let Some(n) = name.map(normalise) {
        obj.insert("name", n.as_str());
    }
    if let Some(d) = description.map(normalise) {
        obj.insert("description", d.as_str());
    }
    if let Some(m) = mime_type {
        obj.insert("mimeType", m.as_str());
    }
    Value::from(obj)
}

impl PromptEntry {
    /// The entry as `prompts/list` writes it.
    #[must_use]
    pub fn render(&self) -> Value {
        let description = self.description.as_deref();
        listed(("name", &self.namespaced), None, description, None)
    }
}

impl ResourceEntry {
    /// The entry as `resources/list` writes it: the resource's own uri.
    #[must_use]
    pub fn render(&self) -> Value {
        let (name, description) = (
            Some(self.name.as_deref().unwrap_or(&self.uri)),
            self.description.as_deref(),
        );
        listed(
            ("uri", &self.uri),
            name,
            description,
            self.mime_type.as_ref(),
        )
    }
}

impl ResourceTemplateEntry {
    /// The entry as `resources/templates/list` writes it: the operator's own template.
    #[must_use]
    pub fn render(&self) -> Value {
        let (name, description) = (
            Some(self.name.as_deref().unwrap_or(&self.uri_template)),
            self.description.as_deref(),
        );
        let key = ("uriTemplate", self.uri_template.as_str());
        listed(key, name, description, self.mime_type.as_ref())
    }
}

#[cfg(test)]
#[path = "tests/catalogue.rs"]
mod tests;
