// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Borrow the generation's listing fields, including the session revision's schema projection.
//! The same rows supply the wire response and the subscription's content fingerprints.

use std::io::Write;

use busbar_plugin_sdk::json;
#[cfg(test)]
use busbar_plugin_sdk::json::Value;
use busbar_plugin_sdk::spans::Span;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use super::{granted, Catalogue, PromptEntry, ResourceEntry, ResourceTemplateEntry, ToolEntry};
use crate::raw::{Raw, RawJson};
use crate::revision::Revision;
use crate::tool_arrival::Refusal;

pub(crate) enum Projection {
    Original,
    StripUi,
    Publish(Option<String>),
}

type Project<'a> = &'a dyn Fn(&ToolEntry) -> Result<Projection, String>;

pub(crate) enum ListKind<'a> {
    Tools(
        Revision,
        &'a dyn Fn(&ToolEntry) -> bool,
        &'a dyn Fn(&ToolEntry) -> bool,
        Project<'a>,
    ),
    Prompts,
    Resources,
    Templates,
}

struct Rows<'a, A> {
    catalogue: &'a Catalogue,
    kind: ListKind<'a>,
    admit: &'a A,
}

impl<A: Fn(&str, &str) -> bool> Serialize for Rows<'_, A> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let c = self.catalogue;
        let mut rows = ser.serialize_seq(None)?;
        match &self.kind {
            ListKind::Tools(revision, hidden, app_sees, project) => {
                for t in c.tools.values() {
                    if granted(self.admit, &t.server, &t.namespaced)
                        && !hidden(t)
                        && t.visible_to(app_sees)
                    {
                        let projection = project(t).map_err(serde::ser::Error::custom)?;
                        let mut tool = t.listed(*revision);
                        if let Some(meta) = &mut tool.meta {
                            meta.projection = projection;
                        }
                        rows.serialize_element(&tool)?;
                    }
                }
            }
            ListKind::Prompts => {
                for p in c
                    .prompts
                    .values()
                    .filter(|p| granted(self.admit, &p.server, &p.namespaced))
                {
                    rows.serialize_element(&p.listed())?;
                }
            }
            ListKind::Resources => {
                for r in c
                    .resources
                    .values()
                    .filter(|r| granted(self.admit, &r.server, &r.namespaced))
                {
                    rows.serialize_element(&r.listed())?;
                }
            }
            ListKind::Templates => {
                for t in c
                    .resource_templates
                    .values()
                    .filter(|t| granted(self.admit, &t.server, &t.namespaced))
                {
                    rows.serialize_element(&t.listed())?;
                }
            }
        }
        rows.end()
    }
}

struct Listing<'a, A>(Rows<'a, A>);

impl<A: Fn(&str, &str) -> bool> Serialize for Listing<'_, A> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let mut result = ser.serialize_map(Some(4))?;
        result.serialize_entry("cacheScope", super::CACHE_SCOPE)?;
        let key = match self.0.kind {
            ListKind::Tools(..) => "tools",
            ListKind::Prompts => "prompts",
            ListKind::Resources => "resources",
            ListKind::Templates => "resourceTemplates",
        };
        if key == "tools" {
            result.serialize_entry("resultType", crate::codec::RESULT_TYPE_COMPLETE)?;
            result.serialize_entry(key, &self.0)?;
        } else {
            result.serialize_entry(key, &self.0)?;
            result.serialize_entry("resultType", crate::codec::RESULT_TYPE_COMPLETE)?;
        }
        result.serialize_entry("ttlMs", &super::CACHE_TTL_MS)?;
        result.end()
    }
}

impl Catalogue {
    pub(crate) fn list_reply(
        &self,
        id: &impl Serialize,
        kind: ListKind<'_>,
        admit: &impl Fn(&str, &str) -> bool,
    ) -> Result<Vec<u8>, Refusal> {
        crate::answer::complete_bounded(
            id,
            &Listing(Rows {
                catalogue: self,
                kind,
                admit,
            }),
        )
    }

    pub(crate) fn hash_list_entries(&mut self) {
        // All entries belong exclusively to the catalogue being built.
        for tool in self.tools.values_mut().filter_map(std::sync::Arc::get_mut) {
            tool.list_hash = fingerprint(&tool.listed(Revision::R2026_07_28));
        }
        for entry in self.prompts.values_mut() {
            entry.list_hash = fingerprint(&entry.listed());
        }
        for entry in self.resources.values_mut() {
            entry.list_hash = fingerprint(&entry.listed());
        }
        for entry in self.resource_templates.values_mut() {
            entry.list_hash = fingerprint(&entry.listed());
        }
    }

    /// Fold only the current caller's visible rows, in their wire order. The resource
    /// list and the template list have separate hash domains even when either is empty.
    pub(crate) fn list_change_keys(
        &self,
        watched: [bool; 3],
        admit: &impl Fn(&str, &str) -> bool,
        hidden: &impl Fn(&ToolEntry) -> bool,
    ) -> [u64; 3] {
        let mut keys = [0; 3];
        if watched[0] {
            keys[0] = hash_rows(
                self.tools
                    .values()
                    .filter(|t| {
                        granted(admit, &t.server, &t.namespaced) && !hidden(t) && t.model_visible
                    })
                    .map(|t| t.list_hash),
            );
        }
        if watched[1] {
            keys[1] = hash_rows(
                self.prompts
                    .values()
                    .filter(|p| granted(admit, &p.server, &p.namespaced))
                    .map(|p| p.list_hash),
            );
        }
        if watched[2] {
            let resources = hash_rows(
                self.resources
                    .values()
                    .filter(|r| granted(admit, &r.server, &r.namespaced))
                    .map(|r| r.list_hash),
            );
            let templates = hash_rows(
                self.resource_templates
                    .values()
                    .filter(|t| granted(admit, &t.server, &t.namespaced))
                    .map(|t| t.list_hash),
            );
            keys[2] = hash_rows([resources, templates]);
        }
        keys
    }
}

// FNV-1a is a change detector for a re-readable catalogue. It grants no authority.
struct Fingerprint(u64);

impl Fingerprint {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn add(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

impl Write for Fingerprint {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.add(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fingerprint(row: &impl Serialize) -> u64 {
    let mut key = Fingerprint::new();
    // The listed fields are JSON and this sink accepts every byte.
    let _ = json::to_writer(&mut key, row);
    key.0
}

fn hash_rows(rows: impl IntoIterator<Item = u64>) -> u64 {
    let mut key = Fingerprint::new();
    for row in rows {
        key.add(&row.to_le_bytes());
    }
    key.0
}

#[cfg(test)]
pub(super) trait ListedValue: Serialize {
    fn tree(&self) -> Value {
        json::to_value(self).unwrap_or_default()
    }
}
#[cfg(test)]
impl<T: Serialize> ListedValue for T {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListedTool<'a> {
    #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
    meta: Option<Meta<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    input_schema: Schema<'a>,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<Schema<'a>>,
}

struct Meta<'a> {
    original: Option<&'a Raw>,
    hash: Option<&'a str>,
    ui: Option<&'a Raw>,
    projection: Projection,
}

// The edit set is fixed in size. Unchanged members borrow their complete value from the
// generation and serialize directly to the output writer.
struct Ui<'a>(&'a Raw, Option<&'a str>);

impl Serialize for Ui<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let doc = self.0.as_bytes();
        let Some(uri) = self.1.filter(|_| doc.first() == Some(&b'{')) else {
            return self.0.serialize(ser);
        };
        let mut map = ser.serialize_map(None)?;
        let mut err = None;
        crate::codec::wire_json::each_member(doc, Span::new(0, doc.len()), |key, span| {
            if err.is_some() {
                return;
            }
            let res = if key.as_ref() == "resourceUri" {
                map.serialize_entry(&*key, uri)
            } else {
                map.serialize_entry(&*key, &RawJson(span.of(doc)))
            };
            if let Err(e) = res {
                err = Some(e);
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        map.end()
    }
}

impl Serialize for Meta<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        if self.hash.is_none() && matches!(self.projection, Projection::Original) {
            return self.original.serialize(ser);
        }
        let mut map = ser.serialize_map(None)?;
        let mut hash = self.hash;
        let mut ui = match &self.projection {
            Projection::Publish(uri) => self.ui.map(|value| Ui(value, uri.as_deref())),
            _ => None,
        };
        let edited_ui = !matches!(self.projection, Projection::Original);
        const HASH: &str = "io.busbar/schemaHash";
        let mut err = None;
        if let Some(doc) = self
            .original
            .map(Raw::as_bytes)
            .filter(|b| b.first() == Some(&b'{'))
        {
            crate::codec::wire_json::each_member(doc, Span::new(0, doc.len()), |key, span| {
                if err.is_some() {
                    return;
                }
                let key = key.as_ref();
                if key >= HASH {
                    if let Some(hash) = hash.take() {
                        if let Err(e) = map.serialize_entry(HASH, hash) {
                            err = Some(e);
                            return;
                        }
                    }
                }
                if key >= "ui" {
                    if let Some(ui) = ui.take() {
                        if let Err(e) = map.serialize_entry("ui", &ui) {
                            err = Some(e);
                            return;
                        }
                    }
                }
                if (self.hash.is_some() && key == HASH)
                    || (edited_ui && matches!(key, "ui" | "ui/resourceUri"))
                {
                    return;
                }
                if let Err(e) = map.serialize_entry(key, &RawJson(span.of(doc))) {
                    err = Some(e);
                }
            });
        }
        if let Some(e) = err {
            return Err(e);
        }
        if let Some(hash) = hash {
            map.serialize_entry(HASH, hash)?;
        }
        if let Some(ui) = ui {
            map.serialize_entry("ui", &ui)?;
        }
        map.end()
    }
}

struct Schema<'a>(Option<&'a Raw>, Revision);

impl Serialize for Schema<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let Some(schema) = self.0 else {
            let mut map = ser.serialize_map(Some(1))?;
            map.serialize_entry("type", "object")?;
            return map.end();
        };
        let doc = schema.as_bytes();
        if !self.1.has_sessions() || doc.first() != Some(&b'{') {
            return schema.serialize(ser);
        }
        let mut map = ser.serialize_map(None)?;
        let mut err = None;
        crate::codec::wire_json::each_member(doc, Span::new(0, doc.len()), |key, span| {
            if err.is_some() {
                return;
            }
            let val = span.of(doc);
            let res = if key.as_ref() == "properties" && val.first() == Some(&b'{') {
                map.serialize_entry(&*key, &Properties(val))
            } else {
                map.serialize_entry(&*key, &RawJson(val))
            };
            if let Err(e) = res {
                err = Some(e);
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        map.end()
    }
}

struct Properties<'a>(&'a [u8]);

impl Serialize for Properties<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Refused {
            not: crate::answer::Empty,
        }
        let mut map = ser.serialize_map(None)?;
        let mut err = None;
        crate::codec::wire_json::each_member(self.0, Span::new(0, self.0.len()), |key, span| {
            if err.is_some() {
                return;
            }
            let val = span.of(self.0);
            let res = match val {
                b"true" => map.serialize_entry(&*key, &crate::answer::Empty {}),
                b"false" => map.serialize_entry(
                    &*key,
                    &Refused {
                        not: crate::answer::Empty {},
                    },
                ),
                _ => map.serialize_entry(&*key, &RawJson(val)),
            };
            if let Err(e) = res {
                err = Some(e);
            }
        });
        if let Some(e) = err {
            return Err(e);
        }
        map.end()
    }
}

impl ToolEntry {
    pub(super) fn listed(&self, revision: Revision) -> ListedTool<'_> {
        let output = self.output_schema.as_ref().filter(|s| match revision {
            Revision::R2024_11_05 => false,
            Revision::R2025_06_18 | Revision::R2025_11_25 => {
                s.text_at("/type").as_deref() == Some("object")
            }
            Revision::R2026_07_28 => true,
        });
        ListedTool {
            meta: (self.meta.is_some() || self.schema_hash.is_some()).then_some(Meta {
                original: self.meta.as_ref(),
                hash: self.schema_hash.as_deref(),
                ui: self.listed_ui.as_ref().ok().and_then(Option::as_ref),
                projection: Projection::Original,
            }),
            description: self.description.as_deref(),
            input_schema: Schema(self.input_schema.as_ref(), revision),
            name: &self.namespaced,
            output_schema: output.map(|s| Schema(Some(s), revision)),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Listed<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri_template: Option<&'a str>,
}

impl PromptEntry {
    pub(super) fn listed(&self) -> Listed<'_> {
        Listed {
            description: self.description.as_deref(),
            mime_type: None,
            name: &self.namespaced,
            uri: None,
            uri_template: None,
        }
    }
}
impl ResourceEntry {
    pub(super) fn listed(&self) -> Listed<'_> {
        Listed {
            description: self.description.as_deref(),
            mime_type: self.mime_type.as_deref(),
            name: self.name.as_deref().unwrap_or(&self.uri),
            uri: Some(&self.uri),
            uri_template: None,
        }
    }
}
impl ResourceTemplateEntry {
    pub(super) fn listed(&self) -> Listed<'_> {
        Listed {
            description: self.description.as_deref(),
            mime_type: self.mime_type.as_deref(),
            name: self.name.as_deref().unwrap_or(&self.uri_template),
            uri: None,
            uri_template: Some(&self.uri_template),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn projected_rows_stop_at_the_complete_wire_budget() {
        let cfg = crate::statement::test_support::read_tools_section(
            br#"{
            "fs":{"url":"https://mcp.example/fs","pin":{"mechanism":"unpinned"},
                "tools_allow":{"a":{"description":"escaped \"markup\" and a tab\t"},
                    "b":{"description":"second row"},"c":{}}}
        }"#,
        )
        .unwrap();
        let catalogue = Catalogue::build(1, &cfg);
        let id = "request\n42";
        let visited = Cell::new(0);
        let project = |_: &ToolEntry| {
            visited.set(visited.get() + 1);
            Ok(Projection::Original)
        };
        let listing = Listing(Rows {
            catalogue: &catalogue,
            kind: ListKind::Tools(Revision::R2026_07_28, &|_| false, &|_| false, &project),
            admit: &crate::tests::everyone,
        });
        let public = catalogue.tools_list(&id, &crate::tests::everyone, |_| false);
        assert_eq!(
            crate::answer::bounded_result(&id, &listing, public.len()).unwrap(),
            public
        );
        assert_eq!(visited.get(), 3);
        assert!(crate::answer::bounded_result(&id, &listing, public.len() - 1).is_err());
        let inside_first = std::str::from_utf8(&public)
            .unwrap()
            .find("escaped")
            .unwrap()
            + 2;
        visited.set(0);
        assert!(crate::answer::bounded_result(&id, &listing, inside_first).is_err());
        assert_eq!(visited.get(), 1);
    }

    #[test]
    fn unrequested_list_categories_do_not_query_grants_or_trust() {
        let cfg = crate::statement::test_support::read_tools_section(
            br#"{
            "fs":{"url":"https://mcp.example/fs","pin":{"mechanism":"unpinned"},
                "tools_allow":{"a":{}},"prompts_allow":{"p":{"template":"x"}}}
        }"#,
        )
        .unwrap();
        let catalogue = Catalogue::build(1, &cfg);
        let none = catalogue.list_change_keys(
            [false; 3],
            &|_, _| panic!("no category requested"),
            &|_| panic!("no tools requested"),
        );
        assert_eq!(none, [0; 3]);
        let prompt = catalogue.list_change_keys(
            [false, true, false],
            &|_, name| {
                assert_ne!(name, "fs_a");
                true
            },
            &|_| panic!("trust belongs to the tool list"),
        );
        assert_ne!(prompt[1], 0);
        assert_eq!([prompt[0], prompt[2]], [0, 0]);
    }
}
