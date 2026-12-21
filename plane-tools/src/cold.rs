// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold allocation helpers outside the `busbar:request-path` clippy lint scope.
//! Every function is `#[cold]` and used only on refusal, handshake, discovery, or generation-build paths.

use busbar_plugin_sdk::json::{self, Map, Value};
use serde::Serialize;
use std::fmt;

#[cold]
#[inline(never)]
pub(crate) fn text(s: &str) -> String {
    String::from(s)
}

#[cold]
#[inline(never)]
pub(crate) fn fmt(args: fmt::Arguments<'_>) -> String {
    fmt::format(args)
}

#[cold]
#[inline(never)]
pub(crate) fn string(s: &str) -> Value {
    Value::from(s)
}

#[cold]
#[inline(never)]
pub(crate) fn value_of<T: Serialize + ?Sized>(x: &T) -> Value {
    json::to_value(x).unwrap_or_default()
}

#[cfg(test)]
#[cold]
#[inline(never)]
pub(crate) fn empty_object() -> Value {
    Value::new_object()
}

#[cold]
#[inline(never)]
pub(crate) fn object1(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key, value);
    Value::from(map)
}

#[cold]
#[inline(never)]
pub(crate) fn object2(k1: &str, v1: Value, k2: &str, v2: Value) -> Value {
    let mut map = Map::new();
    map.insert(k1, v1);
    map.insert(k2, v2);
    Value::from(map)
}

#[cold]
#[inline(never)]
pub(crate) fn resource_updated(uri: &str) -> Value {
    let mut map = Map::new();
    map.insert("jsonrpc", string("2.0"));
    map.insert("method", string("notifications/resources/updated"));
    map.insert("params", object1("uri", string(uri)));
    Value::from(map)
}

/// Routes `format_args!` through cold `fmt` so `alloc::format` is not expanded on the request path.
macro_rules! owned {
    ($($arg:tt)*) => {
        $crate::cold::fmt(format_args!($($arg)*))
    };
}
pub(crate) use owned;

#[cold]
#[inline(never)]
pub(crate) fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

#[cold]
#[inline(never)]
pub(crate) fn unserved_body(status: u32, description: &str) -> Vec<u8> {
    let error = if status == 404 {
        "not_found"
    } else {
        "not_served"
    };
    let doc = object2(
        "error",
        string(error),
        "error_description",
        string(description),
    );
    json::to_vec(&doc).unwrap_or_default()
}

#[cold]
#[inline(never)]
pub(crate) fn channel_initialize(
    id: String,
    protocol_version: &str,
    version: &str,
    capabilities: &crate::raw::Raw,
) -> Value {
    let mut info = Map::new();
    info.insert("name", string("busbar"));
    info.insert("version", string(version));
    let mut params = Map::new();
    params.insert("protocolVersion", string(protocol_version));
    params.insert("capabilities", capabilities.to_value());
    params.insert("clientInfo", Value::from(info));
    let mut map = Map::new();
    map.insert("jsonrpc", string("2.0"));
    map.insert("id", id.as_str());
    map.insert("method", string("initialize"));
    map.insert("params", Value::from(params));
    Value::from(map)
}

#[cold]
#[inline(never)]
pub(crate) fn channel_initialized(method: &str) -> Value {
    object2("jsonrpc", string("2.0"), "method", string(method))
}

/// Builds a generation's catalogue once per config generation, never per request.
#[cold]
#[inline(never)]
pub(crate) fn catalogue(
    generation: u64,
    cfg: &crate::tools_config::ToolsCfg,
) -> crate::catalogue::Catalogue {
    use crate::catalogue::{
        Catalogue, PlanCell, PromptEntry, ResourceEntry, ResourceTemplateEntry, ToolEntry,
    };
    use crate::sanitize::normalise;
    use crate::tools_config::namespaced;
    use busbar_plugin_sdk::json::{JsonValueMutTrait as _, JsonValueTrait as _};
    use std::collections::BTreeMap;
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
                                busbar_plugin_sdk::json::parse_value(ui.as_bytes())
                                    .map_err(|_| crate::cold::text("Invalid Apps tool metadata"))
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

/// Materialize the facade's ordered maps once per generation. Otherwise its serializer
/// sorts the keys of each borrowed DOM object into a temporary vector on every listing.
#[cold]
#[inline(never)]
fn ordered(value: &Value) -> Value {
    use busbar_plugin_sdk::json::JsonValueMutTrait as _;
    #[inline(never)]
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

#[cold]
#[inline(never)]
fn approved_hash(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
}
