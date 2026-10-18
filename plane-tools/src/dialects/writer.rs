// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

fn representable_structured(value: Option<Json<'_>>) -> Result<(), Error> {
    if value.is_some_and(|value| !STRUCTURED || (!MODERN && !value.bytes().starts_with(b"{"))) {
        Err(Error("structuredContent"))
    } else {
        Ok(())
    }
}

fn representable_block(block: &Content<'_>) -> Result<(), Error> {
    if !AUDIO && matches!(block.kind, ContentKind::Audio { .. }) {
        return Err(Error("content[].audio"));
    }
    if !STRUCTURED && matches!(block.kind, ContentKind::ResourceLink { .. }) {
        return Err(Error("content[].resource_link"));
    }
    Ok(())
}

struct ResourceWire<'r, 'a>(&'r Resource<'a>);
impl Serialize for ResourceWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let r = self.0;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &r.extensions {
            map.serialize_entry(key, value)?;
        }
        if let Some(media_type) = &r.media_type {
            map.serialize_entry("mimeType", media_type)?;
        }
        match &r.body {
            ResourceBody::Text(text) => map.serialize_entry("text", text)?,
            ResourceBody::Blob(blob) => map.serialize_entry("blob", blob)?,
        }
        map.serialize_entry("uri", &r.uri)?;
        map.end()
    }
}

struct ContentWire<'r, 'a>(&'r Content<'a>);
impl Serialize for ContentWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let block = self.0;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &block.extensions {
            map.serialize_entry(key, value)?;
        }
        if let Some(annotations) = &block.annotations {
            map.serialize_entry("annotations", annotations)?;
        }
        match &block.kind {
            ContentKind::Text(text) => {
                map.serialize_entry("text", text)?;
                map.serialize_entry("type", "text")?;
            }
            ContentKind::Image { data, media_type } | ContentKind::Audio { data, media_type } => {
                map.serialize_entry("data", data)?;
                map.serialize_entry("mimeType", media_type)?;
                let kind = if matches!(block.kind, ContentKind::Image { .. }) {
                    "image"
                } else {
                    "audio"
                };
                map.serialize_entry("type", kind)?;
            }
            ContentKind::Resource(resource) => {
                map.serialize_entry("resource", &ResourceWire(resource))?;
                map.serialize_entry("type", "resource")?;
            }
            ContentKind::ResourceLink { uri, name } => {
                map.serialize_entry("name", name)?;
                map.serialize_entry("type", "resource_link")?;
                map.serialize_entry("uri", uri)?;
            }
        }
        map.end()
    }
}
fn tool_call_fits(call: &crate::ir::ToolCall<'_>) -> Result<(), Error> {
    for (key, _) in &call.extensions {
        match key.as_ref() {
            "task" => return Err(Error("params.task")),
            "inputResponses" => return Err(Error("params.inputResponses")),
            "requestState" => return Err(Error("params.requestState")),
            _ => (),
        }
    }
    if !MODERN && call.input_responses.is_some() {
        return Err(Error("params.inputResponses"));
    }
    if !MODERN && call.request_state.is_some() {
        return Err(Error("params.requestState"));
    }
    if !TASK && call.task.is_some() {
        return Err(Error("params.task"));
    }
    Ok(())
}
