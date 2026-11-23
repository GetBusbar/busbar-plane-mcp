// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

fn representable(result: &ResultData<'_>) -> Result<(), Error> {
    if !MODERN {
        if result.completion == Completion::InputRequired || result.asks.is_some() {
            return Err(Error("resultType"));
        }
        for (name, _) in &result.extensions {
            if matches!(name.as_ref(), "cacheScope" | "ttlMs") {
                return Err(Error("cacheScope|ttlMs"));
            }
        }
        if result.explicit_completion {
            return Err(Error("resultType"));
        }
    }
    for ask in result.asks.iter().flatten() {
        if let Some(AskParameters::Sampling(params)) = &ask.parameters {
            sampling_fits(params)?;
        }
    }
    if !STRUCTURED && result.structured.is_some() {
        return Err(Error("structuredContent"));
    }
    if let Some(content) = &result.content {
        for block in content {
            if !AUDIO && matches!(block.kind, ContentKind::Audio { .. }) {
                return Err(Error("content[].audio"));
            }
            if !STRUCTURED && matches!(block.kind, ContentKind::ResourceLink { .. }) {
                return Err(Error("content[].resource_link"));
            }
        }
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
struct ContentList<'r, 'a>(&'r [Content<'a>]);
impl Serialize for ContentList<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for block in self.0 {
            seq.serialize_element(&ContentWire(block))?;
        }
        seq.end()
    }
}
struct AskWire<'r, 'a>(&'r Ask<'a>);
impl Serialize for AskWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &self.0.extensions {
            map.serialize_entry(key, value)?;
        }
        if let Some(method) = &self.0.method {
            map.serialize_entry("method", method)?;
        }
        if let Some(parameters) = &self.0.parameters {
            map.serialize_entry("params", &AskParametersWire(parameters))?;
        }
        map.end()
    }
}
struct AsksWire<'r, 'a>(&'r [Ask<'a>]);
impl Serialize for AsksWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for ask in self.0 {
            map.serialize_entry(&ask.id, &AskWire(ask))?;
        }
        map.end()
    }
}
struct ResultWire<'r, 'a>(&'r ResultData<'a>);
impl Serialize for ResultWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let result = self.0;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &result.extensions {
            map.serialize_entry(key, value)?;
        }
        if let Some(content) = &result.content {
            map.serialize_entry("content", &ContentList(content))?;
        }
        if let Some(asks) = &result.asks {
            map.serialize_entry("inputRequests", &AsksWire(asks))?;
        }
        if let Some(is_error) = result.is_error {
            map.serialize_entry("isError", &is_error)?;
        }
        if result.explicit_completion {
            let kind = match result.completion {
                Completion::Complete => "complete",
                Completion::InputRequired => "input_required",
            };
            map.serialize_entry("resultType", kind)?;
        }
        if let Some(structured) = &result.structured {
            map.serialize_entry("structuredContent", structured)?;
        }
        map.end()
    }
}

pub(crate) fn write_result(result: &ResultData<'_>, out: &mut Vec<u8>) -> Result<(), Error> {
    representable(result)?;
    // Write only after the whole result is representable; no partial answer on refusal.
    busbar_contract::json::to_writer(out, &ResultWire(result)).map_err(|_| Error("result"))
}

struct AskParametersWire<'r, 'a>(&'r AskParameters<'a>);
impl Serialize for AskParametersWire<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map = match self.0 {
            AskParameters::Sampling(params) => return params.encode(serializer),
            AskParameters::Unknown(json) => return json.serialize(serializer),
            AskParameters::Roots(extensions) => {
                let mut map = serializer.serialize_map(None)?;
                for (key, value) in extensions {
                    map.serialize_entry(key, value)?;
                }
                return map.end();
            }
            AskParameters::Elicitation(elicitation) => {
                let mut map = serializer.serialize_map(None)?;
                for (key, value) in &elicitation.extensions {
                    map.serialize_entry(key, value)?;
                }
                map.serialize_entry("message", &elicitation.message)?;
                match &elicitation.interaction {
                    ElicitationMode::Form { schema, explicit } => {
                        if *explicit {
                            map.serialize_entry("mode", "form")?;
                        }
                        map.serialize_entry("requestedSchema", schema)?;
                    }
                    ElicitationMode::Url { url, id } => {
                        map.serialize_entry("mode", "url")?;
                        map.serialize_entry("url", url)?;
                        map.serialize_entry("elicitationId", id)?;
                    }
                }
                map
            }
        };
        map.end()
    }
}

fn tool_call_fits(call: &crate::ir::ToolCall<'_>) -> Result<(), Error> {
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

pub(crate) fn write_tool_call(
    call: &crate::ir::ToolCall<'_>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    tool_call_fits(call)?;
    busbar_contract::json::to_writer(out, &Field(call)).map_err(|_| Error("params"))
}
