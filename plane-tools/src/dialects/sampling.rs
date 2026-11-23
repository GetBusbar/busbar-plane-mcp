// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

record!(TaskMetadata {
    ttl optional "ttl",
});

record!(ModelHint {
    name optional "name",
});

record!(ModelPreferences {
    cost optional "costPriority",
    hints optional "hints",
    intelligence optional "intelligencePriority",
    speed optional "speedPriority",
});

record!(ToolChoice {
    mode optional "mode",
});

record!(SamplingTool {
    annotations optional "annotations",
    description optional "description",
    execution optional "execution",
    icons optional "icons",
    input_schema required "inputSchema",
    name required "name",
    output_schema optional "outputSchema",
    title optional "title",
});

record!(Sampling {
    context optional "includeContext",
    max_tokens required "maxTokens",
    messages required "messages",
    metadata optional "metadata",
    preferences optional "modelPreferences",
    stop_sequences optional "stopSequences",
    system_prompt optional "systemPrompt",
    task optional "task",
    temperature optional "temperature",
    tool_choice optional "toolChoice",
    tools optional "tools",
});

record!(SamplingMessage {
    content required "content",
    role required "role",
});

record!(ToolUse {
    id required "id",
    input required "input",
    name required "name",
});

record!(ToolResult {
    content required "content",
    is_error optional "isError",
    structured optional "structuredContent",
    tool_use_id required "toolUseId",
});

impl<'a> Decode<'a> for Content<'a> {
    fn decode(value: Json<'a>, _: &'static str) -> Result<Self, Error> {
        content(value)
    }
}
impl Encode for Content<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentWire(self).serialize(serializer)
    }
}

impl<'a> Decode<'a> for SamplingBlock<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        match value.member("type").and_then(Json::text).as_deref() {
            Some("tool_use") => {
                let mut call = ToolUse::decode(value, path)?;
                call.extensions.retain(|(key, _)| key != "type");
                Ok(Self::Use(call))
            }
            Some("tool_result") => {
                let mut result = ToolResult::decode(value, path)?;
                result.extensions.retain(|(key, _)| key != "type");
                Ok(Self::Result(result))
            }
            Some("text" | "image" | "audio") => content(value).map(Self::Media),
            _ => Err(Error("messages[].content.type")),
        }
    }
}
impl Encode for SamplingBlock<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map = match self {
            Self::Media(block) => return block.encode(serializer),
            Self::Use(call) => {
                let mut map = serializer.serialize_map(None)?;
                call.entries(&mut map)?;
                map.serialize_entry("type", "tool_use")?;
                map
            }
            Self::Result(result) => {
                let mut map = serializer.serialize_map(None)?;
                result.entries(&mut map)?;
                map.serialize_entry("type", "tool_result")?;
                map
            }
        };
        map.end()
    }
}

impl<'a> Decode<'a> for MessageContent<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        if value.bytes().starts_with(b"[") {
            Vec::decode(value, path).map(Self::Multiple)
        } else {
            SamplingBlock::decode(value, path).map(Self::Single)
        }
    }
}
impl Encode for MessageContent<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Single(block) => block.encode(serializer),
            Self::Multiple(blocks) => blocks.encode(serializer),
        }
    }
}

fn sampling_fits(params: &Sampling<'_>) -> Result<(), Error> {
    if params.task.is_some() && !TASK {
        return Err(Error("params.task"));
    }
    if !SAMPLING_TOOLS && params.tools.is_some() {
        return Err(Error("params.tools"));
    }
    if !SAMPLING_TOOLS && params.tool_choice.is_some() {
        return Err(Error("params.toolChoice"));
    }
    for tool in params.tools.iter().flatten() {
        if tool
            .input_schema
            .json()
            .member("type")
            .and_then(Json::text)
            .as_deref()
            != Some("object")
        {
            return Err(Error("params.tools[].inputSchema.type"));
        }
        if !TASK && tool.execution.is_some() {
            return Err(Error("params.tools[].execution"));
        }
    }
    for message in &params.messages {
        let blocks = match &message.content {
            MessageContent::Single(block) => std::slice::from_ref(block),
            MessageContent::Multiple(blocks) if SAMPLING_TOOLS => blocks.as_slice(),
            MessageContent::Multiple(_) => return Err(Error("messages[].content")),
        };
        for block in blocks {
            match block {
                SamplingBlock::Use(_) | SamplingBlock::Result(_) if !SAMPLING_TOOLS => {
                    return Err(Error("messages[].content.type"))
                }
                SamplingBlock::Media(block)
                    if !AUDIO && matches!(block.kind, ContentKind::Audio { .. }) =>
                {
                    return Err(Error("messages[].content.audio"))
                }
                _ => (),
            }
        }
    }
    Ok(())
}

use crate::ir::ToolCall;
record!(ToolCall {
    arguments optional "arguments",
    input_responses optional "inputResponses",
    name required "name",
    request_state optional "requestState",
    task optional "task",
});
