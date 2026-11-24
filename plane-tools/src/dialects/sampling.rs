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

use crate::ir::{IconTheme, TaskSupport, ToolAnnotations, ToolExecution, ToolIcon};

words!(IconTheme { Dark => "dark", Light => "light" });
words!(TaskSupport { Forbidden => "forbidden", Optional => "optional", Required => "required" });

record!(ToolAnnotations {
    destructive optional "destructiveHint",
    idempotent optional "idempotentHint",
    open_world optional "openWorldHint",
    read_only optional "readOnlyHint",
    title optional "title",
});

record!(ToolIcon {
    media_type optional "mimeType",
    sizes optional "sizes",
    src required "src",
    theme optional "theme",
});

record!(ToolExecution {
    task_support optional "taskSupport",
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
        content(value, extensions)
    }
}
impl Encode for Content<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentWire(self).serialize(serializer)
    }
}

impl<'a> Decode<'a> for SamplingBlock<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        let kind = match value.member("type").and_then(Json::text).as_deref() {
            Some("tool_use") => {
                let mut call = ToolUse::decode(value, path)?;
                call.extensions.retain(|(key, _)| key != "type");
                SamplingBlockKind::Use(call)
            }
            Some("tool_result") => {
                let mut result = ToolResult::decode(value, path)?;
                result.extensions.retain(|(key, _)| key != "type");
                SamplingBlockKind::Result(result)
            }
            Some("text" | "image" | "audio") => {
                SamplingBlockKind::Media(content(value, extensions)?)
            }
            _ => return Err(Error("messages[].content.type")),
        };
        let prompt_bytes = match &kind {
            SamplingBlockKind::Media(Content {
                kind: ContentKind::Text(text),
                ..
            }) => text.len(),
            _ => value.bytes().len(),
        };
        Ok(Self { kind, prompt_bytes })
    }
}
impl Encode for SamplingBlock<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let map = match &self.kind {
            SamplingBlockKind::Media(block) => return block.encode(serializer),
            SamplingBlockKind::Use(call) => {
                let mut map = serializer.serialize_map(None)?;
                call.entries(&mut map)?;
                map.serialize_entry("type", "tool_use")?;
                map
            }
            SamplingBlockKind::Result(result) => {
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
        if TASK
            && tool.output_schema.is_some_and(|schema| {
                schema.json().member("type").and_then(Json::text).as_deref() != Some("object")
            })
        {
            return Err(Error("params.tools[].outputSchema.type"));
        }
        if !TASK && tool.execution.is_some() {
            return Err(Error("params.tools[].execution"));
        }
    }
    for message in &params.messages {
        if !SAMPLING_TOOLS && matches!(message.content, MessageContent::Multiple(_)) {
            return Err(Error("messages[].content"));
        }
        for block in message.content.blocks() {
            match &block.kind {
                SamplingBlockKind::Use(_) | SamplingBlockKind::Result(_) if !SAMPLING_TOOLS => {
                    return Err(Error("messages[].content.type"))
                }
                SamplingBlockKind::Media(block)
                    if !AUDIO && matches!(block.kind, ContentKind::Audio { .. }) =>
                {
                    return Err(Error("messages[].content.audio"))
                }
                SamplingBlockKind::Result(result)
                    if TASK
                        && result
                            .structured
                            .is_some_and(|v| !v.bytes().starts_with(b"{")) =>
                {
                    return Err(Error("messages[].content.structuredContent"))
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
