// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Conversation and tool facts of a sampling request.
use super::{Content, Extensions, Json};
use std::borrow::Cow;

/// A validated object, integer, number or request identifier borrows its exact wire spelling.
macro_rules! borrowed_value {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug)]
        pub struct $name<'a>(pub(crate) Json<'a>);
        impl<'a> $name<'a> {
            /// The validated value, including its original numeric precision.
            pub fn json(self) -> Json<'a> {
                self.0
            }
        }
    };
}
borrowed_value!(Object, "An application-defined JSON object.");
borrowed_value!(Integer, "An exact JSON integer.");
borrowed_value!(Decimal, "An exact JSON number.");
borrowed_value!(Identifier, "A string or number used for correlation.");

impl<'a> Identifier<'a> {
    /// Read a string or numeric correlation value without rounding its spelling.
    pub(crate) fn from_json(value: Json<'a>) -> Option<Self> {
        matches!(value.bytes().first(), Some(b'"' | b'-' | b'0'..=b'9')).then_some(Self(value))
    }
}

/// The author of a sampling message.
#[derive(Clone, Copy, Debug)]
pub enum Role {
    /// Caller-authored message.
    User,
    /// Model-authored message.
    Assistant,
}
/// Which servers may contribute context.
#[derive(Clone, Copy, Debug)]
pub enum ContextMode {
    /// Exclude server context.
    None,
    /// Include this server.
    ThisServer,
    /// Include all servers.
    AllServers,
}
/// How the model may use tools.
#[derive(Clone, Copy, Debug)]
pub enum ChoiceMode {
    /// Let the model choose.
    Auto,
    /// Disable tool calls.
    None,
    /// Require a tool call.
    Required,
}

/// A single content block and an array of one block are distinct wire shapes.
#[derive(Debug)]
pub enum MessageContent<'a> {
    /// One content object.
    Single(SamplingBlock<'a>),
    /// An ordered array of blocks.
    Multiple(Vec<SamplingBlock<'a>>),
}
/// One decoded block and its contribution to the sampling prompt limit.
#[derive(Debug)]
pub struct SamplingBlock<'a> {
    /// The media or tool interaction.
    pub kind: SamplingBlockKind<'a>,
    /// Decoded text bytes, or the original encoded length for all other blocks.
    pub prompt_bytes: usize,
}

/// The content of a sampling block.
#[derive(Debug)]
pub enum SamplingBlockKind<'a> {
    /// Text, image, or audio.
    Media(Content<'a>),
    /// Model request to invoke a tool.
    Use(ToolUse<'a>),
    /// Response to a model tool invocation.
    Result(ToolResult<'a>),
}

/// Requested lifetime of a task.
#[derive(Debug)]
pub struct TaskMetadata<'a> {
    /// The ttl member.
    pub ttl: Option<Integer<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A sampling model name hint.
#[derive(Debug)]
pub struct ModelHint<'a> {
    /// The name member.
    pub name: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Relative priorities and preferred model names.
#[derive(Debug)]
pub struct ModelPreferences<'a> {
    /// The costPriority member.
    pub cost: Option<Decimal<'a>>,
    /// The hints member.
    pub hints: Option<Vec<ModelHint<'a>>>,
    /// The intelligencePriority member.
    pub intelligence: Option<Decimal<'a>>,
    /// The speedPriority member.
    pub speed: Option<Decimal<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Policy for selecting a sampling tool.
#[derive(Debug)]
pub struct ToolChoice<'a> {
    /// The mode member.
    pub mode: Option<ChoiceMode>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Hints a tool definition supplies to a model or UI.
#[derive(Debug)]
pub struct ToolAnnotations<'a> {
    /// Whether the tool may modify data destructively.
    pub destructive: Option<bool>,
    /// Whether repeating it has the same effect.
    pub idempotent: Option<bool>,
    /// Whether the tool can interact with external entities.
    pub open_world: Option<bool>,
    /// Whether the tool only reads data.
    pub read_only: Option<bool>,
    /// Human-readable title.
    pub title: Option<Cow<'a, str>>,
    /// Additional annotations.
    pub extensions: Extensions<'a>,
}

/// The display theme for which an icon was designed.
#[derive(Debug)]
pub enum IconTheme {
    /// A dark background.
    Dark,
    /// A light background.
    Light,
}

/// An icon supplied by a sampling tool.
#[derive(Debug)]
pub struct ToolIcon<'a> {
    /// Media type override.
    pub media_type: Option<Cow<'a, str>>,
    /// Supported dimensions.
    pub sizes: Option<Vec<Cow<'a, str>>>,
    /// Icon URI.
    pub src: Cow<'a, str>,
    /// Preferred display theme.
    pub theme: Option<IconTheme>,
    /// Additional icon properties.
    pub extensions: Extensions<'a>,
}

/// The task execution modes accepted by a tool.
#[derive(Debug)]
pub enum TaskSupport {
    /// Synchronous invocation only.
    Forbidden,
    /// Either synchronous or task invocation.
    Optional,
    /// Task invocation only.
    Required,
}

/// Execution options advertised in the session task revision.
#[derive(Debug)]
pub struct ToolExecution<'a> {
    /// Task execution support.
    pub task_support: Option<TaskSupport>,
    /// Additional execution options.
    pub extensions: Extensions<'a>,
}

/// A tool the sampled model may invoke.
#[derive(Debug)]
pub struct SamplingTool<'a> {
    /// The annotations member.
    pub annotations: Option<ToolAnnotations<'a>>,
    /// The description member.
    pub description: Option<Cow<'a, str>>,
    /// The execution member.
    pub execution: Option<ToolExecution<'a>>,
    /// The icons member.
    pub icons: Option<Vec<ToolIcon<'a>>>,
    /// The inputSchema member.
    pub input_schema: Object<'a>,
    /// The name member.
    pub name: Cow<'a, str>,
    /// The outputSchema member.
    pub output_schema: Option<Object<'a>>,
    /// The title member.
    pub title: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A request for model output.
#[derive(Debug)]
pub struct Sampling<'a> {
    /// The includeContext member.
    pub context: Option<ContextMode>,
    /// The maxTokens member.
    pub max_tokens: Integer<'a>,
    /// The messages member.
    pub messages: Vec<SamplingMessage<'a>>,
    /// The metadata member.
    pub metadata: Option<Object<'a>>,
    /// The modelPreferences member.
    pub preferences: Option<ModelPreferences<'a>>,
    /// The stopSequences member.
    pub stop_sequences: Option<Vec<Cow<'a, str>>>,
    /// The systemPrompt member.
    pub system_prompt: Option<Cow<'a, str>>,
    /// The task member.
    pub task: Option<TaskMetadata<'a>>,
    /// The temperature member.
    pub temperature: Option<Decimal<'a>>,
    /// The toolChoice member.
    pub tool_choice: Option<ToolChoice<'a>>,
    /// The tools member.
    pub tools: Option<Vec<SamplingTool<'a>>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

fn sum_prompt_bytes(base: usize, messages: &[SamplingMessage<'_>]) -> usize {
    messages
        .iter()
        .flat_map(|m| m.content.blocks())
        .fold(base, |total, block| {
            total.saturating_add(block.prompt_bytes)
        })
}

impl Sampling<'_> {
    /// The prompt charge used by the plane's sampling bounds.
    pub fn prompt_bytes(&self) -> usize {
        let base = self.system_prompt.as_ref().map_or(0, |s| s.len());
        sum_prompt_bytes(base, &self.messages)
    }
}

impl<'a> MessageContent<'a> {
    /// Content in the order supplied by the sender.
    pub fn blocks(&self) -> &[SamplingBlock<'a>] {
        match self {
            Self::Single(block) => std::slice::from_ref(block),
            Self::Multiple(blocks) => blocks,
        }
    }
}

/// One conversation turn supplied to a model.
#[derive(Debug)]
pub struct SamplingMessage<'a> {
    /// The content member.
    pub content: MessageContent<'a>,
    /// The role member.
    pub role: Role,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A tool invocation requested by the sampled model.
#[derive(Debug)]
pub struct ToolUse<'a> {
    /// The id member.
    pub id: Cow<'a, str>,
    /// The input member.
    pub input: Object<'a>,
    /// The name member.
    pub name: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The result of a tool invocation in a sampling conversation.
#[derive(Debug)]
pub struct ToolResult<'a> {
    /// The content member.
    pub content: Vec<Content<'a>>,
    /// The isError member.
    pub is_error: Option<bool>,
    /// The structuredContent member.
    pub structured: Option<Json<'a>>,
    /// The toolUseId member.
    pub tool_use_id: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}
