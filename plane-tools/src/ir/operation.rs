// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Operations and notifications carried by the four revision envelopes.
use super::{
    Decimal, Elicitation, Extensions, Identifier, Integer, Json, Object, Sampling, ToolCall,
};
use std::borrow::Cow;

/// A peer's request or notification, including operations introduced by extensions.
#[derive(Debug)]
pub enum Operation<'a> {
    /// initialize parameters.
    Initialize(Initialization<'a>),
    /// server/discover parameters.
    Discover(Empty<'a>),
    /// ping parameters.
    Ping(Empty<'a>),
    /// tools/list parameters.
    ListTools(Page<'a>),
    /// tools/call parameters.
    CallTool(ToolCall<'a>),
    /// prompts/list parameters.
    ListPrompts(Page<'a>),
    /// prompts/get parameters.
    GetPrompt(Prompt<'a>),
    /// resources/list parameters.
    ListResources(Page<'a>),
    /// resources/templates/list parameters.
    ListResourceTemplates(Page<'a>),
    /// resources/read parameters.
    ReadResource(ResourceRead<'a>),
    /// resources/subscribe parameters.
    SubscribeResource(ResourceUri<'a>),
    /// resources/unsubscribe parameters.
    UnsubscribeResource(ResourceUri<'a>),
    /// completion/complete parameters.
    Complete(CompleteArgument<'a>),
    /// subscriptions/listen parameters.
    Listen(Subscriptions<'a>),
    /// logging/setLevel parameters.
    SetLogLevel(LogLevel<'a>),
    /// roots/list parameters.
    ListRoots(Empty<'a>),
    /// sampling/createMessage parameters.
    Sample(Box<Sampling<'a>>),
    /// elicitation/create parameters.
    Elicit(Elicitation<'a>),
    /// tasks/list parameters.
    ListTasks(Page<'a>),
    /// tasks/get parameters.
    GetTask(TaskId<'a>),
    /// tasks/result parameters.
    GetTaskResult(TaskId<'a>),
    /// tasks/cancel parameters.
    CancelTask(TaskId<'a>),
    /// tasks/update parameters.
    UpdateTask(TaskUpdate<'a>),
    /// A notification defined by the protocol.
    Notification(Notification<'a>),
    /// An extension method and its parameters.
    Extension(Cow<'a, str>, Empty<'a>),
}

/// Notifications known to the plane, independent of transport.
#[derive(Debug)]
pub enum Notification<'a> {
    /// notifications/initialized parameters.
    Initialized(Empty<'a>),
    /// notifications/cancelled parameters.
    Cancelled(Cancellation<'a>),
    /// notifications/message parameters.
    Message(LogMessage<'a>),
    /// notifications/progress parameters.
    Progress(Progress<'a>),
    /// notifications/tools/list_changed parameters.
    ToolsChanged(Empty<'a>),
    /// notifications/prompts/list_changed parameters.
    PromptsChanged(Empty<'a>),
    /// notifications/resources/list_changed parameters.
    ResourcesChanged(Empty<'a>),
    /// notifications/roots/list_changed parameters.
    RootsChanged(Empty<'a>),
    /// notifications/resources/updated parameters.
    ResourceUpdated(ResourceUri<'a>),
    /// notifications/subscriptions/acknowledged parameters.
    Acknowledged(Subscriptions<'a>),
    /// notifications/tasks/status parameters.
    TaskStatus(Box<TaskEvent<'a>>),
    /// notifications/tasks parameters.
    TaskUpdated(Box<TaskEvent<'a>>),
    /// notifications/elicitation/complete parameters.
    ElicitationComplete(ElicitId<'a>),
    /// notifications/elicitation/response parameters.
    ElicitationResponse(ElicitResponse<'a>),
}

/// A completion reference identifies either a prompt or a resource template.
#[derive(Debug)]
pub enum Reference<'a> {
    /// Complete an argument of this prompt.
    Prompt(PromptRef<'a>),
    /// Complete a variable of this URI template.
    Resource(ResourceUri<'a>),
}

/// Some task revisions use explicit null to express unlimited retention.
#[derive(Debug)]
pub enum NullableInteger<'a> {
    /// Unlimited retention.
    Unlimited,
    /// Time in milliseconds.
    Milliseconds(Integer<'a>),
}
/// Severity of a log record or threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Debug level or state.
    Debug,
    /// Info level or state.
    Info,
    /// Notice level or state.
    Notice,
    /// Warning level or state.
    Warning,
    /// Error level or state.
    Error,
    /// Critical level or state.
    Critical,
    /// Alert level or state.
    Alert,
    /// Emergency level or state.
    Emergency,
}

impl Severity {
    /// Parse an MCP syslog severity level name.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "notice" => Some(Self::Notice),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" => Some(Self::Critical),
            "alert" => Some(Self::Alert),
            "emergency" => Some(Self::Emergency),
            _ => None,
        }
    }

    pub(crate) const fn wire(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Alert => "alert",
            Self::Emergency => "emergency",
        }
    }
}
/// Current state of a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    /// Working level or state.
    Working,
    /// InputRequired level or state.
    InputRequired,
    /// Completed level or state.
    Completed,
    /// Failed level or state.
    Failed,
    /// Cancelled level or state.
    Cancelled,
}
/// An operation with no protocol parameters.
#[derive(Debug)]
pub struct Empty<'a> {
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The client's opening offer.
#[derive(Debug)]
pub struct Initialization<'a> {
    /// The capabilities member.
    pub capabilities: Object<'a>,
    /// The clientInfo member.
    pub client: ClientInfo<'a>,
    /// The protocolVersion member.
    pub version: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The client implementation opening a session.
#[derive(Debug)]
pub struct ClientInfo<'a> {
    /// The name member.
    pub name: Cow<'a, str>,
    /// The version member.
    pub version: Cow<'a, str>,
    /// The title member.
    pub title: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A catalogue or task page.
#[derive(Debug)]
pub struct Page<'a> {
    /// The cursor member.
    pub cursor: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A named prompt and caller arguments.
#[derive(Debug)]
pub struct Prompt<'a> {
    /// The arguments member.
    pub arguments: Option<Object<'a>>,
    /// The inputResponses member.
    pub input_responses: Option<Object<'a>>,
    /// The name member.
    pub name: Cow<'a, str>,
    /// The requestState member.
    pub request_state: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A resource read or continuation.
#[derive(Debug)]
pub struct ResourceRead<'a> {
    /// The inputResponses member.
    pub input_responses: Option<Object<'a>>,
    /// The requestState member.
    pub request_state: Option<Cow<'a, str>>,
    /// The uri member.
    pub uri: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The resource being observed.
#[derive(Debug)]
pub struct ResourceUri<'a> {
    /// The uri member.
    pub uri: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A completion for a prompt or resource argument.
#[derive(Debug)]
pub struct CompleteArgument<'a> {
    /// The argument member.
    pub argument: Argument<'a>,
    /// The context member.
    pub context: Option<ArgumentContext<'a>>,
    /// The ref member.
    pub reference: Reference<'a>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The partial argument to complete.
#[derive(Debug)]
pub struct Argument<'a> {
    /// The name member.
    pub name: Cow<'a, str>,
    /// The value member.
    pub value: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Previously supplied arguments for completion.
#[derive(Debug)]
pub struct ArgumentContext<'a> {
    /// The arguments member.
    pub arguments: Option<Object<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The notification streams selected for a subscription.
#[derive(Debug)]
pub struct Subscriptions<'a> {
    /// The notifications member.
    pub filter: SubscriptionFilter<'a>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A caller's requested notification classes.
#[derive(Debug)]
pub struct SubscriptionFilter<'a> {
    /// The promptsListChanged member.
    pub prompts: Option<bool>,
    /// The resourceSubscriptions member.
    pub uris: Option<Vec<Cow<'a, str>>>,
    /// The resourcesListChanged member.
    pub resources: Option<bool>,
    /// The toolsListChanged member.
    pub tools: Option<bool>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A session logging threshold.
#[derive(Debug)]
pub struct LogLevel<'a> {
    /// The level member.
    pub level: Severity,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// An identified task.
#[derive(Debug)]
pub struct TaskId<'a> {
    /// The taskId member.
    pub id: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Answers to outstanding input requests on a task.
#[derive(Debug)]
pub struct TaskUpdate<'a> {
    /// The inputResponses member.
    pub input_responses: Object<'a>,
    /// The taskId member.
    pub id: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The request withdrawn by the sender.
#[derive(Debug)]
pub struct Cancellation<'a> {
    /// The reason member.
    pub reason: Option<Cow<'a, str>>,
    /// The requestId member.
    pub id: Option<Identifier<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A log record emitted by the peer.
#[derive(Debug)]
pub struct LogMessage<'a> {
    /// The data member.
    pub data: Json<'a>,
    /// The level member.
    pub level: Severity,
    /// The logger member.
    pub logger: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// Progress on a correlated request.
#[derive(Debug)]
pub struct Progress<'a> {
    /// The message member.
    pub message: Option<Cow<'a, str>>,
    /// The progress member.
    pub progress: Decimal<'a>,
    /// The progressToken member.
    pub token: Identifier<'a>,
    /// The total member.
    pub total: Option<Decimal<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A change to a long-running task.
#[derive(Debug)]
pub struct TaskEvent<'a> {
    /// The createdAt member.
    pub created: Cow<'a, str>,
    /// The error member.
    pub error: Option<Object<'a>>,
    /// The inputRequests member.
    pub input_requests: Option<Object<'a>>,
    /// The lastUpdatedAt member.
    pub updated: Cow<'a, str>,
    /// The pollInterval member.
    pub poll_interval: Option<Integer<'a>>,
    /// The pollIntervalMs member.
    pub poll_interval_ms: Option<Integer<'a>>,
    /// The result member.
    pub result: Option<Object<'a>>,
    /// The status member.
    pub status: TaskStatus,
    /// The statusMessage member.
    pub message: Option<Cow<'a, str>>,
    /// The taskId member.
    pub id: Cow<'a, str>,
    /// The ttl member.
    pub ttl: Option<NullableInteger<'a>>,
    /// The ttlMs member.
    pub ttl_ms: Option<NullableInteger<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A completed URL elicitation.
#[derive(Debug)]
pub struct ElicitId<'a> {
    /// The elicitationId member.
    pub id: Cow<'a, str>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// A reply to a pending elicitation on a bound channel.
#[derive(Debug)]
pub struct ElicitResponse<'a> {
    /// The requestId member.
    pub id: Identifier<'a>,
    /// The response member.
    pub response: Option<Json<'a>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}

/// The named prompt to complete.
#[derive(Debug)]
pub struct PromptRef<'a> {
    /// The name member.
    pub name: Cow<'a, str>,
    /// The title member.
    pub title: Option<Cow<'a, str>>,
    /// Additional members retained for the return trip.
    pub extensions: Extensions<'a>,
}
