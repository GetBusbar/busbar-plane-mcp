// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::ir::operation::*;

record!(Empty {});

record!(Initialization {
    capabilities required "capabilities",
    client required "clientInfo",
    version required "protocolVersion",
});

record!(ClientInfo {
    name required "name",
    version required "version",
    title optional "title",
});

record!(Page {
    cursor optional "cursor",
});

record!(Prompt {
    arguments optional "arguments",
    input_responses optional "inputResponses",
    name required "name",
    request_state optional "requestState",
});

record!(ResourceRead {
    input_responses optional "inputResponses",
    request_state optional "requestState",
    uri required "uri",
});

record!(ResourceUri {
    uri required "uri",
});

record!(CompleteArgument {
    argument required "argument",
    context optional "context",
    reference required "ref",
});

record!(Argument {
    name required "name",
    value required "value",
});

record!(ArgumentContext {
    arguments optional "arguments",
});

record!(Subscriptions {
    filter required "notifications",
});

record!(SubscriptionFilter {
    prompts optional "promptsListChanged",
    uris optional "resourceSubscriptions",
    resources optional "resourcesListChanged",
    tools optional "toolsListChanged",
});

record!(LogLevel {
    level required "level",
});

record!(TaskId {
    id required "taskId",
});

record!(TaskUpdate {
    input_responses required "inputResponses",
    id required "taskId",
});

record!(Cancellation {
    reason optional "reason",
    id optional "requestId",
});

record!(LogMessage {
    data required "data",
    level required "level",
    logger optional "logger",
});

record!(Progress {
    message optional "message",
    progress required "progress",
    token required "progressToken",
    total optional "total",
});

record!(TaskEvent {
    created required "createdAt",
    error optional "error",
    input_requests optional "inputRequests",
    updated required "lastUpdatedAt",
    poll_interval optional "pollInterval",
    poll_interval_ms optional "pollIntervalMs",
    result optional "result",
    status required "status",
    message optional "statusMessage",
    id required "taskId",
    ttl optional "ttl",
    ttl_ms optional "ttlMs",
});

record!(ElicitId {
    id required "elicitationId",
});

record!(ElicitResponse {
    id required "requestId",
    response optional "response",
});

record!(PromptRef {
    name required "name",
    title optional "title",
});
words!(Severity { Debug => "debug", Info => "info", Notice => "notice", Warning => "warning",
    Error => "error", Critical => "critical", Alert => "alert", Emergency => "emergency" });
words!(TaskStatus { Working => "working", InputRequired => "input_required", Completed => "completed", Failed => "failed", Cancelled => "cancelled" });

impl<'a> Decode<'a> for NullableInteger<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        if value.bytes() == b"null" {
            Ok(Self::Unlimited)
        } else {
            Integer::decode(value, path).map(Self::Milliseconds)
        }
    }
}
impl Encode for NullableInteger<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unlimited => serializer.serialize_none(),
            Self::Milliseconds(n) => n.encode(serializer),
        }
    }
}

impl<'a> Decode<'a> for Reference<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        match value.member("type").and_then(Json::text).as_deref() {
            Some("ref/prompt") => {
                let mut prompt = PromptRef::decode(value, path)?;
                prompt.extensions.retain(|(key, _)| key != "type");
                Ok(Self::Prompt(prompt))
            }
            Some("ref/resource") => {
                let mut resource = ResourceUri::decode(value, path)?;
                resource.extensions.retain(|(key, _)| key != "type");
                Ok(Self::Resource(resource))
            }
            _ => Err(Error("params.ref.type")),
        }
    }
}
impl Encode for Reference<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        match self {
            Self::Prompt(prompt) => {
                prompt.entries(&mut map)?;
                map.serialize_entry("type", "ref/prompt")?;
            }
            Self::Resource(resource) => {
                resource.entries(&mut map)?;
                map.serialize_entry("type", "ref/resource")?;
            }
        }
        map.end()
    }
}

impl<'a> Decode<'a> for Elicitation<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        object(value, path)?;
        let message = string(value, "message", "params.message")?;
        let mode = value
            .member("mode")
            .map(|mode| mode.text().ok_or(Error("params.mode")))
            .transpose()?;
        let (interaction, known): (_, &[&str]) = match mode.as_deref() {
            None | Some("form") => {
                let schema = value
                    .member("requestedSchema")
                    .ok_or(Error("params.requestedSchema"))?;
                object(schema, "params.requestedSchema")?;
                if schema.member("type").and_then(Json::text).as_deref() != Some("object") {
                    return Err(Error("params.requestedSchema.type"));
                }
                object(
                    schema
                        .member("properties")
                        .ok_or(Error("params.requestedSchema.properties"))?,
                    "params.requestedSchema.properties",
                )?;
                (
                    ElicitationMode::Form {
                        schema,
                        explicit: mode.is_some(),
                    },
                    &["message", "mode", "requestedSchema", "task"],
                )
            }
            Some("url") => (
                ElicitationMode::Url {
                    url: string(value, "url", "params.url")?,
                    id: optional(value, "elicitationId")?,
                },
                &["message", "mode", "url", "elicitationId", "task"],
            ),
            _ => return Err(Error("params.mode")),
        };
        let elicitation = Self {
            message,
            interaction,
            task: optional(value, "task")?,
            extensions: extensions(value, known),
        };
        elicitation_fits(&elicitation)?;
        Ok(elicitation)
    }
}
impl Entries for Elicitation<'_> {
    fn entries<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        write_extensions(map, &self.extensions)?;
        map.serialize_entry("message", &self.message)?;
        if let Some(task) = &self.task {
            map.serialize_entry("task", &Field(task))?;
        }
        match &self.interaction {
            ElicitationMode::Form { schema, explicit } => {
                // A revision without the member has forms only: the default is left unsaid.
                if *explicit && SAMPLING_TOOLS {
                    map.serialize_entry("mode", "form")?;
                }
                map.serialize_entry("requestedSchema", schema)
            }
            ElicitationMode::Url { url, id } => {
                map.serialize_entry("mode", "url")?;
                map.serialize_entry("url", url)?;
                if let Some(id) = id {
                    map.serialize_entry("elicitationId", id)?;
                }
                Ok(())
            }
        }
    }
}

macro_rules! payload {
    ($ty:ident, $params:ident, plain) => {{
        let mut params = $ty::decode($params, "params")?;
        params.extensions.retain(|(key, _)| key != "_meta");
        params
    }};
    ($ty:ident, $params:ident, boxed) => {
        Box::new(payload!($ty, $params, plain))
    };
}

// A single spelling table drives both directions, so a decoded method cannot be
// written with another operation's parameters.
macro_rules! methods {
    ($($op:ident $storage:ident $params:ident => $method:literal,)*
     ; $($note:ident $note_storage:ident $note_params:ident => $notification:literal,)*) => {
        fn operation<'a>(method: Cow<'a,str>, params: Json<'a>) -> Result<Operation<'a>, Error> {
            Ok(match method.as_ref() {
                $($method => Operation::$op(payload!($params, params, $storage)),)*
                $($notification => Operation::Notification(Notification::$note(payload!($note_params, params, $note_storage))),)*
                _ => Operation::Extension(method, payload!(Empty, params, plain)),
            })
        }
        fn method<'r>(op: &'r Operation<'_>) -> &'r str {
            match op {
                $(Operation::$op(_) => $method,)*
                $(Operation::Notification(Notification::$note(_)) => $notification,)*
                Operation::Extension(method, _) => method,
            }
        }
        impl Entries for Operation<'_> {
            fn entries<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
                match self {
                    $(Self::$op(params) => params.entries(map),)*
                    $(Self::Notification(Notification::$note(params)) => params.entries(map),)*
                    Self::Extension(_, params) => params.entries(map),
                }
            }
        }
    }
}
methods! {
    Initialize plain Initialization => "initialize",
    Discover plain Empty => "server/discover",
    Ping plain Empty => "ping",
    ListTools plain Page => "tools/list",
    CallTool plain ToolCall => "tools/call",
    ListPrompts plain Page => "prompts/list",
    GetPrompt plain Prompt => "prompts/get",
    ListResources plain Page => "resources/list",
    ListResourceTemplates plain Page => "resources/templates/list",
    ReadResource plain ResourceRead => "resources/read",
    SubscribeResource plain ResourceUri => "resources/subscribe",
    UnsubscribeResource plain ResourceUri => "resources/unsubscribe",
    Complete plain CompleteArgument => "completion/complete",
    Listen plain Subscriptions => "subscriptions/listen",
    SetLogLevel plain LogLevel => "logging/setLevel",
    ListRoots plain Empty => "roots/list",
    Sample boxed Sampling => "sampling/createMessage",
    Elicit plain Elicitation => "elicitation/create",
    ListTasks plain Page => "tasks/list",
    GetTask plain TaskId => "tasks/get",
    GetTaskResult plain TaskId => "tasks/result",
    CancelTask plain TaskId => "tasks/cancel",
    UpdateTask plain TaskUpdate => "tasks/update",
    ;
    Initialized plain Empty => "notifications/initialized",
    Cancelled plain Cancellation => "notifications/cancelled",
    Message plain LogMessage => "notifications/message",
    Progress plain Progress => "notifications/progress",
    ToolsChanged plain Empty => "notifications/tools/list_changed",
    PromptsChanged plain Empty => "notifications/prompts/list_changed",
    ResourcesChanged plain Empty => "notifications/resources/list_changed",
    RootsChanged plain Empty => "notifications/roots/list_changed",
    ResourceUpdated plain ResourceUri => "notifications/resources/updated",
    Acknowledged plain Subscriptions => "notifications/subscriptions/acknowledged",
    TaskStatus boxed TaskEvent => "notifications/tasks/status",
    TaskUpdated boxed TaskEvent => "notifications/tasks",
    ElicitationComplete plain ElicitId => "notifications/elicitation/complete",
    ElicitationResponse plain ElicitResponse => "notifications/elicitation/response",
}

fn elicitation_fits(elicitation: &Elicitation<'_>) -> Result<(), Error> {
    if !STRUCTURED {
        return Err(Error("elicitation/create"));
    }
    if !TASK && elicitation.task.is_some() {
        return Err(Error("params.task"));
    }
    match &elicitation.interaction {
        ElicitationMode::Url { .. } if !SAMPLING_TOOLS => Err(Error("params.mode")),
        ElicitationMode::Url { id: None, .. } if TASK => Err(Error("params.elicitationId")),
        _ => Ok(()),
    }
}

pub(crate) fn operation_fits(op: &Operation<'_>) -> Result<(), Error> {
    use Notification as N;
    use Operation as O;
    match op {
        O::CallTool(call) => tool_call_fits(call),
        O::Sample(sampling) => sampling_fits(sampling),
        O::GetPrompt(p) if !MODERN && p.input_responses.is_some() => {
            Err(Error("params.inputResponses"))
        }
        O::GetPrompt(p) if !MODERN && p.request_state.is_some() => {
            Err(Error("params.requestState"))
        }
        O::ReadResource(r) if !MODERN && r.input_responses.is_some() => {
            Err(Error("params.inputResponses"))
        }
        O::ReadResource(r) if !MODERN && r.request_state.is_some() => {
            Err(Error("params.requestState"))
        }
        O::Complete(c) if !STRUCTURED && c.context.is_some() => Err(Error("params.context")),
        O::Elicit(elicitation) => elicitation_fits(elicitation),
        O::Initialize(_)
        | O::SubscribeResource(_)
        | O::UnsubscribeResource(_)
        | O::SetLogLevel(_)
        | O::Notification(N::Initialized(_) | N::RootsChanged(_))
            if MODERN =>
        {
            Err(Error("method"))
        }
        O::Discover(_)
        | O::Listen(_)
        | O::UpdateTask(_)
        | O::Notification(N::Acknowledged(_) | N::TaskUpdated(_))
            if !MODERN =>
        {
            Err(Error("method"))
        }
        O::ListTasks(_)
        | O::GetTaskResult(_)
        | O::Notification(N::TaskStatus(_) | N::ElicitationComplete(_))
            if !TASK =>
        {
            Err(Error("method"))
        }
        O::Notification(N::TaskStatus(event)) if event.ttl.is_none() => Err(Error("params.ttl")),
        O::GetTask(_) | O::CancelTask(_) if !SAMPLING_TOOLS => Err(Error("method")),
        O::Notification(N::Cancelled(c)) if !TASK && c.id.is_none() => {
            Err(Error("params.requestId"))
        }
        _ => Ok(()),
    }
}
