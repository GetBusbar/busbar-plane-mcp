// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Maps MCP JSON-RPC method names to operation classes and sender roles.
//! Provider methods are relayed mid-call inside the caller's unit without opening a new unit.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpClassId(&'static str);

impl OpClassId {
    #[must_use]
    pub const fn new(key: &'static str) -> Self {
        Self(key)
    }
}

impl std::fmt::Display for OpClassId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

pub const OP_DISCOVER: OpClassId = OpClassId::new("discover");
pub const OP_TOOLS_LIST: OpClassId = OpClassId::new("tools_list");
pub const OP_TOOL_CALL: OpClassId = OpClassId::new("tool_call");
pub const OP_PROMPTS_LIST: OpClassId = OpClassId::new("prompts_list");
pub const OP_PROMPT_GET: OpClassId = OpClassId::new("prompt_get");
pub const OP_RESOURCES_LIST: OpClassId = OpClassId::new("resources_list");
pub const OP_RESOURCE_TEMPLATES_LIST: OpClassId = OpClassId::new("resource_templates_list");
pub const OP_RESOURCE_READ: OpClassId = OpClassId::new("resource_read");
pub const OP_COMPLETION: OpClassId = OpClassId::new("completion");
pub const OP_TASK_GET: OpClassId = OpClassId::new("task_get");
pub const OP_TASK_UPDATE: OpClassId = OpClassId::new("task_update");
pub const OP_TASK_CANCEL: OpClassId = OpClassId::new("task_cancel");
pub const OP_SUBSCRIPTIONS_LISTEN: OpClassId = OpClassId::new("subscriptions_listen");
pub(crate) const OP_SAMPLING: OpClassId = OpClassId::new("sampling");
pub(crate) const OP_ROOTS_LIST: OpClassId = OpClassId::new("roots_list");
pub(crate) const OP_ELICITATION: OpClassId = OpClassId::new("elicitation");

#[cfg(test)]
pub(crate) const OP_CLASSES: &[OpClassId] = &[
    OP_DISCOVER,
    OP_TOOLS_LIST,
    OP_TOOL_CALL,
    OP_PROMPTS_LIST,
    OP_PROMPT_GET,
    OP_RESOURCES_LIST,
    OP_RESOURCE_TEMPLATES_LIST,
    OP_RESOURCE_READ,
    OP_COMPLETION,
    OP_TASK_GET,
    OP_TASK_UPDATE,
    OP_TASK_CANCEL,
    OP_SUBSCRIPTIONS_LISTEN,
    OP_SAMPLING,
    OP_ROOTS_LIST,
    OP_ELICITATION,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    Client,
    /// Upstream-initiated request relayed mid-call within the caller's unit.
    Provider,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcMethodRow {
    pub method: &'static str,
    pub op: OpClassId,
    pub sender: Sender,
}

pub const METHODS: &[RpcMethodRow] = &[
    RpcMethodRow {
        method: "server/discover",
        op: OP_DISCOVER,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "tools/list",
        op: OP_TOOLS_LIST,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "tools/call",
        op: OP_TOOL_CALL,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "prompts/list",
        op: OP_PROMPTS_LIST,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "prompts/get",
        op: OP_PROMPT_GET,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "resources/list",
        op: OP_RESOURCES_LIST,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "resources/templates/list",
        op: OP_RESOURCE_TEMPLATES_LIST,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "resources/read",
        op: OP_RESOURCE_READ,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "completion/complete",
        op: OP_COMPLETION,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "tasks/get",
        op: OP_TASK_GET,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "tasks/update",
        op: OP_TASK_UPDATE,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "tasks/cancel",
        op: OP_TASK_CANCEL,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "subscriptions/listen",
        op: OP_SUBSCRIPTIONS_LISTEN,
        sender: Sender::Client,
    },
    RpcMethodRow {
        method: "sampling/createMessage",
        op: OP_SAMPLING,
        sender: Sender::Provider,
    },
    RpcMethodRow {
        method: "roots/list",
        op: OP_ROOTS_LIST,
        sender: Sender::Provider,
    },
    RpcMethodRow {
        method: "elicitation/create",
        op: OP_ELICITATION,
        sender: Sender::Provider,
    },
];

#[must_use]
pub fn method_row_for(method: &str) -> Option<&'static RpcMethodRow> {
    METHODS.iter().find(|r| r.method == method)
}

#[cfg(test)]
#[path = "tests/ops.rs"]
mod tests;
