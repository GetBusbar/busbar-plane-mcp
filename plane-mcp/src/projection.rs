// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF A `tools/call` (IF 8.6, `RQ_PROJECT`): a call is one conversation turn, its
//! author `user` and its text the arguments as JSON (the invocation family's own walk,
//! `busbar_contract::ir::invoke`), with the size facts a hook screens on. A hook's REWRITE of that
//! conversation is read back by `call::rewritten` as the call's arguments.

use busbar_contract::ir::facts::IrFacts;
use busbar_contract::ir::invoke::InvokeReq;
use serde_json::{json, Value};

/// What a `request` answer carries for a hook: the facts and the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Projection {
    /// `PJ_TOTAL_CHARS`: the screenable characters.
    pub total_chars: u64,
    /// `PJ_MESSAGE_COUNT`: the turns (one).
    pub messages: u64,
    /// `PJ_TOOL_COUNT`: the tool the call names (one).
    pub tools: u64,
    /// `PJ_SYSTEM_CHARS`: none, a call has no system prompt.
    pub system_chars: u64,
    /// The `CONVERSATION` JSON: `{"messages": [{"role", "content"}]}`.
    pub conversation: Vec<u8>,
}

/// The projection of a `tools/call`'s `params`; `None` when they name no tool.
pub(crate) fn project(params: &Value) -> Option<Projection> {
    let invocation = InvokeReq {
        tool: params.get("name")?.as_str()?.to_owned(),
        arguments: params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({})),
        extra: Default::default(),
    };
    let shape = invocation.shape();
    let turns: Vec<Value> = invocation
        .content()
        .iter()
        .map(|item| json!({ "role": item.author(), "content": item.screenable_text() }))
        .collect();
    Some(Projection {
        total_chars: u64::try_from(shape.text_chars).unwrap_or(u64::MAX),
        messages: u64::try_from(shape.turn_count).unwrap_or(u64::MAX),
        tools: u64::try_from(shape.tool_count).unwrap_or(u64::MAX),
        system_chars: u64::try_from(shape.system_chars).unwrap_or(u64::MAX),
        conversation: serde_json::to_vec(&json!({ "messages": turns })).ok()?,
    })
}
