// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF A `tools/call` (IF 8.6, `RQ_PROJECT`): a call is one conversation turn, its
//! author `user` and its text the arguments as JSON (the invocation family's own walk,
//! `busbar_contract::ir::invoke`), with the size facts a hook screens on. A hook's REWRITE of that
//! conversation is read back by `call::rewritten` as the call's arguments.

use busbar_contract::ir::facts::IrFacts;
use busbar_contract::ir::invoke::InvokeReq;
use busbar_contract::json::{self, json, Value};
use busbar_contract::secret_json::SecretJson;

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
pub(crate) fn project(params: &crate::raw::Raw) -> Option<Projection> {
    // The arguments enter custody as the bytes the request's params hold them as (`{}` when absent),
    // the bytes `from_public` wrote from the tree: the guarantee starts at `InvokeReq`
    // (DES-SONIC-WIPE r3 B-C1; plane-mcp#25 moves the copy in the params under custody too).
    let written = params.as_bytes();
    let arguments: &[u8] =
        crate::codec::wire_json::at(written, "/arguments").map_or(b"{}", |span| span.of(written));
    let mut custody = busbar_contract::secure::SecureVec::default();
    std::io::Write::write_all(&mut custody, arguments).ok()?;
    let invocation = InvokeReq {
        tool: params.text_at("/name")?.into_owned(),
        arguments: SecretJson::from_secure(custody).ok()?,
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
        conversation: json::to_vec(&json!({ "messages": turns })).ok()?,
    })
}
