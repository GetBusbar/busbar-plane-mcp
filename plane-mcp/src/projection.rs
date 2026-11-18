// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF A `tools/call` (IF 8.6, `RQ_PROJECT`): a call is one conversation turn, its
//! author `user` and its text the arguments as JSON (the invocation family's own walk,
//! `busbar_contract::ir::invoke`), with the size facts a hook screens on. A hook's REWRITE of that
//! conversation is read back by `call::rewritten` as the call's arguments.

use busbar_contract::ir::facts::IrFacts;
use busbar_contract::ir::invoke::InvokeReq;
use busbar_contract::secret_json::SecretJson;
use serde::ser::SerializeSeq as _;
use serde::{Serialize, Serializer};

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
}

thread_local! {
    /// The conversation bytes, written into this thread's buffer and kept between calls.
    static CONVERSATION: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// One turn of the conversation: its text, then its author (key order).
#[derive(Serialize)]
struct Turn<'a> {
    content: std::borrow::Cow<'a, str>,
    role: &'static str,
}

/// The invocation's turns as a JSON array.
struct Turns<'a>(&'a InvokeReq);

impl Serialize for Turns<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let content = self.0.content();
        let mut seq = serializer.serialize_seq(Some(content.len()))?;
        for item in content.iter() {
            seq.serialize_element(&Turn {
                content: item.screenable_text(),
                role: item.author(),
            })?;
        }
        seq.end()
    }
}

/// The `CONVERSATION` JSON: `{"messages": [{"content", "role"}]}`.
#[derive(Serialize)]
struct Conversation<'a> {
    messages: Turns<'a>,
}

/// `f` over the projection of a `tools/call`'s `params` and its conversation JSON (written into this
/// thread's buffer); `None` when they name no tool.
pub(crate) fn project<R>(
    params: &crate::raw::Raw,
    f: impl FnOnce(&Projection, &[u8]) -> R,
) -> Option<R> {
    // The arguments enter custody as the bytes the request's params hold them as (`{}` when absent),
    // the bytes `from_public` wrote from the tree: the guarantee starts at `InvokeReq`
    // (DES-SONIC-WIPE r3 B-C1; plane-mcp#25 moves the copy in the params under custody too).
    let written = params.as_bytes();
    let arguments: &[u8] =
        crate::codec::wire_json::at(written, "/arguments").map_or(b"{}", |span| span.of(written));
    let mut custody = busbar_contract::secure::SecureVec::default();
    std::io::Write::write_all(&mut custody, arguments).ok()?;
    let invocation = InvokeReq {
        tool: crate::cold::owned!("{}", params.text_at("/name")?),
        arguments: SecretJson::from_secure(custody).ok()?,
        extra: Default::default(),
    };
    let shape = invocation.shape();
    let projection = Projection {
        total_chars: u64::try_from(shape.text_chars).unwrap_or(u64::MAX),
        messages: u64::try_from(shape.turn_count).unwrap_or(u64::MAX),
        tools: u64::try_from(shape.tool_count).unwrap_or(u64::MAX),
        system_chars: u64::try_from(shape.system_chars).unwrap_or(u64::MAX),
    };
    CONVERSATION.with_borrow_mut(|bytes| {
        bytes.clear();
        busbar_contract::json::to_writer(
            &mut *bytes,
            &Conversation {
                messages: Turns(&invocation),
            },
        )
        .ok()?;
        Some(f(&projection, bytes))
    })
}
