// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF A `tools/call` (IF 8.6, `RQ_PROJECT`): a call is one conversation turn, its
//! author `user` and its text the arguments as JSON (the invocation family's own walk,
//! `crate::sdk::invoke`), with the size facts a hook screens on. A hook's REWRITE of that
//! conversation is read back by `call::rewritten` as the call's arguments.

use crate::sdk::invoke::InvokeReq;
use crate::sdk::secret_json::{SecretJson, SecretJsonError};
use busbar_contract::secure::SecureVec;
use busbar_plugin_abi::fail::{failed, Fail};
use serde::ser::SerializeSeq as _;
use serde::{Serialize, Serializer};

/// What a `request` answer carries for a hook: the facts and the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Projection {
    /// `PJ_TOTAL_CHARS`: the screenable characters.
    pub total_chars: u64,
    /// `PJ_MESSAGE_COUNT`: the turns (one).
    pub messages: u64,
    /// `tool_count` (a PROJECT_FIELD this plane declares): the tool the call names (one).
    pub tools: u64,
    /// `PJ_SYSTEM_CHARS`: none, a call has no system prompt.
    pub system_chars: u64,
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

/// Screen a tool invocation whose parameters already came from the canonical wire reader.
/// An unrecognized call has no projection. Preparation failures reach the host.
pub(crate) fn project<R>(
    params: &crate::raw::Raw,
    f: impl FnOnce(&Projection, &[u8]) -> Result<R, Fail>,
) -> Result<Option<R>, Fail> {
    let written = params.as_bytes();
    let Ok(call) = crate::registry::read_tool_call(crate::registry::Revision::R2026_07_28, written)
    else {
        return Ok(None);
    };
    let arguments = call
        .arguments
        .map_or(b"{}".as_slice(), crate::ir::Json::bytes);

    let mut custody = SecureVec::with_capacity(arguments.len()).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "Could not hold hook projection arguments.")
    })?;
    std::io::Write::write_all(&mut custody, arguments).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "Could not hold hook projection arguments.")
    })?;
    let invocation = InvokeReq {
        arguments: SecretJson::from_canonical(custody).map_err(|error| {
            let code = match error {
                SecretJsonError::Invalid => failed::F_INTERNAL,
                SecretJsonError::TooDeep => failed::F_LIMIT,
            };
            Fail::failed_because(code, "Could not prepare hook projection arguments.")
        })?,
    };
    let shape = invocation.shape();
    let projection = Projection {
        total_chars: u64::try_from(shape.text_chars).unwrap_or(u64::MAX),
        messages: u64::try_from(shape.turn_count).unwrap_or(u64::MAX),
        tools: u64::try_from(shape.tool_count).unwrap_or(u64::MAX),
        system_chars: u64::try_from(shape.system_chars).unwrap_or(u64::MAX),
    };
    let mut conversation = SecureVec::default();
    busbar_contract::json::to_writer(
        &mut conversation,
        &Conversation {
            messages: Turns(&invocation),
        },
    )
    .map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "Could not serialize the hook projection.")
    })?;
    f(&projection, &conversation).map(Some)
}
