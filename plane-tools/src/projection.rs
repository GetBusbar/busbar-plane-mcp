// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Projects a `tools/call` into a single-turn hook screening conversation (`PJ_TOTAL_CHARS` and `tool_count`).
//! Hook rewrites are read back by `call::rewritten` as the updated call arguments.

use crate::sdk::invoke::InvokeReq;
use crate::sdk::secret_json::{SecretJson, SecretJsonError};
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::secure::SecureVec;
use serde::ser::SerializeSeq as _;
use serde::{Serialize, Serializer};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Projection {
    pub total_chars: u64,
    pub tools: u64,
    pub complete: bool,
}

#[derive(Serialize)]
struct Turn<'a> {
    content: std::borrow::Cow<'a, str>,
    role: &'static str,
}

struct Turns<'a>(&'a InvokeReq<'a>, Option<&'a str>);

impl Serialize for Turns<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let content = self.0.content();
        let len = content.len() + usize::from(self.1.is_some());
        let mut seq = serializer.serialize_seq(Some(len))?;
        if let Some(responses) = self.1 {
            seq.serialize_element(&Turn {
                content: std::borrow::Cow::Borrowed(responses),
                role: "user",
            })?;
        }
        for item in content.iter() {
            seq.serialize_element(&Turn {
                content: item.screenable_text(),
                role: item.author(),
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct Conversation<'a> {
    messages: Turns<'a>,
}

/// Returns `Ok(None)` for unrecognized calls; custody/serialization errors propagate to the host.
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
    let responses = call
        .input_responses
        .as_ref()
        .and_then(|r| std::str::from_utf8(r.json().bytes()).ok());

    let invocation = InvokeReq {
        arguments: SecretJson::from_canonical(arguments).map_err(|error| {
            let code = match error {
                SecretJsonError::Invalid => failed::F_INTERNAL,
                SecretJsonError::TooDeep => failed::F_LIMIT,
            };
            Fail::failed_because(code, "Could not prepare hook projection arguments.")
        })?,
    };
    let shape = invocation.shape();
    let response_chars = responses.map_or(0, |r| r.chars().count());
    let total_chars = shape.text_chars.saturating_add(response_chars);
    let projection = Projection {
        total_chars: u64::try_from(total_chars).unwrap_or(u64::MAX),
        tools: u64::try_from(shape.tool_count).unwrap_or(u64::MAX),
        complete: call.request_state.is_none(),
    };
    let cap = arguments
        .len()
        .saturating_add(responses.map_or(0, str::len))
        .saturating_add(64);
    let mut conversation = SecureVec::with_capacity(cap).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "Could not serialize the hook projection.")
    })?;
    busbar_plugin_sdk::json::to_writer(
        &mut conversation,
        &Conversation {
            messages: Turns(&invocation, responses),
        },
    )
    .map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "Could not serialize the hook projection.")
    })?;
    f(&projection, &conversation).map(Some)
}
