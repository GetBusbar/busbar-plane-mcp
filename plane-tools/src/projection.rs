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
}

#[derive(Serialize)]
struct Turn<'a> {
    content: std::borrow::Cow<'a, str>,
    role: &'static str,
}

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
        tools: u64::try_from(shape.tool_count).unwrap_or(u64::MAX),
    };
    let mut conversation = SecureVec::default();
    busbar_plugin_sdk::json::to_writer(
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
