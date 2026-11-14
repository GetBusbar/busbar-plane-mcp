// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WHAT ONE ARRIVAL IS, decided once and purely: the body as JSON (parsed once, by the door, which
//! reads that one document on after) and a reader over its head fields in; a [`Disposition`] out.
//! The door's `arrive` states the disposition in the plane ABI's words; this module is the
//! disposition itself, so it is tested without a door.
//!
//! The order is the served engine's:
//!
//! 1. The body must be JSON (`-32700`) and one JSON-RPC message (`-32600`, the contract's reader).
//! 2. A NOTIFICATION is acknowledged and never answered.
//! 3. The stateless revision's envelope checks ([`crate::checks`]).
//! 4. A method this dispatch does not carry is `404` + `-32601`. A method only an upstream may send
//!    is one a caller may not, so it reads the same.
// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use serde_json::Value;

use crate::checks::{check_request, STATUS};
use crate::codec::CODE_METHOD_NOT_FOUND;
use crate::tool_ops::{self as ops, RpcMethodRow, Sender};

/// The message a body that is not JSON is refused with.
pub const NOT_JSON: &str = "Request body is not valid JSON.";

/// The status an unimplemented method is answered with.
pub const STATUS_NOT_FOUND: u32 = 404;

/// A refusal decided at arrival: its status, the id it echoes, and its code, sentence and data.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Refusal {
    /// The status.
    pub status: u32,
    /// The request id the body echoes, `None` = `null`.
    pub id: Option<Value>,
    /// The JSON-RPC error code.
    pub code: i64,
    /// The sentence.
    pub message: String,
    /// The `data` member, where it carries one.
    pub data: Option<Value>,
}

impl Refusal {
    /// The refusal as the wire carries it: the one JSON-RPC error envelope.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        let id = self.id.as_ref().map(crate::codec::json);
        busbar_contract::jsonrpc::error_bytes(
            id.as_deref().unwrap_or(b"null"),
            self.code,
            &self.message,
            self.data.as_ref().map(crate::codec::json).as_deref(),
        )
    }
}

/// What one arrival is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// A request this dispatch carries.
    Request {
        /// Its row in the vocabulary.
        row: &'static RpcMethodRow,
        /// The request id.
        id: Value,
    },
    /// A notification: acknowledged, never answered.
    Notice {
        /// Its method.
        method: String,
    },
    /// Refused at arrival.
    Refused(Refusal),
}

/// The shared MCP request envelope, including the shape of present parameters. Session and
/// line housekeeping use this before changing state, just as the stateless dispatch does.
pub fn request(value: &Value) -> Result<busbar_contract::jsonrpc::Envelope, Refusal> {
    use busbar_contract::jsonrpc::Envelope;
    #[expect(
        clippy::disallowed_methods,
        reason = "error: an envelope that is not a request is refused in its own words"
    )]
    let envelope = busbar_contract::jsonrpc::read(value).map_err(|invalid| Refusal {
        status: STATUS,
        id: (!invalid.id.is_null()).then_some(invalid.id),
        code: invalid.code,
        message: invalid.message.to_string(),
        data: None,
    })?;
    if let Envelope::Request { id, method } = &envelope {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an invalid request's refusal carries its sentence"
        )]
        let invalid = |message: &str| Refusal {
            status: STATUS,
            id: Some(id.clone()),
            code: crate::codec::CODE_INVALID_PARAMS,
            message: message.to_string(),
            data: None,
        };
        if value
            .get("params")
            .is_some_and(|params| !params.is_object())
        {
            return Err(invalid("`params` must be an object when present."));
        }
        if method == crate::adapt::METHOD_INITIALIZE {
            if let Some(params) = value.get("params") {
                for name in ["protocolVersion", "capabilities", "clientInfo"] {
                    if let Some(member) = params.get(name) {
                        let valid = match name {
                            "protocolVersion" => member.is_string(),
                            _ => member.is_object(),
                        };
                        if !valid {
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "error: the refusal names the mistyped member"
                            )]
                            return Err(invalid(&format!("`params.{name}` has an invalid type.")));
                        }
                    }
                }
                if let Some(info) = params.get("clientInfo") {
                    for name in ["name", "version"] {
                        if info.get(name).is_some_and(|member| !member.is_string()) {
                            #[expect(
                                clippy::disallowed_methods,
                                reason = "error: the refusal names the mistyped member"
                            )]
                            return Err(invalid(&format!(
                                "`params.clientInfo.{name}` must be a string when present."
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(envelope)
}

/// DECIDE ONE ARRIVAL. `value` is the body as JSON (`None` = not JSON); `field` reads a request head
/// field by its lower-case name.
pub fn decide<'a>(value: Option<&Value>, field: impl Fn(&str) -> Option<&'a str>) -> Disposition {
    let Some(value) = value else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a body that is not JSON is refused in words"
        )]
        return Disposition::Refused(Refusal {
            status: STATUS,
            id: None,
            code: busbar_contract::jsonrpc::PARSE_ERROR,
            message: NOT_JSON.to_string(),
            data: None,
        });
    };
    let envelope = match request(value) {
        Ok(envelope) => envelope,
        Err(refusal) => return Disposition::Refused(refusal),
    };
    let (id, method) = match envelope {
        busbar_contract::jsonrpc::Envelope::Notification { method } => {
            return Disposition::Notice { method };
        }
        busbar_contract::jsonrpc::Envelope::Request { id, method } => (id, method),
    };
    if let Err(refused) = check_request(value, &method, field) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a request failing its envelope checks is refused in words"
        )]
        return Disposition::Refused(Refusal {
            status: STATUS,
            id: Some(id),
            code: refused.code,
            message: refused.message.to_string(),
            data: refused.data,
        });
    }
    let Some(row) = ops::method_row_for(&method).filter(|row| row.sender == Sender::Client) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an unimplemented method is refused by name"
        )]
        let message = format!("Method `{method}` is not implemented by this server.");
        return Disposition::Refused(Refusal {
            status: STATUS_NOT_FOUND,
            id: Some(id),
            code: CODE_METHOD_NOT_FOUND,
            message,
            data: None,
        });
    };
    Disposition::Request { row, id }
}

#[cfg(test)]
#[path = "tests/arrival.rs"]
mod tests;
