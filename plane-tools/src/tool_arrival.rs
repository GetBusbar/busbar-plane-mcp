// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::borrow::Cow;

use crate::checks::{check_request, member, text_member, STATUS};
use crate::codec::{
    wire_json::{is_integer, is_string_or_integer},
    CODE_METHOD_NOT_FOUND,
};
use crate::raw::Raw;
use crate::revision::Revision;
use crate::tool_ops::{self as ops, RpcMethodRow, Sender};

pub const NOT_JSON: &str = "Request body is not valid JSON.";

pub const STATUS_NOT_FOUND: u32 = 404;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Refusal {
    pub status: u32,
    pub id: Option<Raw>,
    pub code: i64,
    pub message: Cow<'static, str>,
    pub data: Option<Raw>,
}

impl Refusal {
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        busbar_plugin_sdk::jsonrpc::error_bytes(
            self.id.as_ref().map_or(&b"null"[..], Raw::as_bytes),
            self.code,
            &self.message,
            self.data.as_ref().map(Raw::as_bytes),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    Request {
        // Known MCP method row and wire request id.
        row: &'static RpcMethodRow,
        id: Raw,
    },
    Notice {
        // True for `notifications/roots/list_changed`.
        announces_roots: bool,
    },
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope<'a> {
    Request {
        // Wire JSON-RPC id and method name.
        id: Raw,
        method: Cow<'a, str>,
    },
    Notification {
        // Notification method name (no id).
        method: Cow<'a, str>,
    },
}

fn invalid(message: &'static str, id: Option<Raw>) -> Refusal {
    Refusal {
        status: STATUS,
        id,
        code: busbar_plugin_sdk::jsonrpc::INVALID_REQUEST,
        message: Cow::Borrowed(message),
        data: None,
    }
}

fn legible_id(id: &[u8]) -> bool {
    matches!(id.first(), Some(b'"' | b'-' | b'0'..=b'9'))
}

/// JSON-RPC 2.0 section 5 error `id`: string or number from a single message object, else `None` (`null`).
pub fn echoed_id(body: &[u8]) -> Option<Raw> {
    let body = crate::codec::wire_json::raw_of(body)?;
    let body = body.as_bytes();
    if body.first() != Some(&b'{') {
        return None;
    }
    member(body, "id")
        .filter(|id| legible_id(id))
        .map(Raw::from_written)
}

/// Validates a methodless HTTP session response; stricter than the shared correlated response readers.
pub(crate) fn response(body: &Raw, revision: Revision) -> Result<(), Refusal> {
    let body = body.as_bytes();
    let id = member(body, "id");
    let valid_id = id.filter(|id| is_string_or_integer(id));
    let reject = |message| invalid(message, valid_id.map(Raw::from_written));
    if body.first() != Some(&b'{') {
        return Err(reject(
            "The request body must be a single JSON-RPC message object; batches are not \
             supported.",
        ));
    }
    if text_member(body, "jsonrpc").as_deref() != Some("2.0") {
        return Err(reject("`jsonrpc` is required and must be exactly \"2.0\"."));
    }
    let result = member(body, "result");
    let error = member(body, "error");
    if result.is_some() == error.is_some() {
        return Err(reject(
            "A message without `method` must carry exactly one of `result` or `error`.",
        ));
    }
    let may_omit_id = error.is_some() && revision == Revision::R2025_11_25;
    if valid_id.is_none() && !(may_omit_id && id.is_none()) {
        return Err(reject(
            "The response's `id` must be a string or an integer.",
        ));
    }
    if let Some(result) = result {
        if !result.starts_with(b"{")
            || member(result, "_meta").is_some_and(|meta| !meta.starts_with(b"{"))
        {
            return Err(reject(
                "A response's `result` must be an object with object `_meta` when present.",
            ));
        }
    }
    if let Some(error) = error {
        if !member(error, "code").is_some_and(is_integer)
            || !member(error, "message").is_some_and(|message| message.starts_with(b"\""))
        {
            return Err(reject(
                "A response's `error` must contain an integer `code` and a string `message`.",
            ));
        }
    }
    Ok(())
}

pub fn request(body: &Raw) -> Result<Envelope<'_>, Refusal> {
    let body = body.as_bytes();
    if body.first() != Some(&b'{') {
        return Err(invalid(
            "The request body must be a single JSON-RPC message object; batches are not \
             supported.",
            None,
        ));
    }
    let id = member(body, "id");
    let echo = || id.filter(|id| legible_id(id)).map(Raw::from_written);
    if text_member(body, "jsonrpc").as_deref() != Some("2.0") {
        return Err(invalid(
            "`jsonrpc` is required and must be exactly \"2.0\".",
            echo(),
        ));
    }
    let Some(method) = text_member(body, "method") else {
        return Err(invalid(
            "`method` is required and must be a string.",
            echo(),
        ));
    };
    let envelope = match id {
        None => Envelope::Notification { method },
        Some(b"null") => {
            return Err(invalid(
                "`id` must not be null. A response echoing a null id is indistinguishable \
                 from the envelope JSON-RPC 2.0 section 5 reserves for a request whose id could not \
                 be established, so no caller could correlate it. Omit `id` entirely to send \
                 a notification.",
                None,
            ))
        }
        Some(id) if legible_id(id) => Envelope::Request {
            id: Raw::from_written(id),
            method,
        },
        Some(_) => return Err(invalid("`id` must be a string or a number.", None)),
    };
    let Envelope::Request { id, method } = &envelope else {
        return Ok(envelope);
    };
    let invalid_params = |message: Cow<'static, str>| Refusal {
        status: STATUS,
        id: Some(id.clone()),
        code: crate::codec::CODE_INVALID_PARAMS,
        message,
        data: None,
    };
    let params = member(body, "params");
    if params.is_some_and(|params| params.first() != Some(&b'{')) {
        return Err(invalid_params(Cow::Borrowed(
            "`params` must be an object when present.",
        )));
    }
    if method == crate::adapt::METHOD_INITIALIZE {
        if let Some(params) = params {
            for name in ["protocolVersion", "capabilities", "clientInfo"] {
                if let Some(member) = member(params, name) {
                    let valid = match name {
                        "protocolVersion" => member.first() == Some(&b'"'),
                        _ => member.first() == Some(&b'{'),
                    };
                    if !valid {
                        return Err(invalid_params(Cow::Owned(crate::cold::fmt(format_args!(
                            "`params.{name}` has an invalid type."
                        )))));
                    }
                }
            }
            if let Some(info) = member(params, "clientInfo") {
                for name in ["name", "version"] {
                    if member(info, name).is_some_and(|member| member.first() != Some(&b'"')) {
                        return Err(invalid_params(Cow::Owned(crate::cold::fmt(format_args!(
                            "`params.clientInfo.{name}` must be a string when present."
                        )))));
                    }
                }
            }
        }
    }
    Ok(envelope)
}

pub fn decide<'a>(body: Option<&Raw>, field: impl Fn(&str) -> Option<&'a str>) -> Disposition {
    let Some(body) = body else {
        return Disposition::Refused(Refusal {
            status: STATUS,
            id: None,
            code: busbar_plugin_sdk::jsonrpc::PARSE_ERROR,
            message: Cow::Borrowed(NOT_JSON),
            data: None,
        });
    };
    let envelope = match request(body) {
        Ok(envelope) => envelope,
        Err(refusal) => return Disposition::Refused(refusal),
    };
    let (id, method) = match envelope {
        Envelope::Notification { method } => {
            return Disposition::Notice {
                announces_roots: crate::roots::announces(&method, body),
            };
        }
        Envelope::Request { id, method } => (id, method),
    };
    if let Err(refused) = check_request(body, &method, field) {
        return Disposition::Refused(Refusal {
            status: STATUS,
            id: Some(id),
            code: refused.code,
            message: Cow::Borrowed(refused.message),
            data: refused.data,
        });
    }
    let Some(row) = ops::method_row_for(&method).filter(|row| row.sender == Sender::Client) else {
        let message = Cow::Owned(crate::cold::fmt(format_args!(
            "Method `{method}` is not implemented by this server."
        )));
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
