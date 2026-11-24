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
use std::borrow::Cow;

use crate::checks::{check_request, member, text_member, STATUS};
use crate::codec::CODE_METHOD_NOT_FOUND;
use crate::raw::Raw;
use crate::revision::Revision;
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
    /// The request id the body echoes, as written; `None` = `null`.
    pub id: Option<Raw>,
    /// The JSON-RPC error code.
    pub code: i64,
    /// The sentence.
    pub message: Cow<'static, str>,
    /// The `data` member, as written, where it carries one.
    pub data: Option<Raw>,
}

impl Refusal {
    /// The refusal as the wire carries it: the one JSON-RPC error envelope.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        busbar_contract::jsonrpc::error_bytes(
            self.id.as_ref().map_or(&b"null"[..], Raw::as_bytes),
            self.code,
            &self.message,
            self.data.as_ref().map(Raw::as_bytes),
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
        /// The request id, as written.
        id: Raw,
    },
    /// A notification: acknowledged, never answered.
    Notice {
        /// Whether its method announces the caller's roots moved ([`crate::roots::announces`]).
        announces_roots: bool,
    },
    /// Refused at arrival.
    Refused(Refusal),
}

/// What a JSON-RPC message IS once its envelope has been read: a request (its `id` a JSON string or
/// number, as written, never `null` and never absent) or a notification (no `id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope<'a> {
    /// A request: its id, as written, and its method.
    Request {
        /// The request's `id`, echoed verbatim on its answer.
        id: Raw,
        /// The `method` member.
        method: Cow<'a, str>,
    },
    /// A notification: acknowledged with no body.
    Notification {
        /// The `method` member.
        method: Cow<'a, str>,
    },
}

/// The refusal of a message that is not an envelope this reader honours, echoing `id` when one could
/// be established.
fn invalid(message: &'static str, id: Option<Raw>) -> Refusal {
    Refusal {
        status: STATUS,
        id,
        code: busbar_contract::jsonrpc::INVALID_REQUEST,
        message: Cow::Borrowed(message),
        data: None,
    }
}

/// Whether the bytes of a value are an id a response can be correlated by: a string or a number.
fn legible_id(id: &[u8]) -> bool {
    matches!(id.first(), Some(b'"' | b'-' | b'0'..=b'9'))
}

/// The id an error answering the request `body` (as it arrived) echoes, JSON-RPC 2.0 section 5: the
/// `id` of a single message object when it is a string or a number, as written. `None` (the error's
/// id is null) for a body that is not JSON, a batch, a notification, or a null or illegible id.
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

/// An integer as written in an already validated JSON document, without a machine-sized limit.
fn integer(bytes: &[u8]) -> bool {
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)
}

/// Validate the wire shape of a methodless HTTP session message. The shared correlated response
/// readers accept looser payloads for interoperability and require an outstanding request ID.
pub(crate) fn response(body: &Raw, revision: Revision) -> Result<(), Refusal> {
    let body = body.as_bytes();
    let id = member(body, "id");
    let valid_id = id.filter(|id| id.starts_with(b"\"") || integer(id));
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
        if !member(error, "code").is_some_and(integer)
            || !member(error, "message").is_some_and(|message| message.starts_with(b"\""))
        {
            return Err(reject(
                "A response's `error` must contain an integer `code` and a string `message`.",
            ));
        }
    }
    Ok(())
}

/// The shared MCP request envelope, including the shape of present parameters. Session and
/// line housekeeping use this before changing state, just as the stateless dispatch does. `body` is
/// the message as the facade writes it; it is read in place, never as a tree.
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

/// DECIDE ONE ARRIVAL. `body` is the message as the facade writes it (`None` = not JSON); `field`
/// reads a request head field by its lower-case name.
pub fn decide<'a>(body: Option<&Raw>, field: impl Fn(&str) -> Option<&'a str>) -> Disposition {
    let Some(body) = body else {
        return Disposition::Refused(Refusal {
            status: STATUS,
            id: None,
            code: busbar_contract::jsonrpc::PARSE_ERROR,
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
