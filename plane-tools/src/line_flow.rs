// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LINE CARRIER ON THE PLANE (IF 12.23): what a line is before it is an MCP request. Each line of the
//! process's stdin is its own request session; every meaning a line has beyond the one dispatch is read here,
//! against the state the plane keeps per carrier ([`crate::carrier`]):
//!
//! - a line that ANSWERS one of busbar's own asks leads to the next ask (written with EMIT, the line itself
//!   answered with nothing) or, once every ask is answered, to the retry: the request as the caller sent it,
//!   carrying the answers, which then goes through the whole dispatch under the caller's own id;
//! - a `notifications/cancelled` drops the asks its request was waiting on;
//! - the stdio-era verbs (`initialize` negotiating a session revision, `ping`, and the refusals of the verbs the
//!   carrier does not carry) are answered here, and a session revision, once negotiated, is kept per carrier:
//!   each following line is raised into the stateless shape and its answer lowered;
//! - an `input_required` answer is not answered but livened: its asks become requests busbar writes on the
//!   carrier.
//!
//! Nothing here is written outside an answer or an EMIT; the plane never owns the writer.

use std::borrow::Cow;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::json::{self, JsonValueTrait as _, Value};
use busbar_plugin_sdk::records::Out;

use crate::adapt::{self, Lowered};
use crate::carrier::{Carriers, Live};
use crate::line::{self, Era};
use crate::revision::Revision;
use crate::session::Call;
use crate::wire;
use crate::Mcp;

/// A line body is one line: a body that spans lines is written compact.
#[must_use]
pub(crate) fn one_line(body: &[u8]) -> Cow<'_, [u8]> {
    if !body.contains(&b'\n') {
        return Cow::Borrowed(body);
    }
    match crate::codec::wire_json::parse(body) {
        Ok(value) => Cow::Owned(crate::codec::json(&value)),
        Err(_) => Cow::Borrowed(body),
    }
}

/// An answer lowered into the revision the carrier negotiated: the answer's own bytes, or, for a result that
/// revision cannot express, an error under the request's id.
#[must_use]
pub(crate) fn lowered<'a>(
    body: &'a [u8],
    revision: Revision,
    id: &crate::raw::Raw,
    tool_call: bool,
) -> Cow<'a, [u8]> {
    if revision == Revision::R2026_07_28 {
        return Cow::Borrowed(body);
    }
    let mut spliced = Vec::new();
    match adapt::lower_answer(body, tool_call.then_some(revision), &mut spliced) {
        Some(Lowered::Unchanged) | None => Cow::Borrowed(body),
        Some(Lowered::Spliced) => Cow::Owned(spliced),
        Some(Lowered::Inexpressible) => Cow::Owned(busbar_plugin_sdk::jsonrpc::error_bytes(
            id.as_bytes(),
            crate::codec::CODE_INTERNAL,
            "this result cannot be expressed in the revision this session negotiated",
            None,
        )),
    }
}

/// Answer a stdio-era verb, recording a negotiated revision before acknowledging it.
fn line_era_reply(carriers: &Carriers, carrier: u64, message: &Value) -> Option<Value> {
    match line::era(message) {
        Era::Dispatch => None,
        Era::Answer(answer) => Some(answer),
        Era::Opened(revision, answer) => {
            if carriers.set_revision(carrier, revision) {
                Some(answer)
            } else {
                Some(busbar_plugin_sdk::jsonrpc::error_body(
                    answer["id"].clone(),
                    crate::codec::CODE_INTERNAL,
                    "The line carrier table is full.",
                    None,
                ))
            }
        }
    }
}

impl Mcp {
    /// READ ONE LINE of carrier `carrier` before the dispatch decides on it. `Ok(true)` = the line is answered
    /// (its answer, or nothing, written); `Ok(false)` = `value` is the request the dispatch decides on, the
    /// retry of a livened ask or the line raised into the stateless shape.
    pub(crate) fn line_arrival(
        &self,
        h: &Host,
        call: &mut Call,
        value: &mut Option<Value>,
        out: &mut Out<'_>,
    ) -> Result<bool, Fail> {
        let carrier = call.carrier;
        let Some(message) = value.as_mut() else {
            return Ok(false);
        };
        let negotiated = self.carriers.revision(carrier);
        let revision = negotiated.unwrap_or(crate::registry::Revision::R2026_07_28);
        if let Some(reply) = line::reply(revision, message) {
            return match self.carriers.replied(carrier, reply, h.mono_ns()) {
                Live::Nothing => self.line_answer(call, out, &[]),
                Live::Ask(ask) => {
                    wire::emit(out, carrier, &ask)?;
                    self.line_answer(call, out, &[])
                }
                Live::Fallback(body) => self.line_answer(call, out, &body),
                Live::Retry(retry, round) => {
                    call.live_round = round;
                    call.revision = negotiated;
                    call.original = Some(crate::raw::Raw::of(&retry));
                    *message = retry;
                    Ok(false)
                }
            };
        }
        if let Some(id) = line::cancelled(revision, message) {
            self.carriers.cancel(carrier, &id);
        }
        if let Some(answer) = line_era_reply(&self.carriers, carrier, message) {
            return self.line_answer(call, out, &crate::codec::json(&answer));
        }
        let stateless = json::pointer(message, "/params/_meta")
            .and_then(|m| m.get(crate::codec::META_PROTOCOL_VERSION))
            .is_some();
        // The carrier fixes the reply revision, including for requests that already carry metadata.
        call.revision = negotiated;
        if let Some(revision) = negotiated.filter(|_| !stateless) {
            let written = crate::raw::Raw::of(message);
            match adapt::raise(&written, revision) {
                Ok(raised) => {
                    // seam (lane D): the raised line as the tree the session lane still reads.
                    *message = raised.to_value();
                }
                Err(error) => {
                    // Notifications and malformed envelopes retain the dispatcher's normal handling.
                    if let Ok(crate::tool_arrival::Envelope::Request { id, .. }) =
                        crate::tool_arrival::request(&written)
                    {
                        let body = busbar_plugin_sdk::jsonrpc::error_bytes(
                            id.as_bytes(),
                            crate::codec::CODE_INVALID_PARAMS,
                            &crate::cold::owned!(
                                "Cannot translate `{error}` from MCP {}.",
                                revision.wire()
                            ),
                            None,
                        );
                        return self.line_answer(call, out, &body);
                    }
                }
            }
        }
        call.original = Some(crate::raw::Raw::of(message));
        Ok(false)
    }

    /// Answer a line with `body` (nothing, for a body that is empty).
    fn line_answer(&self, call: &mut Call, out: &mut Out<'_>, body: &[u8]) -> Result<bool, Fail> {
        call.answer(out, 200, body)?;
        Ok(true)
    }

    /// An `input_required` answer: on a line carrier its asks become requests busbar writes on the carrier (the
    /// first now, the line answered with nothing); anywhere else, or when the carrier can hold no more, it is
    /// the request's answer as it is.
    pub(crate) fn answer_input_required(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
        body: &[u8],
    ) -> Result<(), Fail> {
        if s.output {
            return crate::session::refuse_unscreened(s, out);
        }
        if s.line && s.carrier != 0 {
            let answered = crate::codec::wire_json::valid(body)
                && crate::codec::wire_json::at(body, "/result").is_some();
            let original = s.original.clone();
            if let (Some(original), true) = (original, answered) {
                // The round keeps this one copy of the answer, and reads its asks and state from it.
                let held = (original, crate::raw::Raw::from_written(body), s.live_round);
                if let Some(first) = self.carriers.liven(s.carrier, held, h.mono_ns()) {
                    wire::emit(out, s.carrier, &first)?;
                    return s.answer(out, 200, &[]);
                }
            }
        }
        s.answer(out, 200, body)
    }
}

#[cfg(test)]
#[path = "tests/line_flow_tests.rs"]
mod tests;
