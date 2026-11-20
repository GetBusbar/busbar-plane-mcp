// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Line-carrier pre/post dispatch: ask replies, cancellations, stdio-era verbs, and revision raise/lower.

use std::borrow::Cow;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
#[cfg(test)]
use busbar_plugin_sdk::json::Value;
#[cfg(test)]
crate::use_json_traits!(JsonValueTrait);
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::records::Out;

use crate::adapt::{self, Lowered};
use crate::carrier::{Carriers, Live, Waited};
use crate::line::{self, Era};
use crate::raw::Raw;
use crate::revision::Revision;
use crate::session::Call;
use crate::wire;
use crate::Mcp;

/// How often a line session looks whether its ask was answered.
const ASK_POLL_NS: u64 = 1_000_000_000;

/// A line session that stays to hand the caller its original result if the ask it put runs out.
#[derive(Debug)]
pub(crate) struct AskWait {
    carrier: u64,
    ask: u64,
}

#[must_use]
pub(crate) fn one_line(body: &[u8]) -> Cow<'_, [u8]> {
    if !body.contains(&b'\n') {
        return Cow::Borrowed(body);
    }
    match crate::codec::wire_json::raw_of(body) {
        Some(raw) => Cow::Owned(raw.into_bytes()),
        None => Cow::Borrowed(body),
    }
}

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

fn line_era_reply(carriers: &Carriers, carrier: u64, message: &Raw) -> Option<Raw> {
    match line::era(message) {
        Era::Dispatch => None,
        Era::Answer(answer) => {
            if message.text_at("/method").as_deref() == Some(crate::adapt::METHOD_INITIALIZE) {
                let _ = carriers.set_revision(carrier, crate::revision::Revision::R2026_07_28);
            }
            Some(answer)
        }
        Era::Opened(revision, answer) => {
            if carriers.set_revision(carrier, revision) {
                Some(answer)
            } else {
                let id = answer.at("/id").unwrap_or_else(Raw::null);
                Some(Raw::from_written(&busbar_plugin_sdk::jsonrpc::error_bytes(
                    id.as_bytes(),
                    crate::codec::CODE_INTERNAL,
                    "The line carrier table is full.",
                    None,
                )))
            }
        }
    }
}

impl Mcp {
    /// Handles a line before dispatch. Returns `Ok(true)` if already answered, `Ok(false)` to continue dispatch.
    pub(crate) fn line_arrival(
        &self,
        h: &Host,
        call: &mut Call,
        value: &mut Option<Raw>,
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
                    Self::put_ask(h, call, out, &ask)?;
                    Ok(true)
                }
                Live::Fallback(body) => {
                    call.revision = negotiated;
                    self.line_answer(call, out, &body)
                }
                Live::Retry(retry, round) => {
                    call.live_round = round;
                    call.revision = negotiated;
                    call.original = Some(retry.clone());
                    *message = retry;
                    Ok(false)
                }
            };
        }
        if let Some(id) = line::cancelled(revision, message) {
            self.carriers.cancel(carrier, &id);
        }
        if let Some(answer) = line_era_reply(&self.carriers, carrier, message) {
            return self.line_answer(call, out, answer.as_bytes());
        }
        let doc = message.as_bytes();
        let stateless = crate::codec::wire_json::at(doc, "/params/_meta").is_some_and(|m| {
            crate::codec::wire_json::member(doc, m.start, crate::codec::META_PROTOCOL_VERSION)
                .is_some()
        });
        // The carrier fixes the reply revision, including for requests that already carry metadata.
        call.revision = negotiated;
        if let Some(revision) = negotiated.filter(|_| !stateless) {
            match adapt::raise(message, revision) {
                Ok(raised) => {
                    *message = raised;
                }
                Err(error) => {
                    // Notifications and malformed envelopes retain the dispatcher's normal handling.
                    if let Ok(crate::tool_arrival::Envelope::Request { id, .. }) =
                        crate::tool_arrival::request(message)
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
        call.original = Some(message.clone());
        Ok(false)
    }

    fn line_answer(&self, call: &mut Call, out: &mut Out<'_>, body: &[u8]) -> Result<bool, Fail> {
        call.answer(out, 200, body)?;
        Ok(true)
    }

    /// Write `ask` on the carrier and stay detached until it is answered or its time runs out.
    fn put_ask(h: &Host, call: &mut Call, out: &mut Out<'_>, ask: &[u8]) -> Result<(), Fail> {
        wire::emit(out, call.carrier, ask)?;
        call.answer_later(out)?;
        let Some(n) = line::ask_number(ask) else {
            return Ok(());
        };
        wire::detach(out, line::ASK_TIMEOUT_NS / 1_000_000_000 + 5, "")?;
        wire::wake_at(out, h.mono_ns().saturating_add(ASK_POLL_NS))?;
        call.ask_wait = Some(AskWait {
            carrier: call.carrier,
            ask: n,
        });
        Ok(())
    }

    /// A piece of a line session that waits on its ask.
    pub(crate) fn ask_wait_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(wait) = &s.ask_wait else {
            return Ok(());
        };
        if flags & plane::P_CLIENT_GONE == 0 {
            if flags & plane::P_TIMER == 0 {
                return Ok(());
            }
            let now = h.mono_ns();
            match self.carriers.waited(wait.carrier, wait.ask, now) {
                Waited::Pending => return wire::wake_at(out, now.saturating_add(ASK_POLL_NS)),
                Waited::Lapsed(fallback) => {
                    wire::emit(out, wait.carrier, &s.as_line(&fallback, false))?;
                }
                Waited::Over => {}
            }
        }
        s.ask_wait = None;
        wire::finish(out)
    }

    /// On a line carrier, emits the first `input_required` ask on the carrier instead of returning the body.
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
                let held = (original, crate::raw::Raw::from_written(body), s.live_round);
                if let Some(first) = self.carriers.liven(s.carrier, held, h.mono_ns()) {
                    return Self::put_ask(h, s, out, &first);
                }
            }
        }
        s.answer(out, 200, body)
    }
}

#[cfg(test)]
#[path = "tests/line_flow_tests.rs"]
mod tests;
