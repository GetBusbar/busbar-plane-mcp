// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM SESSION LADDER: a member that refuses the stateless revision (an unrecognised 400, 404
//! or 405, or a "not initialized" answer) is reached by opening a session with it, in one conversation
//! per call: `initialize`, `notifications/initialized`, the call lowered into the negotiated revision,
//! and the session's DELETE. Each rung is one upstream exchange the plane asks core to carry (`UP_NEW`);
//! the credential, the pin and the dial are core's on every one. Pure: it reads what each exchange
//! answered and says what is sent next, or which answer is the call's.

use crate::call::{last_sse_data, OutboundCall};
use crate::client::compat;
use crate::client::jsonrpc::OutboundRequest;
use crate::revision::{Revision, StepOutcome};

/// The revision `initialize` asks for first: the latest session revision. The member counters with
/// one of its own, and the ladder speaks that one when it is a session revision this plane carries.
pub(crate) const ASKED: Revision = Revision::R2025_11_25;

/// The version string busbar's `initialize` names as the client's own.
pub(crate) const CLIENT_VERSION: &str = "1.6.0";

/// The exchange numbers of the rungs (0 is the stateless attempt that moved the ladder).
pub(crate) mod exchange {
    /// `initialize`.
    pub(crate) const INITIALIZE: u32 = 1;
    /// `notifications/initialized`.
    pub(crate) const INITIALIZED: u32 = 2;
    /// The call, lowered.
    pub(crate) const CALL: u32 = 3;
    /// The session's DELETE.
    pub(crate) const CLOSE: u32 = 4;
}

/// One far-end answer, whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The HTTP status.
    pub status: u32,
    /// The body as it came.
    pub raw: Vec<u8>,
    /// The body is an event stream.
    pub sse: bool,
}

/// What the ladder asks core to carry next: one request on exchange `exchange`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exchange {
    /// The exchange number.
    pub exchange: u32,
    /// The request.
    pub call: OutboundCall,
}

/// What an answer moves the ladder to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Carry this exchange.
    Send(Exchange),
    /// This answer is the call's.
    Settle(Answer),
}

/// Where the ladder stands: the exchange it waits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rung {
    /// `initialize` is out.
    Initializing,
    /// `notifications/initialized` is out.
    Initialized,
    /// The lowered call is out: its head and body are the call's own (classified as any attempt is).
    Calling,
    /// The DELETE is out.
    Closing,
}

/// One call's climb.
#[derive(Debug)]
pub(crate) struct Ladder {
    rung: Rung,
    /// The stateless request, as the dialect builds it.
    template: OutboundCall,
    revision: Option<Revision>,
    session: Option<String>,
    /// The stateless answer that moved the ladder: the call's answer when the ladder cannot be climbed.
    first: Answer,
    /// The call's answer, held until the session is closed.
    held: Option<Answer>,
}

/// Whether the stateless attempt's answer says the member needs a session.
pub(crate) fn begins(status: u32, raw: &[u8]) -> bool {
    todo!()
}

fn request_of(call: &OutboundCall) -> OutboundRequest {
    OutboundRequest {
        url: call.target.clone(),
        headers: call.fields.clone(),
        body: call.body.clone(),
    }
}

fn call_of(verb: &'static str, request: OutboundRequest) -> OutboundCall {
    OutboundCall {
        verb,
        target: request.url,
        fields: request.headers,
        body: request.body,
    }
}

impl Ladder {
    /// Begin the climb from the stateless attempt `first` of `template`: the `initialize` to send.
    pub(crate) fn start(template: OutboundCall, first: Answer) -> (Self, Exchange) {
        todo!()
    }

    /// The exchange the ladder waits on.
    pub(crate) fn rung(&self) -> Rung {
        self.rung
    }

    /// `initialize` was answered (`session` = the `Mcp-Session-Id` its head carried): the member's
    /// revision when it is one this plane speaks, else the stateless answer is the call's.
    pub(crate) fn initialized(&mut self, answer: &Answer, session: Option<&str>) -> Next {
        todo!()
    }

    /// The notification was answered (or not: a member owes it nothing): the call, lowered.
    pub(crate) fn notified(&mut self) -> Option<Exchange> {
        todo!()
    }

    /// The lowered call was answered: the session is closed, then the answer is the call's.
    pub(crate) fn called(&mut self, answer: Answer) -> Next {
        todo!()
    }

    /// The DELETE was answered, or failed (a member may refuse it: sessions may be undeletable): the
    /// held answer is the call's.
    pub(crate) fn closed(&mut self) -> Option<Answer> {
        todo!()
    }

    /// The ladder's stateless answer, for a rung that failed before the call was sent.
    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }
}

#[cfg(test)]
#[path = "tests/ladder.rs"]
mod tests;
