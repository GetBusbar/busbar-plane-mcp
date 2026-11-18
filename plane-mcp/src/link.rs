// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM `2024-11-05` LINK: a member that answers neither the stateless revision nor a session
//! `initialize` on its endpoint may still be an HTTP+SSE server (revision `2024-11-05`): a GET on the endpoint
//! opens an event stream whose first event, `endpoint`, names the address messages are POSTed to, and every
//! answer arrives as a `message` event on that stream, not in the POST's response. This is the climb for that
//! member, one call per link: GET the stream, read the address (refused when it names another origin than the
//! registered one: busbar's credential never follows it), POST `initialize`, read its answer from the stream,
//! POST `notifications/initialized`, POST the call lowered, read the call's answer from the stream; the stream
//! is cut when the call is answered. Each POST is one upstream exchange core carries (`UP_NEW`): the
//! credential, the pin and the dial are core's on every one. Pure: it reads what each exchange answered and
//! says what is sent next, or which answer is the call's.

use busbar_contract::json::{JsonValueTrait as _, Value};

use crate::call::OutboundCall;
use crate::client::compat::{self, EventReader};
use crate::client::jsonrpc::OutboundRequest;
use crate::ladder::{self, Answer, Exchange};
use crate::revision::Revision;

/// The exchange number of the held GET (the ladder's own are 1 to 4).
pub(crate) const LINK: u32 = 5;

/// The most of one unfinished event the link keeps.
const EVENT_MAX: usize = 16 * 1024 * 1024;

/// The origin an address is resolved against: only its path and query leave this module.
const PLACEHOLDER_ORIGIN: &str = "https://upstream.invalid";

/// What an answer moves the link to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkStep {
    /// Nothing yet: wait for the next piece.
    Wait,
    /// Carry this exchange.
    Send(Exchange),
    /// This answer is the call's: the stream is cut.
    Settle(Answer),
    /// The member is not a `2024-11-05` server (or it failed): the stateless answer stands, the stream is cut.
    Abandon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The GET is open; the `endpoint` event is awaited.
    Opening,
    /// `initialize` is posted; its answer is awaited on the stream.
    Initializing,
    /// `notifications/initialized` is posted; its POST ending sends the call.
    Notifying,
    /// The call is posted; its answer is awaited on the stream.
    Calling,
    /// Settled or abandoned: nothing more is read.
    Over,
}

/// One call's link.
#[derive(Debug)]
pub(crate) struct Link {
    stage: Stage,
    reader: EventReader,
    /// The events the last chunk completed, kept for the next.
    events: Vec<crate::client::compat::StreamEvent>,
    template: OutboundCall,
    first: Answer,
    address: String,
    call_id: Value,
}

fn request_of(call: &OutboundCall) -> OutboundRequest {
    OutboundRequest {
        url: call.target.clone().into_owned(),
        headers: crate::client::jsonrpc::Headers::from_rows(call.fields.clone()),
        body: call.body.clone(),
    }
}

fn post(exchange: u32, request: OutboundRequest) -> Exchange {
    Exchange {
        exchange,
        call: OutboundCall {
            verb: "POST",
            target: std::borrow::Cow::Owned(request.url),
            fields: request.headers.into_rows(),
            body: request.body,
        },
    }
}

/// Whether the member's answer to `initialize` allows trying the older transport at all.
pub(crate) fn tries(status: u32, raw: &[u8]) -> bool {
    u16::try_from(status).is_ok_and(|status| {
        compat::probe_outcome(status, raw) == crate::revision::StepOutcome::Refused4xx
    })
}

/// The GET that opens the stream: the template's credential and fields, the stateless mirror and the body gone.
pub(crate) fn open_request(template: &OutboundCall) -> Exchange {
    let mut lowered = OutboundRequest::default();
    compat::lower_request(
        &mut lowered,
        &request_of(template),
        &template.target,
        Revision::R2024_11_05,
        None,
        None,
    );
    lowered.headers.remove("content-type");
    lowered.headers.remove("accept");
    lowered.headers.push("accept", "text/event-stream");
    let fields = lowered.headers.into_rows();
    Exchange {
        exchange: LINK,
        call: OutboundCall {
            verb: "GET",
            target: template.target.clone(),
            fields,
            body: Vec::new(),
        },
    }
}

impl Link {
    /// A link for `template` (the stateless request), whose stateless answer `first` stands when it fails.
    pub(crate) fn new(template: OutboundCall, first: Answer) -> Self {
        let call_id = crate::codec::wire_json::parse(&template.body)
            .ok()
            .and_then(|body| body.get("id").cloned())
            .unwrap_or_default();
        Link {
            stage: Stage::Opening,
            reader: EventReader::new(EVENT_MAX),
            events: Vec::new(),
            template,
            first,
            address: String::new(),
            call_id,
        }
    }

    /// The stateless answer the call falls back to.
    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }

    /// Whether the link has settled or been abandoned (later pieces of its exchanges are ignored).
    pub(crate) fn over(&self) -> bool {
        self.stage == Stage::Over
    }

    fn end(&mut self, step: LinkStep) -> LinkStep {
        self.stage = Stage::Over;
        step
    }

    /// The stream's head: it must be an event stream.
    pub(crate) fn opened(&mut self, status: u32, event_stream: bool) -> LinkStep {
        if (200..300).contains(&status) && event_stream {
            LinkStep::Wait
        } else {
            self.end(LinkStep::Abandon)
        }
    }

    /// The stream ended, or an exchange failed, before the call was answered.
    pub(crate) fn broken(&mut self) -> LinkStep {
        self.end(LinkStep::Abandon)
    }

    /// Bytes of the stream: every event they complete is read in order.
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> LinkStep {
        if self.stage == Stage::Over {
            return LinkStep::Wait;
        }
        self.events.clear();
        self.reader.feed_into(chunk, &mut self.events);
        if self.reader.overflowed() {
            return self.end(LinkStep::Abandon);
        }
        let events = std::mem::take(&mut self.events);
        let mut step = LinkStep::Wait;
        for event in &events {
            step = self.event(event.event.as_deref(), &event.data);
            if step != LinkStep::Wait {
                break;
            }
        }
        self.events = events;
        step
    }

    fn event(&mut self, name: Option<&str>, data: &str) -> LinkStep {
        match self.stage {
            Stage::Opening if name == Some("endpoint") => {
                let base = format!("{PLACEHOLDER_ORIGIN}{}", self.template.target);
                let Some(path) = compat::message_address(&base, data)
                    .ok()
                    .and_then(|address| url::Url::parse(&address).ok())
                    .map(|address| match address.query() {
                        Some(query) => format!("{}?{query}", address.path()),
                        None => address.path().to_owned(),
                    })
                else {
                    return self.end(LinkStep::Abandon);
                };
                self.address = path;
                self.stage = Stage::Initializing;
                let mut request = OutboundRequest::default();
                compat::initialize_request(
                    &mut request,
                    &request_of(&self.template),
                    &self.address,
                    Revision::R2024_11_05,
                    ladder::CLIENT_VERSION,
                );
                LinkStep::Send(post(ladder::exchange::INITIALIZE, request))
            }
            Stage::Initializing if name.is_none() || name == Some("message") => {
                match compat::offered_revision(data.as_bytes()) {
                    Some(_) => {
                        self.stage = Stage::Notifying;
                        let mut request = OutboundRequest::default();
                        compat::initialized_notification(
                            &mut request,
                            &request_of(&self.template),
                            &self.address,
                            Revision::R2024_11_05,
                            None,
                        );
                        LinkStep::Send(post(ladder::exchange::INITIALIZED, request))
                    }
                    // Another message (not initialize's answer), or an answer that is not an offer.
                    None if self.answers_initialize(data) => self.end(LinkStep::Abandon),
                    None => LinkStep::Wait,
                }
            }
            Stage::Calling
                if (name.is_none() || name == Some("message")) && self.answers_call(data) =>
            {
                self.end(LinkStep::Settle(Answer {
                    status: 200,
                    raw: data.as_bytes().to_vec(),
                    sse: false,
                }))
            }
            _ => LinkStep::Wait,
        }
    }

    /// Whether `data` is a JSON-RPC answer to busbar's `initialize` that is not an offer busbar can speak.
    fn answers_initialize(&self, data: &str) -> bool {
        crate::codec::wire_json::parse(data.as_bytes())
            .ok()
            .is_some_and(|v| v.get("id") == Some(&Value::from(compat::INITIALIZE_ID)))
    }

    /// Whether `data` is the answer to the call.
    fn answers_call(&self, data: &str) -> bool {
        !self.call_id.is_null()
            && crate::codec::wire_json::parse(data.as_bytes())
                .ok()
                .is_some_and(|v| v.get("method").is_none() && v.get("id") == Some(&self.call_id))
    }

    /// A POST of the link ended with `status`: the notification's ending sends the call.
    pub(crate) fn posted(&mut self, exchange: u32, status: u32) -> LinkStep {
        if self.stage == Stage::Over {
            return LinkStep::Wait;
        }
        if !(200..300).contains(&status) {
            return self.end(LinkStep::Abandon);
        }
        if self.stage == Stage::Notifying && exchange == ladder::exchange::INITIALIZED {
            self.stage = Stage::Calling;
            let mut request = OutboundRequest::default();
            compat::lower_request(
                &mut request,
                &request_of(&self.template),
                &self.address,
                Revision::R2024_11_05,
                None,
                None,
            );
            return LinkStep::Send(post(ladder::exchange::CALL, request));
        }
        LinkStep::Wait
    }
}

#[cfg(test)]
#[path = "tests/link_tests.rs"]
mod tests;
