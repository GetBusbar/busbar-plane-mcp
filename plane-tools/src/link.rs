// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream `2024-11-05` HTTP+SSE link state machine: opens a held GET SSE channel, validates
//! the same-origin `endpoint` event, runs `initialize`/`initialized`, and exchanges calls over POST.

use busbar_plugin_sdk::json::{JsonValueTrait as _, Value};

use crate::call::OutboundCall;
use crate::client::compat;
use crate::client::jsonrpc::OutboundRequest;
use crate::ladder::{self, Answer, Exchange};
use crate::revision::Revision;

/// Exchange ID for the held GET channel (ladder exchanges use 1..=4).
pub(crate) const LINK: u32 = 5;

pub(crate) const CHANNEL_KEY_PREFIX: &str = "busbar-2024-11-05:";
pub(crate) const CHANNEL_SLOT: u64 = 1;

pub(crate) fn channel_key_into<'b>(buf: &'b mut Vec<u8>, nonce: &[u8]) -> &'b str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    buf.clear();
    buf.extend_from_slice(CHANNEL_KEY_PREFIX.as_bytes());
    for byte in nonce {
        buf.push(HEX[usize::from(byte >> 4)]);
        buf.push(HEX[usize::from(byte & 0x0f)]);
    }
    std::str::from_utf8(buf).unwrap_or_default()
}

pub(crate) fn is_channel_key(key: &str) -> bool {
    key.starts_with(CHANNEL_KEY_PREFIX)
}

/// Synthetic origin for resolving relative `endpoint` paths; only path and query leave this module.
const PLACEHOLDER_ORIGIN: &str = "https://upstream.invalid";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkStep<'a> {
    Wait,
    Send(Exchange),
    Settle(Answer),
    /// Stream delivered the call answer as a zero-copy slice of the incoming event.
    Answered(&'a [u8]),
    Abandon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Opening,
    Initializing,
    Notifying,
    Calling,
    Held,
    Over,
}

/// Contiguous buffer of upstream notifications received while a call is in flight.
#[derive(Debug, Default)]
pub(crate) struct Notices {
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

impl Notices {
    fn push(&mut self, message: &[u8]) {
        self.bytes.extend_from_slice(message);
        self.ends.push(self.bytes.len());
    }

    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends.iter().map(move |&end| {
            let message = self.bytes.get(start..end).unwrap_or_default();
            start = end;
            message
        })
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }
}

#[derive(Debug)]
pub(crate) struct Link {
    stage: Stage,
    template: OutboundCall,
    first: Answer,
    address: String,
    call_id: Value,
    keep: bool,
    carried: bool,
    notices: Notices,
    pending_post: Option<(u32, u32)>,
    /// `endpoint` gave an absolute path (`/messages?...`), so POSTs use `UP_ORIGIN_PATH` rather
    /// than joining under the member's base URL.
    origin: bool,
}

fn post(exchange: u32, request: OutboundRequest, origin: bool) -> Exchange {
    Exchange {
        exchange,
        origin,
        call: OutboundCall {
            verb: "POST",
            target: std::borrow::Cow::Owned(request.url),
            fields: request.headers.into_rows(),
            body: request.body,
        },
    }
}

fn id_of(body: &[u8]) -> Value {
    crate::codec::wire_json::parse(body)
        .ok()
        .and_then(|body| body.get("id").cloned())
        .unwrap_or_default()
}

pub(crate) fn tries(status: u32, raw: &[u8]) -> bool {
    u16::try_from(status).is_ok_and(|status| {
        compat::probe_outcome(status, raw) == crate::revision::StepOutcome::Refused4xx
    })
}

pub(crate) fn open_request(template: &OutboundCall) -> Exchange {
    let mut lowered = OutboundRequest::default();
    compat::session_envelope(
        &mut lowered,
        template,
        &template.target,
        Vec::new(),
        Some(Revision::R2024_11_05),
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
        origin: false,
    }
}

impl Link {
    pub(crate) fn new(template: OutboundCall, first: Answer) -> Self {
        let call_id = id_of(&template.body);
        Link {
            stage: Stage::Opening,
            template,
            first,
            address: String::new(),
            call_id,
            keep: false,
            carried: false,
            notices: Notices::default(),
            pending_post: None,
            origin: false,
        }
    }

    pub(crate) fn keeping(mut self) -> Self {
        self.keep = true;
        self
    }

    pub(crate) fn carried(&self) -> bool {
        self.carried
    }

    pub(crate) fn origin_relative(&self) -> bool {
        self.origin
    }

    pub(crate) fn held(&self) -> bool {
        self.stage == Stage::Held
    }

    pub(crate) fn carry(
        &mut self,
        call: &OutboundCall,
        keep: bool,
        exchange: u32,
    ) -> Result<Option<OutboundCall>, crate::ir::Error> {
        if self.stage != Stage::Held {
            return Ok(None);
        }
        let mut request = OutboundRequest::default();
        compat::lower_request(
            &mut request,
            call,
            &self.address,
            Revision::R2024_11_05,
            None,
            None,
        )?;
        self.call_id = id_of(&call.body);
        self.keep = keep;
        self.stage = Stage::Calling;
        self.carried = true;
        self.pending_post = Some((exchange, 0));
        Ok(Some(
            post(ladder::exchange::CALL, request, self.origin).call,
        ))
    }

    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }

    pub(crate) fn take_notices(&mut self) -> Notices {
        std::mem::take(&mut self.notices)
    }

    pub(crate) fn give_back(&mut self, mut notices: Notices) {
        notices.clear();
        self.notices = notices;
    }

    pub(crate) fn release(&mut self) {
        self.stage = Stage::Over;
    }

    pub(crate) fn over(&self) -> bool {
        self.stage == Stage::Over
    }

    fn end<'a>(&mut self, step: LinkStep<'a>) -> LinkStep<'a> {
        self.stage = Stage::Over;
        step
    }

    /// Stream closed or exchange failed; a `Held` stream with no in-flight call simply ends.
    pub(crate) fn broken(&mut self) -> LinkStep<'static> {
        if self.stage == Stage::Held {
            self.stage = Stage::Over;
            return LinkStep::Wait;
        }
        self.end(LinkStep::Abandon)
    }

    /// Handle one core-framed SSE event (`event: <name>\ndata: <data>` or raw data); non-UTF-8 abandons.
    pub(crate) fn message<'a>(&mut self, message: &'a [u8]) -> LinkStep<'a> {
        if self.stage == Stage::Over {
            return LinkStep::Wait;
        }
        let Ok(text) = std::str::from_utf8(message) else {
            return self.end(LinkStep::Abandon);
        };
        match text
            .strip_prefix("event: ")
            .and_then(|rest| rest.split_once("\ndata: "))
        {
            Some((name, data)) => self.event(Some(name), data),
            None => self.event(None, text),
        }
    }

    fn event<'a>(&mut self, name: Option<&str>, data: &'a str) -> LinkStep<'a> {
        match self.stage {
            Stage::Opening if name == Some("endpoint") => {
                self.address.clear();
                let _ = std::fmt::Write::write_fmt(
                    &mut self.address,
                    format_args!("{PLACEHOLDER_ORIGIN}{}", self.template.target),
                );
                let Some(parsed) = compat::message_address(&self.address, data)
                    .ok()
                    .and_then(|address| url::Url::parse(&address).ok())
                else {
                    return self.end(LinkStep::Abandon);
                };
                // Leading `/` targets the endpoint's origin (`message_address` rejects `//` and `\`);
                // validate with `origin_path_ok` so core never sees a rejected path.
                let origin = data.trim().starts_with('/');
                self.address.clear();
                self.address.push_str(parsed.path());
                if let Some(query) = parsed.query() {
                    self.address.push('?');
                    self.address.push_str(query);
                }
                if origin && !busbar_plugin_sdk::plane::origin_path_ok(self.address.as_bytes()) {
                    return self.end(LinkStep::Abandon);
                }
                self.origin = origin;
                self.stage = Stage::Initializing;
                self.pending_post = Some((ladder::exchange::INITIALIZE, 0));
                let mut request = OutboundRequest::default();
                if let Err(error) = compat::initialize_session_request(
                    &mut request,
                    &self.template,
                    &self.address,
                    Revision::R2024_11_05,
                    ladder::CLIENT_VERSION,
                ) {
                    return self.end(LinkStep::Settle(Answer::unrepresentable(
                        &self.template.body,
                        error,
                    )));
                }
                LinkStep::Send(post(ladder::exchange::INITIALIZE, request, self.origin))
            }
            Stage::Initializing if name.is_none() || name == Some("message") => {
                match compat::offered_revision(data.as_bytes()) {
                    Some(_) => {
                        self.stage = Stage::Notifying;
                        self.pending_post = Some((ladder::exchange::INITIALIZED, 0));
                        let mut request = OutboundRequest::default();
                        if let Err(error) = compat::initialized_notification(
                            &mut request,
                            &self.template,
                            &self.address,
                            Revision::R2024_11_05,
                            None,
                        ) {
                            return self.end(LinkStep::Settle(Answer::unrepresentable(
                                &self.template.body,
                                error,
                            )));
                        }
                        LinkStep::Send(post(ladder::exchange::INITIALIZED, request, self.origin))
                    }
                    None if self.answers_initialize(data) => self.end(LinkStep::Abandon),
                    None => LinkStep::Wait,
                }
            }
            Stage::Calling
                if (name.is_none() || name == Some("message")) && self.answers_call(data) =>
            {
                self.pending_post = None;
                let answer = LinkStep::Answered(data.as_bytes());
                if self.keep {
                    self.stage = Stage::Held;
                    return answer;
                }
                self.end(answer)
            }
            Stage::Calling
                if (name.is_none() || name == Some("message"))
                    && data.len() <= crate::call::PROGRESS_FRAME_MAX
                    && u32::try_from(self.notices.len())
                        .is_ok_and(|n| n < crate::call::PROGRESS_MAX) =>
            {
                self.notices.push(data.as_bytes());
                LinkStep::Wait
            }
            _ => LinkStep::Wait,
        }
    }

    fn answers_initialize(&self, data: &str) -> bool {
        crate::codec::wire_json::parse(data.as_bytes())
            .ok()
            .is_some_and(|v| v.get("id") == Some(&Value::from(compat::INITIALIZE_ID)))
    }

    fn answers_call(&self, data: &str) -> bool {
        !self.call_id.is_null()
            && crate::codec::wire_json::parse(data.as_bytes())
                .ok()
                .is_some_and(|v| v.get("method").is_none() && v.get("id") == Some(&self.call_id))
    }

    pub(crate) fn post_head(&mut self, exchange: u32, status: u32) {
        if let Some((id, head)) = &mut self.pending_post {
            if *id == exchange {
                *head = status;
            }
        }
    }

    pub(crate) fn post_end(&mut self, exchange: u32) -> LinkStep<'static> {
        let status = self.pending_post.map_or(0, |(_, head)| head);
        self.posted(exchange, status)
    }

    pub(crate) fn posted(&mut self, exchange: u32, status: u32) -> LinkStep<'static> {
        if matches!(self.stage, Stage::Over | Stage::Held)
            || !self.pending_post.is_some_and(|(id, _)| id == exchange)
        {
            return LinkStep::Wait;
        }
        self.pending_post = None;
        if !(200..300).contains(&status) {
            return self.end(LinkStep::Settle(Answer::failure(status)));
        }
        if self.stage == Stage::Notifying && exchange == ladder::exchange::INITIALIZED {
            self.stage = Stage::Calling;
            self.pending_post = Some((ladder::exchange::CALL, 0));
            let mut request = OutboundRequest::default();
            if let Err(error) = compat::lower_request(
                &mut request,
                &self.template,
                &self.address,
                Revision::R2024_11_05,
                None,
                None,
            ) {
                return self.end(LinkStep::Settle(Answer::unrepresentable(
                    &self.template.body,
                    error,
                )));
            }
            return LinkStep::Send(post(ladder::exchange::CALL, request, self.origin));
        }
        LinkStep::Wait
    }
}

#[cfg(test)]
#[path = "tests/link_tests.rs"]
mod tests;
