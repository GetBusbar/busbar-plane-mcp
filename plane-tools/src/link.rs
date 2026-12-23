// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPSTREAM `2024-11-05` LINK: a member that answers neither the stateless revision nor a session
//! `initialize` on its endpoint may still be an HTTP+SSE server (revision `2024-11-05`): a GET on the endpoint
//! opens an event stream whose first event, `endpoint`, names the address messages are POSTed to, and every
//! answer arrives as a `message` event on that stream, not in the POST's response. This is the climb for that
//! member, one call per link: hold the stream (a GET core keeps open as the session's channel, `CHANNEL` on
//! [`LINK`] with SSE framing: core delivers each event as a message, a named one as `event: <name>\ndata: <data>`),
//! read the address (its path and query alone, on the
//! registered origin: busbar's credential never follows it anywhere else), POST `initialize`, read its answer from the stream,
//! POST `notifications/initialized`, POST the call lowered, read the call's answer from the stream; the channel is let go when the session ends.
//! Each POST is one upstream exchange core carries (`UP_NEW`), one at a time while the channel stays held: the
//! credential, the pin and the dial are core's on every one, the held GET's included. Pure: it reads what each exchange answered and
//! says what is sent next, or which answer is the call's.

use crate::call::OutboundCall;
use crate::client::compat;
use crate::client::jsonrpc::OutboundRequest;
use crate::ladder::{self, Answer, Exchange};
use crate::revision::Revision;

/// The exchange number of the held GET's channel (the ladder's own are 1 to 4).
pub(crate) const LINK: u32 = 5;

/// What every link's channel key begins with: the plane's `demux` routes such a channel's messages to its one
/// attachment (a key is minted per call, so its generation has one slot, the first).
pub(crate) const CHANNEL_KEY_PREFIX: &str = "busbar-2024-11-05:";

/// The slot core numbers the one attachment of a link's channel with (its generation's first).
pub(crate) const CHANNEL_SLOT: u64 = 1;

/// The channel key of one call's link (the prefix, then `nonce` in hex), written into the reused `buf`.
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

/// Whether `key` names a link's channel.
pub(crate) fn is_channel_key(key: &str) -> bool {
    key.starts_with(CHANNEL_KEY_PREFIX)
}

/// The first exchange number of the replies to a member's own requests, clear of every other the call
/// sends (a listing's pages count up from a small base).
const REPLY_BASE: u32 = 1 << 20;

/// The most of a member's own requests one link answers.
const REPLIES_MAX: u32 = 32;

/// The origin a path is resolved against: only the path and query leave this module.
const PLACEHOLDER_ORIGIN: &str = "https://upstream.invalid";

/// The path and query of the message address `data` names, resolved against the endpoint's own path
/// `target`. Core keeps the member's origin to itself and sends every one of them there, so an
/// absolute address gives up its origin here: the credential goes to the registered origin alone,
/// whichever the stream named.
fn message_path(target: &str, data: &str) -> Option<String> {
    let base = match url::Url::parse(data.trim()) {
        Ok(absolute) => absolute.origin().ascii_serialization(),
        Err(_) => crate::cold::owned!("{PLACEHOLDER_ORIGIN}"),
    };
    let address = compat::message_address(&crate::cold::owned!("{base}{target}"), data).ok()?;
    let parsed = url::Url::parse(&address).ok()?;
    let mut path = crate::cold::owned!("{}", parsed.path());
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    busbar_plugin_sdk::plane::origin_path_ok(path.as_bytes()).then_some(path)
}

/// What an answer moves the link to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkStep<'a> {
    /// Nothing yet: wait for the next piece.
    Wait,
    /// Carry this exchange.
    Send(Exchange),
    /// This answer is the call's: the stream is cut.
    Settle(Answer),
    /// The stream carried the call's answer (status 200, not an event stream), as the event the host
    /// delivered it in: read in place, never copied out of the piece.
    Answered(&'a [u8]),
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
    /// A message the link keeps its stream for was answered: the stream stays open for the next one
    /// ([`Link::carry`]); what it sends meanwhile is read and set aside.
    Held,
    /// Settled or abandoned: nothing more is read.
    Over,
}

/// The member's own messages a held stream carried while the call was out, in order: one buffer of
/// their bytes end to end and where each ends. Taken to be relayed and handed back, so the link's
/// buffers are written again in place.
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

    /// How many there are.
    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    /// Whether there are none.
    pub(crate) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Each message, in order.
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

/// One call's link.
#[derive(Debug)]
pub(crate) struct Link {
    stage: Stage,
    template: OutboundCall,
    first: Answer,
    address: String,
    call_id: crate::raw::Raw,
    /// The stream is held open once the message in flight is answered: a look's listing, which the call
    /// itself follows on the same link.
    keep: bool,
    /// The message in flight was carried on a held stream ([`Link::carry`]): it has no stateless answer of
    /// its own to fall back to.
    carried: bool,
    /// The member's own messages (not the answer) the stream carried while the call was out, in order,
    /// for the call to relay (a `notifications/progress` naming busbar's token); taken after each chunk.
    notices: Notices,
    /// The POST whose acknowledgement may still affect this stage, with its own response head.
    pending_post: Option<(u32, u32)>,
    /// The `endpoint` event was read: its address is a path on the ENDPOINT'S ORIGIN, so every message is
    /// stated origin-relative (`UP_ORIGIN_PATH`, plane revision 2) and core sends it there, never under the
    /// member's url (which such a server answers 405).
    origin: bool,
    /// How many of the member's own requests were answered.
    replies: u32,
}

/// One POST of the link on `exchange`: `origin` = its target is a path on the member's origin (see
/// [`Link::origin_relative`]).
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

/// The JSON-RPC id a request body carries (`null` when it carries none): what its answer on the stream names.
fn id_of(body: &[u8]) -> crate::raw::Raw {
    if !crate::codec::wire_json::valid(body) {
        return crate::raw::Raw::null();
    }
    crate::codec::wire_json::at(body, "/id")
        .and_then(|span| crate::codec::wire_json::raw_at(body, span))
        .unwrap_or_else(crate::raw::Raw::null)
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
    /// A link for `template` (the stateless request), whose stateless answer `first` stands when it fails.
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
            replies: 0,
        }
    }

    /// The link holds its stream open once the message in flight is answered, for the next one.
    pub(crate) fn keeping(mut self) -> Self {
        self.keep = true;
        self
    }

    /// Whether the message in flight rode a held stream: a failure of it has no stateless answer to stand.
    pub(crate) fn carried(&self) -> bool {
        self.carried
    }

    /// Whether the link's messages go to a path on the member's ORIGIN (the `endpoint` event named its address as
    /// a path): each is stated `UP_ORIGIN_PATH` right after its `H_PATH`, the ones [`Link::carry`] lowers included.
    pub(crate) fn origin_relative(&self) -> bool {
        self.origin
    }

    /// Whether the stream is held open for a further message.
    pub(crate) fn held(&self) -> bool {
        self.stage == Stage::Held
    }

    /// A further message on a held link (`call`, the stateless request as the dialect builds it): it is
    /// POSTed to the stream's address, lowered, and its answer is read from the stream as the first one was.
    /// `keep` holds the stream again once it is answered. `None` when the link holds no stream.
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

    /// The stateless answer the call falls back to.
    pub(crate) fn first(&self) -> Answer {
        self.first.clone()
    }

    /// The member's messages the last chunk carried while the call was out, in order (see `notices`).
    pub(crate) fn take_notices(&mut self) -> Notices {
        std::mem::take(&mut self.notices)
    }

    /// The notices [`Link::take_notices`] took, relayed: their buffers are the link's again, emptied.
    pub(crate) fn give_back(&mut self, mut notices: Notices) {
        notices.clear();
        self.notices = notices;
    }

    /// The listing has finished. Ignore late POST acknowledgements and exhaustion of its cut stream.
    pub(crate) fn release(&mut self) {
        self.stage = Stage::Over;
    }

    /// Whether the link has settled or been abandoned (later pieces of its exchanges are ignored).
    pub(crate) fn over(&self) -> bool {
        self.stage == Stage::Over
    }

    fn end<'a>(&mut self, step: LinkStep<'a>) -> LinkStep<'a> {
        self.stage = Stage::Over;
        step
    }

    /// The stream ended, or an exchange failed, before the call was answered. A held stream that ends with no
    /// message in flight loses nothing: the link is over, and a further message cannot ride it.
    pub(crate) fn broken(&mut self) -> LinkStep<'static> {
        if self.stage == Stage::Held {
            self.stage = Stage::Over;
            return LinkStep::Wait;
        }
        self.end(LinkStep::Abandon)
    }

    /// One event of the held stream, as core's SSE framing delivers it: an unnamed (or `message`) event as its
    /// data, any other as `event: <name>\ndata: <data>`. One that is not UTF-8 gives the link up.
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
                let Some(address) = message_path(&self.template.target, data) else {
                    return self.end(LinkStep::Abandon);
                };
                self.address = address;
                self.origin = true;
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
                    // Another message (not initialize's answer), or an answer that is not an offer.
                    None if self.answers_initialize(data) => self.end(LinkStep::Abandon),
                    None => {
                        self.note_request(data);
                        LinkStep::Wait
                    }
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
            // Another message of the member while the call is out: kept for the call to relay, bounded as
            // the relay itself is.
            Stage::Calling
                if (name.is_none() || name == Some("message"))
                    && data.len() <= crate::call::PROGRESS_FRAME_MAX
                    && u32::try_from(self.notices.len())
                        .is_ok_and(|n| n < crate::call::PROGRESS_MAX) =>
            {
                self.notices.push(data.as_bytes());
                LinkStep::Wait
            }
            // The member may ask at any time (`ping` above all), whatever the link is doing.
            Stage::Notifying | Stage::Held if name.is_none() || name == Some("message") => {
                self.note_request(data);
                LinkStep::Wait
            }
            _ => LinkStep::Wait,
        }
    }

    /// Keep `data` with the notices when it is a request: it is owed a reply ([`Link::reply`]).
    fn note_request(&mut self, data: &str) {
        let bytes = data.as_bytes();
        if bytes.len() <= crate::call::PROGRESS_FRAME_MAX
            && u32::try_from(self.notices.len()).is_ok_and(|n| n < REPLIES_MAX)
            && crate::codec::wire_json::valid(bytes)
            && crate::codec::wire_json::at(bytes, "/method").is_some()
            && crate::codec::wire_json::at(bytes, "/id").is_some()
        {
            self.notices.push(bytes);
        }
    }

    /// The POST that answers one of the member's own requests with `body`, on an exchange of its own:
    /// nothing of the link waits on it. `None` when the link has no address left to answer on.
    pub(crate) fn reply(&mut self, body: Vec<u8>) -> Option<Exchange> {
        if self.address.is_empty() || self.over() || self.replies >= REPLIES_MAX {
            return None;
        }
        let exchange = REPLY_BASE + self.replies;
        self.replies += 1;
        let mut request = OutboundRequest::default();
        compat::session_envelope(
            &mut request,
            &self.template,
            &self.address,
            body,
            Some(Revision::R2024_11_05),
            None,
        );
        Some(post(exchange, request, self.origin))
    }

    /// Whether `data` is a JSON-RPC answer to busbar's `initialize` that is not an offer busbar can speak.
    fn answers_initialize(&self, data: &str) -> bool {
        let bytes = data.as_bytes();
        crate::codec::wire_json::valid(bytes)
            && crate::codec::wire_json::at(bytes, "/id")
                .and_then(|span| crate::codec::wire_json::int(bytes, span))
                .and_then(|n| u64::try_from(n).ok())
                == Some(compat::INITIALIZE_ID)
    }

    /// Whether `data` is the answer to the call.
    fn answers_call(&self, data: &str) -> bool {
        let bytes = data.as_bytes();
        self.call_id.as_bytes() != b"null"
            && crate::codec::wire_json::valid(bytes)
            && crate::codec::wire_json::at(bytes, "/method").is_none()
            && crate::codec::wire_json::at(bytes, "/id")
                .and_then(|span| crate::codec::wire_json::raw_at(bytes, span))
                .is_some_and(|id| id == self.call_id)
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

    /// A POST of the link ended with `status`: the notification's ending sends the call.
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
