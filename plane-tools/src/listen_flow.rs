// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `subscriptions/listen` ON THE PLANE: the server-to-client channel of revision `2026-07-28`, every rule of it
//! the pure state machine's ([`crate::subscribe`]), driven here on whichever carrier holds it open.
//!
//! - **On HTTP** the request's session is the subscription: its response is an event stream whose first event
//!   is the acknowledgement, the session is DETACHed (so it outlives nothing but its bound), registered under
//!   one signal key per resource uri it watches (`<server>\n<uri>`, the key `demux` broadcasts an upstream's
//!   `notifications/resources/updated` under), and stepped on its own timer. A broadcast is delivered to it as a
//!   `P_SIGNAL | P_TEXT` piece; the client going away ends it. It counts toward its owner's stream quota.
//! - **On a line carrier** the acknowledgement is the request's answer line, and the subscription is kept in the
//!   per-carrier table ([`crate::carrier`]), stepped by the tick, which writes what changed with EMIT. The
//!   line's own session stays as the subscription's watcher: DETACHed and on its own timer, it asks core what
//!   the tick cannot and hands each round over ([`crate::carrier::Carriers::regrant`]).
//!
//! THE PERMISSION IS RE-ASKED ON EVERY FRAME, on both carriers: each round re-asks the caller's grants (the live
//! resolution of its principal) and the trust book's verdict on every tool, and the next step runs on the last
//! round's answers: a principal that held grants and holds none ends the subscription, saying so, the grants it
//! holds now decide what it can see, and a tool the trust book holds quarantined or changed is hidden from its
//! change detection as it is from `tools/list`. The ABI's ENTITLE answers a grant, not whether a principal is
//! still live, so "lapsed" is read as a principal that held grants and now holds none.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::records::{Out, Writer};

use crate::catalogue::ToolEntry;
use crate::held::signal_key;
use crate::session::{wait, Call};
use crate::stream_quota::Slot;
use crate::subscribe::{Listen, Standing, Step, MAX_LIFETIME_NS};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tools_config::ServerTransport;
use crate::wire;
use crate::Mcp;

/// How often a held HTTP subscription is stepped.
const POLL_NS: u64 = 1_000_000_000;

/// The most announcements one subscription keeps between two of its steps (the oldest go).
const MAX_HELD_UPDATES: usize = 64;

/// What an HTTP session that is a subscription keeps.
#[derive(Debug)]
pub(crate) struct ListenCall {
    listen: Box<Listen>,
    /// Its place in the owner's stream quota, released when the subscription ends.
    _slot: Slot,
    /// The principal held at least one grant when the subscription opened or since.
    had_grants: bool,
    /// The server of each watched uri (a uri two servers publish is watched under neither).
    servers: BTreeMap<String, String>,
    /// The announcements `(server, uri)` heard since its last step.
    updates: Vec<(String, String)>,
}

/// What a line's session that watches a carrier subscription keeps: which subscription, and what it has
/// learned of its caller.
#[derive(Debug)]
pub(crate) struct LineWatch {
    carrier: u64,
    sub: u64,
    /// The principal held at least one grant when the subscription opened or since.
    had_grants: bool,
    /// The subscription watches the tool list, so each round asks the trust book too.
    watches_tools: bool,
}

/// One frame of the stream: a `message` event.
pub(crate) fn sse(buf: &mut Vec<u8>, frame: &impl serde::Serialize) {
    const HEAD: &[u8] = b"event: message\ndata: ";
    buf.clear();
    buf.extend_from_slice(HEAD);
    // A frame with no JSON form is an empty payload, as `codec::json` makes it.
    if busbar_plugin_sdk::json::to_writer(&mut *buf, frame).is_err() {
        buf.truncate(HEAD.len());
    }
    buf.extend_from_slice(b"\n\n");
}

/// Whether the trust book's verdict on a tool, as `trusted` holds it, hides the tool from a listing.
fn hides(trusted: &BTreeMap<crate::catalogue::TrustKey, u64>, entry: &ToolEntry) -> bool {
    trusted
        .get(&entry.key() as &dyn crate::catalogue::ToolPair)
        .is_some_and(|verdict| crate::admin::hides(*verdict))
}

impl Mcp {
    /// `subscriptions/listen`, once the caller's grants are in: open the subscription, or refuse it.
    pub(crate) fn listen_open(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.output {
            return crate::session::refuse_unscreened(s, out);
        }
        let Some(Disposition::Request { id, .. }) = s.disposition.clone() else {
            return Ok(());
        };
        let grants = s.entitled.clone();
        let admit = |kind: &str, name: &str| crate::session::granted(&grants, kind, name);
        let trusted = s.trusted.clone();
        let hidden = |entry: &ToolEntry| hides(&trusted, entry);
        let now = h.mono_ns();
        let servers = self.watchable(&grants);
        let entitled = |uri: &str| servers.get(uri).is_some_and(Option::is_some);
        let mut listen = match Listen::open(s.params.as_ref(), &id, now, entitled) {
            Ok(listen) => Box::new(listen),
            Err(refusal) => return s.answer(out, 400, refusal.as_bytes()),
        };
        let Step::Frames =
            listen.step_visible(&self.catalogue, &admit, &hidden, &Standing::Live, &[], now)
        else {
            return Ok(());
        };
        let acknowledgement = listen.frames().first().cloned().unwrap_or_default();
        if s.line {
            let watches_tools = listen.watches_tools();
            let had_grants = crate::session::any_granted(&grants);
            let Some(sub) = self.carriers.subscribe_watched(
                s.carrier,
                listen,
                grants,
                std::sync::Arc::clone(&s.trusted),
            ) else {
                let refusal = Refusal {
                    status: 429,
                    id: Some(id),
                    code: crate::codec::CODE_REFUSED,
                    message: "this carrier holds the most subscriptions it may".into(),
                    data: None,
                };
                return s.refuse(out, &refusal);
            };
            s.answer(out, 200, acknowledgement.as_bytes())?;
            // The line's session stays as the subscription's watcher, for as long as the subscription can live.
            wire::detach(out, MAX_LIFETIME_NS / 1_000_000_000 + 5, "")?;
            wire::wake_at(out, now.saturating_add(POLL_NS))?;
            s.watch = Some(LineWatch {
                carrier: s.carrier,
                sub,
                had_grants,
                watches_tools,
            });
            return Ok(());
        }
        // A held stream like any other: past its owner's quota it is refused, and no other is ended for it.
        let Some(slot) = self.streams.hold(&s.principal) else {
            let refusal = self.streams.refusal_for(&s.principal, Some(id));
            return s.refuse(out, &refusal);
        };
        // On HTTP the session is the subscription: its response is the stream, its keys the uris it watches.
        wire::respond_stream(out)?;
        sse(&mut s.scratch, &acknowledgement);
        wire::body(out, &s.scratch)?;
        s.responded = true;
        let ttl_s = MAX_LIFETIME_NS / 1_000_000_000 + 5;
        let mut watched: BTreeMap<String, String> = BTreeMap::new();
        for (uri, server) in servers {
            let Some(server) = server else {
                continue;
            };
            if listen.watches_resource(&uri) {
                watched.insert(uri, server);
            }
        }
        let mut keys = watched
            .iter()
            .map(|(uri, server)| signal_key(server, uri))
            .filter(|key| (1..=128).contains(&key.len()))
            .peekable();
        if keys.peek().is_none() {
            let key = if listen.watches_any_list() {
                crate::held::LIST_CHANGED_SIGNAL_KEY
            } else {
                ""
            };
            wire::detach(out, ttl_s, key)?;
        }
        for key in keys {
            wire::detach(out, ttl_s, &key)?;
        }
        if listen.watches_any_list() {
            let mut exchange = 1u32;
            for (server, def) in &self.section.servers {
                if def.transport.is_some_and(ServerTransport::spawns_child) {
                    continue;
                }
                if !admit(crate::statement::SCOPE, server) {
                    continue;
                }
                wire::watch_listen(out, exchange, server)?;
                exchange = exchange.saturating_add(1);
            }
        }
        wire::wake_at(out, now.saturating_add(POLL_NS))?;
        s.listen = Some(ListenCall {
            listen,
            _slot: slot,
            had_grants: crate::session::any_granted(&grants),
            servers: watched,
            updates: Vec::new(),
        });
        Ok(())
    }

    /// One piece of a subscription's session: its timer steps it (on the last round's answers) and begins the
    /// next round, a broadcast is held for the next step, the client going away ends it.
    pub(crate) fn listen_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(l) = s.listen.as_mut() else {
            return Ok(());
        };
        if flags & plane::P_CLIENT_GONE != 0 {
            return wire::finish(out);
        }
        if flags & plane::P_SIGNAL != 0 && flags & plane::P_TEXT != 0 {
            let method = crate::codec::wire_json::read_raw(bytes, "/method")
                .and_then(crate::checks::text_of);
            match method.as_deref() {
                Some("notifications/tools/list_changed") => l.listen.hear_list_changed(0),
                Some("notifications/prompts/list_changed") => l.listen.hear_list_changed(1),
                Some("notifications/resources/list_changed") => l.listen.hear_list_changed(2),
                _ => {
                    let uri = crate::codec::wire_json::read_raw(bytes, "/params/uri")
                        .and_then(crate::checks::text_of);
                    if let Some((uri, server)) = uri.and_then(|u| {
                        let server = l.servers.get(&*u)?;
                        Some((u, server))
                    }) {
                        let heard = (crate::cold::text(server), crate::cold::text(&uri));
                        if l.updates.len() >= MAX_HELD_UPDATES {
                            l.updates.rotate_left(1);
                            if let Some(oldest) = l.updates.last_mut() {
                                *oldest = heard;
                            }
                        } else {
                            l.updates.push(heard);
                        }
                    }
                }
            }
        }
        let now = h.mono_ns();
        if flags & plane::P_TIMER == 0 {
            if s.waiting & (wait::ENTITLE | wait::TRUST) == 0
                && (l.listen.has_pending_list_changes() || !l.updates.is_empty())
            {
                return wire::wake_at(out, now);
            }
            return Ok(());
        }
        // The last round is still out: its answers are not in, so there is nothing to step on yet.
        if s.waiting & (wait::ENTITLE | wait::TRUST) != 0 {
            return wire::wake_at(out, now.saturating_add(POLL_NS));
        }
        let grants = s.entitled.clone();
        let trusted = s.trusted.clone();
        let admit = |kind: &str, name: &str| crate::session::granted(&grants, kind, name);
        let hidden = |entry: &ToolEntry| hides(&trusted, entry);
        let principal = s.principal.clone();
        let Some(l) = s.listen.as_mut() else {
            return Ok(());
        };
        l.had_grants |= crate::session::any_granted(&grants);
        let standing = crate::held::standing(l.had_grants, &principal, &grants);
        let updates = std::mem::take(&mut l.updates);
        let step =
            l.listen
                .step_visible(&self.catalogue, &admit, &hidden, &standing, &updates, now);
        let watches_tools = l.listen.watches_tools();
        match step {
            Step::Frames => {
                for frame in l.listen.frames() {
                    sse(&mut s.scratch, frame);
                    wire::body(out, &s.scratch)?;
                }
            }
            Step::Keepalive => wire::body(out, b": keepalive\n\n")?,
            Step::Quiet => {}
            Step::End => {
                for frame in l.listen.frames() {
                    sse(&mut s.scratch, frame);
                    wire::body(out, &s.scratch)?;
                }
                return end_stream(out);
            }
            Step::Closed => return end_stream(out),
        }
        self.reask(s, out, watches_tools)?;
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }

    /// One piece of a line subscription's watcher: on its timer, the last round's answers are handed to the
    /// subscription (the tick steps on them) and the next round is asked; a subscription that is gone (ended by
    /// the tick, or its carrier ended) ends its watcher.
    pub(crate) fn watch_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_CLIENT_GONE != 0 {
            return wire::finish(out);
        }
        if flags & plane::P_TIMER == 0 {
            return Ok(());
        }
        let now = h.mono_ns();
        // The last round is still out: nothing new to hand over yet.
        if s.waiting & (wait::ENTITLE | wait::TRUST) != 0 {
            return wire::wake_at(out, now.saturating_add(POLL_NS));
        }
        let grants = s.entitled.clone();
        let hidden = std::sync::Arc::clone(&s.trusted);
        let principal = s.principal.clone();
        let Some(w) = s.watch.as_mut() else {
            return Ok(());
        };
        w.had_grants |= crate::session::any_granted(&grants);
        let standing = crate::held::standing(w.had_grants, &principal, &grants);
        let lapsed = standing != Standing::Live;
        let (carrier, sub, watches_tools) = (w.carrier, w.sub, w.watches_tools);
        if !self
            .carriers
            .regrant(carrier, sub, grants, hidden, standing)
            || lapsed
        {
            // Gone, or ended on the next tick in its own words: nothing is left to watch.
            s.watch = None;
            return wire::finish(out);
        }
        self.reask(s, out, watches_tools)?;
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }

    /// The tick of the line carriers: what each is owed, written with EMIT. Each subscription steps on what its
    /// watcher last read of the trust book; nothing instance-wide stands in for it.
    pub(crate) fn emit_owed(&self, h: &Host, out: &mut impl Writer) -> Result<(), Fail> {
        for (carrier, lines) in self.carriers.tick(h.mono_ns(), &self.catalogue, &|_| false) {
            wire::emit(out, carrier, &lines)?;
        }
        Ok(())
    }
}

/// The stream is over: its response ends and the session with it.
fn end_stream(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(plane::tag::END, &[])?;
    wire::finish(out)
}
