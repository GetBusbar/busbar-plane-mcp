// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Drives `subscriptions/listen` on HTTP SSE streams and stdio line carriers, one step a second.
//! Re-checks caller grants and tool trust verdicts on every frame; losing all grants ends the stream.
//! Upstream announcements are read from [`crate::held::Announced`] at each step, so one upstream
//! cannot set how often a listener works, and no announcement of an ungranted server is heard.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Host, HostExt};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::records::{Out, Writer};

use crate::catalogue::{ToolEntry, Verdicts};
use crate::session::{wait, Call, Grants};
use crate::stream_quota::Slot;
use crate::subscribe::{Listen, Standing, Step, MAX_LIFETIME_NS};
use crate::tool_arrival::{Disposition, Refusal};
use crate::tools_config::ServerTransport;
use crate::wire;
use crate::Mcp;

const POLL_NS: u64 = 1_000_000_000;

/// What a subscription's steps keep between pieces, on either carrier.
#[derive(Debug)]
struct Watching {
    had_grants: bool,
    watches_tools: bool,
    /// Each accepted uri and the one server publishing it. Uris several servers publish are excluded.
    servers: BTreeMap<String, String>,
    /// The last announcement a step has already told of.
    heard_to: u64,
    /// The `(server, uri)` updates of the step at hand, cleared by each one.
    updates: Vec<(String, String)>,
    /// The upstream watch channels are opened once the acknowledgement has left: core waits for each
    /// one's first message before it writes anything else.
    unopened: bool,
}

#[derive(Debug)]
pub(crate) struct ListenCall {
    listen: Box<Listen>,
    _slot: Slot,
    watching: Watching,
}

#[derive(Debug)]
pub(crate) struct LineWatch {
    carrier: u64,
    sub: u64,
    watching: Watching,
}

pub(crate) fn sse(buf: &mut Vec<u8>, frame: &impl serde::Serialize) {
    const HEAD: &[u8] = b"event: message\ndata: ";
    buf.clear();
    buf.extend_from_slice(HEAD);
    // Non-serializable frames emit an empty data payload, matching `codec::json`.
    if busbar_plugin_sdk::json::to_writer(&mut *buf, frame).is_err() {
        buf.truncate(HEAD.len());
    }
    buf.extend_from_slice(b"\n\n");
}

fn hides(trusted: &Verdicts, entry: &ToolEntry) -> bool {
    trusted
        .get(&entry.key() as &dyn crate::catalogue::ToolPair)
        .is_some_and(|verdict| crate::admin::hides(*verdict))
}

impl Mcp {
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
        let heard_to = self.announced.last();
        let mut servers = self.watchable(&grants);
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
        let mut watched = BTreeMap::new();
        while let Some((uri, server)) = servers.pop_first() {
            if let Some(server) = server.filter(|_| listen.watches_resource(&uri)) {
                watched.insert(uri, server);
            }
        }
        let unopened = listen.watches_any_list() || !watched.is_empty();
        let watching = Watching {
            had_grants: crate::session::any_granted(&grants),
            watches_tools: listen.watches_tools(),
            servers: watched,
            heard_to,
            updates: Vec::new(),
            unopened,
        };
        let first_step = if watching.unopened {
            now
        } else {
            now.saturating_add(POLL_NS)
        };
        if s.line {
            let Some(sub) = self.carriers.subscribe(s.carrier, listen, now) else {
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
            s.watch = Some(LineWatch {
                carrier: s.carrier,
                sub,
                watching,
            });
        } else {
            let Some(slot) = self.streams.hold(&s.principal) else {
                let refusal = self.streams.refusal_for(&s.principal, Some(id));
                return s.refuse(out, &refusal);
            };
            wire::respond_stream(out)?;
            sse(&mut s.scratch, &acknowledgement);
            wire::body(out, &s.scratch)?;
            s.responded = true;
            s.listen = Some(ListenCall {
                listen,
                _slot: slot,
                watching,
            });
        }
        // Detached for the subscription's lifetime, driven by its own timer.
        wire::detach(out, MAX_LIFETIME_NS / 1_000_000_000 + 5, "")?;
        wire::wake_at(out, first_step)
    }

    /// Open a watch channel on every granted HTTP server that has list changes or subscribed
    /// resources to announce.
    fn open_watches(
        &self,
        grants: &Grants,
        watched: &BTreeMap<String, String>,
        scratch: &mut Vec<u8>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let mut exchange = 1u32;
        for (server, def) in &self.section.servers {
            if def.transport.is_some_and(ServerTransport::spawns_child)
                || !crate::session::granted(grants, crate::statement::SCOPE, server)
            {
                continue;
            }
            let uris = watched
                .iter()
                .filter_map(|(uri, owner)| (owner == server).then_some(uri.as_str()));
            wire::watch_listen_resources(out, exchange, server, uris, scratch)?;
            exchange = exchange.saturating_add(1);
        }
        Ok(())
    }

    /// One step of `listen` over what was announced since its last one.
    fn listen_step(
        &self,
        watching: &mut Watching,
        listen: &mut Listen,
        (principal, grants, trusted): (&str, &Grants, &Verdicts),
        now: u64,
    ) -> Step {
        let admit = |kind: &str, name: &str| crate::session::granted(grants, kind, name);
        let hidden = |entry: &ToolEntry| hides(trusted, entry);
        let after = watching.heard_to;
        watching.heard_to = self.announced.last();
        let heard = self
            .announced
            .lists_since(after, |server| admit(crate::statement::SCOPE, server));
        for (slot, on) in heard.into_iter().enumerate() {
            if on {
                listen.hear_list_changed(slot);
            }
        }
        watching.updates.clear();
        for (uri, server) in &watching.servers {
            if self.announced.updated_since(after, server, uri) {
                let update = (server.clone(), uri.clone());
                watching.updates.push(update);
            }
        }
        watching.had_grants |= crate::session::any_granted(grants);
        let standing = crate::held::standing(watching.had_grants, principal, grants);
        listen.step_visible(
            &self.catalogue,
            &admit,
            &hidden,
            &standing,
            &watching.updates,
            now,
        )
    }

    /// Whether this piece is a subscription's due step: its timer fired and no grant or trust answer
    /// of the last one is still owed.
    fn step_due(h: &Host, s: &Call, flags: u32, out: &mut Out<'_>) -> Result<Option<u64>, Fail> {
        if flags & plane::P_TIMER == 0 {
            return Ok(None);
        }
        let now = h.mono_ns();
        if s.waiting & (wait::ENTITLE | wait::TRUST) != 0 {
            wire::wake_at(out, now.saturating_add(POLL_NS))?;
            return Ok(None);
        }
        Ok(Some(now))
    }

    pub(crate) fn listen_piece(
        &self,
        h: &Host,
        s: &mut Call,
        flags: u32,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_CLIENT_GONE != 0 {
            return wire::finish(out);
        }
        let Some(now) = Self::step_due(h, s, flags, out)? else {
            return Ok(());
        };
        let Some(l) = s.listen.as_mut() else {
            return Ok(());
        };
        let view = (s.principal.as_str(), &*s.entitled, &s.trusted);
        match self.listen_step(&mut l.watching, &mut l.listen, view, now) {
            step @ (Step::Frames | Step::End) => {
                for frame in l.listen.frames() {
                    sse(&mut s.scratch, frame);
                    wire::body(out, &s.scratch)?;
                }
                if step == Step::End {
                    return end_stream(out);
                }
            }
            Step::Keepalive => wire::body(out, b": keepalive\n\n")?,
            Step::Quiet => {}
            Step::Closed => return end_stream(out),
        }
        if std::mem::take(&mut l.watching.unopened) {
            self.open_watches(&s.entitled, &l.watching.servers, &mut s.scratch, out)?;
        }
        let watches_tools = l.watching.watches_tools;
        self.reask(s, out, watches_tools)?;
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }

    /// The line's side of [`Mcp::listen_piece`]: core writes only the lines a session's piece emits,
    /// one record each.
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
        let Some(now) = Self::step_due(h, s, flags, out)? else {
            return Ok(());
        };
        let Some(w) = s.watch.as_mut() else {
            return Ok(());
        };
        let view = (s.principal.as_str(), &*s.entitled, &s.trusted);
        let watching = &mut w.watching;
        let (carrier, scratch) = (w.carrier, &mut s.scratch);
        let told = self.carriers.advance(carrier, w.sub, now, |listen, n| {
            let step = self.listen_step(watching, listen, view, now);
            let written = match step {
                Step::Frames | Step::End => listen
                    .frames()
                    .iter()
                    .try_for_each(|frame| wire::emit(out, carrier, frame.as_bytes())),
                Step::Keepalive => {
                    crate::carrier::ping_into(scratch, n);
                    wire::emit(out, carrier, scratch)
                }
                Step::Quiet | Step::Closed => Ok(()),
            };
            let over = matches!(step, Step::End | Step::Closed);
            (over, written.map(|()| over))
        });
        if told.transpose()?.unwrap_or(true) {
            s.watch = None;
            return wire::finish(out);
        }
        if std::mem::take(&mut w.watching.unopened) {
            self.open_watches(&s.entitled, &w.watching.servers, &mut s.scratch, out)?;
        }
        let watches_tools = w.watching.watches_tools;
        self.reask(s, out, watches_tools)?;
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }
}

fn end_stream(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(plane::tag::END, &[])?;
    wire::finish(out)
}
