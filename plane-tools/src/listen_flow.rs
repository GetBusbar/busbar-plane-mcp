// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Drives `subscriptions/listen` on HTTP SSE streams and stdio line carriers.
//! Re-checks caller grants and tool trust verdicts on every frame; losing all grants ends the stream.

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

const POLL_NS: u64 = 1_000_000_000;
const MAX_HELD_UPDATES: usize = 64;

#[derive(Debug)]
pub(crate) struct ListenCall {
    listen: Box<Listen>,
    _slot: Slot,
    had_grants: bool,
    // Ambiguous URIs published by multiple servers are excluded.
    servers: BTreeMap<String, String>,
    updates: Vec<(String, String)>,
}

#[derive(Debug)]
pub(crate) struct LineWatch {
    carrier: u64,
    sub: u64,
    had_grants: bool,
    watches_tools: bool,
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

fn hides(trusted: &BTreeMap<crate::catalogue::TrustKey, u64>, entry: &ToolEntry) -> bool {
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
            // Keep the line session detached as the watcher for the subscription's lifetime.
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
        let Some(slot) = self.streams.hold(&s.principal) else {
            let refusal = self.streams.refusal_for(&s.principal, Some(id));
            return s.refuse(out, &refusal);
        };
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
        // Previous entitlement/trust round still in flight; retry on next tick.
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
        // Previous entitlement/trust round still in flight; retry on next tick.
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
            s.watch = None;
            return wire::finish(out);
        }
        self.reask(s, out, watches_tools)?;
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }

    pub(crate) fn emit_owed(&self, h: &Host, out: &mut impl Writer) -> Result<(), Fail> {
        for (carrier, lines) in self.carriers.tick(h.mono_ns(), &self.catalogue, &|_| false) {
            wire::emit(out, carrier, &lines)?;
        }
        Ok(())
    }
}

fn end_stream(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(plane::tag::END, &[])?;
    wire::finish(out)
}
