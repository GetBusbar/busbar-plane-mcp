// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `subscriptions/listen` ON THE PLANE: the server-to-client channel of revision `2026-07-28`, every rule of it
//! the pure state machine's ([`crate::subscribe`]), driven here on whichever carrier holds it open.
//!
//! - **On HTTP** the request's session is the subscription: its response is an event stream whose first event
//!   is the acknowledgement, the session is DETACHed (so it outlives nothing but its bound), registered under
//!   one signal key per resource uri it watches (`<server>\n<uri>`, the key `demux` broadcasts an upstream's
//!   `notifications/resources/updated` under), and stepped on its own timer. A broadcast is delivered to it as a
//!   `P_SIGNAL | P_TEXT` piece; the client going away ends it.
//! - **On a line carrier** the acknowledgement is the request's answer line, and the subscription is kept in the
//!   per-carrier table ([`crate::carrier`]), stepped by the tick, which writes what changed with EMIT.
//!
//! A subscription watches under the grants its opening was entitled to; its bound is what limits how long
//! they stand ([`crate::subscribe::MAX_LIFETIME_NS`]).

use std::collections::BTreeMap;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane;
use busbar_plugin_abi::records::{Out, Writer};
use serde_json::Value;

use crate::session::Call;
use crate::subscribe::{Listen, Standing, Step, MAX_LIFETIME_NS};
use crate::tool_arrival::{Disposition, Refusal};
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
    /// The grants it was opened under.
    grants: BTreeMap<String, bool>,
    /// The server of each watched uri (a uri two servers publish is watched under neither).
    servers: BTreeMap<String, String>,
    /// The announcements `(server, uri)` heard since its last step.
    updates: Vec<(String, String)>,
}

/// One frame of the stream: a `message` event.
fn sse(frame: &Value) -> Vec<u8> {
    let mut out = b"event: message\ndata: ".to_vec();
    out.extend_from_slice(&crate::codec::json(frame));
    out.extend_from_slice(b"\n\n");
    out
}

impl Mcp {
    /// `subscriptions/listen`, once the caller's grants are in: open the subscription, or refuse it.
    pub(crate) fn listen_open(
        &self,
        h: &Host,
        s: &mut Call,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let Some(Disposition::Request { id, .. }) = s.disposition.clone() else {
            return Ok(());
        };
        let grants = s.entitled.clone();
        let admit = |kind: &str, name: &str| {
            grants
                .get(&format!("{kind}:{name}"))
                .copied()
                .unwrap_or(false)
        };
        let now = h.mono_ns();
        let mut servers: BTreeMap<String, Option<String>> = BTreeMap::new();
        for entry in self.catalogue.resources_for(&admit) {
            servers
                .entry(entry.uri.clone())
                .and_modify(|server| *server = None)
                .or_insert_with(|| Some(entry.server.clone()));
        }
        let entitled = |uri: &str| servers.get(uri).is_some_and(Option::is_some);
        let mut listen = match Listen::open(s.params.as_ref(), id.clone(), now, entitled) {
            Ok(listen) => Box::new(listen),
            Err(refusal) => return s.answer(out, 400, &crate::codec::json(&refusal)),
        };
        let Step::Frames(frames) = listen.step_visible(
            &self.catalogue,
            &admit,
            &|_| false,
            &Standing::Live,
            &[],
            now,
        ) else {
            return Ok(());
        };
        let acknowledgement = frames.first().cloned().unwrap_or(Value::Null);
        if s.line {
            if !self.carriers.subscribe(s.carrier, listen, grants) {
                let refusal = Refusal {
                    status: 429,
                    id: Some(id),
                    code: crate::codec::CODE_REFUSED,
                    message: "this carrier holds the most subscriptions it may".to_owned(),
                    data: None,
                };
                return s.refuse(out, &refusal);
            }
            return s.answer(out, 200, &crate::codec::json(&acknowledgement));
        }
        // On HTTP the session is the subscription: its response is the stream, its keys the uris it watches.
        wire::respond_stream(out)?;
        wire::body(out, &sse(&acknowledgement))?;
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
            wire::detach(out, ttl_s, "")?;
        }
        for key in keys {
            wire::detach(out, ttl_s, &key)?;
        }
        wire::wake_at(out, now.saturating_add(POLL_NS))?;
        s.listen = Some(ListenCall {
            listen,
            grants,
            servers: watched,
            updates: Vec::new(),
        });
        Ok(())
    }

    /// One piece of a subscription's session: its timer steps it, a broadcast is held for the next step, the
    /// client going away ends it.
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
            let uri = crate::codec::wire_json::parse(bytes).ok().and_then(|m| {
                m.pointer("/params/uri")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
            if let Some((uri, server)) =
                uri.and_then(|u| l.servers.get(&u).cloned().map(|server| (u, server)))
            {
                if l.updates.len() >= MAX_HELD_UPDATES {
                    l.updates.remove(0);
                }
                l.updates.push((server, uri));
            }
        }
        if flags & plane::P_TIMER == 0 {
            return Ok(());
        }
        let now = h.mono_ns();
        let grants = l.grants.clone();
        let admit = move |kind: &str, name: &str| {
            grants
                .get(&format!("{kind}:{name}"))
                .copied()
                .unwrap_or(false)
        };
        let updates = std::mem::take(&mut l.updates);
        let step = l.listen.step_visible(
            &self.catalogue,
            &admit,
            &|_| false,
            &Standing::Live,
            &updates,
            now,
        );
        match step {
            Step::Frames(frames) => {
                for frame in &frames {
                    wire::body(out, &sse(frame))?;
                }
            }
            Step::Keepalive => wire::body(out, b": keepalive\n\n")?,
            Step::Quiet => {}
            Step::End(frames) => {
                for frame in &frames {
                    wire::body(out, &sse(frame))?;
                }
                return end_stream(out);
            }
            Step::Closed => return end_stream(out),
        }
        wire::wake_at(out, now.saturating_add(POLL_NS))
    }

    /// The tick of the line carriers: what each is owed, written with EMIT.
    pub(crate) fn emit_owed(&self, h: &Host, out: &mut impl Writer) -> Result<(), Fail> {
        for (carrier, lines) in self.carriers.tick(h.mono_ns(), &self.catalogue) {
            wire::emit(out, carrier, &lines)?;
        }
        Ok(())
    }
}

/// The key a resource's announcements are broadcast under, and a subscription registers under.
pub(crate) fn signal_key(server: &str, uri: &str) -> String {
    format!("{server}\n{uri}")
}

/// The stream is over: its response ends and the session with it.
fn end_stream(out: &mut Out<'_>) -> Result<(), Fail> {
    out.put(plane::tag::END, &[])?;
    wire::finish(out)
}
