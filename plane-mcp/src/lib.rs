// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MCP PLANE for busbar's `kind: plane` plugin family, on the MIN-3 plugin interface (`busbar_plugin_abi`,
//! IF section 8.6): the Model Context Protocol's JSON-RPC dialect, revisions 2024-11-05 through 2026-07-28.
//!
//! A plane maps one protocol. It reports facts, wants and intents; it never routes, retries, authenticates,
//! holds a credential, owns a socket or keeps state across replicas: core does. So this crate holds no door,
//! no session table, no task store and no program supervisor: it parses MCP (`session`), answers what the
//! catalogue answers (`answer`), asks core whether the caller holds a grant (`ENTITLE`), whether the trust book
//! serves a tool (`TRUST`) and whether a destination an argument names is one to reach (`JUDGE`, the argument
//! guard `argguard`), keeps busbar's own ask state as random-id records (`STORE`/`LOOKUP`/`COMMIT`), names the
//! member a call is for (`FORWARD` + `W_UPSTREAM`), encodes the one upstream request per attempt, relays the
//! answer and reads a member's channel (`demux`). A member's url, pin, program and credential are core config
//! (`upstreams:`), handed over once by [`migrate`] as `CORE_CFG(UPSTREAM)`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod adapt;
mod admin;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod answer;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod apps;
/// The argument half of the dispatch SSRF guard: a schema-aware walk judging every URL and
/// host a call's arguments carry.
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod argguard;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod ask;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod call;
/// What the plane keeps per line carrier: its revision, its live asks, its subscriptions.
mod carrier;
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod catalogue;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod checks;
/// A stdio member's own requests while a call is outstanding, and what a relayed exchange hands over.
mod child;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod client;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod codec;
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod connections;
/// What the plane declares at describe: routes, methods, error numbers (IF 8.6).
mod describe;
mod projection;
mod roots;
// busbar:request-path
/// A session's held stream, pure: the resource updates it says, its keepalive, its bound.
mod held;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod identity;
/// The upstream session ladder: a member that refuses the stateless revision is reached by opening a session.
mod ladder;
/// The line carrier's own meanings: the stdio-era verbs, the answers to busbar's asks, the live ask.
mod line;
/// The upstream `2024-11-05` link: a member that is an HTTP+SSE server, reached through its event stream.
mod link;
/// `open` is the plane's migration: older settings converted, core config handed over.
mod migrate;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod revision;
// busbar:request-path
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod reads;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod sanitize;
/// The `Plane` impl: one MCP request is one `Call`.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod session;
/// The session revisions on records: arrival rules, the session record, lowering and the legacy stream's words.
mod sessions;
// busbar:request-path
/// The line carrier's lines, before and after the one dispatch.
mod line_flow;
/// `subscriptions/listen` on HTTP and on a line.
mod listen_flow;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod statement;
/// How many held streams one owner keeps open.
mod stream_quota;
/// `subscriptions/listen`'s state machine.
mod subscribe;
/// The tasks extension's flow: create, run, park, `tasks/get`, `tasks/update`, `tasks/cancel`.
mod task_flow;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod tool_arrival;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod tool_claims;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod tool_ops;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod tool_scope;
/// SEP-2663 tasks on core's records: the task's state, shapes and transitions, pure.
mod tool_tasks;
#[allow(
    dead_code,
    reason = "protocol logic held for the flows still to land: sessions, tasks, listen, the stdio ladder, connect, apps, roots, projection"
)]
mod tools_config;
/// What a registered server was last seen to offer, judged against what was approved, and the admin views.
mod trust;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod wire;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out};

#[cfg(test)]
mod tests;

pub use describe::ERRORS;

/// The MCP plane: the registrations it serves (protocol policy; urls, pins, programs and credentials are
/// core's), the catalogue they publish and the resource facts of its discovery document.
#[derive(Debug)]
pub struct Mcp {
    pub(crate) section: tools_config::ToolsCfg,
    pub(crate) catalogue: catalogue::Catalogue,
    pub(crate) resource: migrate::Resource,
    /// Core's public base URL, written at `D_PUBLIC_URL_PATH`.
    pub(crate) public_url: Option<String>,
    /// What an older bag converted to, written back by `settled` (None = the bag was canonical).
    converted: Option<Converted>,
    /// The ungoverned-stream diagnostic was raised (once per instance).
    ungoverned_stream_noted: std::sync::atomic::AtomicBool,
    /// What each line carrier holds: its revision, live asks and subscriptions.
    carriers: carrier::Carriers,
    /// The held streams of each owner (a session's GET, the legacy stream, an HTTP listen).
    streams: std::sync::Arc<stream_quota::Streams>,
    /// The tools the trust book last held quarantined or changed, as a listing last saw them: what a line
    /// carrier's subscription (stepped by the tick, which cannot ask core) hides from its change detection.
    distrusted: std::sync::Mutex<std::collections::BTreeSet<(String, String)>>,
}

#[derive(Debug)]
struct Converted {
    config: Vec<u8>,
    upstreams: Vec<(String, Vec<u8>)>,
}

/// The catalogue generation of one settings bag: the first eight bytes of its SHA-256, so an ask state
/// minted under one catalogue is refused under another and survives a reload that changed nothing.
fn generation_of(bag: &[u8]) -> u64 {
    let digest = ring::digest::digest(&ring::digest::SHA256, bag);
    let mut word = [0u8; 8];
    word.copy_from_slice(&digest.as_ref()[..8]);
    u64::from_be_bytes(word)
}

impl Open for Mcp {
    /// The bag is judged and, if older, converted on every load path (boot, reload, admin install).
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (settled, generation) =
            config.with(|bag| migrate::settle(bag).map(|s| (s, generation_of(bag))))?;
        let catalogue = catalogue::Catalogue::build(generation, &settled.section);
        let converted = settled.config.map(|config| Converted {
            config,
            upstreams: settled.upstreams,
        });
        Ok(Mcp {
            section: settled.section,
            catalogue,
            resource: settled.resource,
            public_url: settled.public_url,
            carriers: carrier::Carriers::default(),
            converted,
            ungoverned_stream_noted: std::sync::atomic::AtomicBool::new(false),
            streams: std::sync::Arc::default(),
            distrusted: std::sync::Mutex::default(),
        })
    }

    /// Core's canonical settings and the core config an older bag held (round 31).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(c) = &self.converted else {
            return Ok(());
        };
        settled::config(w, &c.config)?;
        for (name, def) in &c.upstreams {
            settled::core_cfg(w, core_cfg::UPSTREAM, name, def)?;
        }
        Ok(())
    }

    /// Judge the bag. No endpoint is stated: the plane opens and fetches nothing itself (a server's url is
    /// core's `upstreams:` entry and core's connector dials it).
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        migrate::settle(config).map(|_| ())
    }

    fn describe(d: &mut busbar_plugin_abi::plugin::Describe<'_>) {
        describe::describe(d);
    }
}

busbar_plugin_abi::plugin!(Plane, Mcp, former_names: "mcp");
