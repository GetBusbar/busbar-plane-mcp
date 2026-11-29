// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MCP PLANE for busbar's `kind: plane` plugin family, on the MIN-3 plugin interface (`busbar_plugin_sdk`,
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
//! inside declared registrations, consumed by core before plane check/open.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]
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
mod adapt;
mod dialects;
/// Plane-owned revision-neutral MCP facts.
pub mod ir;
/// Revision reader/writer registry.
pub mod registry;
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
mod admin;
/// The cold text and document builders the request path calls when it refuses or answers a handshake.
mod cold;
mod route_record;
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
mod apps;
/// MCP Apps through the plane: published URIs, the mapping record, the relayed read.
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
mod apps_flow;
/// The argument half of the dispatch SSRF guard: a schema-aware walk judging every URL and
/// host a call's arguments carry.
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
mod call;
/// What the plane keeps per line carrier: its revision, its live asks, its subscriptions.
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
mod carrier;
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
mod checks;
/// A stdio member's own requests while a call is outstanding, and what a relayed exchange hands over.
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
mod codec;
/// A caller's upstream connection is core's: the consent address core states after `R_CONNECT_REQUIRED`.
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
mod connect;
/// What the plane declares at describe: routes, methods, error numbers (IF 8.6).
mod describe;
mod digest;
/// The sdk's generic ledger words and the `put` that states one row; the test row readers.
mod ledger;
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
mod output;
mod projection;
/// One JSON value as its written bytes: what the request path keeps in place of a `Value` tree.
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
pub(crate) mod raw;
mod sdk;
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
mod roots;
// busbar:request-path
/// A session's held stream, pure: the resource updates it says, its keepalive, its bound.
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
mod identity;
/// The upstream session ladder: a member that refuses the stateless revision is reached by opening a session.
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
mod ladder;
/// The line carrier's own meanings: the stdio-era verbs, the answers to busbar's asks, the live ask.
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
mod line;
/// The upstream `2024-11-05` link: a member that is an HTTP+SSE server, reached through its event stream.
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
mod link;
/// `open` judges the settings bag (format 2) and hands back its normalized form.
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
mod revision;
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
mod sessions;
// busbar:request-path
/// The line carrier's lines, before and after the one dispatch.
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
mod line_flow;
/// `subscriptions/listen` on HTTP and on a line.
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
mod statement;
/// How many held streams one owner keeps open.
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
mod stream_quota;
/// `subscriptions/listen`'s state machine.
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
mod subscribe;
/// The tasks extension's flow: create, run, park, `tasks/get`, `tasks/update`, `tasks/cancel`.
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
mod tool_scope;
/// SEP-2663 tasks on core's records: the task's state, shapes and transitions, pure.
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
mod tool_tasks;
mod tools_config;
/// What a registered server was last seen to offer, judged against what was approved, and the admin views.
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
mod commit_writer;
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

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::records::{settled, Full, Out};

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
    /// Normalized settings written back by `settled`, including an unchanged canonical bag.
    converted: Option<Converted>,
    /// The ungoverned-stream diagnostic was raised (once per instance).
    ungoverned_stream_noted: std::sync::atomic::AtomicBool,
    /// What each line carrier holds: its revision, live asks and subscriptions.
    carriers: carrier::Carriers,
    /// The held streams of each owner (a session's GET, the legacy stream, an HTTP listen).
    streams: std::sync::Arc<stream_quota::Streams>,
    /// One reusable tool verification per HTTP member with a deployment-owned credential.
    pub(crate) freshness: std::collections::BTreeMap<String, Freshness>,
}

#[derive(Debug, Default)]
struct RecentObservation {
    generation: u64,
    /// Only the tool whose digest core served may reuse this observation.
    verified: Option<(String, [u8; 32], u64)>,
}

#[derive(Debug)]
pub(crate) struct Freshness {
    ttl_ns: u64,
    observation: std::sync::Mutex<RecentObservation>,
}

impl Freshness {
    fn of(def: &tools_config::McpServerDefCfg) -> Self {
        Self {
            ttl_ns: def.verify_ttl_ms().unwrap_or(0).saturating_mul(1_000_000),
            observation: std::sync::Mutex::default(),
        }
    }

    /// Retire the previous observation, including any serving verdict still outstanding for it.
    fn invalidate(&self) -> Option<u64> {
        let mut observation = self.observation.lock().ok()?;
        observation.verified = None;
        observation.generation = observation.generation.saturating_add(1);
        (observation.generation < u64::MAX && self.ttl_ns != 0).then_some(observation.generation)
    }

    fn passed(&self, generation: u64, tool: &str, digest: [u8; 32], at: u64) {
        if let Ok(mut observation) = self.observation.lock() {
            if observation.generation == generation && at != 0 {
                observation.verified = Some((crate::cold::text(tool), digest, at));
            }
        }
    }

    fn digest(&self, tool: &str, now: u64) -> Option<[u8; 32]> {
        let observation = self.observation.lock().ok()?;
        let (name, digest, at) = observation.verified.as_ref()?;
        (name == tool && now.checked_sub(*at)? < self.ttl_ns).then_some(*digest)
    }
}

#[derive(Debug)]
struct Converted {
    config: Vec<u8>,
}

/// The catalogue generation of one settings bag: the first eight bytes of its SHA-256, so an ask state
/// minted under one catalogue is refused under another and survives a reload that changed nothing.
fn generation_of(bag: &[u8]) -> u64 {
    let digest = crate::digest::sha256(bag);
    let mut word = [0u8; 8];
    word.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(word)
}

impl Open for Mcp {
    /// The bag is judged on every load path (boot, reload, admin install).
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        digest::install(h);
        let (settled, generation) =
            config.with(|bag| migrate::settle(bag).map(|s| (s, generation_of(bag))))?;
        // The Apps approval digests hash, so they are judged here (the host table is installed), never in CHECK.
        settled.section.validate_apps_digests().map_err(|text| {
            Fail::refused_because(busbar_plugin_sdk::fail::refused::R_CONFIG, text)
        })?;
        let catalogue = catalogue::Catalogue::build(generation, &settled.section);
        let converted = settled.config.map(|config| Converted { config });
        let freshness = settled
            .section
            .servers
            .iter()
            .filter(|(name, def)| {
                def.transport != Some(tools_config::ServerTransport::Stdio)
                    && !def.exchanges_token
                    && settled
                        .section
                        .effective_upstream_credentials(name)
                        .unwrap_or_default()
                        == busbar_plugin_sdk::config::UpstreamCreds::Own
            })
            .map(|(name, def)| (name.clone(), Freshness::of(def)))
            .collect();
        Ok(Mcp {
            section: settled.section,
            catalogue,
            resource: settled.resource,
            carriers: carrier::Carriers::default(),
            converted,
            ungoverned_stream_noted: std::sync::atomic::AtomicBool::new(false),
            streams: std::sync::Arc::default(),
            freshness,
        })
    }

    /// Core's canonical settings and the core config the settled bag holds (round 31).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(c) = &self.converted else {
            return Ok(());
        };
        settled::config(w, &c.config)?;
        Ok(())
    }

    /// Expose the same normalization to offline validation as to a converting open.
    fn check_settled(_h: &Host, config: &[u8], w: &mut Out<'_>) -> Result<(), Full> {
        // The SDK calls this only after `check` has accepted the identical bag.
        let normalized = migrate::settle(config).map_err(|_| Full)?;
        if let Some(config) = normalized.config {
            settled::config(w, &config)?;
        }
        Ok(())
    }

    /// Judge the bag. No endpoint is stated: the plane opens and fetches nothing itself (a server's url is
    /// core-owned registration field and core's connector dials it).
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        migrate::settle(config).map(|_| ())
    }

    fn describe(d: &mut busbar_plugin_sdk::plugin::Describe<'_>) {
        describe::describe(d);
    }
}

// Alias first, then the 1.6-dev alias and identity this plane had before the noun rename: a
// plugins: row naming either still loads (the "sqlite,busbar-store-sqlite-plugin" pattern).
busbar_plugin_sdk::plugin!(Plane, Mcp, former_names: "tools,mcp,busbar-plane-mcp");

#[cfg(test)]
#[path = "tests/head_read.rs"]
mod head_read;

/// One POSTed body read as the endpoint reads it (the arrival and the message's bytes); the allocation
/// guard in `tests/arrival_allocs.rs` measures it. Not part of the plane's surface.
#[doc(hidden)]
pub struct PostRead {
    /// The message as `Raw` holds it; `None` for an empty or unreadable body.
    pub raw: Option<Vec<u8>>,
    arrival: sessions::Arrival,
}

impl PostRead {
    /// The arrival's debug text.
    #[doc(hidden)]
    #[must_use]
    pub fn arrival_text(&self) -> String {
        format!("{:?}", self.arrival)
    }
}

/// See [`PostRead`].
#[doc(hidden)]
#[must_use]
pub fn read_post(body: &[u8], session: Option<&str>, version: Option<&str>) -> PostRead {
    let (arrival, raw) =
        sessions::arrive_body("POST", "", ["application/json"], session, version, body);
    PostRead {
        raw: raw.map(raw::Raw::into_bytes),
        arrival,
    }
}
