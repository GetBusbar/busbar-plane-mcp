// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `subscriptions/listen`: THE SERVER-TO-CLIENT CHANNEL OF REVISION `2026-07-28`, as a pure state
//! machine the door drives on whichever carrier holds it open (the served engine's
//! `subscribe.rs`, every rule kept).
//!
//! - THE ACKNOWLEDGEMENT IS A NARROWING ([`Listen::open`]): it carries the ACCEPTED subset, never
//!   the requested one: the three list-changed categories, and `resourceSubscriptions` narrowed per
//!   uri to what this caller is entitled to read. A request that opts in to nothing deliverable is
//!   refused: a stream that can deliver nothing is a connection held open to say nothing.
//! - WHAT COUNTS AS A CHANGE IS THIS CALLER'S CHANGE: compare the catalogue THIS CALLER CAN SEE
//!   ([`change_keys`]) after re-asking its grants, including role changes within one generation.
//! - THE PERMISSION IS RE-ASKED ON EVERY FRAME (the door passes [`Standing`]): a principal that has
//!   stopped resolving live ends the stream on that frame, with the reason.
//! - THE STREAM IS BOUNDED ([`MAX_LIFETIME_NS`]) and ends by saying so: the revision's own
//!   `SubscriptionsListenResult`, correlated to the request that opened it.
//! - QUIET IS NOT NOTHING: an idle stream says it is alive every [`KEEPALIVE_NS`].

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Map, Value};
use busbar_contract::jsonrpc::{error_body, INVALID_REQUEST};

use crate::catalogue::Catalogue;

/// How long one subscription is held before it is closed with a graceful result. LOAD-BEARING FOR
/// AUTHORISATION as well as liveness: it bounds everything a frame cannot re-derive.
pub const MAX_LIFETIME_NS: u64 = 300 * 1_000_000_000;

/// How often a stream that has nothing to say says it is alive.
pub const KEEPALIVE_NS: u64 = 15 * 1_000_000_000;

/// The ceiling on distinct uris one `subscriptions/listen` may name under `resourceSubscriptions`,
/// checked on the raw (deduplicated) request, before entitlement narrows it, and refused, never
/// truncated.
pub const MAX_SUBSCRIBED_URIS: usize = 64;

/// The refusal of a listen naming more than [`MAX_SUBSCRIBED_URIS`] distinct uris, written out
/// once (the assertion below holds the number in it to the ceiling).
const TOO_MANY_URIS: &str = "`params.notifications.resourceSubscriptions` names more than 64 \
                             distinct uris; a `subscriptions/listen` call may watch at most 64 \
                             at once. Open a second subscription for the rest.";
const _: () = assert!(MAX_SUBSCRIBED_URIS == 64);

/// The notification that acknowledges a subscription.
pub const ACKNOWLEDGED: &str = "notifications/subscriptions/acknowledged";

/// The `_meta` key a frame names its subscription under.
pub const SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// The three list-changed categories, and the notification each becomes.
const KINDS: [(&str, &str); 3] = [
    ("toolsListChanged", "notifications/tools/list_changed"),
    ("promptsListChanged", "notifications/prompts/list_changed"),
    (
        "resourcesListChanged",
        "notifications/resources/list_changed",
    ),
];

/// What a caller asked for, and what it is given: the subscription filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Filter {
    /// `toolsListChanged`, `promptsListChanged`, `resourcesListChanged`.
    lists: [bool; 3],
    /// `resourceSubscriptions`; `None` = the category is not in it.
    resources: Option<Vec<String>>,
}

impl Filter {
    /// The filter as the wire carries it.
    #[must_use]
    fn render(&self) -> Value {
        let mut out = Map::new();
        for (on, (key, _)) in self.lists.iter().zip(KINDS) {
            if *on {
                out.insert(key, true);
            }
        }
        if let Some(uris) = &self.resources {
            out.insert("resourceSubscriptions", json!(uris));
        }
        Value::from(out)
    }

    /// Read a requested filter; a shape the protocol does not define reads as no category. Its
    /// `resourceSubscriptions` keeps only the uris `entitled` reaches; the count beside it is the
    /// request's own distinct uris, before that narrowing (read until it passes the ceiling).
    fn read(notifications: Option<&Value>, entitled: impl Fn(&str) -> bool) -> (Self, usize) {
        let Some(n) = notifications.and_then(Value::as_object) else {
            return (Filter::default(), 0);
        };
        let mut lists = [false; 3];
        for (slot, (key, _)) in lists.iter_mut().zip(KINDS) {
            match n.get(&key).map(Value::as_bool) {
                None => {}
                Some(Some(b)) => *slot = b,
                Some(None) => return (Filter::default(), 0),
            }
        }
        let mut distinct = 0;
        let resources = match n.get(&"resourceSubscriptions").map(Value::as_array) {
            None => None,
            Some(Some(a)) => {
                let mut seen = BTreeSet::new();
                let mut uris = Vec::new();
                for u in a {
                    let Some(u) = u.as_str() else {
                        return (Filter::default(), 0);
                    };
                    if seen.insert(u) {
                        distinct += 1;
                        if distinct > MAX_SUBSCRIBED_URIS {
                            break;
                        }
                        if entitled(u) {
                            uris.push(u.to_string());
                        }
                    }
                }
                Some(uris)
            }
            Some(None) => return (Filter::default(), 0),
        };
        (Filter { lists, resources }, distinct)
    }
}

/// Whether the caller's permission still stands this frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// It stands.
    Live,
    /// The host could not re-confirm permission; this is not an identity revocation.
    Unavailable,
    /// It lapsed, for this reason: the stream ends on this frame, saying so.
    Lapsed {
        /// The sentence.
        message: String,
        /// The machine reason.
        reason: String,
    },
}

/// Where the stream is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// The acknowledgement is owed, and owed first.
    Acknowledge,
    /// Acknowledged; watching the generation.
    Watch { generation: u64, seen: [u64; 3] },
    /// The final frame went: the next step closes it.
    Ended,
}

/// What one step came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Frames to write, in order; the stream goes on.
    Frames(Vec<Value>),
    /// Nothing happened for a keepalive's while: say it is alive.
    Keepalive,
    /// Nothing to say yet.
    Quiet,
    /// The last frames to write; the stream ends after them.
    End(Vec<Value>),
    /// The stream is over.
    Closed,
}

/// ONE SUBSCRIPTION.
#[derive(Debug, Clone)]
pub struct Listen {
    /// The listen request's own id: the subscription's only durable name.
    pub id: Value,
    accepted: Filter,
    /// Whether any list-changed category was accepted (read once, at open).
    watches_lists: bool,
    meta: Value,
    phase: Phase,
    opened_ns: u64,
    last_write_ns: u64,
}

/// A refusal envelope for an invalid listen request.
fn invalid(id: Value, message: &str) -> Value {
    error_body(id, crate::codec::CODE_INVALID_PARAMS, message, None)
}

impl Listen {
    /// Whether this subscription watches the tool list (so the trust book's verdicts bear on what it sees).
    pub(crate) fn watches_tools(&self) -> bool {
        self.watches_lists && self.accepted.lists[0]
    }

    /// Whether this subscription accepted this resource URI.
    pub(crate) fn watches_resource(&self, uri: &str) -> bool {
        self.accepted
            .resources
            .as_ref()
            .is_some_and(|uris| uris.iter().any(|u| u == uri))
    }
    /// OPEN one subscription for `params` under `id` at `now_ns`: the requested filter read,
    /// bounded, and narrowed by `entitled` (whether this caller's grant reaches a resource at a uri);
    /// `Err` is the refusal envelope.
    ///
    /// # Errors
    ///
    /// Too many uris, or nothing deliverable for this caller.
    pub fn open(
        params: Option<&crate::raw::Raw>,
        id: Value,
        now_ns: u64,
        entitled: impl Fn(&str) -> bool,
    ) -> Result<Self, Value> {
        // seam (lane C): params as written; lane C reads `notifications` without a tree.
        let params = params.map(crate::raw::Raw::to_value);
        let params = params.as_ref();
        if let Some(notifications) = params.and_then(|p| p.get("notifications")) {
            let valid = notifications.as_object().is_some_and(|fields| {
                KINDS
                    .iter()
                    .all(|(name, _)| fields.get(name).is_none_or(Value::is_boolean))
                    && fields.get(&"resourceSubscriptions").is_none_or(|uris| {
                        uris.as_array()
                            .is_some_and(|uris| uris.iter().all(Value::is_str))
                    })
            });
            if !valid {
                return Err(invalid(id, "`params.notifications` must be an object with boolean list categories and an array of string resource subscriptions"));
            }
        }
        let (requested, distinct) =
            Filter::read(params.and_then(|p| p.get("notifications")), &entitled);
        if requested.resources.is_some() && distinct > MAX_SUBSCRIBED_URIS {
            return Err(invalid(id, TOO_MANY_URIS));
        }
        let accepted = Filter {
            lists: requested.lists,
            resources: requested.resources.filter(|kept| !kept.is_empty()),
        };
        let watches_lists = accepted.lists.iter().any(|on| *on);
        if !watches_lists && accepted.resources.is_none() {
            return Err(invalid(
                id,
                "`params.notifications` opts in to no category this server delivers for you. \
                 busbar delivers `toolsListChanged`, `promptsListChanged`, \
                 `resourcesListChanged`, and `resourceSubscriptions` for uris your grant reaches \
                 — a subscription naming only resources you cannot read is a stream with nothing \
                 to say.",
            ));
        }
        let meta = json!({ SUBSCRIPTION_ID: id });
        Ok(Listen {
            id,
            accepted,
            watches_lists,
            meta,
            phase: Phase::Acknowledge,
            opened_ns: now_ns,
            last_write_ns: now_ns,
        })
    }

    /// One notification tagged with this subscription.
    fn notification(&self, method: &str, extra: Value) -> Value {
        let mut params = extra.into_object().unwrap_or_default();
        params.insert("_meta", self.meta.clone());
        json!({ "jsonrpc": "2.0", "method": method, "params": params })
    }

    /// The revision's own graceful end, correlated to the request that opened the stream.
    fn complete(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": self.id,
            "result": { "resultType": "complete", "_meta": self.meta },
        })
    }

    /// THE NEXT STEP at `now_ns`, over the live `catalogue` under the caller's grants `admit`,
    /// with its permission re-asked (`standing`), and the upstream announcements `updates` (each
    /// `(server, uri)`) recorded since the last step.
    #[cfg(test)]
    pub fn step(
        &mut self,
        catalogue: &Catalogue,
        admit: &impl Fn(&str, &str) -> bool,
        standing: &Standing,
        updates: &[(String, String)],
        now_ns: u64,
    ) -> Step {
        self.step_visible(catalogue, admit, &|_| false, standing, updates, now_ns)
    }

    /// The next step with the same trust filter used by this caller's `tools/list`.
    pub fn step_visible(
        &mut self,
        catalogue: &Catalogue,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: &impl Fn(&crate::catalogue::ToolEntry) -> bool,
        standing: &Standing,
        updates: &[(String, String)],
        now_ns: u64,
    ) -> Step {
        if self.phase == Phase::Ended {
            return Step::Closed;
        }
        if *standing == Standing::Unavailable {
            self.phase = Phase::Ended;
            return Step::End(vec![error_body(
                self.id.clone(),
                crate::codec::CODE_INTERNAL,
                "the host could not re-confirm this subscription's permission",
                Some(json!({"reason":"standing_unavailable"})),
            )]);
        }
        if let Standing::Lapsed { message, reason } = standing {
            self.phase = Phase::Ended;

            let data = Some(json!({ "reason": reason }));
            return Step::End(vec![error_body(
                self.id.clone(),
                INVALID_REQUEST,
                message,
                data,
            )]);
        }
        if now_ns.saturating_sub(self.opened_ns) >= MAX_LIFETIME_NS {
            self.phase = Phase::Ended;
            return Step::End(vec![self.complete()]);
        }
        let generation = catalogue.generation();
        match &mut self.phase {
            Phase::Acknowledge => {
                let seen = change_keys_visible(catalogue, admit, hidden);
                self.phase = Phase::Watch { generation, seen };
                self.last_write_ns = now_ns;
                let ack = self.notification(
                    ACKNOWLEDGED,
                    json!({ "notifications": self.accepted.render() }),
                );
                Step::Frames(vec![ack])
            }
            Phase::Watch {
                generation: at,
                seen,
            } => {
                let mut changed = [false; 3];
                let fresh = if self.watches_lists {
                    change_keys_visible(catalogue, admit, hidden)
                } else {
                    *seen
                };
                if *at != generation || fresh != *seen {
                    *at = generation;
                    for (i, slot) in changed.iter_mut().enumerate() {
                        *slot = fresh[i] != seen[i] && self.accepted.lists[i];
                    }
                    *seen = fresh;
                }
                let mut out: Vec<Value> = Vec::new();
                for (on, (_, method)) in changed.into_iter().zip(KINDS) {
                    if on {
                        out.push(self.notification(method, Value::new()));
                    }
                }

                if let Some(uris) = &self.accepted.resources {
                    let mut visible = BTreeMap::new();
                    if !updates.is_empty() {
                        for entry in catalogue.resources_for(admit) {
                            visible
                                .entry(entry.uri.as_str())
                                .and_modify(|server| *server = None)
                                .or_insert(Some(entry.server.as_str()));
                        }
                    }
                    for (server, uri) in updates {
                        if !uris.iter().any(|u| u == uri) {
                            continue;
                        }
                        let entitled =
                            visible.get(uri.as_str()).copied().flatten() == Some(server.as_str());
                        if entitled {
                            out.push(self.notification(
                                "notifications/resources/updated",
                                json!({ "uri": uri }),
                            ));
                        }
                    }
                }
                if !out.is_empty() {
                    self.last_write_ns = now_ns;
                    return Step::Frames(out);
                }
                if now_ns.saturating_sub(self.last_write_ns) >= KEEPALIVE_NS {
                    self.last_write_ns = now_ns;
                    return Step::Keepalive;
                }
                Step::Quiet
            }
            Phase::Ended => Step::Closed,
        }
    }
}

/// A change key over one grant-scoped catalogue slice: FNV-1a, trusted for nothing (a collision
/// costs one missed re-read of a list the caller can re-read at any time).
fn change_key(parts: &[Vec<u8>]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in (part.len() as u64).to_le_bytes().iter().chain(part.iter()) {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

fn change_keys_visible(
    catalogue: &Catalogue,
    admit: &impl Fn(&str, &str) -> bool,
    hidden: &impl Fn(&crate::catalogue::ToolEntry) -> bool,
) -> [u64; 3] {
    let id = Value::new();
    [
        change_key(&[catalogue.tools_list(&id, admit, hidden)]),
        change_key(&[catalogue.prompts_list(&id, admit)]),
        change_key(&[
            catalogue.resources_list(&id, admit),
            catalogue.resource_templates_list(&id, admit),
        ]),
    ]
}

#[cfg(test)]
#[path = "tests/subscribe_tests.rs"]
mod tests;
