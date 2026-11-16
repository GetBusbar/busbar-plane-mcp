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
//!   ([`Catalogue::list_change_keys`]) after re-asking its grants, including role changes within one generation.
//! - THE PERMISSION IS RE-ASKED ON EVERY FRAME (the door passes [`Standing`]): a principal that has
//!   stopped resolving live ends the stream on that frame, with the reason.
//! - THE STREAM IS BOUNDED ([`MAX_LIFETIME_NS`]) and ends by saying so: the revision's own
//!   `SubscriptionsListenResult`, correlated to the request that opened it.
//! - QUIET IS NOT NOTHING: an idle stream says it is alive every [`KEEPALIVE_NS`].

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use busbar_plugin_sdk::jsonrpc::{error_bytes, INVALID_REQUEST};
use serde::Serialize;

use crate::catalogue::Catalogue;
use crate::codec::wire_json::{each_element, is_bool, is_object, member, text};
use crate::raw::Raw;
use busbar_plugin_sdk::spans::Span;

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

/// The filter as the wire carries it: the categories that are on, `resourceSubscriptions`, all in
/// key order.
#[derive(Serialize)]
struct Accepted<'a> {
    #[serde(rename = "promptsListChanged", skip_serializing_if = "Option::is_none")]
    prompts: Option<bool>,
    #[serde(
        rename = "resourceSubscriptions",
        skip_serializing_if = "Option::is_none"
    )]
    subscriptions: Option<&'a [String]>,
    #[serde(
        rename = "resourcesListChanged",
        skip_serializing_if = "Option::is_none"
    )]
    resources: Option<bool>,
    #[serde(rename = "toolsListChanged", skip_serializing_if = "Option::is_none")]
    tools: Option<bool>,
}

impl Filter {
    /// The filter as the wire carries it.
    fn render(&self) -> Accepted<'_> {
        let on = |slot: usize| self.lists[slot].then_some(true);
        Accepted {
            prompts: on(1),
            subscriptions: self.resources.as_deref(),
            resources: on(2),
            tools: on(0),
        }
    }

    /// Read a requested filter from the `notifications` member (where it lies in `doc`; a shape the
    /// protocol does not define reads as no category). Its `resourceSubscriptions` keeps only the
    /// uris `entitled` reaches; the count beside it is the request's own distinct uris, before that
    /// narrowing (read until it passes the ceiling).
    fn read(
        doc: &[u8],
        notifications: Option<Span>,
        entitled: impl Fn(&str) -> bool,
    ) -> (Self, usize) {
        let Some(n) = notifications.filter(|n| is_object(doc, *n)) else {
            return (Filter::default(), 0);
        };
        let mut filter = Filter::default();
        for (slot, (key, _)) in filter.lists.iter_mut().zip(KINDS) {
            match member(doc, n.start, key) {
                None => {}
                Some(value) if is_bool(doc, value) => *slot = value.of(doc) == b"true",
                Some(_) => return (Filter::default(), 0),
            }
        }
        let mut distinct = 0;
        if let Some(array) = member(doc, n.start, "resourceSubscriptions") {
            let mut seen: BTreeSet<Cow<'_, str>> = BTreeSet::new();
            filter.watch_resources();
            let mut readable = true;
            let listed = each_element(doc, array, |element| {
                if !readable || distinct > MAX_SUBSCRIBED_URIS {
                    return;
                }
                let Some(u) = text(doc, element) else {
                    readable = false;
                    return;
                };
                if seen.contains(&u) {
                    return;
                }
                distinct += 1;
                if distinct > MAX_SUBSCRIBED_URIS {
                    return;
                }
                if entitled(&u) {
                    filter.accept(&u);
                }
                seen.insert(u);
            });
            if listed.is_none() || !readable {
                return (Filter::default(), 0);
            }
        }
        (filter, distinct)
    }

    /// The category `resourceSubscriptions` is in the filter (with no uri yet).
    fn watch_resources(&mut self) {
        self.resources.get_or_insert_with(Vec::new);
    }

    /// One more uri the caller is entitled to watch.
    fn accept(&mut self, uri: &str) {
        self.resources
            .get_or_insert_with(Vec::new)
            .push(crate::cold::owned!("{uri}"));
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

/// What one step came to; the frames of `Frames` and `End` are the subscription's ([`Listen::frames`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Frames to write, in order; the stream goes on.
    Frames,
    /// Nothing happened for a keepalive's while: say it is alive.
    Keepalive,
    /// Nothing to say yet.
    Quiet,
    /// The last frames to write; the stream ends after them.
    End,
    /// The stream is over.
    Closed,
}

/// What one step came to, with its frames, for the tests.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq)]
pub enum Stepped {
    Frames(Vec<Raw>),
    Keepalive,
    Quiet,
    End(Vec<Raw>),
    Closed,
}

/// ONE SUBSCRIPTION.
#[derive(Debug, Clone)]
pub struct Listen {
    /// The listen request's own id, as written: the subscription's only durable name.
    pub id: Raw,
    /// The frames the last step wrote, in order: this subscription's own list, cleared by each step
    /// and released with it.
    frames: Vec<Raw>,
    accepted: Filter,
    /// Whether any list-changed category was accepted (read once, at open).
    watches_lists: bool,
    /// Upstream `*/list_changed` announcements (`[tools, prompts, resources]`) heard since the
    /// last step.
    pending_list_changes: [bool; 3],
    phase: Phase,
    opened_ns: u64,
    last_write_ns: u64,
}

/// A refusal envelope for an invalid listen request.
fn invalid(id: &Raw, message: &str) -> Raw {
    Raw::from_written(&error_bytes(
        id.as_bytes(),
        crate::codec::CODE_INVALID_PARAMS,
        message,
        None,
    ))
}

/// The `_meta` every frame of the subscription carries.
struct Meta<'a> {
    subscription_id: &'a Raw,
}

impl Serialize for Meta<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map([(SUBSCRIPTION_ID, self.subscription_id)])
    }
}

/// A notification's `params`: its `_meta`, then what it says.
#[derive(Serialize)]
struct Params<'a> {
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notifications: Option<Accepted<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<&'a str>,
}

/// One notification tagged with its subscription.
#[derive(Serialize)]
struct Notification<'a> {
    jsonrpc: &'static str,
    method: &'a str,
    params: Params<'a>,
}

/// The `result` of the graceful end.
#[derive(Serialize)]
struct Complete<'a> {
    #[serde(rename = "_meta")]
    meta: Meta<'a>,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// The revision's own graceful end, correlated to the request that opened the stream.
#[derive(Serialize)]
struct Ended<'a> {
    id: &'a Raw,
    jsonrpc: &'static str,
    result: Complete<'a>,
}

/// The `data` of an end with a reason.
#[derive(Serialize)]
struct Reason<'a> {
    reason: &'a str,
}

impl Listen {
    /// Whether this subscription watches the tool list (so the trust book's verdicts bear on what it sees).
    pub(crate) fn watches_tools(&self) -> bool {
        self.watches_lists && self.accepted.lists[0]
    }

    /// Whether this subscription accepted list-changed category `slot`
    /// (`0` = tools, `1` = prompts, `2` = resources).
    pub(crate) fn watches_list(&self, slot: usize) -> bool {
        self.watches_lists && self.accepted.lists.get(slot).copied().unwrap_or(false)
    }

    /// Whether this subscription accepted any list-changed category.
    pub(crate) fn watches_any_list(&self) -> bool {
        self.watches_lists
    }

    /// Record an upstream `*/list_changed` announcement (`0` = tools, `1` = prompts,
    /// `2` = resources) to be emitted on the next step if this subscription watches that category.
    pub fn hear_list_changed(&mut self, slot: usize) {
        if self.watches_list(slot) {
            self.pending_list_changes[slot] = true;
        }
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
        params: Option<&Raw>,
        id: &Raw,
        now_ns: u64,
        entitled: impl Fn(&str) -> bool,
    ) -> Result<Self, Raw> {
        const MAX_LISTEN_ID_BYTES: usize = 256;
        if id.as_bytes().len() > MAX_LISTEN_ID_BYTES {
            return Err(invalid(
                &Raw::null(),
                "subscription request `id` exceeds the maximum supported length",
            ));
        }
        let doc = params.map_or(&b"null"[..], Raw::as_bytes);
        let notifications = member(doc, 0, "notifications");
        if let Some(notifications) = notifications {
            let valid = is_object(doc, notifications)
                && KINDS.iter().all(|(name, _)| {
                    member(doc, notifications.start, name).is_none_or(|v| is_bool(doc, v))
                })
                && member(doc, notifications.start, "resourceSubscriptions").is_none_or(|uris| {
                    let mut all = true;
                    each_element(doc, uris, |u| all &= text(doc, u).is_some()).is_some() && all
                });
            if !valid {
                return Err(invalid(id, "`params.notifications` must be an object with boolean list categories and an array of string resource subscriptions"));
            }
        }
        let (requested, distinct) = Filter::read(doc, notifications, &entitled);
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
        Ok(Listen {
            id: id.clone(),
            frames: Vec::new(),
            accepted,
            watches_lists,
            pending_list_changes: [false; 3],
            phase: Phase::Acknowledge,
            opened_ns: now_ns,
            last_write_ns: now_ns,
        })
    }

    /// One notification tagged with this subscription.
    fn notification(
        &self,
        method: &str,
        notifications: Option<Accepted<'_>>,
        uri: Option<&str>,
    ) -> Raw {
        Raw::of(&Notification {
            jsonrpc: "2.0",
            method,
            params: Params {
                meta: Meta {
                    subscription_id: &self.id,
                },
                notifications,
                uri,
            },
        })
    }

    /// The revision's own graceful end, correlated to the request that opened the stream.
    fn complete(&self) -> Raw {
        Raw::of(&Ended {
            id: &self.id,
            jsonrpc: "2.0",
            result: Complete {
                meta: Meta {
                    subscription_id: &self.id,
                },
                result_type: "complete",
            },
        })
    }

    /// An end with a code, its sentence and its machine reason.
    fn failure(&mut self, code: i64, message: &str, reason: &str) -> Step {
        let data = crate::codec::json(&Reason { reason });
        let frame = Raw::from_written(&error_bytes(self.id.as_bytes(), code, message, Some(&data)));
        self.frames.push(frame);
        Step::End
    }

    /// The frames the last step wrote.
    pub fn frames(&self) -> &[Raw] {
        &self.frames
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
    ) -> Stepped {
        self.stepped(catalogue, admit, &|_| false, standing, updates, now_ns)
    }

    /// [`Listen::step_visible`] with its frames in hand, for the tests.
    #[cfg(test)]
    pub fn stepped(
        &mut self,
        catalogue: &Catalogue,
        admit: &impl Fn(&str, &str) -> bool,
        hidden: &impl Fn(&crate::catalogue::ToolEntry) -> bool,
        standing: &Standing,
        updates: &[(String, String)],
        now_ns: u64,
    ) -> Stepped {
        match self.step_visible(catalogue, admit, hidden, standing, updates, now_ns) {
            Step::Frames => Stepped::Frames(self.frames.clone()),
            Step::End => Stepped::End(self.frames.clone()),
            Step::Keepalive => Stepped::Keepalive,
            Step::Quiet => Stepped::Quiet,
            Step::Closed => Stepped::Closed,
        }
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
        self.frames.clear();
        if self.phase == Phase::Ended {
            return Step::Closed;
        }
        if *standing == Standing::Unavailable {
            self.phase = Phase::Ended;
            return self.failure(
                crate::codec::CODE_INTERNAL,
                "the host could not re-confirm this subscription's permission",
                "standing_unavailable",
            );
        }
        if let Standing::Lapsed { message, reason } = standing {
            self.phase = Phase::Ended;
            return self.failure(INVALID_REQUEST, message, reason);
        }
        if now_ns.saturating_sub(self.opened_ns) >= MAX_LIFETIME_NS {
            self.phase = Phase::Ended;
            let frame = self.complete();
            self.frames.push(frame);
            return Step::End;
        }
        let generation = catalogue.generation();
        match &mut self.phase {
            Phase::Acknowledge => {
                let seen = catalogue.list_change_keys(self.accepted.lists, admit, hidden);
                self.phase = Phase::Watch { generation, seen };
                self.last_write_ns = now_ns;
                let ack = self.notification(ACKNOWLEDGED, Some(self.accepted.render()), None);
                self.frames.push(ack);
                Step::Frames
            }
            Phase::Watch {
                generation: at,
                seen,
            } => {
                let mut changed = [false; 3];
                let fresh = if self.watches_lists {
                    catalogue.list_change_keys(self.accepted.lists, admit, hidden)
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
                let pending = std::mem::take(&mut self.pending_list_changes);
                for (i, slot) in changed.iter_mut().enumerate() {
                    *slot |= pending[i] && self.accepted.lists[i];
                }
                for (on, (_, method)) in changed.into_iter().zip(KINDS) {
                    if on {
                        let frame = self.notification(method, None, None);
                        self.frames.push(frame);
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
                            let frame = self.notification(
                                "notifications/resources/updated",
                                None,
                                Some(uri),
                            );
                            self.frames.push(frame);
                        }
                    }
                }
                if !self.frames.is_empty() {
                    self.last_write_ns = now_ns;
                    return Step::Frames;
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

#[cfg(test)]
#[path = "tests/subscribe_tests.rs"]
mod tests;
