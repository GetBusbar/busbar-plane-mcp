// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OPERATOR TRUST VERBS, PURE: what `connect`, `changes` and `health` read and write, and how a
//! quarantined tool is hidden. The plane keeps no state of its own between requests: the kernel's trust
//! book holds the approvals, every verdict and the last sighting, and answers `TRUST(TRUST_STATE)`; a
//! listing fetched from a member is read by [`Pages::take`], and what the trust book is told is
//! [`sight_catalogue`]. The `Plane` impl (`session`) drives these between its intents.

use std::collections::BTreeSet;

use busbar_plugin_sdk::plane::{self, tag, TrustAns, TrustItemState};
use busbar_plugin_sdk::records::Records;

use crate::ask::read::{elements, member, text};
use crate::client::jsonrpc::{parse_response_id, RpcOutcome};
use crate::describe::id;
use crate::tools_config::McpServerDefCfg;
use crate::trust::{self, Items, KernelItem, Observation, Offers, Sighting};

/// The JSON-RPC id of the listing an operator `connect` and a probe send a member.
pub(crate) const LISTING_ID: u64 = 1;

/// The three admin verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    /// Fetch the member's live tool list, tell the trust book, answer the trust view.
    Connect,
    /// The trust view off the trust book's state; contacts nothing.
    Changes,
    /// The smaller view: does the server serve.
    Health,
}

/// The verb an admin route id is.
pub(crate) fn verb_of(route: u32) -> Option<Verb> {
    match route {
        id::ADMIN_CONNECT => Some(Verb::Connect),
        id::ADMIN_CHANGES => Some(Verb::Changes),
        id::ADMIN_HEALTH => Some(Verb::Health),
        _ => None,
    }
}

/// The registered server a verb's path names: `.../tools/{name}/{verb}`.
pub(crate) fn subject(path: &str) -> Option<&str> {
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let _verb = parts.next()?;
    let name = parts.next().filter(|n| !n.is_empty())?;
    (parts.next() == Some("tools")).then_some(name)
}

/// The digest `sha256:<64 hex>` as the 32 bytes the trust book keeps.
pub(crate) fn digest_bytes(digest: &str) -> Option<[u8; 32]> {
    let hex = digest.strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// The tools a trust answer's items name as sighted, in name order: an index over the answer's own
/// bytes (the names are borrowed from it).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SightedIndex<'a>(BTreeSet<&'a str>);

impl Offers for SightedIndex<'_> {
    fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().copied()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn has(&self, name: &str) -> bool {
        self.0.contains(name)
    }
}

/// What the trust book answered a `TRUST_STATE` with, read in place: its items as the views read them
/// and the tools it last saw sighted. It borrows from the answer's bytes (a call keeps them from the
/// answer to the render).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StateRead<'a> {
    /// The answer's own verdict on the server.
    verdict: u32,
    /// The answer's `TR_ITEM_STATE` records.
    tail: &'a [u8],
}

/// One item record, read: the item and whether the trust book holds it sighted.
impl<'a> StateRead<'a> {
    /// The answer `verdict`/`tail` of [`read_state`].
    pub(crate) fn new(verdict: u32, tail: &'a [u8]) -> Self {
        StateRead { verdict, tail }
    }

    /// One pass over the items: each with whether it is sighted.
    fn read(&self) -> impl Iterator<Item = (KernelItem<'a>, bool)> {
        let verdict = self.verdict;
        Records::new(self.tail).flatten().filter_map(move |item| {
            if item.tag != tag::TR_ITEM_STATE {
                return None;
            }
            let (head, tail) = item.pod_tail::<TrustItemState>().ok()?;
            let name = usize::try_from(head.name_len)
                .ok()
                .and_then(|n| tail.get(..n))
                .and_then(|n| std::str::from_utf8(n).ok())?;
            let mut rest = tail.get(name.len()..)?;
            let mut digest = |present: bool| -> Option<Option<&'a [u8]>> {
                if !present {
                    return Some(None);
                }
                let (taken, more) = rest.split_at_checked(32)?;
                rest = more;
                Some(Some(taken))
            };
            let approved = digest(head.flags & plane::TS_APPROVED != 0)?;
            let sighted = digest(head.flags & plane::TS_SIGHTED != 0)?;
            let word = match head.verdict {
                plane::DISTRUST_CHANGED => "drifted",
                plane::DISTRUST_QUARANTINED => "quarantined",
                plane::DISTRUST_NONE if approved.is_some() => {
                    if verdict == plane::DISTRUST_QUARANTINED {
                        "quarantined"
                    } else {
                        "approved"
                    }
                }
                _ => "new",
            };
            Some((
                KernelItem {
                    item: name,
                    word,
                    approved,
                },
                sighted.is_some(),
            ))
        })
    }

    /// The tools the trust book last saw sighted, by name.
    pub(crate) fn sighted(&self) -> SightedIndex<'a> {
        let mut names = BTreeSet::new();
        for (item, sighted) in self.read() {
            if sighted {
                names.insert(item.item);
            }
        }
        SightedIndex(names)
    }

    /// The last contact: a failure the plane recorded (`failure`, from `ContactKey`) is the latest word, since a
    /// successful contact deletes it; otherwise what the trust book remembers.
    pub(crate) fn sighting_after(&self, failure: Option<String>) -> Sighting<SightedIndex<'a>> {
        match failure {
            Some(reason) => Sighting::Failed(reason),
            None => self.sighting(),
        }
    }

    /// A sighted empty catalogue has a digest even though it has no current item rows.
    /// Older hosts may return only the individual items.
    pub(crate) fn sighting(&self) -> Sighting<SightedIndex<'a>> {
        let catalog = Records::new(self.tail)
            .flatten()
            .find(|record| record.tag == tag::TR_CATALOG && record.body.len() == 32);
        if catalog
            .is_some_and(|record| record.body == trust::catalogue_digest(&Observation::default()))
        {
            return Sighting::Seen(SightedIndex::default());
        }
        let sighted = self.sighted();
        if sighted.0.is_empty() {
            Sighting::Never
        } else {
            Sighting::Seen(sighted)
        }
    }
}

impl<'a> Items<'a> for StateRead<'a> {
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>> {
        self.read().map(|(item, _)| item)
    }
}

/// How long a failed contact is remembered: the plane holds no state, so a failure is a shared record, and a
/// later successful contact deletes it.
pub(crate) const CONTACT_TTL_S: u64 = 7 * 24 * 3600;

/// The most of a failure's reason the record keeps.
const CONTACT_REASON_MAX: usize = 2_048;

/// The record (`contact/<name>`) that holds the last failed contact with server `name`, written where it is used.
pub(crate) struct ContactKey<'a>(pub &'a str);

impl ContactKey<'_> {
    /// Whether `key` (a record key as read back) is exactly this server's key.
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"contact/") == Some(self.0.as_bytes())
    }
}

impl std::fmt::Display for ContactKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "contact/{}", self.0)
    }
}

/// The record's value for a failure: its reason, bounded.
pub(crate) fn contact_value(reason: &str) -> &[u8] {
    let mut end = reason.len().min(CONTACT_REASON_MAX);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    &reason.as_bytes()[..end]
}

/// The reason a record's value holds, `None` for an empty or unreadable one.
pub(crate) fn contact_failure(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value)
        .ok()
        .filter(|reason| !reason.is_empty())
}

/// The failed contact among the records core answered a LOOKUP with: the hit at server `name`'s record.
pub(crate) fn read_contact<'a>(bytes: &'a [u8], name: &str) -> Option<&'a str> {
    let key = ContactKey(name);
    for rec in Records::new(bytes).flatten() {
        if rec.tag != tag::LOOKUP_HIT {
            continue;
        }
        let Ok((head, tail)) = rec.pod_tail::<plane::LookupHit>() else {
            continue;
        };
        let Some((hit, value)) = usize::try_from(head.key_len)
            .ok()
            .and_then(|n| tail.split_at_checked(n))
        else {
            continue;
        };
        if key.names(hit) {
            return contact_failure(value);
        }
    }
    None
}

/// The `TRUST_ANS` for `check` among the records core answered with: its verdict on the server and its
/// item records (read in place by [`StateRead`]).
pub(crate) fn read_state(bytes: &[u8], check: u32) -> Option<(u32, &[u8])> {
    for rec in Records::new(bytes).flatten() {
        if rec.tag != tag::TRUST_ANS {
            continue;
        }
        let Ok((ans, tail)) = rec.pod_tail::<TrustAns>() else {
            continue;
        };
        if ans.check == check {
            return Some((ans.verdict, tail));
        }
    }
    None
}

/// The whole listing's hash a sighting tells the trust book; `None` unless every tool's digest is
/// `sha256:` and 64 hex digits (such a listing is not sighted).
pub(crate) fn sight_catalogue(observation: &Observation) -> Option<[u8; 32]> {
    if observation
        .capabilities
        .values()
        .any(|digest| digest_bytes(digest).is_none())
    {
        return None;
    }
    Some(trust::catalogue_digest(observation))
}

/// Each tool's name and 32-byte digest, in name order (a digest that is not one is left out: see
/// [`sight_catalogue`]).
pub(crate) fn sight_items(observation: &Observation) -> impl Iterator<Item = (&str, [u8; 32])> {
    observation
        .capabilities
        .iter()
        .filter_map(|(name, digest)| Some((name.as_str(), digest_bytes(digest)?)))
}

/// The body a verb answers with.
pub(crate) fn view<'k, O: Offers>(
    verb: Verb,
    name: &str,
    def: &McpServerDefCfg,
    sighting: &Sighting<O>,
    items: &impl Items<'k>,
) -> Vec<u8> {
    match verb {
        Verb::Health => trust::health_view(name, sighting, items),
        Verb::Connect | Verb::Changes => trust::trust_view(name, def, sighting, items),
    }
}

/// Whether the trust book's verdict on a tool hides it from a listing: a tool quarantined, or offered at
/// another digest than approved, is not shown (its call is refused the same way, `TRUST_SERVES`).
pub(crate) fn hides(verdict: u64) -> bool {
    verdict == u64::from(plane::DISTRUST_QUARANTINED)
        || verdict == u64::from(plane::DISTRUST_CHANGED)
}

/// The most pages one listing reads before it gives up: a member that keeps naming a `nextCursor` past
/// this is not sighted at all, never as a partial catalogue.
pub(crate) const MAX_LISTING_PAGES: u32 = 16;

/// The most tools one listing gathers across its pages.
pub(crate) const MAX_LISTED_TOOLS: usize = 4_096;

/// What one page of a listing comes to.
#[derive(Debug, PartialEq)]
pub(crate) enum Page {
    /// The member named a next page: ask for it with the cursor [`Pages::cursor`] holds.
    More,
    /// The listing is whole (every page read), or it failed: the sighting.
    Done(Sighting),
}

/// A listing read page by page: the tools every page so far named, and how many pages that was.
#[derive(Debug, Default)]
pub(crate) struct Pages {
    /// The names and digests of accepted pages. Schemas are released after each page.
    observation: Observation,
    /// The cumulative wire bytes of the tools arrays accepted so far.
    listed_bytes: usize,
    pages: u32,
    /// The cursor the last page named, written again in place for each page.
    cursor: String,
}

impl Pages {
    /// How many pages have been read.
    pub(crate) fn read(&self) -> u32 {
        self.pages
    }

    /// The cursor the last page named ([`Page::More`]).
    #[cfg(test)]
    pub(crate) fn cursor(&self) -> &str {
        &self.cursor
    }

    /// The cursor, taken to ask the next page with while the call is borrowed; handed back after.
    pub(crate) fn take_cursor(&mut self) -> String {
        std::mem::take(&mut self.cursor)
    }

    /// The cursor [`Pages::take_cursor`] took, its buffer the listing's again.
    pub(crate) fn give_back_cursor(&mut self, cursor: String) {
        self.cursor = cursor;
    }

    /// The numeric ID for the next stateless HTTP page (the first is [`LISTING_ID`]).
    pub(crate) fn next_id(&self) -> u64 {
        LISTING_ID + u64::from(self.pages)
    }

    /// THE NEXT PAGE's answer (`sent_id` the id it was asked under): its tools are gathered and either the next
    /// page is asked for or the whole listing is the sighting. A non-2xx status or an answer that is
    /// not a tool list fails the listing without exposing the member's diagnostic text.
    pub(crate) fn take(
        &mut self,
        status: u32,
        raw: &[u8],
        sse: bool,
        sent_id: &impl serde::Serialize,
    ) -> Page {
        if (300..400).contains(&status) {
            return Page::Done(Sighting::Failed(crate::cold::owned!(
                "the upstream answered HTTP {status}, a redirect; busbar never follows one"
            )));
        }
        let body = crate::call::answer_body(raw, sse, sent_id);
        let value = match parse_response_id(&body, sent_id) {
            RpcOutcome::Result(value) if (200..300).contains(&status) => value,
            response => {
                let reason = match response {
                    RpcOutcome::Result(_) => crate::cold::owned!("the upstream returned HTTP {status} for `tools/list`"),
                    RpcOutcome::Error { code, .. } => crate::cold::owned!("the upstream returned HTTP {status} and JSON-RPC error {code} for `tools/list`"),
                    RpcOutcome::InputRequired { .. } => crate::cold::text("the upstream requested input for `tools/list`, which does not accept an input round"),
                    RpcOutcome::Malformed(_) => crate::cold::owned!("the upstream returned HTTP {status} and a body that is not a JSON-RPC response"),
                    RpcOutcome::Uncorrelated(_) => crate::cold::owned!("the upstream returned HTTP {status} and a JSON-RPC response busbar cannot correlate to this refresh"),
                };
                return Page::Done(Sighting::Failed(reason));
            }
        };
        self.pages = self.pages.saturating_add(1);
        let value = value.as_bytes();
        let Some(tools) = member(value, "tools") else {
            return Page::Done(Sighting::Failed(crate::cold::text(
                "the `tools/list` result carries no `tools` array",
            )));
        };
        // Charge the representation before decoding names or hashing any definitions.
        let bytes = self.listed_bytes.saturating_add(tools.len());
        if bytes > crate::session::ANSWER_MAX {
            return Page::Done(Sighting::Failed(crate::cold::text(
                "the tool list exceeds the aggregate catalogue byte limit",
            )));
        }
        let Some(count) = elements(tools, |_| {}) else {
            return Page::Done(Sighting::Failed(crate::cold::text(
                "the `tools/list` result carries no `tools` array",
            )));
        };
        if self.observation.capabilities.len().saturating_add(count) > MAX_LISTED_TOOLS {
            return Page::Done(Sighting::Failed(crate::cold::owned!(
                "the tool list names more than {MAX_LISTED_TOOLS} tools across its pages; busbar does not sight a catalogue that large"
            )));
        }
        let page = match trust::observe(value) {
            Ok(page) => page,
            Err(reason) => return Page::Done(Sighting::Failed(reason)),
        };
        if page
            .capabilities
            .keys()
            .any(|name| self.observation.capabilities.contains_key(name))
        {
            return Page::Done(Sighting::Failed(crate::cold::text(
                "a `tools/list` result repeats a tool name",
            )));
        }
        self.observation.capabilities.extend(page.capabilities);
        self.listed_bytes = bytes;
        let cursor = member(value, "nextCursor");
        match cursor.map(|cursor| (text(cursor), cursor == b"null")) {
            Some((Some(cursor), _)) => {
                if self.pages >= MAX_LISTING_PAGES {
                    Page::Done(Sighting::Failed(crate::cold::owned!(
                        "the tool list is paginated past {MAX_LISTING_PAGES} pages; busbar reads at most that many, and a part of a catalogue is not the catalogue"
                    )))
                } else {
                    // The cursor the next page is asked with: kept by the listing until it is sent.
                    self.cursor.clear();
                    self.cursor.push_str(&cursor);
                    Page::More
                }
            }
            None | Some((None, true)) => {
                Page::Done(Sighting::Seen(std::mem::take(&mut self.observation)))
            }
            Some(_) => Page::Done(Sighting::Failed(crate::cold::owned!(
                "the tool list names a nextCursor that is not a string"
            ))),
        }
    }
}

#[cfg(test)]
mod page_budget_tests {
    use super::*;

    #[test]
    fn a_catalogue_charges_every_page_before_accepting_its_tools() {
        let tools = br#"[{"name":"last"}]"#;
        let first = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[],"nextCursor":"last"}}"#;
        let page = br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"last"}]}}"#;
        for extra in [0, 1] {
            let mut pages = Pages {
                listed_bytes: crate::session::ANSWER_MAX - 2 - tools.len() + extra,
                ..Pages::default()
            };
            assert!(
                matches!(pages.take(200, first, false, &LISTING_ID), Page::More)
                    && pages.cursor() == "last"
            );
            let result = pages.take(200, page, false, &(LISTING_ID + 1));
            if extra == 0 {
                assert!(
                    matches!(result, Page::Done(Sighting::Seen(obs)) if obs.capabilities.contains_key("last"))
                );
            } else {
                assert!(
                    matches!(result, Page::Done(Sighting::Failed(reason)) if reason.contains("byte limit"))
                );
                assert!(pages.observation.capabilities.is_empty());
            }
        }

        let mut pages = Pages::default();
        for index in 0..MAX_LISTED_TOOLS {
            pages
                .observation
                .capabilities
                .insert(index.to_string(), String::new());
        }
        assert!(
            matches!(pages.take(200, page, false, &(LISTING_ID + 1)), Page::Done(Sighting::Failed(reason)) if reason.contains("more than"))
        );
        assert!(!pages.observation.capabilities.contains_key("last"));
    }
}
