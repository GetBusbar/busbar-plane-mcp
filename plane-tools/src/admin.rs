// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeSet;

use busbar_plugin_sdk::plane::{self, tag, TrustAns, TrustItemState};
use busbar_plugin_sdk::records::Records;

use crate::ask::read::{elements, member, text};
use crate::client::jsonrpc::{parse_response_id, RpcOutcome};
use crate::describe::id;
use crate::tools_config::McpServerDefCfg;
use crate::trust::{self, Items, KernelItem, Observation, Offers, Sighting};

pub(crate) const LISTING_ID: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Connect,
    Changes,
    Health,
}

pub(crate) fn verb_of(route: u32) -> Option<Verb> {
    match route {
        id::ADMIN_CONNECT => Some(Verb::Connect),
        id::ADMIN_CHANGES => Some(Verb::Changes),
        id::ADMIN_HEALTH => Some(Verb::Health),
        _ => None,
    }
}

pub(crate) fn subject(path: &str) -> Option<&str> {
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let _verb = parts.next()?;
    let name = parts.next().filter(|n| !n.is_empty())?;
    (parts.next() == Some("tools")).then_some(name)
}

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

#[derive(Debug, Clone, Copy)]
pub(crate) struct StateRead<'a> {
    verdict: u32,
    tail: &'a [u8],
}

impl<'a> StateRead<'a> {
    pub(crate) fn new(verdict: u32, tail: &'a [u8]) -> Self {
        StateRead { verdict, tail }
    }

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

    pub(crate) fn sighted(&self) -> SightedIndex<'a> {
        let mut names = BTreeSet::new();
        for (item, sighted) in self.read() {
            if sighted {
                names.insert(item.item);
            }
        }
        SightedIndex(names)
    }

    /// Recorded contact failure takes precedence because a later successful contact deletes it.
    pub(crate) fn sighting_after(&self, failure: Option<String>) -> Sighting<SightedIndex<'a>> {
        match failure {
            Some(reason) => Sighting::Failed(reason),
            None => self.sighting(),
        }
    }

    /// A sighted empty catalogue carries a digest even with no item rows; older hosts return only item rows.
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

pub(crate) const CONTACT_TTL_S: u64 = 7 * 24 * 3600;

const CONTACT_REASON_MAX: usize = 2_048;

pub(crate) struct ContactKey<'a>(pub &'a str);

impl ContactKey<'_> {
    pub(crate) fn names(&self, key: &[u8]) -> bool {
        key.strip_prefix(b"contact/") == Some(self.0.as_bytes())
    }
}

impl std::fmt::Display for ContactKey<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "contact/{}", self.0)
    }
}

pub(crate) fn contact_value(reason: &str) -> &[u8] {
    let mut end = reason.len().min(CONTACT_REASON_MAX);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    &reason.as_bytes()[..end]
}

pub(crate) fn contact_failure(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value)
        .ok()
        .filter(|reason| !reason.is_empty())
}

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

/// Returns `None` if any tool digest is malformed so partial/invalid observations are never sighted.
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

pub(crate) fn sight_items(observation: &Observation) -> impl Iterator<Item = (&str, [u8; 32])> {
    observation
        .capabilities
        .iter()
        .filter_map(|(name, digest)| Some((name.as_str(), digest_bytes(digest)?)))
}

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

/// Quarantined or drifted tools are hidden from listings to match `TRUST_SERVES` refusals.
pub(crate) fn hides(verdict: u64) -> bool {
    verdict == u64::from(plane::DISTRUST_QUARANTINED)
        || verdict == u64::from(plane::DISTRUST_CHANGED)
}

/// Listings exceeding this page count fail rather than sighting a partial catalogue.
pub(crate) const MAX_LISTING_PAGES: u32 = 16;

pub(crate) const MAX_LISTED_TOOLS: usize = 4_096;

#[derive(Debug, PartialEq)]
pub(crate) enum Page {
    More,
    Done(Sighting),
}

#[derive(Debug, Default)]
pub(crate) struct Pages {
    observation: Observation,
    listed_bytes: usize,
    pages: u32,
    cursor: String,
}

impl Pages {
    pub(crate) fn read(&self) -> u32 {
        self.pages
    }

    #[cfg(test)]
    pub(crate) fn cursor(&self) -> &str {
        &self.cursor
    }

    pub(crate) fn take_cursor(&mut self) -> String {
        std::mem::take(&mut self.cursor)
    }

    pub(crate) fn give_back_cursor(&mut self, cursor: String) {
        self.cursor = cursor;
    }

    pub(crate) fn next_id(&self) -> u64 {
        LISTING_ID + u64::from(self.pages)
    }

    /// Consumes one `tools/list` page; refuses redirects and invalid responses without leaking upstream text.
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
