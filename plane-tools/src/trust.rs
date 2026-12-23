// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-side trust observation and admin views (`connect`, `changes`, `health`).
//!
//! Each tool from a live `tools/list` is re-hashed locally (never trusting upstream digests), while
//! the kernel owns all approval verdicts (`trust.state`). `pin_changed` is always `false`: under
//! `cert_spki` and `mtls`, the connector enforces the pinned key before any request byte is sent,
//! so a key mismatch fails contact rather than producing a sighting (`pinned_pubkey` is rejected at
//! validation).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fmt::Write as _;

use serde::{Serialize, Serializer};

use crate::apps::Written;
use crate::ask::read::{elements, is_object, member, text};
use crate::tools_config::McpServerDefCfg;

#[cfg(test)]
#[must_use]
pub fn tool_digest(
    name: &str,
    description: &str,
    input_schema: &busbar_plugin_sdk::json::Value,
) -> String {
    let mut framed = Vec::new();

    for part in [name, description, &canonical_json(input_schema)] {
        framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed.extend_from_slice(part.as_bytes());
    }
    format!("sha256:{}", crate::digest::sha256_hex(&framed))
}

#[cfg(test)]
#[must_use]
pub fn canonical_json(value: &busbar_plugin_sdk::json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

#[cfg(test)]
fn write_canonical(value: &busbar_plugin_sdk::json::Value, out: &mut String) {
    use busbar_plugin_sdk::json;
    crate::use_json_traits!(JsonContainerTrait);
    if let Some(map) = value.as_object() {
        let mut sorted: Vec<_> = map.iter().collect();
        sorted.sort_by_key(|(a, _)| *a);
        out.push('{');
        for (i, (k, v)) in sorted.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json::to_string(k).unwrap_or_default());
            out.push(':');
            write_canonical(v, out);
        }
        out.push('}');
    } else if let Some(items) = value.as_array() {
        out.push('[');
        for (i, v) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_canonical(v, out);
        }
        out.push(']');
    } else {
        out.push_str(&value.to_string());
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observation {
    pub capabilities: BTreeMap<String, String>,
}

/// Hash a `tools/list` result; missing `description` defaults to `""` and `inputSchema` to `{}`.
pub fn observe(result: &(impl Written + ?Sized)) -> Result<Observation, String> {
    let result = result.written();
    let mut capabilities = BTreeMap::new();
    let mut failure = None;
    visit_tools(&result, |name, description, schema, meta| {
        if failure.is_some() {
            return;
        }
        match crate::apps::digest(name, description, schema, meta, true) {
            Ok(digest) => {
                capabilities.insert(String::from(name), digest);
            }
            Err(why) => failure = Some(why),
        }
    })?;
    match failure {
        Some(why) => Err(why),
        None => Ok(Observation { capabilities }),
    }
}

#[cfg(test)]
pub fn validate_tools(result: &(impl Written + ?Sized)) -> Result<(), String> {
    visit_tools(&result.written(), |_, _, _, _| {})
}

fn fault(message: &'static str) -> String {
    crate::cold::fmt(format_args!("{message}"))
}

fn visit_tools(
    result: &[u8],
    mut visit: impl FnMut(&str, &str, &[u8], Option<&[u8]>),
) -> Result<(), String> {
    let Some(items) = member(result, "tools") else {
        return Err(fault("the `tools/list` result carries no `tools` array"));
    };
    let mut names = BTreeSet::new();
    let mut verdict = Ok(());
    let array = elements(items, |item| {
        if verdict.is_ok() {
            verdict = visit_tool(item, &mut names, &mut visit);
        }
    });
    if array.is_none() {
        return Err(fault("the `tools/list` result carries no `tools` array"));
    }
    verdict
}

fn visit_tool<'a>(
    item: &'a [u8],
    names: &mut BTreeSet<Cow<'a, str>>,
    visit: &mut impl FnMut(&str, &str, &[u8], Option<&[u8]>),
) -> Result<(), String> {
    let Some(name) = member(item, "name").and_then(text) else {
        return Err(fault("a `tools/list` entry carries no `name`"));
    };
    if name.trim().is_empty() {
        return Err(fault("a `tools/list` entry carries an empty `name`"));
    }
    let description = match member(item, "description") {
        None => Cow::Borrowed(""),
        Some(bytes) => text(bytes).ok_or_else(|| {
            fault("a `tools/list` entry carries a `description` that is not a string")
        })?,
    };
    if !names.insert(name.clone()) {
        return Err(fault("a `tools/list` result repeats a tool name"));
    }
    let meta = member(item, "_meta");
    crate::apps::tool_meta(meta, true)?;
    let schema = member(item, "inputSchema").unwrap_or(b"{}");
    if !is_object(schema) {
        return Err(fault(
            "a `tools/list` entry carries an `inputSchema` that is not an object",
        ));
    }
    visit(&name, &description, schema, meta);
    Ok(())
}

#[cfg(test)]
#[must_use]
pub fn catalogue_hash(observation: &Observation) -> String {
    let mut out = String::from("sha256:");
    let _ = write!(out, "{}", crate::ask::Hex(&catalogue_digest(observation)));
    out
}

#[must_use]
pub fn catalogue_digest(observation: &Observation) -> [u8; 32] {
    let mut context = crate::digest::Sha256::new();
    for (name, digest) in &observation.capabilities {
        context.update(name.as_bytes());
        context.update(&[0]);
        context.update(digest.as_bytes());
        context.update(b"\n");
    }
    context.finish()
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Sighting<O = Observation> {
    #[default]
    Never,
    Failed(String),
    Seen(O),
}

impl<O> Sighting<O> {
    #[must_use]
    pub fn seen(&self) -> Option<&O> {
        match self {
            Self::Seen(o) => Some(o),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Pending,
    Approved,
    Quarantined,
    Error,
}

impl State {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Approved => "approved",
            State::Quarantined => "quarantined",
            State::Error => "error",
        }
    }
}

/// Borrowed item from the kernel's trust state (`trust.state`); the kernel owns all verdicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelItem<'a> {
    pub item: &'a str,
    pub word: &'static str,
    pub approved: Option<&'a [u8]>,
}

impl KernelItem<'_> {
    /// Requires both an approved digest and an active verdict (`new` may still carry an unhonored digest).
    fn serves(&self) -> bool {
        self.approved.is_some() && (self.word == "approved" || self.word == "same")
    }

    /// Durable demotion (`drifted` or `quarantined`), including across restarts.
    fn demoted(&self) -> bool {
        self.word == "drifted" || self.word == "quarantined"
    }
}

pub trait Items<'a> {
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>>;
}

impl<'a> Items<'a> for [KernelItem<'a>] {
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>> {
        self.iter().copied()
    }
}

impl<'a> Items<'a> for Vec<KernelItem<'a>> {
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>> {
        self.iter().copied()
    }
}

impl<'a, const N: usize> Items<'a> for [KernelItem<'a>; N] {
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>> {
        self.iter().copied()
    }
}

pub trait Offers {
    fn names(&self) -> impl Iterator<Item = &str>;
    fn len(&self) -> usize;
    fn has(&self, name: &str) -> bool;
}

impl Offers for Observation {
    fn names(&self) -> impl Iterator<Item = &str> {
        self.capabilities.keys().map(String::as_str)
    }
    fn len(&self) -> usize {
        self.capabilities.len()
    }
    fn has(&self, name: &str) -> bool {
        self.capabilities.contains_key(name)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drift {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

/// The kernel's rows by name, read once per view: the upstream chooses how many names are looked up.
type Standing<'k> = BTreeMap<&'k str, KernelItem<'k>>;

/// If a name repeats, its last verdict governs.
fn standing<'k>(items: &impl Items<'k>) -> Standing<'k> {
    let mut standing = BTreeMap::new();
    for item in items.items() {
        standing.insert(item.item, item);
    }
    standing
}

fn offered<O: Offers>(sighting: &Sighting<O>) -> impl Iterator<Item = &str> {
    sighting.seen().into_iter().flat_map(Offers::names)
}

fn added<'a, 'k: 'a, O: Offers>(
    standing: &'a Standing<'k>,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, O> {
    offered(sighting).filter(move |name| {
        !standing
            .get(*name)
            .is_some_and(|i| i.demoted() || i.serves())
    })
}

/// Kernel demotions surface as `changed` even without a post-restart sighting.
fn changed<'a, 'k: 'a, I: Items<'k>, O: Offers>(
    items: &'a I,
    standing: &'a Standing<'k>,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, I, O> {
    let unsighted = sighting.seen().is_none();
    items
        .items()
        .filter(move |i| unsighted && i.demoted())
        .map(|i| i.item)
        .chain(
            offered(sighting)
                .filter(move |name| standing.get(*name).is_some_and(KernelItem::demoted)),
        )
}

fn removed<'a, 'k: 'a, I: Items<'k>, O: Offers>(
    items: &'a I,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, I, O> {
    let mut missing = BTreeSet::new();
    if let Some(offered) = sighting.seen() {
        // Kernel rows arrive in name order. If a name repeats, its last verdict governs.
        for item in items.items().filter(|item| !offered.has(item.item)) {
            if item.serves() || (item.demoted() && item.approved.is_some()) {
                missing.insert(item.item);
            } else {
                missing.remove(item.item);
            }
        }
    }
    missing.into_iter()
}

#[cfg(test)]
#[must_use]
pub fn drift<'k, O: Offers>(items: &impl Items<'k>, sighting: &Sighting<O>) -> Drift {
    let own = |names: &mut dyn Iterator<Item = &str>| names.map(String::from).collect();
    let standing = standing(items);
    let added = own(&mut added(&standing, sighting));
    let changed = own(&mut changed(items, &standing, sighting));
    let removed = own(&mut removed(items, sighting));
    Drift {
        added,
        changed,
        removed,
    }
}

#[cfg(test)]
#[must_use]
pub fn state<'k, O: Offers>(items: &impl Items<'k>, sighting: &Sighting<O>) -> State {
    state_of(items, &standing(items), sighting)
}

/// Precedence: failed contact (`Error`) > kernel demotion (`Quarantined`) > nothing serving (`Pending`) > drift (`Quarantined`) > `Approved`.
fn state_of<'k, O: Offers>(
    items: &impl Items<'k>,
    standing: &Standing<'k>,
    sighting: &Sighting<O>,
) -> State {
    if matches!(sighting, Sighting::Failed(_)) {
        return State::Error;
    }
    if items.items().any(|i| i.demoted()) {
        return State::Quarantined;
    }
    if !items.items().any(|i| i.serves()) {
        return State::Pending;
    }
    if added(standing, sighting).next().is_none()
        && changed(items, standing, sighting).next().is_none()
        && removed(items, sighting).next().is_none()
    {
        State::Approved
    } else {
        State::Quarantined
    }
}

fn observed<O: Offers>(sighting: &Sighting<O>) -> usize {
    sighting.seen().map_or(0, Offers::len)
}

fn failure<O>(sighting: &Sighting<O>) -> Option<&str> {
    match sighting {
        Sighting::Failed(reason) => Some(reason),
        _ => None,
    }
}

struct DigestText<'a>(&'a [u8]);

impl Serialize for DigestText<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("sha256:{}", crate::ask::Hex(self.0)))
    }
}

#[derive(Serialize)]
struct CapabilityView<'a> {
    tool: &'a str,
    status: &'static str,
    approved_digest: Option<DigestText<'a>>,
}

struct Seq<F>(F);

impl<F, I> Serialize for Seq<F>
where
    F: Fn() -> I,
    I: Iterator,
    I::Item: Serialize,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq((self.0)())
    }
}

struct Values<'m, 'a>(&'m BTreeMap<&'a str, CapabilityView<'a>>);

impl Serialize for Values<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.values())
    }
}

#[derive(Serialize)]
struct TrustView<'a, A, C, R> {
    name: &'a str,
    state: &'static str,
    pin_mechanism: &'static str,
    pin_changed: bool,
    added: A,
    changed: C,
    removed: R,
    observed_tools: usize,
    failure: Option<&'a str>,
    capabilities: Values<'a, 'a>,
}

#[derive(Serialize)]
struct HealthView<'a> {
    name: &'a str,
    state: &'static str,
    serving: bool,
    contacted: bool,
    failure: Option<&'a str>,
    observed_tools: usize,
}

#[must_use]
pub fn trust_view<'k, O: Offers>(
    name: &str,
    def: &McpServerDefCfg,
    sighting: &Sighting<O>,
    items: &impl Items<'k>,
) -> Vec<u8> {
    let mut capabilities: BTreeMap<&str, CapabilityView<'_>> = BTreeMap::new();
    for i in items.items() {
        let Some(digest) = i.approved else {
            continue;
        };
        capabilities.insert(
            i.item,
            CapabilityView {
                tool: i.item,
                status: if i.serves() {
                    "approved"
                } else if i.demoted() {
                    "rejected"
                } else {
                    "pending"
                },
                approved_digest: Some(DigestText(digest)),
            },
        );
    }
    let others = items.items().map(|i| i.item);
    for tool in others.chain(def.tools_allow.keys().map(String::as_str)) {
        capabilities.entry(tool).or_insert(CapabilityView {
            tool,
            status: "pending",
            approved_digest: None,
        });
    }
    let standing = standing(items);
    crate::codec::json(&TrustView {
        name,
        state: state_of(items, &standing, sighting).word(),
        pin_mechanism: def.pin.mechanism.token(),

        pin_changed: false,
        added: Seq(|| added(&standing, sighting)),
        changed: Seq(|| changed(items, &standing, sighting)),
        removed: Seq(|| removed(items, sighting)),
        observed_tools: observed(sighting),
        failure: failure(sighting),
        capabilities: Values(&capabilities),
    })
}

/// `serving` is whether any approved tool is served now. An unapproved extra tool makes the state
/// `quarantined`, so somebody looks at it, but the kernel goes on serving the approved ones.
#[must_use]
pub fn health_view<'k, O: Offers>(
    name: &str,
    sighting: &Sighting<O>,
    items: &impl Items<'k>,
) -> Vec<u8> {
    let standing = standing(items);
    let failure = failure(sighting);
    crate::codec::json(&HealthView {
        name,
        state: state_of(items, &standing, sighting).word(),
        serving: failure.is_none() && standing.values().any(KernelItem::serves),
        contacted: !matches!(sighting, Sighting::Never),
        failure,
        observed_tools: observed(sighting),
    })
}

#[cfg(test)]
#[path = "tests/trust_tests.rs"]
mod tests;
