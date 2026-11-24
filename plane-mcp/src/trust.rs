// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRUST SURFACE, PLANE SIDE: what a registered server was last seen to OFFER, judged against
//! what the operator APPROVED in the `tools:` section, and the three admin answers that render it
//! (`connect`, `changes`, `health`). Pure: the section's registration and
//! the last sighting in, a state, a changes queue and the views out.
//!
//! * **The approval** is the registration as the operator wrote it: an authenticity root (a pin
//!   whose mechanism is a root and carries its key) and, per tool, the `sha256:` digest approved for
//!   it. A tool allowed with no digest is absent from the approval, which is `pending`; a
//!   registration with no root approves nothing.
//! * **The observation** is a live `tools/list`, each tool re-hashed here from the definition the
//!   upstream sent (name, description and input schema, length-framed, the schema in
//!   canonical JSON), never a digest the upstream supplied.
//! * **The verdicts are the kernel's**: the plane sights the catalogue
//!   (`trust.sight`) and each tool (`trust.sight_item`), the kernel's Approve answers every call
//!   (`trust.serves`), and these views read the kernel's trust state (`trust.state`). A failed
//!   contact is the one plane fact a view renders on its own (`error`).
//!
//! The kernel's trust book records each sighting's catalogue hash ([`catalogue_hash`],
//! `trust.sight`), which stamps the server's re-verification clock; the operator's view and the
//! dispatch gate read the comparison above, so both answer the one question the operator is looking
//! at. The identity axis (`pin_changed`) is reported `false`, and that is the truth rather than a
//! gap: under `cert_spki` and `mtls` the pin's key is the far end's key
//! (`PinMechanismDecl::peer_key`), which the host seals into the registration's member route and the
//! connector holds every connection to, refusing one whose server presents another key before a
//! request byte is written. A contact that met a substituted key is a failed contact (`error`),
//! never a sighting, so every sighting this view renders was made against the pinned key.
//! `pinned_pubkey` verifies no manifest signature in this build and is refused at validation.

use std::borrow::Cow;
use std::collections::BTreeMap;
#[cfg(test)]
use std::fmt::Write as _;

use serde::{Serialize, Serializer};

use crate::apps::Written;
use crate::ask::read::{elements, member, text};
use crate::tools_config::McpServerDefCfg;

/// One tool's identity, as `sha256:<hex>` over its name, description and input schema: one digest,
/// because the operator's question is "is this the same tool I approved".
#[cfg(test)]
#[must_use]
pub fn tool_digest(
    name: &str,
    description: &str,
    input_schema: &busbar_contract::json::Value,
) -> String {
    let mut framed = Vec::new();

    for part in [name, description, &canonical_json(input_schema)] {
        framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed.extend_from_slice(part.as_bytes());
    }
    format!("sha256:{}", busbar_contract::redacted::sha256_hex(&framed))
}

/// `value` with every object's keys sorted, recursively: key ORDER is not drift, any change of key,
/// value or shape is.
#[cfg(test)]
#[must_use]
pub fn canonical_json(value: &busbar_contract::json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

#[cfg(test)]
fn write_canonical(value: &busbar_contract::json::Value, out: &mut String) {
    use busbar_contract::json::{self, JsonContainerTrait as _};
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

/// What an upstream was observed to offer: `tool -> digest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observation {
    /// The capability set.
    pub capabilities: BTreeMap<String, String>,
}

/// THE OBSERVATION a `tools/list` result carries, or why it is not one. Strict about the shape: a
/// missing `description` is the empty string and a missing `inputSchema` is `{}`, both hashed at
/// their defaulted value, so an upstream that later supplies one has drifted.
///
/// # Errors
///
/// The result carries no `tools` array, or an entry with no (or an empty) `name`.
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
                // The key the sighting keeps.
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
/// Validate a tools page without computing digests which its eventual observation will compute.
///
/// # Errors
///
/// As [`observe`].
pub fn validate_tools(result: &(impl Written + ?Sized)) -> Result<(), String> {
    visit_tools(&result.written(), |_, _, _, _| {})
}

/// The reason a tools page is refused, as owned text.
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
    let mut names: std::collections::BTreeSet<Cow<'_, str>> = std::collections::BTreeSet::new();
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

/// One entry of a tools page: judged, then handed to `visit`.
fn visit_tool<'a>(
    item: &'a [u8],
    names: &mut std::collections::BTreeSet<Cow<'a, str>>,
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
    visit(
        &name,
        &description,
        member(item, "inputSchema").unwrap_or(b"{}"),
        meta,
    );
    Ok(())
}

/// The hash a sighting reports to the kernel's trust book (`trust.sight`): the observed capability
/// set, `name` and digest per line in name order.
#[cfg(test)]
#[must_use]
pub fn catalogue_hash(observation: &Observation) -> String {
    let mut out = String::from("sha256:");
    // Writing to a String cannot fail.
    let _ = write!(out, "{}", crate::ask::Hex(&catalogue_digest(observation)));
    out
}

/// The 32 bytes [`catalogue_hash`] writes as hex.
#[must_use]
pub fn catalogue_digest(observation: &Observation) -> [u8; 32] {
    let mut context = busbar_contract::crypto::Sha256::new();
    for (name, digest) in &observation.capabilities {
        context.update(name.as_bytes());
        context.update(&[0]);
        context.update(digest.as_bytes());
        context.update(b"\n");
    }
    context.finish()
}

/// The last contact with a server, over what it offered. `Never` is not a failure: a declaratively
/// approved server has legitimately never been reached.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Sighting<O = Observation> {
    /// No contact yet.
    #[default]
    Never,
    /// The contact failed, for this reason.
    Failed(String),
    /// What the server offered.
    Seen(O),
}

impl<O> Sighting<O> {
    /// What was seen, if anything.
    #[must_use]
    pub fn seen(&self) -> Option<&O> {
        match self {
            Self::Seen(o) => Some(o),
            _ => None,
        }
    }
}

/// The view's state word. `Approved`: something is approved and the trust book holds no drift on
/// what the server offers; `Quarantined`: it holds a tool drifted or quarantined, or the server
/// offers what nothing approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing sighted or approved yet.
    Pending,
    /// Serving.
    Approved,
    /// Drift or an unapproved offer.
    Quarantined,
    /// The last contact failed.
    Error,
}

impl State {
    /// The word the views carry.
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

/// One item of the kernel's trust state (`trust.state`): the kernel owns every
/// approval and every verdict; the plane's views read them, they derive none. It borrows from the
/// record the kernel answered with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelItem<'a> {
    /// The item (the tool, as `tools_allow` names it).
    pub item: &'a str,
    /// Its state word: `new`, `same`, `drifted`, `quarantined` or `approved`.
    pub word: &'static str,
    /// The 32 bytes of the digest the kernel holds it approved at; `None` = none.
    pub approved: Option<&'a [u8]>,
}

impl KernelItem<'_> {
    /// The kernel serves it: its word is `approved` or `same` and it holds an approved digest. A
    /// digest beside any other word (`new` for a revoked counterparty or an unapproved pin) is the
    /// configured approval the kernel is not honouring now.
    fn serves(&self) -> bool {
        self.approved.is_some() && (self.word == "approved" || self.word == "same")
    }

    /// The kernel holds it demoted: `drifted`, or `quarantined` (a durable demotion it replayed
    /// after a restart included), whatever the plane last sighted.
    fn demoted(&self) -> bool {
        self.word == "drifted" || self.word == "quarantined"
    }
}

/// The kernel's items, read in the order it answered them.
pub trait Items<'a> {
    /// A fresh pass over them.
    fn items(&self) -> impl Iterator<Item = KernelItem<'a>>;

    /// The last item with this name; indexed readers may avoid a fresh pass.
    fn held(&self, name: &str) -> Option<KernelItem<'a>> {
        self.items().filter(|i| i.item == name).last()
    }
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

/// What a sighting offered: the tool names, in name order.
pub trait Offers {
    /// The names, in name order.
    fn names(&self) -> impl Iterator<Item = &str>;
    /// How many.
    fn len(&self) -> usize;
    /// Whether `name` is offered.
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

/// The changes queue: what the server offers now against what the kernel holds approved.
#[cfg(test)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drift {
    /// Offered now, approved at nothing.
    pub added: Vec<String>,
    /// Approved, and the kernel holds it drifted (or quarantined): the rug-pull row.
    pub changed: Vec<String>,
    /// Approved, and no longer offered.
    pub removed: Vec<String>,
}

/// The kernel's item for `name`: the last of a repeated name.
fn held<'k>(items: &impl Items<'k>, name: &str) -> Option<KernelItem<'k>> {
    items.held(name)
}

/// One view's borrowed lookup table. Keep the source iterator for ordered lists: duplicate
/// rows there remain distinct, while name lookups must use the last row, just as `held` did.
/// The table is dropped after serialization; no names or digests are copied or retained.
struct IndexedItems<'i, 'k, I> {
    source: &'i I,
    by_name: BTreeMap<&'k str, KernelItem<'k>>,
}

impl<'i, 'k, I: Items<'k>> IndexedItems<'i, 'k, I> {
    fn new<O: Offers>(source: &'i I, sighting: &Sighting<O>) -> Self {
        Self {
            source,
            // Without offered names, no helper performs a name lookup.
            by_name: if observed(sighting) == 0 {
                BTreeMap::new()
            } else {
                source.items().map(|i| (i.item, i)).collect()
            },
        }
    }
}

impl<'k, I: Items<'k>> Items<'k> for IndexedItems<'_, 'k, I> {
    fn items(&self) -> impl Iterator<Item = KernelItem<'k>> {
        self.source.items()
    }

    fn held(&self, name: &str) -> Option<KernelItem<'k>> {
        self.by_name.get(name).copied()
    }
}

/// The tools a sighting offers (none unless it succeeded), in name order.
fn offered<O: Offers>(sighting: &Sighting<O>) -> impl Iterator<Item = &str> {
    sighting.seen().into_iter().flat_map(Offers::names)
}

/// Offered now, approved at nothing (and not held demoted).
fn added<'a, 'k: 'a, I: Items<'k>, O: Offers>(
    items: &'a I,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, I, O> {
    offered(sighting).filter(|name| !held(items, name).is_some_and(|i| i.demoted() || i.serves()))
}

/// The verdict on a tool offered at another digest is the kernel's word, never a comparison here, so
/// a tool the kernel holds demoted is `changed` with or without a successful sighting (after a
/// restart the plane has sighted nothing while the kernel replayed the demotion).
fn changed<'a, 'k: 'a, I: Items<'k>, O: Offers>(
    items: &'a I,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, I, O> {
    let unsighted = sighting.seen().is_none();
    items
        .items()
        .filter(move |i| unsighted && i.demoted())
        .map(|i| i.item)
        .chain(offered(sighting).filter(|name| held(items, name).is_some_and(|i| i.demoted())))
}

/// Approved, and no longer offered; this needs a sighting.
fn removed<'a, 'k: 'a, I: Items<'k>, O: Offers>(
    items: &'a I,
    sighting: &'a Sighting<O>,
) -> impl Iterator<Item = &'a str> + use<'a, 'k, I, O> {
    items
        .items()
        .filter(move |i| {
            sighting
                .seen()
                .is_some_and(|o| i.serves() && !o.has(i.item))
        })
        .map(|i| i.item)
}

/// The changes queue of `sighting` against the kernel's `items`: `added` and `removed` need a
/// sighting.
#[cfg(test)]
#[must_use]
pub fn drift<'k, O: Offers>(items: &impl Items<'k>, sighting: &Sighting<O>) -> Drift {
    let own = |names: &mut dyn Iterator<Item = &str>| names.map(String::from).collect();
    Drift {
        added: own(&mut added(items, sighting)),
        changed: own(&mut changed(items, sighting)),
        removed: own(&mut removed(items, sighting)),
    }
}

/// The view's state, read off the verdict the kernel enforces. Order is precedence: a failed
/// contact is never reported as trust; a tool the kernel holds demoted is quarantine; nothing the
/// kernel serves is pending; drift is quarantine.
#[must_use]
pub fn state<'k, O: Offers>(items: &impl Items<'k>, sighting: &Sighting<O>) -> State {
    if matches!(sighting, Sighting::Failed(_)) {
        return State::Error;
    }
    if items.items().any(|i| i.demoted()) {
        return State::Quarantined;
    }
    if !items.items().any(|i| i.serves()) {
        return State::Pending;
    }
    if added(items, sighting).next().is_none()
        && changed(items, sighting).next().is_none()
        && removed(items, sighting).next().is_none()
    {
        State::Approved
    } else {
        State::Quarantined
    }
}

/// How many tools the last successful sighting carried.
fn observed<O: Offers>(sighting: &Sighting<O>) -> usize {
    sighting.seen().map_or(0, Offers::len)
}

/// Why the last contact failed, when it did.
fn failure<O>(sighting: &Sighting<O>) -> Option<&str> {
    match sighting {
        Sighting::Failed(reason) => Some(reason),
        _ => None,
    }
}

/// A digest as `sha256:` and its lowercase hex, written as one string.
struct DigestText<'a>(&'a [u8]);

impl Serialize for DigestText<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&format_args!("sha256:{}", crate::ask::Hex(self.0)))
    }
}

/// One capability's standing status, in the trust view.
#[derive(Serialize)]
struct CapabilityView<'a> {
    tool: &'a str,
    status: &'static str,
    approved_digest: Option<DigestText<'a>>,
}

/// A list written from an iterator made when it is written: nothing is collected.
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

/// The capability views of a map, in name order, as a list.
struct Values<'m, 'a>(&'m BTreeMap<&'a str, CapabilityView<'a>>);

impl Serialize for Values<'_, '_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.values())
    }
}

/// THE TRUST VIEW of one registration (`connect` and `changes` answer it), field for field the
/// served engine's: its name, the derived state, the pin mechanism, the identity axis, the changes
/// queue, the observation's size, the failure and every capability's standing status in name order.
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

/// THE HEALTH VIEW (`health` answers it): the one bit a caller polls for, and why.
#[derive(Serialize)]
struct HealthView<'a> {
    name: &'a str,
    state: &'static str,
    serving: bool,
    contacted: bool,
    failure: Option<&'a str>,
    observed_tools: usize,
}

/// The trust view of registration `name` (`def`) under `sighting` and the kernel's trust state of
/// it (`items`), written in declaration order.
#[must_use]
pub fn trust_view<'k, O: Offers>(
    name: &str,
    def: &McpServerDefCfg,
    sighting: &Sighting<O>,
    items: &impl Items<'k>,
) -> Vec<u8> {
    let items = &IndexedItems::new(items, sighting);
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
    crate::codec::json(&TrustView {
        name,
        state: state(items, sighting).word(),
        pin_mechanism: def.pin.mechanism.token(),

        pin_changed: false,
        added: Seq(|| added(items, sighting)),
        changed: Seq(|| changed(items, sighting)),
        removed: Seq(|| removed(items, sighting)),
        observed_tools: observed(sighting),
        failure: failure(sighting),
        capabilities: Values(&capabilities),
    })
}

/// The health view of registration `name` under `sighting` and the kernel's trust state of it
/// (`items`), written in declaration order.
#[must_use]
pub fn health_view<'k, O: Offers>(
    name: &str,
    sighting: &Sighting<O>,
    items: &impl Items<'k>,
) -> Vec<u8> {
    let derived = if matches!(sighting, Sighting::Failed(_)) {
        State::Error
    } else {
        state(&IndexedItems::new(items, sighting), sighting)
    };
    crate::codec::json(&HealthView {
        name,
        state: derived.word(),
        serving: derived == State::Approved,
        contacted: !matches!(sighting, Sighting::Never),
        failure: failure(sighting),
        observed_tools: observed(sighting),
    })
}

#[cfg(test)]
#[path = "tests/trust_tests.rs"]
mod tests;
