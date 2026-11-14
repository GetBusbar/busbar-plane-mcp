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
//!   upstream sent ([`tool_digest`]: name, description and input schema, length-framed, the schema in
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

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use busbar_contract::redacted::sha256_hex;
use serde::ser::{Serialize, SerializeSeq, Serializer};
use serde_json::Value;

use crate::tools_config::McpServerDefCfg;

thread_local! {
    /// The bytes a digest hashes, reused by every digest on this thread: cleared, refilled, hashed.
    static FRAMED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The schema a tool that states none is hashed at: `{}`.
static EMPTY_SCHEMA: LazyLock<Value> = LazyLock::new(|| Value::Object(Default::default()));

/// `sha256:<hex>` of `bytes`: the hex digest, prefixed in place.
fn prefixed_digest(bytes: &[u8]) -> String {
    let mut digest = sha256_hex(bytes);
    digest.insert_str(0, "sha256:");
    digest
}

/// One tool's identity, as `sha256:<hex>` over its name, description and input schema: one digest,
/// because the operator's question is "is this the same tool I approved".
#[must_use]
pub fn tool_digest(name: &str, description: &str, input_schema: &Value) -> String {
    FRAMED.with_borrow_mut(|framed| {
        framed.clear();
        for part in [name, description] {
            framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
            framed.extend_from_slice(part.as_bytes());
        }
        // The schema's frame: its length is known once it is written, so it is patched in after.
        let at = framed.len();
        framed.extend_from_slice(&[0; 8]);
        write_canonical(input_schema, framed);
        let len = (framed.len() - at - 8) as u64;
        framed[at..at + 8].copy_from_slice(&len.to_be_bytes());
        prefixed_digest(framed)
    })
}

/// `value` with every object's keys sorted, recursively: key ORDER is not drift, any change of key,
/// value or shape is.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = Vec::new();
    write_canonical(value, &mut out);
    String::from_utf8(out).unwrap_or_default()
}

fn write_canonical(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            out.push(b'{');
            if map.keys().is_sorted() {
                for (i, (k, v)) in map.iter().enumerate() {
                    write_member(i, k, v, out);
                }
            } else {
                // An insertion-ordered map: each member is the least key above the one before.
                let mut last: Option<&String> = None;
                let mut i = 0;
                while let Some((k, v)) = map
                    .iter()
                    .filter(|(k, _)| last.is_none_or(|l| *k > l))
                    .min_by_key(|(k, _)| *k)
                {
                    write_member(i, k, v, out);
                    last = Some(k);
                    i += 1;
                }
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(v, out);
            }
            out.push(b']');
        }
        other => {
            let _ = serde_json::to_writer(&mut *out, other);
        }
    }
}

/// One object member, `"key":value`, comma-led after the first.
fn write_member(i: usize, k: &str, v: &Value, out: &mut Vec<u8>) {
    if i > 0 {
        out.push(b',');
    }
    let _ = serde_json::to_writer(&mut *out, k);
    out.push(b':');
    write_canonical(v, out);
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
pub fn observe(result: &Value) -> Result<Observation, String> {
    validate_tools(result)?;
    let mut capabilities = BTreeMap::new();
    for item in result["tools"].as_array().expect("validated tools") {
        let name = item["name"].as_str().expect("validated name");
        let digest = crate::apps::digest(
            name,
            item.get("description")
                .and_then(Value::as_str)
                .unwrap_or(""),
            item.get("inputSchema").unwrap_or(&EMPTY_SCHEMA),
            item.get("_meta"),
            true,
        )?;
        capabilities.insert(name.to_string(), digest);
    }
    Ok(Observation { capabilities })
}

/// Validate a tools page without computing digests which its eventual observation will compute.
pub fn validate_tools(result: &Value) -> Result<(), String> {
    visit_tools(result, |_, _, _| {})
}

fn visit_tools(result: &Value, mut visit: impl FnMut(&str, &str, &Value)) -> Result<(), String> {
    let Some(items) = result.get("tools").and_then(Value::as_array) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refused tools page owns its reason"
        )]
        return Err("the `tools/list` result carries no `tools` array".to_string());
    };
    let mut names = std::collections::BTreeSet::new();
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a refused tools page owns its reason"
            )]
            return Err("a `tools/list` entry carries no `name`".to_string());
        };
        if name.trim().is_empty() {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a refused tools page owns its reason"
            )]
            return Err("a `tools/list` entry carries an empty `name`".to_string());
        }
        let description = match item.get("description") {
            None => "",
            Some(Value::String(description)) => description,
            Some(_) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: a refused tools page owns its reason"
                )]
                return Err(
                    "a `tools/list` entry carries a `description` that is not a string".to_string(),
                );
            }
        };
        if !names.insert(name) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a refused tools page owns its reason"
            )]
            return Err("a `tools/list` result repeats a tool name".to_string());
        }
        crate::apps::tool_meta(item.get("_meta"), true)?;
        visit(
            name,
            description,
            item.get("inputSchema").unwrap_or(&EMPTY_SCHEMA),
        );
    }
    Ok(())
}

/// The hash a sighting reports to the kernel's trust book (`trust.sight`): the observed capability
/// set, `name` and digest per line in name order.
#[must_use]
pub fn catalogue_hash(observation: &Observation) -> String {
    FRAMED.with_borrow_mut(|bytes| {
        bytes.clear();
        for (name, digest) in &observation.capabilities {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(digest.as_bytes());
            bytes.push(b'\n');
        }
        prefixed_digest(bytes)
    })
}

/// The last contact: the SDK's one shape of a sighting
/// ([`busbar_contract::abi::sdk::trust::Sighting`]), over what the server offered. `Never` is not
/// a failure: a declaratively approved server has legitimately never been reached.
pub type Sighting = busbar_contract::abi::sdk::trust::Sighting<Observation>;

/// One item of the kernel's trust state (`trust.state`): the kernel owns every
/// approval and every verdict; the plane's views read them, they derive none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelItem {
    /// The item (the tool, as `tools_allow` names it).
    pub item: String,
    /// Its state word: `new`, `same`, `drifted`, `quarantined` or `approved`.
    pub word: String,
    /// The digest the kernel holds it approved at; `None` = none.
    pub approved: Option<String>,
}

impl KernelItem {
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

/// The view's state word: the SDK's one state word of a trust view
/// ([`busbar_contract::abi::sdk::trust::State`]). `Approved`: something is approved and the kernel
/// holds no drift on what the server offers; `Quarantined`: the kernel holds a tool drifted or
/// quarantined, or the server offers what nothing approved.
pub use busbar_contract::abi::sdk::trust::State;

/// The changes queue: what the server offers now against what the kernel holds approved, read off
/// the kernel's items and the sighting as it is asked, in the order each list is rendered.
#[derive(Debug, Clone, Copy)]
pub struct Drift<'a> {
    /// The kernel's trust state of the registration.
    items: &'a [KernelItem],
    /// What the last successful sighting offered; `None` when there was none.
    seen: Option<&'a Observation>,
}

impl<'a> Drift<'a> {
    /// Offered now, approved at nothing.
    pub fn added(self) -> impl Iterator<Item = &'a str> + Clone + 'a {
        let items = self.items;
        self.seen
            .into_iter()
            .flat_map(|obs| obs.capabilities.keys())
            .filter(move |name| !held(items, name).is_some_and(|i| i.demoted() || i.serves()))
            .map(String::as_str)
    }

    /// Approved, and the kernel holds it drifted (or quarantined): the rug-pull row.
    pub fn changed(self) -> impl Iterator<Item = &'a str> + Clone + 'a {
        let items = self.items;
        let unseen = self.seen.is_none();
        let held_demoted = items
            .iter()
            .filter(move |i| unseen && i.demoted())
            .map(|i| i.item.as_str());
        let seen_demoted = self
            .seen
            .into_iter()
            .flat_map(|obs| obs.capabilities.keys())
            .filter(move |name| held(items, name).is_some_and(KernelItem::demoted))
            .map(String::as_str);
        held_demoted.chain(seen_demoted)
    }

    /// Approved, and no longer offered.
    pub fn removed(self) -> impl Iterator<Item = &'a str> + Clone + 'a {
        let items = self.items;
        self.seen
            .into_iter()
            .flat_map(move |obs| {
                items
                    .iter()
                    .filter(move |i| i.serves() && !obs.capabilities.contains_key(&i.item))
            })
            .map(|i| i.item.as_str())
    }

    /// Whether nothing was added, changed or removed.
    fn is_empty(self) -> bool {
        self.added().next().is_none()
            && self.changed().next().is_none()
            && self.removed().next().is_none()
    }
}

/// The kernel's item named `name` (the last, as an index by name keeps the last).
fn held<'a>(items: &'a [KernelItem], name: &str) -> Option<&'a KernelItem> {
    items.iter().rev().find(|item| item.item == name)
}

/// The changes queue of `sighting` against the kernel's `items`. The verdict on a tool offered at
/// another digest is the kernel's word, never a comparison here, so a tool the kernel holds demoted
/// is `changed` with or without a successful sighting (after a restart the plane has sighted
/// nothing while the kernel replayed the demotion); `added` and `removed` need a sighting.
#[must_use]
pub fn drift<'a>(items: &'a [KernelItem], sighting: &'a Sighting) -> Drift<'a> {
    let seen = match sighting {
        Sighting::Seen(obs) => Some(obs),
        _ => None,
    };
    Drift { items, seen }
}

/// The view's state, read off the verdict the kernel enforces. Order is precedence: a failed
/// contact is never reported as trust; a tool the kernel holds demoted is quarantine; nothing the
/// kernel serves is pending; drift is quarantine.
#[must_use]
pub fn state(items: &[KernelItem], sighting: &Sighting) -> State {
    if matches!(sighting, Sighting::Failed(_)) {
        return State::Error;
    }
    if items.iter().any(KernelItem::demoted) {
        return State::Quarantined;
    }
    if !items.iter().any(KernelItem::serves) {
        return State::Pending;
    }
    if drift(items, sighting).is_empty() {
        State::Approved
    } else {
        State::Quarantined
    }
}

/// How many tools the last successful sighting carried.
fn observed(sighting: &Sighting) -> usize {
    match sighting {
        Sighting::Seen(o) => o.capabilities.len(),
        _ => 0,
    }
}

/// Why the last contact failed, when it did.
fn failure(sighting: &Sighting) -> Option<&str> {
    match sighting {
        Sighting::Failed(reason) => Some(reason),
        _ => None,
    }
}

/// Which list of the changes queue a view writes.
#[derive(Clone, Copy)]
enum DriftList {
    Added,
    Changed,
    Removed,
}

/// One list of the changes queue, written as a JSON array straight off the drift, never collected.
struct Listed<'a>(Drift<'a>, DriftList);

impl Serialize for Listed<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn write<'a, S: Serializer>(
            serializer: S,
            names: impl Iterator<Item = &'a str>,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(None)?;
            for name in names {
                seq.serialize_element(name)?;
            }
            seq.end()
        }
        match self.1 {
            DriftList::Added => write(serializer, self.0.added()),
            DriftList::Changed => write(serializer, self.0.changed()),
            DriftList::Removed => write(serializer, self.0.removed()),
        }
    }
}

/// One capability's standing status, in the trust view.
#[derive(serde::Serialize)]
struct CapabilityView<'a> {
    tool: &'a str,
    status: &'static str,
    approved_digest: Option<&'a str>,
}

/// Every capability's standing status, in name order, each name once: the kernel's approved items
/// first, then every other item and every allowed tool as `pending`.
struct Capabilities<'a> {
    items: &'a [KernelItem],
    def: &'a McpServerDefCfg,
}

impl<'a> Capabilities<'a> {
    /// The standing of `tool`: the last kernel item holding it at an approved digest, else pending.
    fn view(&self, tool: &'a str) -> CapabilityView<'a> {
        let approved = self
            .items
            .iter()
            .rev()
            .find_map(|i| (i.item == tool).then_some(i).zip(i.approved.as_deref()));
        match approved {
            Some((i, digest)) => CapabilityView {
                tool: &i.item,
                status: if i.serves() {
                    "approved"
                } else if i.demoted() {
                    "rejected"
                } else {
                    "pending"
                },
                approved_digest: Some(digest),
            },
            None => CapabilityView {
                tool,
                status: "pending",
                approved_digest: None,
            },
        }
    }
}

impl Serialize for Capabilities<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (items, def) = (self.items, self.def);
        let names = || {
            items
                .iter()
                .map(|i| i.item.as_str())
                .chain(def.tools_allow.keys().map(String::as_str))
        };
        let mut seq = serializer.serialize_seq(None)?;
        let mut last: Option<&str> = None;
        while let Some(tool) = names().filter(|n| last.is_none_or(|l| *n > l)).min() {
            seq.serialize_element(&self.view(tool))?;
            last = Some(tool);
        }
        seq.end()
    }
}

/// THE TRUST VIEW of one registration (`connect` and `changes` answer it), field for field the
/// served engine's: its name, the derived state, the pin mechanism, the identity axis, the changes
/// queue, the observation's size, the failure and every capability's standing status in name order.
#[derive(serde::Serialize)]
struct TrustView<'a> {
    name: &'a str,
    state: &'static str,
    pin_mechanism: &'static str,
    pin_changed: bool,
    added: Listed<'a>,
    changed: Listed<'a>,
    removed: Listed<'a>,
    observed_tools: usize,
    failure: Option<&'a str>,
    capabilities: Capabilities<'a>,
}

/// THE HEALTH VIEW (`health` answers it): the one bit a caller polls for, and why.
#[derive(serde::Serialize)]
struct HealthView<'a> {
    name: &'a str,
    state: &'static str,
    serving: bool,
    contacted: bool,
    failure: Option<&'a str>,
    observed_tools: usize,
}

/// The trust view of registration `name` (`def`) under `sighting` and the kernel's trust state of
/// it (`items`), serialized in declaration order.
#[must_use]
pub fn trust_view(
    name: &str,
    def: &McpServerDefCfg,
    sighting: &Sighting,
    items: &[KernelItem],
) -> String {
    let d = drift(items, sighting);
    let view = TrustView {
        name,
        state: state(items, sighting).word(),
        pin_mechanism: def.pin.mechanism.token(),

        pin_changed: false,
        added: Listed(d, DriftList::Added),
        changed: Listed(d, DriftList::Changed),
        removed: Listed(d, DriftList::Removed),
        observed_tools: observed(sighting),
        failure: failure(sighting),
        capabilities: Capabilities { items, def },
    };
    serde_json::to_string(&view).unwrap_or_default()
}

/// The health view of registration `name` under `sighting` and the kernel's trust state of it
/// (`items`), serialized in declaration order.
#[must_use]
pub fn health_view(name: &str, sighting: &Sighting, items: &[KernelItem]) -> String {
    let derived = state(items, sighting);
    let view = HealthView {
        name,
        state: derived.word(),
        serving: derived == State::Approved,
        contacted: !matches!(sighting, Sighting::Never),
        failure: failure(sighting),
        observed_tools: observed(sighting),
    };
    serde_json::to_string(&view).unwrap_or_default()
}

#[cfg(test)]
#[path = "tests/trust_tests.rs"]
mod tests;
