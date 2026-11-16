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

use std::collections::BTreeMap;

use busbar_contract::redacted::sha256_hex;
use serde_json::Value;

use crate::tools_config::McpServerDefCfg;

/// One tool's identity, as `sha256:<hex>` over its name, description and input schema: one digest,
/// because the operator's question is "is this the same tool I approved".
#[must_use]
pub fn tool_digest(name: &str, description: &str, input_schema: &Value) -> String {
    let mut framed = Vec::new();

    for part in [name, description, &canonical_json(input_schema)] {
        framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed.extend_from_slice(part.as_bytes());
    }
    format!("sha256:{}", sha256_hex(&framed))
}

/// `value` with every object's keys sorted, recursively: key ORDER is not drift, any change of key,
/// value or shape is.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut sorted: Vec<_> = map.iter().collect();
            sorted.sort_by_key(|(a, _)| *a);
            out.push('{');
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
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
            item.get("inputSchema").unwrap_or(&serde_json::json!({})),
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
        return Err("the `tools/list` result carries no `tools` array".to_string());
    };
    let mut names = std::collections::BTreeSet::new();
    let empty_schema = serde_json::json!({});
    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return Err("a `tools/list` entry carries no `name`".to_string());
        };
        if name.trim().is_empty() {
            return Err("a `tools/list` entry carries an empty `name`".to_string());
        }
        let description = match item.get("description") {
            None => "",
            Some(Value::String(description)) => description,
            Some(_) => {
                return Err(
                    "a `tools/list` entry carries a `description` that is not a string".to_string(),
                )
            }
        };
        if !names.insert(name) {
            return Err("a `tools/list` result repeats a tool name".to_string());
        }
        crate::apps::tool_meta(item.get("_meta"), true)?;
        visit(
            name,
            description,
            item.get("inputSchema").unwrap_or(&empty_schema),
        );
    }
    Ok(())
}

/// The hash a sighting reports to the kernel's trust book (`trust.sight`): the observed capability
/// set, `name` and digest per line in name order.
#[must_use]
pub fn catalogue_hash(observation: &Observation) -> String {
    let mut bytes = Vec::new();
    for (name, digest) in &observation.capabilities {
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(digest.as_bytes());
        bytes.push(b'\n');
    }
    format!("sha256:{}", sha256_hex(&bytes))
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

    /// Why the last contact failed, if it did.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        match self {
            Self::Failed(reason) => Some(reason),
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

/// The changes queue: what the server offers now against what the kernel holds approved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drift {
    /// Offered now, approved at nothing.
    pub added: Vec<String>,
    /// Approved, and the kernel holds it drifted (or quarantined): the rug-pull row.
    pub changed: Vec<String>,
    /// Approved, and no longer offered.
    pub removed: Vec<String>,
}

/// The changes queue of `sighting` against the kernel's `items`. The verdict on a tool offered at
/// another digest is the kernel's word, never a comparison here, so a tool the kernel holds demoted
/// is `changed` with or without a successful sighting (after a restart the plane has sighted
/// nothing while the kernel replayed the demotion); `added` and `removed` need a sighting.
#[must_use]
pub fn drift(items: &[KernelItem], sighting: &Sighting) -> Drift {
    let Sighting::Seen(obs) = sighting else {
        return Drift {
            changed: items
                .iter()
                .filter(|i| i.demoted())
                .map(|i| i.item.clone())
                .collect(),
            ..Drift::default()
        };
    };
    let indexed: BTreeMap<_, _> = items
        .iter()
        .map(|item| (item.item.as_str(), item))
        .collect();
    let held = |name: &str| indexed.get(name).copied();
    let mut d = Drift::default();
    for name in obs.capabilities.keys() {
        match held(name) {
            Some(i) if i.demoted() => d.changed.push(name.clone()),
            Some(i) if i.serves() => {}
            _ => d.added.push(name.clone()),
        }
    }
    for i in items {
        if i.serves() && !obs.capabilities.contains_key(&i.item) {
            d.removed.push(i.item.clone());
        }
    }
    d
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
    let d = drift(items, sighting);
    if d.added.is_empty() && d.changed.is_empty() && d.removed.is_empty() {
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

/// One capability's standing status, in the trust view.
#[derive(serde::Serialize)]
struct CapabilityView<'a> {
    tool: &'a str,
    status: &'static str,
    approved_digest: Option<&'a str>,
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
    added: Vec<String>,
    changed: Vec<String>,
    removed: Vec<String>,
    observed_tools: usize,
    failure: Option<&'a str>,
    capabilities: Vec<CapabilityView<'a>>,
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
    let mut capabilities: BTreeMap<&str, CapabilityView<'_>> = items
        .iter()
        .filter_map(|i| {
            let digest = i.approved.as_deref()?;
            Some((
                i.item.as_str(),
                CapabilityView {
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
            ))
        })
        .collect();

    let others = items.iter().map(|i| i.item.as_str());
    for tool in others.chain(def.tools_allow.keys().map(String::as_str)) {
        capabilities.entry(tool).or_insert(CapabilityView {
            tool,
            status: "pending",
            approved_digest: None,
        });
    }
    let view = TrustView {
        name,
        state: state(items, sighting).word(),
        pin_mechanism: def.pin.mechanism.token(),

        pin_changed: false,
        added: d.added,
        changed: d.changed,
        removed: d.removed,
        observed_tools: observed(sighting),
        failure: failure(sighting),
        capabilities: capabilities.into_values().collect(),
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
