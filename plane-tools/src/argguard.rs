// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Argument-side SSRF guard: walks `tools/call` arguments against the pinned input schema via `dest.judge`.

#[cfg(test)]
use busbar_plugin_sdk::json::Value;
use busbar_plugin_sdk::json::{self};
use busbar_plugin_sdk::spans::Span;

use crate::checks::{elements, text_of};
use crate::codec::wire_json::{
    each_element, each_member, is_bool, is_object, is_true, member, text,
};
use crate::raw::Raw;
use busbar_plugin_sdk::net::{extract_normalized_host, url_host_to_ascii};
use busbar_plugin_sdk::plane;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const DEST_ALLOWED: u64 = plane::DEST_ALLOWED as u64;
const DEST_INTERNAL: u64 = plane::DEST_INTERNAL as u64;
const DEST_METADATA: u64 = plane::DEST_METADATA as u64;
const DEST_NO_HOST: u64 = plane::DEST_NO_HOST as u64;
const DEST_OBFUSCATED: u64 = plane::DEST_OBFUSCATED as u64;
const DEST_UNRESOLVABLE: u64 = plane::DEST_UNRESOLVABLE as u64;

/// Host destination judge (`host[:port]` with bracketed IPv6); `None` fails closed.
pub type Judge<'a> = dyn FnMut(&str) -> Option<u64> + 'a;

/// Argument recursion limit; exceeding it refuses rather than silently truncating.
const MAX_VALUE_DEPTH: usize = 64;

/// Schema combinator expansion limit (`allOf`/`anyOf`/`oneOf`), bounded separately from value depth.
const MAX_COMBINATOR_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Urlish {
    /// Only `http(s)` schemes are admitted; all other schemes are refused.
    AbsoluteUrl,
    /// Relative references are admitted; scheme-relative `//host/path` is judged.
    Reference,
    /// Bare host (`hostname`, `idn-hostname`, `ipv4`, `ipv6`).
    Host,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgWhy {
    Scheme(String),
    NoHost(String),
    /// Cloud-metadata endpoint; refused unconditionally regardless of egress rules.
    CloudMetadata(String),
    /// Alternate IPv4 encoding (e.g. integer/hex/short-form) that resolvers expand.
    ObfuscatedHost(String),
    InternalHost(String),
    /// The name has no address busbar can see, so nothing shows it is not an internal one.
    Unresolvable(String),
    Refused(String, u64),
    /// Host provided no verdict (`dest.judge` unavailable or failed); fail closed.
    Unjudged(String),
    DepthExceeded,
    SchemaPattern,
    WorkExceeded,
    SchemaDepth,
    /// Unresolved `$ref`/`$dynamicRef`/`$recursiveRef` inside the pinned schema; fail closed.
    SchemaRef(String),
}

impl std::fmt::Display for ArgWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArgWhy::Scheme(v) => write!(
                f,
                "`{v}` is not an http(s) URL, and no other scheme is passed through in a tool \
                 argument"
            ),
            ArgWhy::NoHost(v) => write!(f, "`{v}` has no host to check"),
            ArgWhy::CloudMetadata(h) => write!(
                f,
                "`{h}` is a cloud-metadata endpoint; that is refused unconditionally: no \
                 configuration admits the service whose whole value to an attacker is that it \
                 hands out credentials"
            ),
            ArgWhy::ObfuscatedHost(h) => write!(
                f,
                "`{h}` is an alternate IPv4 encoding a resolver expands; write the address in \
                 dotted-quad form so it can be checked"
            ),
            ArgWhy::InternalHost(h) => write!(
                f,
                "`{h}` is, or resolves to, an internal address; a host a tool argument names is \
                 never admitted to a private, loopback or link-local address, whatever the \
                 deployment allows (only operator-configured destinations may be private)"
            ),
            ArgWhy::Unresolvable(h) => write!(
                f,
                "`{h}` could not be resolved, so it could not be checked for an internal address, \
                 and it is refused"
            ),
            ArgWhy::Refused(h, verdict) => write!(
                f,
                "`{h}` is refused by the deployment's destination rules (verdict {verdict})"
            ),
            ArgWhy::Unjudged(h) => write!(
                f,
                "`{h}` could not be checked against the deployment's destination rules, so it is \
                 refused"
            ),
            ArgWhy::DepthExceeded => write!(
                f,
                "the input schema or tool arguments nest deeper than {MAX_VALUE_DEPTH} levels, which is refused \
                 rather than walked partially"
            ),
            ArgWhy::WorkExceeded => write!(f, "the schema and arguments exceed the inspection work budget"),
            ArgWhy::SchemaPattern => write!(
                f,
                "a schema `patternProperties` expression could not be checked, so the argument is refused"
            ),
            ArgWhy::SchemaDepth => write!(
                f,
                "the input schema nests combinators beyond {MAX_COMBINATOR_DEPTH} levels, so the argument is refused rather than inspected partially"
            ),
            ArgWhy::SchemaRef(reference) => write!(
                f,
                "the input schema reference `{reference}` does not resolve inside the schema, so the \
                 argument is refused rather than inspected partially"
            ),
        }
    }
}

/// Refused argument located by RFC 6901 JSON Pointer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgRefusal {
    pub pointer: String,
    /// Schema format that triggered inspection, or `None` if caught as an undeclared URL.
    pub declared_format: Option<String>,
    pub why: ArgWhy,
}

impl ArgRefusal {
    pub(crate) fn abbreviated_location(&self) -> bool {
        self.pointer.len() > EXCERPT_BYTES
    }
}

impl std::fmt::Display for ArgRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown;
        let at = if self.pointer.is_empty() {
            "the argument"
        } else if !self.abbreviated_location() {
            self.pointer.as_str()
        } else {
            shown = excerpt(&self.pointer);
            shown.as_str()
        };
        match &self.declared_format {
            Some(fmt) => write!(
                f,
                "tool argument {at} (schema format `{fmt}`) was refused: {}",
                self.why
            ),
            None if matches!(
                self.why,
                ArgWhy::DepthExceeded
                    | ArgWhy::SchemaPattern
                    | ArgWhy::SchemaDepth
                    | ArgWhy::SchemaRef(_)
                    | ArgWhy::WorkExceeded
            ) =>
            {
                write!(f, "tool argument {at} was refused: {}", self.why)
            }
            None => write!(
                f,
                "tool argument {at} carries a URL the schema does not declare, and it was refused: \
                 {}",
                self.why
            ),
        }
    }
}

/// Walk coverage counts so callers can assert non-zero inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgScan {
    pub declared_judged: usize,
    pub undeclared_judged: usize,
    pub strings_seen: usize,
}

#[cfg(test)]
pub fn guard(
    schema: &Value,
    arguments: &Value,
    judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    let schema = Raw::of(schema);
    guard_planned(
        &SchemaPlan::new(schema.as_bytes()),
        schema.as_bytes(),
        &Raw::of(arguments),
        judge,
    )
}

/// Judges every string in `inputResponses` against an empty schema.
pub fn guard_responses(
    responses: &[u8],
    judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    const NOTHING: &[u8] = b"null";
    guard_written(&SchemaPlan::new(NOTHING), NOTHING, responses, judge)
}

/// Precomputed per-schema inspection weight, reference index, and lazily compiled `patternProperties`.
pub struct SchemaPlan {
    weight: Result<Weight, ArgWhy>,
    references: Result<SchemaReferences, ArgWhy>,
    patterns: Patterns,
}

impl SchemaPlan {
    #[must_use]
    pub fn new(doc: &[u8]) -> Self {
        #[cfg(test)]
        counts::bump(&counts::SCHEMA_WEIGHS);
        let weight = weigh(doc);
        let references = match &weight {
            Ok(_) => SchemaReferences::new(doc),
            Err(why) => Err(why.clone()),
        };
        SchemaPlan {
            weight,
            references,
            patterns: Patterns::default(),
        }
    }
}

/// Lazily compiled `patternProperties` cache; failed compilations are stored as `None` and refuse only when matched.
#[derive(Default)]
struct Patterns(std::sync::RwLock<BTreeMap<String, PatternSlot>>);

impl Patterns {
    fn insert_or_get(&self, pattern: &str) -> PatternSlot {
        let mut cache = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(found) = cache.get(pattern) {
            return std::sync::Arc::clone(found);
        }
        let slot = PatternSlot::default();
        cache.insert(crate::cold::text(pattern), std::sync::Arc::clone(&slot));
        slot
    }
}

type PatternSlot = std::sync::Arc<std::sync::OnceLock<Option<json::SchemaCheck>>>;

pub fn guard_planned(
    plan: &SchemaPlan,
    schema: &[u8],
    arguments: &Raw,
    judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    guard_written(plan, schema, arguments.as_bytes(), judge)
}

fn refused_whole(why: ArgWhy) -> ArgRefusal {
    ArgRefusal {
        pointer: String::new(),
        declared_format: None,
        why,
    }
}

fn guard_written(
    plan: &SchemaPlan,
    schema: &[u8],
    arguments: &[u8],
    mut judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    match &plan.weight {
        Ok(weight) => inspection_budget(*weight, arguments),
        Err(why) => Err(why.clone()),
    }
    .map_err(refused_whole)?;
    let mut verdicts: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut cached_judge = |host: &str| {
        if let Some(verdict) = verdicts.get(host) {
            return *verdict;
        }
        let verdict = judge(host);
        verdicts.insert(crate::cold::owned!("{host}"), verdict);
        verdict
    };
    let mut scan = ArgScan::default();
    let inspect = Inspect {
        doc: schema,
        references: plan
            .references
            .as_ref()
            .map_err(|why| refused_whole(why.clone()))?,
        patterns: &plan.patterns,
        work: Work::default(),
    };
    let root = [Span::new(0, schema.len())];
    let mut pointer = String::new();
    let walked = walk(
        &root,
        arguments,
        &mut pointer,
        0,
        &mut cached_judge,
        &mut scan,
        &inspect,
    );
    walked?;
    Ok(scan)
}

/// Per-call scratch buffers reused across walk levels.
#[derive(Default)]
struct Work {
    lists: std::cell::RefCell<Vec<Vec<Span>>>,
    pattern: std::cell::RefCell<Vec<u8>>,
    key: std::cell::RefCell<Vec<u8>>,
}

impl Work {
    fn nodes<R>(&self, f: impl FnOnce(&mut Vec<Span>) -> R) -> R {
        let spare = self.lists.borrow_mut().pop();
        let mut list = spare.unwrap_or_default();
        list.clear();
        let out = f(&mut list);
        self.lists.borrow_mut().push(list);
        out
    }
}

type Node = Span;

fn get(doc: &[u8], node: Node, key: &str) -> Option<Node> {
    member(doc, node.start, key)
}

/// Bound the cross product before schema expansion, regex evaluation, or reference searches.
/// References may search the entire schema, so their cost is included in the schema weight.
const MAX_INSPECTION_WORK: usize = 1_000_000;

/// Text bytes that cost as much as visiting one node: text is only ever scanned.
const TEXT_PER_NODE: usize = 64;

/// Argument text bytes read by one declared destination format for the cost of one node.
const JUDGED_TEXT_PER_NODE: usize = 256;

#[derive(Clone, Copy, Debug, Default)]
struct Weight {
    nodes: usize,
    /// Bytes of keys and strings, which a member lookup scans past.
    text: usize,
    refs: usize,
    patterns: usize,
    /// Declared destination formats, each of which reads a whole string argument.
    formats: usize,
}

/// What an argument document costs to inspect.
#[derive(Clone, Copy, Debug, Default)]
struct Written {
    nodes: usize,
    text: usize,
    keys: usize,
    scanned: usize,
}

fn weigh(doc: &[u8]) -> Result<Weight, ArgWhy> {
    fn weight(doc: &[u8], node: Node, depth: usize, w: &mut Weight) -> Result<(), ArgWhy> {
        if depth > MAX_VALUE_DEPTH {
            return Err(ArgWhy::DepthExceeded);
        }
        let text_len = text(doc, node).map_or(0, |t| t.len());
        w.nodes = w.nodes.saturating_add(1);
        w.text = w.text.saturating_add(text_len);
        if w.nodes.saturating_add(w.text) > MAX_INSPECTION_WORK {
            return Err(ArgWhy::WorkExceeded);
        }
        let mut failed = None;
        if is_object(doc, node) {
            w.refs += REFERENCES
                .iter()
                .filter(|key| get(doc, node, key).is_some())
                .count();
            let format = get(doc, node, "format").and_then(|span| text(doc, span));
            w.formats += usize::from(format.is_some_and(|name| urlish_kind(&name).is_some()));
            if let Some(p) = get(doc, node, "patternProperties").filter(|p| is_object(doc, *p)) {
                each_member(doc, p, |key, _| {
                    w.patterns = w.patterns.saturating_add(key.len());
                });
            }
            each_member(doc, node, |key, child| {
                if failed.is_some() {
                    return;
                }
                w.text = w.text.saturating_add(key.len());
                failed = weight(doc, child, depth + 1, w).err();
            });
        } else {
            each_element(doc, node, |child| {
                if failed.is_none() {
                    failed = weight(doc, child, depth + 1, w).err();
                }
            });
        }
        failed.map_or(Ok(()), Err)
    }
    let mut w = Weight::default();
    weight(doc, Span::new(0, doc.len()), 0, &mut w)?;
    Ok(w)
}

fn weigh_written(value: &[u8], depth: usize, w: &mut Written) -> Result<(), ArgWhy> {
    if depth > MAX_VALUE_DEPTH {
        return Err(ArgWhy::DepthExceeded);
    }
    let text_str = if value.first() == Some(&b'"') {
        text_of(value)
    } else {
        None
    };
    let text = text_str.as_deref().map_or(0, str::len);
    w.nodes = w.nodes.saturating_add(1);
    w.text = w.text.saturating_add(text);
    if w.nodes > MAX_INSPECTION_WORK {
        return Err(ArgWhy::WorkExceeded);
    }
    match value.first() {
        Some(b'{') => {
            w.scanned = w.scanned.saturating_add(value.len());
            if w.scanned / TEXT_PER_NODE > MAX_INSPECTION_WORK {
                return Err(ArgWhy::WorkExceeded);
            }
            // `scan` cannot short-circuit; ignore remaining members once budget fails.
            let mut result = Ok(());
            busbar_plugin_sdk::spans::scan(value, 0, |member| {
                if result.is_err() {
                    return;
                }
                let Some(key) = text_of(member.raw_key) else {
                    result = Err(ArgWhy::WorkExceeded);
                    return;
                };
                w.keys = w.keys.saturating_add(1 + key.len());
                result = weigh_written(member.value().of(value), depth + 1, w);
            })
            .ok_or(ArgWhy::WorkExceeded)?;
            result?;
        }
        Some(b'[') => {
            w.scanned = w.scanned.saturating_add(value.len());
            if w.scanned / TEXT_PER_NODE > MAX_INSPECTION_WORK {
                return Err(ArgWhy::WorkExceeded);
            }
            for child in elements(value).into_iter().flatten() {
                weigh_written(child, depth + 1, w)?;
            }
        }
        Some(b'"') => {
            if let Some(s) = text_str.as_deref() {
                if matches!(s.trim_start().as_bytes().first(), Some(b'[' | b'{')) {
                    if let Ok(inner) = json::parse::<Raw>(s.as_bytes()) {
                        weigh_written(inner.as_bytes(), depth + 1, w)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Schema nodes are visited once per argument node, patterns are run once per argument key, and
/// argument text is only scanned: once by the walk and once by each declared destination format.
fn inspection_budget(schema: Weight, arguments: &[u8]) -> Result<(), ArgWhy> {
    let mut values = Written::default();
    weigh_written(arguments, 0, &mut values)?;
    let per_node = schema
        .nodes
        .saturating_add(schema.text / TEXT_PER_NODE)
        .saturating_mul(schema.refs + 1);
    let text = values.text.saturating_add(values.keys);
    let work = per_node
        .saturating_mul(values.nodes)
        .saturating_add(schema.patterns.saturating_mul(values.keys))
        .saturating_add(text / TEXT_PER_NODE)
        .saturating_add(values.scanned / TEXT_PER_NODE)
        .saturating_add(schema.formats.saturating_mul(text / JUDGED_TEXT_PER_NODE));
    if work > MAX_INSPECTION_WORK {
        Err(ArgWhy::WorkExceeded)
    } else {
        Ok(())
    }
}

fn refusal(pointer: &str, declared_format: Option<&str>, why: ArgWhy) -> ArgRefusal {
    let declared_format = declared_format.map(|f| crate::cold::owned!("{f}"));
    ArgRefusal {
        pointer: crate::cold::text(pointer),
        declared_format,
        why,
    }
}

const EXCERPT_BYTES: usize = 256;

/// Truncate hostile argument strings to `EXCERPT_BYTES` for diagnostics.
fn excerpt(value: &str) -> String {
    let mut end = value.len().min(EXCERPT_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = crate::cold::owned!("{}", &value[..end]);
    if end < value.len() {
        out.push('…');
    }
    out
}

struct Inspect<'a> {
    doc: &'a [u8],
    references: &'a SchemaReferences,
    patterns: &'a Patterns,
    work: Work,
}

/// Value-driven walk with schema alongside, so undeclared URLs in unmentioned fields are still judged.
fn walk(
    schemas: &[Node],
    value: &[u8],
    pointer: &mut String,
    depth: usize,
    judge: &mut Judge<'_>,
    scan: &mut ArgScan,
    inspect: &Inspect<'_>,
) -> Result<(), ArgRefusal> {
    if depth > MAX_VALUE_DEPTH {
        return Err(ArgRefusal {
            pointer: crate::cold::text(pointer),
            declared_format: None,
            why: ArgWhy::DepthExceeded,
        });
    }
    inspect.work.nodes(|nodes| {
        expanded(inspect, schemas, nodes).map_err(|why| ArgRefusal {
            pointer: crate::cold::text(pointer),
            declared_format: None,
            why,
        })?;
        let unreadable = |pointer: &str| ArgRefusal {
            pointer: crate::cold::text(pointer),
            declared_format: None,
            why: ArgWhy::WorkExceeded,
        };
        if value.first() == Some(&b'{') {
            let object =
                busbar_plugin_sdk::spans::members(value, 0).ok_or_else(|| unreadable(pointer))?;
            let Some(first) = object.members.first() else {
                return Ok(());
            };
            let rules = object_rules(inspect, nodes);
            let mut name_schemas = Vec::new();
            name_schemas.extend(
                nodes
                    .iter()
                    .filter_map(|n| get(inspect.doc, *n, "propertyNames")),
            );
            let mut names = Vec::new();
            if !name_schemas.is_empty() {
                expanded(inspect, &name_schemas, &mut names).map_err(|why| {
                    pointer.push('/');
                    push_token(pointer, &first.key);
                    refusal(pointer, None, why)
                })?;
            }
            for member in &object.members {
                let k = member.key.as_str();
                let v = value
                    .get(member.value_start..member.value_end)
                    .ok_or_else(|| unreadable(pointer))?;
                let mark = pointer.len();
                pointer.push('/');
                push_token(pointer, k);
                inspect.work.nodes(|children| {
                    let key_trimmed = unwrapped(k);
                    let declared = !names.is_empty()
                        && judge_declared(inspect.doc, &names, key_trimmed, pointer, judge, scan)?;
                    if declared {
                        scan.strings_seen += 1;
                    } else if let Some(judged) = judge_undeclared(key_trimmed, judge) {
                        scan.undeclared_judged += 1;
                        judged.map_err(refused_at(pointer, None))?;
                    }
                    child_for_key(inspect, &rules, k, children)
                        .map_err(|why| refusal(pointer, None, why))?;
                    walk(children, v, pointer, depth + 1, judge, scan, inspect)
                })?;
                pointer.truncate(mark);
            }
            Ok(())
        } else if let Some(items) = elements(value) {
            let mut rules = Vec::with_capacity(nodes.len());
            rules.extend(nodes.iter().map(|n| ArrayRule::new(inspect.doc, *n)));
            for (i, v) in items.enumerate() {
                let mark = pointer.len();
                pointer.push('/');
                let _ = write!(pointer, "{i}");
                inspect.work.nodes(|children| {
                    for rule in &mut rules {
                        rule.select(inspect.doc, children);
                    }
                    walk(children, v, pointer, depth + 1, judge, scan, inspect)
                })?;
                pointer.truncate(mark);
            }
            Ok(())
        } else if value.first() == Some(&b'"') {
            let s = text_of(value).ok_or_else(|| unreadable(pointer))?;
            judge_string(inspect.doc, nodes, &s, pointer, judge, scan)?;
            if matches!(s.trim_start().as_bytes().first(), Some(b'[' | b'{'))
                && !only_strings(inspect.doc, nodes)
            {
                match json::parse::<Raw>(s.as_bytes()) {
                    Ok(inner) => {
                        return walk(
                            nodes,
                            inner.as_bytes(),
                            pointer,
                            depth + 1,
                            judge,
                            scan,
                            inspect,
                        );
                    }
                    Err(_) if types_container(inspect.doc, nodes) => {
                        return Err(refusal(pointer, None, ArgWhy::NoHost(excerpt(&s))));
                    }
                    Err(_) => {}
                }
            }
            Ok(())
        } else {
            Ok(())
        }
    })
}

fn refused_at<'p>(
    pointer: &'p str,
    declared_format: Option<&'p str>,
) -> impl FnOnce(ArgWhy) -> ArgRefusal + 'p {
    move |why| refusal(pointer, declared_format, why)
}

fn schema_types(doc: &[u8], node: Node, mut visit: impl FnMut(&str)) {
    let Some(span) = get(doc, node, "type") else {
        return;
    };
    if let Some(t) = text(doc, span) {
        visit(&t);
    } else {
        each_element(doc, span, |item| {
            if let Some(t) = text(doc, item) {
                visit(&t);
            }
        });
    }
}

fn only_strings(doc: &[u8], nodes: &[Node]) -> bool {
    let mut saw_type = false;
    let mut all_string = true;
    for &node in nodes {
        schema_types(doc, node, |t| {
            saw_type = true;
            if t != "string" {
                all_string = false;
            }
        });
    }
    saw_type && all_string
}

fn types_container(doc: &[u8], nodes: &[Node]) -> bool {
    let mut found = false;
    for &node in nodes {
        schema_types(doc, node, |t| {
            if matches!(t, "array" | "object") {
                found = true;
            }
        });
    }
    found
}

fn is_url_pad(c: char) -> bool {
    c.is_whitespace() || c.is_control() || c == '\u{feff}'
}

fn unwrapped(s: &str) -> &str {
    let s = s.trim_matches(is_url_pad);
    s.strip_prefix('<').map_or(s, |inner| {
        inner
            .strip_suffix('>')
            .unwrap_or(inner)
            .trim_matches(is_url_pad)
    })
}

fn judge_string(
    doc: &[u8],
    nodes: &[Node],
    s: &str,
    pointer: &str,
    judge: &mut Judge<'_>,
    scan: &mut ArgScan,
) -> Result<(), ArgRefusal> {
    scan.strings_seen += 1;
    let trimmed = unwrapped(s);
    if judge_declared(doc, nodes, trimmed, pointer, judge, scan)? {
        return Ok(());
    }
    if let Some(judged) = judge_undeclared(trimmed, judge) {
        scan.undeclared_judged += 1;
        return judged.map_err(refused_at(pointer, None));
    }
    Ok(())
}

/// Judge a string no format declares, when some URL reader would take it for a URL; `None` is prose.
fn judge_undeclared(s: &str, judge: &mut Judge<'_>) -> Option<Result<(), ArgWhy>> {
    if starts_with_http(s) {
        let url = opening_url(s).unwrap_or(s);
        return Some(judge_argument(Urlish::AbsoluteUrl, url, judge));
    }
    if let Some(found) = whatwg_host(s) {
        return Some(match found {
            Some(host) => judge_host(&host, judge)
                .and_then(|()| judge_rfc_authority(&whatwg_cleaned(s), judge)),
            None => Err(ArgWhy::NoHost(excerpt(s))),
        });
    }
    if !may_open_with_scheme(s) {
        return None;
    }
    let cleaned = whatwg_cleaned(s);
    let inner = nested_url(&cleaned)?;
    // `inner` opens with a special scheme or an authority, so this does not nest again.
    if starts_with_http(inner) {
        let url = opening_url(inner).unwrap_or(inner);
        return Some(judge_argument(Urlish::AbsoluteUrl, url, judge));
    }
    whatwg_host(inner).map(|found| match found {
        Some(host) => judge_host(&host, judge).and_then(|()| judge_rfc_authority(inner, judge)),
        None => Err(ArgWhy::NoHost(excerpt(s))),
    })
}

/// The URL that opens a sentence, when the text after it cannot belong to its authority.
///
/// A host holds no whitespace, so `https://example.com is down` is prose for every URL reader and
/// only its first word is a URL. Userinfo may hold whitespace: with an `@` in the authority the whole
/// text is judged.
fn opening_url(s: &str) -> Option<&str> {
    let cleaned = whatwg_cleaned(s);
    let (_, after) = cleaned.split_once("://")?;
    let authority = after.split(['/', '?', '#']).next()?;
    if authority.contains('@') || !authority.contains(char::is_whitespace) {
        return None;
    }
    let word = s.split_whitespace().next()?;
    Some(word.trim_end_matches([',', '.', ';', ':', '!', '?', ')', '\'', '"']))
}

fn scheme_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// The URL behind opaque scheme prefixes (`URL:http://h/`, `jar:http://h/x!/`): readers strip those
/// prefixes and dial what follows.
fn nested_url(cleaned: &str) -> Option<&str> {
    let mut rest = cleaned;
    let mut nested = false;
    loop {
        let (name, after) = rest.split_once(':')?;
        if !scheme_name(name) {
            return None;
        }
        if after.starts_with("//") || SPECIAL_SCHEMES.iter().any(|s| name.eq_ignore_ascii_case(s)) {
            return nested.then_some(rest);
        }
        nested = true;
        rest = unwrapped(after);
    }
}

/// Judge all declared destination formats; property names require explicit formats.
fn judge_declared(
    doc: &[u8],
    nodes: &[Node],
    text: &str,
    pointer: &str,
    judge: &mut Judge<'_>,
    scan: &mut ArgScan,
) -> Result<bool, ArgRefusal> {
    let mut declared = urlish_formats(doc, nodes).peekable();
    if declared.peek().is_none() {
        return Ok(false);
    }
    scan.declared_judged += 1;
    for (format, kind) in declared {
        judge_argument(kind, text, judge).map_err(refused_at(pointer, Some(&format)))?;
    }
    Ok(true)
}

/// WHATWG special schemes where `\` acts as `/` and authority ends at `/`, `\`, `?`, or `#`.
const SPECIAL_SCHEMES: [&str; 6] = ["http", "https", "ws", "wss", "ftp", "file"];

/// Extract a WHATWG-parsed host for undeclared URL detection (`Some(Some(host))` = host to judge,
/// `Some(None)` = unparseable authority to fail closed, `None` = not a URL).
fn whatwg_host(value: &str) -> Option<Option<String>> {
    if !may_open_with_scheme(value) {
        return None;
    }
    whatwg_host_read(value)
}

/// Fast pre-filter for an RFC 3986 scheme + `:` after WHATWG trimming/whitespace stripping,
/// avoiding allocation and URL parsing on ordinary prose.
fn may_open_with_scheme(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i] <= 0x1f || bytes[i] == b' ') {
        i += 1;
    }
    let mut opened = false;
    for &b in &bytes[i..] {
        match b {
            b':' => return opened,
            b'\t' | b'\n' | b'\r' => {}
            b if !opened => {
                if !b.is_ascii_alphabetic() {
                    return false;
                }
                opened = true;
            }
            b if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') => {}
            _ => return false,
        }
    }
    false
}

fn whatwg_host_read(value: &str) -> Option<Option<String>> {
    let cleaned = whatwg_cleaned(value);
    let special = special_scheme(&cleaned);
    let read = match special {
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("file") => match file_host(after) {
            FileHost::Path => return None,
            FileHost::Named(host) => Some(host),
            FileHost::Unread => None,
        },
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("ftp") => {
            joined(&["http:", after], busbar_plugin_sdk::net::parse_url)
                .ok()
                .map(|p| p.host)
        }
        _ => busbar_plugin_sdk::net::parse_url(value)
            .ok()
            .map(|p| p.host),
    };
    match read {
        Some(mut host) => {
            host.make_ascii_lowercase();
            Some(Some(host))
        }
        None => {
            let raw_url = !cleaned
                .chars()
                .any(|c| c.is_ascii_whitespace() || c.is_ascii_control());
            ((special.is_some() && raw_url) || opens_with_authority(&cleaned)).then_some(None)
        }
    }
}

fn special_scheme(cleaned: &str) -> Option<(&str, &str)> {
    let (scheme, after) = cleaned.split_once(':')?;
    SPECIAL_SCHEMES
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
        .then_some((scheme, after))
}

fn opens_with_authority(cleaned: &str) -> bool {
    cleaned
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme_name(scheme))
}

fn opens_with_scheme_slash(cleaned: &str) -> bool {
    cleaned
        .split_once(':')
        .is_some_and(|(scheme, after)| scheme_name(scheme) && after.starts_with(['/', '\\']))
}

enum FileHost {
    Path,
    Named(String),
    Unread,
}

/// WHATWG `file:` host rule: a host follows exactly two `/` or `\` slashes.
fn file_host(after: &str) -> FileHost {
    let mut chars = after.chars();
    let two_slashes = matches!(
        (chars.next(), chars.next()),
        (Some('/' | '\\'), Some('/' | '\\'))
    );
    if !two_slashes {
        return FileHost::Path;
    }
    let rest = chars.as_str();
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return FileHost::Path;
    }
    match joined(
        &["http://", authority, "/"],
        busbar_plugin_sdk::net::parse_url,
    ) {
        Ok(parts) => FileHost::Named(parts.host),
        Err(_) => FileHost::Unread,
    }
}

fn reference_host(value: &str) -> Option<Option<String>> {
    if let Some(found) = whatwg_host(value) {
        return Some(found);
    }
    let cleaned = whatwg_cleaned(value);
    let mut opening = cleaned.chars();
    let network_path = matches!(
        (opening.next(), opening.next()),
        (Some('/' | '\\'), Some('/' | '\\'))
    );
    if network_path {
        return joined(&["https:", &*cleaned], whatwg_host);
    }
    None
}

/// Prefix check on the whole trimmed string so URLs embedded in prose are not treated as bare URLs.
fn starts_with_http(v: &str) -> bool {
    v.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || v.get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

/// WHATWG preprocessing: trim C0 controls/spaces and strip ASCII tabs/CR/LF.
fn whatwg_cleaned(v: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = v.trim_matches(|c: char| c <= '\u{1f}' || c == ' ');
    if !trimmed.contains(['\t', '\n', '\r']) {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    let mut cleaned = String::with_capacity(trimmed.len());
    without_breaks(&mut cleaned, trimmed);
    std::borrow::Cow::Owned(cleaned)
}

fn without_breaks(into: &mut String, text: &str) {
    for c in text.chars() {
        if !matches!(c, '\t' | '\n' | '\r') {
            into.push(c);
        }
    }
}

fn http_scheme(cleaned: &str) -> bool {
    cleaned
        .split_once(':')
        .is_some_and(|(s, _)| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
}

fn judge_argument(kind: Urlish, value: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    match kind {
        Urlish::AbsoluteUrl => judge_absolute(value, judge),
        Urlish::Reference => {
            let value = unwrapped(value);
            let cleaned = whatwg_cleaned(value);
            // `file:/path`, `ftp:host`, and one-slash non-http schemes (`gopher:/127.0.0.1/`) are
            // absolute without `//`; only http(s) may pass.
            if opens_with_authority(&cleaned)
                || special_scheme(&cleaned).is_some()
                || opens_with_scheme_slash(&cleaned)
            {
                return judge_absolute(value, judge);
            }
            // `URL:http://h/` names an http(s) host only to a reader that strips the prefix.
            if nested_url(&cleaned).is_some() {
                return Err(ArgWhy::Scheme(excerpt(value)));
            }

            match reference_host(value) {
                Some(Some(host)) => judge_host(&host, judge),
                Some(None) => Err(ArgWhy::NoHost(excerpt(value))),
                None => Ok(()),
            }?;
            judge_rfc_authority(&cleaned, judge)
        }
        Urlish::Host => {
            let cleaned = whatwg_cleaned(value);
            // `ftp:/h/` is a URL to a WHATWG reader, not the host `ftp`.
            if cleaned.contains("://")
                || special_scheme(&cleaned).is_some()
                || nested_url(&cleaned).is_some()
            {
                return judge_absolute(value, judge);
            }
            judge_host(value, judge)?;
            joined(&["//", &*cleaned], |authority| {
                judge_rfc_authority(authority, judge)
            })
        }
    }
}

fn judge_absolute(url: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    let cleaned = whatwg_cleaned(url);
    if !http_scheme(&cleaned) {
        return Err(ArgWhy::Scheme(excerpt(url)));
    }

    judge_rfc_authority(&cleaned, judge)?;
    let host = if cleaned.contains("://") {
        extract_normalized_host(&cleaned)
    } else {
        busbar_plugin_sdk::net::parse_url(&cleaned)
            .ok()
            .map(|p| p.host)
    }
    .ok_or_else(|| ArgWhy::NoHost(excerpt(url)))?;
    judge_host(&host, judge)
}

fn judge_rfc_authority(cleaned: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    let rest = cleaned.strip_prefix("//").or_else(|| {
        cleaned
            .split_once(':')
            .and_then(|(_, after)| after.strip_prefix("//"))
    });
    if let Some(rest) = rest {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if authority.contains('\\') {
            let host = authority.rsplit('@').next().unwrap_or(authority);
            judge_host(strip_port(host), judge)?;
        }
    }
    Ok(())
}

fn judge_host(raw: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    let host = dial_host(raw).ok_or_else(|| ArgWhy::NoHost(excerpt(raw)))?;
    if host.contains(':') {
        joined(&["[", host.as_str(), "]"], |dest| {
            judge_dest(&host, dest, judge)
        })
    } else {
        judge_dest(&host, &host, judge)
    }
}

/// Judge `dest`, and also judge the WHATWG-parsed host if it differs.
fn judge_dest(host: &str, dest: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    ask(host, dest, judge)?;
    let Ok(parsed) = url::Host::parse(dest) else {
        let named = crate::cold::owned!("{host}");
        return Err(ArgWhy::NoHost(named));
    };
    let mut dialled = String::new();
    let _ = write!(dialled, "{parsed}");
    if dialled != dest {
        let bare = dialled
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&dialled);
        ask(bare, &dialled, judge)?;
    }
    Ok(())
}

fn joined<R>(parts: &[&str], f: impl FnOnce(&str) -> R) -> R {
    let mut text = String::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        text.push_str(part);
    }
    f(&text)
}

fn ask(host: &str, dest: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    let verdict = judge(dest);
    if verdict == Some(DEST_ALLOWED) {
        return Ok(());
    }
    let host = excerpt(host);
    match verdict {
        Some(DEST_ALLOWED) => Ok(()),
        Some(DEST_METADATA) => Err(ArgWhy::CloudMetadata(host)),
        Some(DEST_OBFUSCATED) => Err(ArgWhy::ObfuscatedHost(host)),
        Some(DEST_INTERNAL) => Err(ArgWhy::InternalHost(host)),
        Some(DEST_NO_HOST) => Err(ArgWhy::NoHost(host)),
        Some(DEST_UNRESOLVABLE) => Err(ArgWhy::Unresolvable(host)),
        Some(verdict) => Err(ArgWhy::Refused(host, verdict)),
        None => Err(ArgWhy::Unjudged(host)),
    }
}

/// Normalize host and map non-ASCII names via UTS-46, stripping any trailing root dot.
fn dial_host(raw: &str) -> Option<String> {
    let read = normalize_host(raw)?;
    if read.is_ascii() {
        return Some(read);
    }
    // Non-ASCII inputs must map to a new ASCII string; fail closed otherwise.
    let std::borrow::Cow::Owned(mut host) = url_host_to_ascii(&read).ok()? else {
        return None;
    };
    if host.ends_with('.') {
        host.pop();
    }
    (!host.is_empty() && host.is_ascii()).then_some(host)
}

/// Normalize a bare host via the URL parser, bracketing bare IPv6 literals.
fn normalize_host(raw: &str) -> Option<String> {
    if busbar_plugin_sdk::net::host_ip(raw).is_some_and(|ip| ip.is_ipv6()) {
        joined(&["https://[", raw, "]/"], extract_normalized_host)
    } else {
        joined(&["https://", raw, "/"], extract_normalized_host)
    }
}

/// Strip `:port` from an authority while keeping bracketed IPv6 intact.
fn strip_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((left, _)) if !left.contains(':') => left,
        _ => authority,
    }
}

/// Append an RFC 6901 JSON Pointer token (`~` -> `~0`, `/` -> `~1`).
fn push_token(pointer: &mut String, key: &str) {
    for c in key.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            c => pointer.push(c),
        }
    }
}

/// All declared URL-ish formats at this position; overlapping patterns apply together.
fn urlish_formats<'n>(
    doc: &'n [u8],
    nodes: &'n [Node],
) -> impl Iterator<Item = (std::borrow::Cow<'n, str>, Urlish)> + 'n {
    nodes.iter().filter_map(move |node| {
        let format = get(doc, *node, "format").and_then(|span| text(doc, span))?;
        let kind = urlish_kind(&format)?;
        Some((format, kind))
    })
}

fn urlish_kind(format: &str) -> Option<Urlish> {
    const KINDS: [(&str, Urlish); 9] = [
        ("uri-reference", Urlish::Reference),
        ("iri-reference", Urlish::Reference),
        ("hostname", Urlish::Host),
        ("idn-hostname", Urlish::Host),
        ("ipv4", Urlish::Host),
        ("ipv6", Urlish::Host),
        ("uri", Urlish::AbsoluteUrl),
        ("iri", Urlish::AbsoluteUrl),
        ("url", Urlish::AbsoluteUrl),
    ];
    KINDS
        .into_iter()
        .find_map(|(name, kind)| format.eq_ignore_ascii_case(name).then_some(kind))
}

/// Expand all subschemas applying at the same position (combinators, conditionals, dependents, refs).
/// Every branch is inspected regardless of runtime match; cycles stop once visited, unresolved refs refuse.
fn expanded(inspect: &Inspect<'_>, schemas: &[Node], out: &mut Vec<Node>) -> Result<(), ArgWhy> {
    let mut seen = std::collections::BTreeSet::new();
    expand_into(inspect, schemas, out, &mut seen, MAX_COMBINATOR_DEPTH)
}

const SAME_POSITION_LISTS: [&str; 3] = ["allOf", "anyOf", "oneOf"];
const SAME_POSITION_SINGLES: [&str; 3] = ["if", "then", "else"];
const SAME_POSITION_MAPS: [&str; 2] = ["dependentSchemas", "dependencies"];
const REFERENCES: [&str; 3] = ["$ref", "$dynamicRef", "$recursiveRef"];

fn expand_into(
    inspect: &Inspect<'_>,
    schemas: &[Node],
    out: &mut Vec<Node>,
    seen: &mut std::collections::BTreeSet<usize>,
    budget: usize,
) -> Result<(), ArgWhy> {
    let doc = inspect.doc;
    let references = inspect.references;
    for &node in schemas {
        if !is_object(doc, node) || !seen.insert(node.start) {
            continue;
        }
        if budget == 0 {
            return Err(ArgWhy::SchemaDepth);
        }
        out.push(node);
        inspect.work.nodes(|applied| {
            for key in SAME_POSITION_LISTS {
                if let Some(branches) = get(doc, node, key) {
                    each_element(doc, branches, |s| {
                        if is_object(doc, s) {
                            applied.push(s);
                        }
                    });
                }
            }
            for key in SAME_POSITION_SINGLES {
                if let Some(arm) = get(doc, node, key).filter(|s| is_object(doc, *s)) {
                    applied.push(arm);
                }
            }
            for key in SAME_POSITION_MAPS {
                if let Some(dependents) = get(doc, node, key) {
                    each_member(doc, dependents, |_, s| {
                        if is_object(doc, s) {
                            applied.push(s);
                        }
                    });
                }
            }
            for key in REFERENCES {
                if let Some(reference) = get(doc, node, key) {
                    let spelled = text(doc, reference);
                    let Some(target) = spelled
                        .as_deref()
                        .and_then(|spelled| references.resolve(doc, node, spelled))
                    else {
                        let named = match spelled.as_deref() {
                            Some(spelled) => excerpt(spelled),
                            None => crate::cold::owned!("non-string reference"),
                        };
                        return Err(ArgWhy::SchemaRef(named));
                    };
                    if is_object(doc, target) {
                        applied.push(target);
                    }
                    // Dynamic scope can select an outer anchor. Inspect every possible pinned
                    // override as well as the static target; never silently treat it as $ref.
                    if key == "$dynamicRef" {
                        let name = get(doc, target, "$dynamicAnchor").and_then(|s| text(doc, s));
                        if let Some(name) = name {
                            applied.extend(
                                references
                                    .dynamic
                                    .iter()
                                    .filter_map(|(anchor, schema)| {
                                        (*anchor == *name).then_some(*schema)
                                    })
                                    .filter(|s| is_object(doc, *s)),
                            );
                        }
                    } else if key == "$recursiveRef"
                        && get(doc, target, "$recursiveAnchor").is_some_and(|s| is_true(doc, s))
                    {
                        applied.extend(
                            references
                                .recursive
                                .iter()
                                .copied()
                                .filter(|s| is_object(doc, *s)),
                        );
                    }
                }
            }
            expand_into(inspect, applied, out, seen, budget - 1)
        })?;
    }
    Ok(())
}

/// Index only schema-bearing keywords (ignoring data keywords like `example`/`enum`).
/// Ambiguous identifiers within a resource scope refuse.
struct SchemaReferences {
    bases: BTreeMap<usize, std::sync::Arc<url::Url>>,
    resources: BTreeMap<String, Node>,
    anchors: BTreeMap<String, Node>,
    dynamic: Vec<(String, Node)>,
    recursive: Vec<Node>,
    identifier_bytes: usize,
    /// Schemas holding a reference whose target may lie under a member that is no schema keyword.
    referring: Vec<Node>,
}

impl SchemaReferences {
    fn new(doc: &[u8]) -> Result<Self, ArgWhy> {
        let root = Span::new(0, doc.len());
        let mut index = Self {
            bases: BTreeMap::new(),
            resources: BTreeMap::new(),
            anchors: BTreeMap::new(),
            dynamic: Vec::new(),
            recursive: Vec::new(),
            identifier_bytes: 0,
            referring: Vec::new(),
        };
        let base = url::Url::parse("https://schema.invalid/__pinned__/")
            .map(std::sync::Arc::new)
            .map_err(|_| ArgWhy::SchemaRef(crate::cold::owned!("schema base")))?;
        index
            .resources
            .insert(crate::cold::owned!("{}", base.as_str()), root);
        index.visit(doc, root, &base)?;
        // A pointer may name a schema under any member (`#/components/schemas/A`). Such a target is
        // read as a schema of the resource its pointer named, so its own references resolve too.
        while let Some(node) = index.referring.pop() {
            for key in REFERENCES {
                let Some(spelled) = get(doc, node, key).and_then(|span| text(doc, span)) else {
                    continue;
                };
                let Some(target) = index.resolve(doc, node, &spelled) else {
                    continue;
                };
                if index.bases.contains_key(&target.start) {
                    continue;
                }
                let Some(base) = index
                    .bases
                    .get(&node.start)
                    .and_then(|base| schema_uri(base, &spelled))
                    .map(without_fragment)
                else {
                    continue;
                };
                // A target that cannot be read as a schema stays unindexed: a reference inside it
                // refuses the argument that reaches it, not every call of the tool.
                let _ = index.visit(doc, target, &base);
            }
        }
        Ok(index)
    }

    fn charge_identifier(&mut self, bytes: usize) -> Result<(), ArgWhy> {
        self.identifier_bytes = self.identifier_bytes.saturating_add(bytes);
        if self.identifier_bytes > MAX_INSPECTION_WORK {
            return Err(ArgWhy::WorkExceeded);
        }
        Ok(())
    }

    fn insert_unique(
        map: &mut BTreeMap<String, Node>,
        key: String,
        node: Node,
    ) -> Result<(), ArgWhy> {
        if map.get(&key).is_some_and(|old| old.start != node.start) {
            return Err(ArgWhy::SchemaRef(excerpt(&key)));
        }
        map.insert(key, node);
        Ok(())
    }

    fn visit(
        &mut self,
        doc: &[u8],
        node: Node,
        parent: &std::sync::Arc<url::Url>,
    ) -> Result<(), ArgWhy> {
        let first = node.of(doc).first().copied();
        if first != Some(b'{') && !is_bool(doc, node) {
            return Ok(());
        }
        let mut base = parent.clone();
        let dollar_id = get(doc, node, "$id");
        let plain_id = get(doc, node, "id");
        if let (Some(a), Some(b)) = (dollar_id, plain_id) {
            if a.of(doc) != b.of(doc) {
                return Err(ArgWhy::SchemaRef(crate::cold::owned!(
                    "conflicting id and $id"
                )));
            }
        }
        if let Some(id) = dollar_id.or(plain_id) {
            let mut resolved = text(doc, id)
                .and_then(|id| schema_uri(parent, &id))
                .ok_or_else(|| {
                    ArgWhy::SchemaRef(crate::cold::owned!("invalid schema identifier"))
                })?;
            if resolved
                .fragment()
                .is_some_and(|fragment| !fragment.is_empty())
            {
                self.charge_identifier(resolved.as_str().len())?;
                Self::insert_unique(
                    &mut self.anchors,
                    crate::cold::owned!("{}", resolved.as_str()),
                    node,
                )?;
                // Legacy fragment identifiers name anchors, not separate resources.
                resolved.set_fragment(None);
                if resolved != **parent {
                    return Err(ArgWhy::SchemaRef(crate::cold::owned!(
                        "fragment identifier changes resource"
                    )));
                }
            } else {
                resolved.set_fragment(None);
                base = std::sync::Arc::new(resolved);
                self.charge_identifier(base.as_str().len().saturating_mul(2))?;
                Self::insert_unique(
                    &mut self.resources,
                    crate::cold::owned!("{}", base.as_str()),
                    node,
                )?;
            }
        }
        self.bases.insert(node.start, base.clone());
        for key in ["$anchor", "$dynamicAnchor"] {
            if let Some(anchor) = get(doc, node, key) {
                let name = text(doc, anchor)
                    .filter(|name| {
                        !name.is_empty()
                            && name
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
                    })
                    .ok_or_else(|| ArgWhy::SchemaRef(crate::cold::owned!("invalid anchor")))?;
                let mut address = (*base).clone();
                address.set_fragment(Some(&name));
                self.charge_identifier(address.as_str().len())?;
                Self::insert_unique(
                    &mut self.anchors,
                    crate::cold::owned!("{}", address.as_str()),
                    node,
                )?;
                if key == "$dynamicAnchor" {
                    self.dynamic.push((crate::cold::owned!("{name}"), node));
                }
            }
        }
        if get(doc, node, "$recursiveAnchor").is_some_and(|s| is_true(doc, s)) {
            self.recursive.push(node);
        }
        if REFERENCES.iter().any(|key| get(doc, node, key).is_some()) {
            self.referring.push(node);
        }
        let mut failed = None;
        for key in [
            "$defs",
            "definitions",
            "properties",
            "patternProperties",
            "dependentSchemas",
            "dependencies",
        ] {
            if let Some(map) = get(doc, node, key) {
                each_member(doc, map, |_, child| {
                    if failed.is_none() {
                        failed = self.visit(doc, child, &base).err();
                    }
                });
            }
        }
        for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
            if let Some(array) = get(doc, node, key) {
                each_element(doc, array, |child| {
                    if failed.is_none() {
                        failed = self.visit(doc, child, &base).err();
                    }
                });
            }
        }
        for key in [
            "not",
            "if",
            "then",
            "else",
            "contains",
            "propertyNames",
            "additionalProperties",
            "unevaluatedProperties",
            "additionalItems",
            "unevaluatedItems",
            "items",
            "contentSchema",
        ] {
            if let Some(child) = get(doc, node, key) {
                if child.of(doc).first() == Some(&b'[') {
                    if key == "items" {
                        each_element(doc, child, |child| {
                            if failed.is_none() {
                                failed = self.visit(doc, child, &base).err();
                            }
                        });
                    }
                } else if failed.is_none() {
                    failed = self.visit(doc, child, &base).err();
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn resolve(&self, doc: &[u8], node: Node, reference: &str) -> Option<Node> {
        let base = self.bases.get(&node.start)?;
        let address = schema_uri(base, reference)?;
        let fragment = percent_decoded(address.fragment().unwrap_or(""))?;
        let document = address.as_str().split('#').next().unwrap_or("");
        let resource = *self.resources.get(document)?;
        if fragment.is_empty() {
            return Some(resource);
        }
        if fragment.starts_with('/') {
            let within = resource.of(doc);
            let busbar_plugin_sdk::spans::Resolved::Found(found) =
                busbar_plugin_sdk::spans::resolve_pointer(within, &fragment)
            else {
                return None;
            };
            let target = Span::new(resource.start + found.start, resource.start + found.end);
            return (is_object(doc, target) || is_bool(doc, target)).then_some(target);
        }
        let mut anchored = address.clone();
        anchored.set_fragment(Some(fragment.as_ref()));
        self.anchors.get(anchored.as_str()).copied()
    }
}

fn without_fragment(mut address: url::Url) -> std::sync::Arc<url::Url> {
    address.set_fragment(None);
    std::sync::Arc::new(address)
}

/// Restrict WHATWG normalization to unambiguous URI spellings. The schema contract uses URI
/// references, so browser-only cleanup (backslashes, whitespace, encoded dot segments) refuses.
fn schema_uri(base: &url::Url, reference: &str) -> Option<url::Url> {
    if reference
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    percent_decoded(reference)?;
    let document = reference.split('#').next()?;
    if document
        .as_bytes()
        .windows(3)
        .any(|w| w.eq_ignore_ascii_case(b"%2e"))
    {
        return None;
    }
    if reference.starts_with('#') || reference.is_empty() {
        let mut address = base.clone();
        address.set_fragment(reference.strip_prefix('#'));
        return Some(address);
    }
    if let Ok(absolute) = url::Url::parse(reference) {
        // The artificial retrieval URI must never masquerade as a supplied resource.
        if absolute
            .as_str()
            .starts_with("https://schema.invalid/__pinned__/")
        {
            return None;
        }
        if matches!(absolute.scheme(), "http" | "https" | "ftp" | "ws" | "wss") {
            let authority = document
                .split_once("://")?
                .1
                .split('/')
                .next()?
                .split('?')
                .next()?;
            if !schema_authority(&absolute, authority) {
                return None;
            }
        } else if absolute.scheme() == "file" {
            return None;
        }
        return Some(absolute);
    }
    let joined = base.join(reference).ok()?;
    if let Some(network) = document.strip_prefix("//") {
        let authority = network.split('/').next()?.split('?').next()?;
        if !schema_authority(&joined, authority) {
            return None;
        }
    }
    Some(joined)
}

/// Reject browser host rewrites that are not URI host equivalence (numeric aliases, IDNA,
/// percent decoding). Schema identifiers are names, not destinations to dial.
fn schema_authority(address: &url::Url, authority: &str) -> bool {
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|end| &host_port[..=end])
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    address
        .host_str()
        .is_some_and(|parsed| parsed.eq_ignore_ascii_case(host))
}

fn percent_decoded(fragment: &str) -> Option<std::borrow::Cow<'_, str>> {
    let bytes = fragment.as_bytes();
    let strict = bytes.iter().enumerate().all(|(i, &b)| {
        b != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    });
    if !strict {
        return None;
    }
    percent_encoding::percent_decode(bytes).decode_utf8().ok()
}

struct ObjectRule<'a> {
    named: Option<Node>,
    patterns: Vec<(std::borrow::Cow<'a, str>, PatternSlot, Node)>,
    additional: Option<Node>,
    unevaluated: Option<Node>,
}

/// Bind the pattern slots once for the object. No cache lock is held while checking a
/// name, compiling a regex, walking a child, or calling the destination judge.
fn object_rules<'a>(inspect: &Inspect<'a>, nodes: &[Node]) -> Vec<ObjectRule<'a>> {
    let doc = inspect.doc;
    let mut read_guard = None;
    let mut rules = Vec::with_capacity(nodes.len());
    for &node in nodes {
        let mut patterns = Vec::new();
        if let Some(entries) = get(doc, node, "patternProperties") {
            each_member(doc, entries, |pattern, child| {
                let hit = read_guard
                    .get_or_insert_with(|| {
                        inspect
                            .patterns
                            .0
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                    })
                    .get(pattern.as_ref())
                    .map(std::sync::Arc::clone);
                let slot = match hit {
                    Some(found) => found,
                    None => {
                        read_guard = None;
                        inspect.patterns.insert_or_get(pattern.as_ref())
                    }
                };
                patterns.push((pattern, slot, child));
            });
        }
        rules.push(ObjectRule {
            named: get(doc, node, "properties"),
            patterns,
            additional: get(doc, node, "additionalProperties"),
            unevaluated: get(doc, node, "unevaluatedProperties").filter(|s| is_object(doc, *s)),
        });
    }
    rules
}

/// Named properties and every matching pattern apply together. Local coverage suppresses
/// this rule's additional and unevaluated fallback, including boolean schemas.
fn child_for_key(
    inspect: &Inspect<'_>,
    rules: &[ObjectRule<'_>],
    key: &str,
    out: &mut Vec<Node>,
) -> Result<(), ArgWhy> {
    let doc = inspect.doc;
    let matches = matching_key(&inspect.work, key);
    for rule in rules {
        let mut covered = false;
        if let Some(named) = rule.named.and_then(|props| member(doc, props.start, key)) {
            out.push(named);
            covered = true;
        }
        for (pattern, slot, child) in &rule.patterns {
            if matches(pattern, slot)? {
                out.push(*child);
                covered = true;
            }
        }
        if !covered {
            if let Some(extra) = rule.additional {
                if is_object(doc, extra) {
                    out.push(extra);
                }
            } else if let Some(extra) = rule.unevaluated {
                out.push(extra);
            }
        }
    }
    Ok(())
}

fn matching_key<'a>(
    work: &'a Work,
    key: &'a str,
) -> impl Fn(&str, &PatternSlot) -> Result<bool, ArgWhy> + 'a {
    let encoded = std::cell::OnceCell::new();
    move |pattern, slot| {
        let matcher = slot
            .get_or_init(|| {
                #[derive(serde::Serialize)]
                struct PatternSchema<'p> {
                    pattern: &'p str,
                }
                #[cfg(test)]
                counts::bump(&counts::PATTERN_COMPILES);
                if has_unicode_brace_escape(pattern) {
                    return None;
                }
                let mut bytes = work.pattern.try_borrow_mut().ok()?;
                bytes.clear();
                json::to_writer(&mut *bytes, &PatternSchema { pattern }).ok()?;
                json::SchemaCheck::new(&bytes).ok()
            })
            .as_ref()
            .ok_or(ArgWhy::SchemaPattern)?;
        let ready = *encoded.get_or_init(|| {
            #[cfg(test)]
            counts::bump(&counts::PATTERN_KEYS);
            let Ok(mut bytes) = work.key.try_borrow_mut() else {
                return false;
            };
            bytes.clear();
            json::to_writer(&mut *bytes, key).is_ok()
        });
        if !ready {
            return Err(ArgWhy::SchemaPattern);
        }
        let bytes = work.key.try_borrow().map_err(|_| ArgWhy::SchemaPattern)?;
        match matcher.validation_paths(&bytes) {
            Ok(()) => Ok(true),
            Err((_, schema_path)) if schema_path == "/pattern" => Ok(false),
            Err(_) => Err(ArgWhy::SchemaPattern),
        }
    }
}

/// SDK's ECMA-262 translator rewrites `\u` without 4 hex digits to literal `u` (Annex B),
/// which would silently non-match `\u{...}` instead of matching or failing closed.
fn has_unicode_brace_escape(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('u') if chars.as_str().starts_with('{') => return true,
                Some(_) => {}
                None => break,
            }
        }
    }
    false
}

struct Tuple<'a> {
    start: usize,
    items: crate::checks::Elements<'a>,
}

impl<'a> Tuple<'a> {
    fn at(doc: &'a [u8], node: Node) -> Option<Self> {
        Some(Self {
            start: node.start,
            items: elements(node.of(doc))?,
        })
    }

    fn next(&mut self) -> Option<Node> {
        let position = self.items.next_span()?;
        Some(Span::new(
            self.start + position.start,
            self.start + position.end,
        ))
    }
}

struct ArrayRule<'a> {
    contains: Option<Node>,
    prefix: Option<Tuple<'a>>,
    legacy: Option<Tuple<'a>>,
    tail: Option<Node>,
    unevaluated: Option<Node>,
}

impl<'a> ArrayRule<'a> {
    /// Advance the tuple readers alongside the argument, including boolean or malformed
    /// tuple entries whose presence determines which fallback is selected.
    fn new(doc: &'a [u8], node: Node) -> Self {
        let items = get(doc, node, "items");
        let legacy = items.and_then(|s| Tuple::at(doc, s));
        Self {
            contains: get(doc, node, "contains").filter(|s| is_object(doc, *s)),
            prefix: get(doc, node, "prefixItems").and_then(|s| Tuple::at(doc, s)),
            tail: if legacy.is_some() {
                get(doc, node, "additionalItems")
            } else {
                items
            },
            legacy,
            unevaluated: get(doc, node, "unevaluatedItems").filter(|s| is_object(doc, *s)),
        }
    }

    fn select(&mut self, doc: &[u8], out: &mut Vec<Node>) {
        out.extend(self.contains);
        let prefix = self.prefix.as_mut().and_then(Tuple::next);
        let legacy = self.legacy.as_mut().and_then(Tuple::next);
        let item = prefix.or(legacy).or(self.tail);
        out.extend(
            item.filter(|s| is_object(doc, *s) || is_bool(doc, *s))
                .or(self.unevaluated),
        );
    }
}

#[cfg(test)]
pub(crate) mod counts {
    use std::cell::Cell;

    thread_local! {
        pub(crate) static SCHEMA_WEIGHS: Cell<usize> = const { Cell::new(0) };
        pub(crate) static PATTERN_KEYS: Cell<usize> = const { Cell::new(0) };
        pub(crate) static PATTERN_COMPILES: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
        counter.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn get(counter: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
        counter.with(Cell::get)
    }
}

#[cfg(test)]
#[path = "tests/argguard_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/argguard_audit.rs"]
mod argguard_audit;
