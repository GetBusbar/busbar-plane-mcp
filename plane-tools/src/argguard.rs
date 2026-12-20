// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ARGUMENT HALF OF THE DISPATCH SSRF GUARD: a value-driven walk of `tools/call` arguments
//! against the pinned input schema, asking the host's one destination judge (`dest.judge`)
//! about every host they carry.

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

/// The `DEST_*` verdicts core's JUDGE answers with, in the walk's width.
const DEST_ALLOWED: u64 = plane::DEST_ALLOWED as u64;
const DEST_INTERNAL: u64 = plane::DEST_INTERNAL as u64;
const DEST_METADATA: u64 = plane::DEST_METADATA as u64;
const DEST_NO_HOST: u64 = plane::DEST_NO_HOST as u64;
const DEST_OBFUSCATED: u64 = plane::DEST_OBFUSCATED as u64;

/// THE HOST'S JUDGE, as the walk asks it: one host an argument names (an IPv6 literal bracketed,
/// as `dest.judge` reads a `host[:port]`), answered with the host's `DEST_*` verdict, or `None`
/// when the host gave none (the value is then refused: fail closed).
pub type Judge<'a> = dyn FnMut(&str) -> Option<u64> + 'a;

/// How deep into the ARGUMENT value the walk goes before refusing. Arguments arrive as already
/// parsed JSON, so this is a floor under stack safety rather than the primary bound; exceeding it
/// is a refusal instead of a truncation, because a walk that silently stops is a walk that reports
/// "nothing found" on the one document built to make it stop.
const MAX_VALUE_DEPTH: usize = 64;

/// How far the SCHEMA-side expansion follows `allOf`/`anyOf`/`oneOf` nesting. Bounded separately
/// from the value depth because a pinned schema can nest combinators independently of how deep the
/// arguments go.
const MAX_COMBINATOR_DEPTH: usize = 8;

/// What a URL-ish format says the value IS, which decides how it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Urlish {
    /// An absolute URL. A non-`http(s)` scheme is refused; `file:`, `gopher:` and friends are
    /// refused by absence rather than by a list somebody has to maintain.
    AbsoluteUrl,
    /// A URI reference, which may legitimately be relative. A relative reference names no host and
    /// is admissible; a scheme-relative `//host/path` names one and is judged.
    Reference,
    /// A bare host: `hostname`, `idn-hostname`, `ipv4`, `ipv6`.
    Host,
}

/// Why one argument value was refused. Each arm names the offending value, because a refusal an
/// operator cannot diagnose is a refusal an operator disables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgWhy {
    /// An absolute-URL field carrying something that is not `http(s)`.
    Scheme(String),
    /// The value has no host component to judge.
    NoHost(String),
    /// `dest.judge` answered `DEST_METADATA`: a cloud-metadata endpoint, by name, address or the
    /// deployment's own list. Refused unconditionally.
    CloudMetadata(String),
    /// `dest.judge` answered `DEST_OBFUSCATED`: an alternate IPv4 encoding (`2130706433`,
    /// `0x7f000001`, `127.1`) that a resolver expands but a canonical IP-literal check misses.
    ObfuscatedHost(String),
    /// `dest.judge` answered `DEST_INTERNAL`: an internal host the egress rules do not admit here.
    InternalHost(String),
    /// `dest.judge` refused the host with another `DEST_*` verdict.
    Refused(String, u64),
    /// The host gave no verdict (it serves no `dest.judge`, or the judgement failed).
    Unjudged(String),
    /// The argument nested deeper than the walk will follow.
    DepthExceeded,
    /// A schema property pattern could not be compiled or reliably evaluated.
    SchemaPattern,
    /// The combined schema and argument inspection exceeds the per-call work bound.
    WorkExceeded,
    /// A schema combinator nested beyond the inspection budget.
    SchemaDepth,
    /// A schema reference (`$ref`, `$dynamicRef`, `$recursiveRef`) that does not resolve inside the
    /// pinned schema, so what it declares cannot be inspected.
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
                "`{h}` is an internal address; a host a tool argument names is never admitted to a \
                 private, loopback or link-local address, whatever the deployment allows (only \
                 operator-configured destinations may be private)"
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

/// ONE REFUSED ARGUMENT, located precisely. The pointer is an RFC 6901 JSON Pointer into the
/// arguments, so an operator reading the refusal is told WHICH field of a nested document was the
/// problem rather than being handed the document back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgRefusal {
    /// Full RFC 6901 pointer, e.g. `/delivery/callbacks/1`. The displayed diagnostic abbreviates long paths.
    pub pointer: String,
    /// The schema-declared format that put this field in scope, or `None` when the field was
    /// caught by the undeclared `http(s)://` detector.
    pub declared_format: Option<String>,
    /// Why the value was refused.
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

/// WHAT THE WALK ACTUALLY VISITED. Returned on success so a caller can assert a non-zero floor: a
/// walker that finds nothing refuses nothing and passes every test, which is the false-green shape
/// this check exists to avoid being.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgScan {
    /// String values or property names judged under a destination format in the pinned schema.
    pub declared_judged: usize,
    /// String values judged because the value itself is a URL naming a host (it began `http://`
    /// or `https://`, or a WHATWG reader reads it as one) while the schema declared no URL-ish
    /// format there.
    pub undeclared_judged: usize,
    /// Every string value visited and every property name with a declared destination format.
    pub strings_seen: usize,
}

/// THE ENTRY POINT: walk `arguments` against the PINNED `schema` and refuse on the first
/// inadmissible value.
///
/// Fails on the first refusal rather than collecting all of them, because the call is refused
/// either way and the operator's question is "why was this refused", which one named field answers.
/// Every host found is asked of `judge` ([`Judge`]).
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

/// THE GUARD ON A CALLER'S `inputResponses` (the bytes they are written as): every string they carry
/// is judged as the guard judges an argument against a schema that declares nothing.
///
/// # Errors
///
/// As [`guard_planned`].
pub fn guard_responses(
    responses: &[u8],
    judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    const NOTHING: &[u8] = b"null";
    guard_written(&SchemaPlan::new(NOTHING), NOTHING, responses, judge)
}

/// THE SCHEMA HALF OF THE GUARD, built once per pinned schema: its inspection weight, its resource
/// index (identifiers, anchors, references) and the `patternProperties` expressions compiled so far.
/// A tool's plan lives as long as its catalogue generation
/// ([`crate::catalogue::ToolEntry::schema_plan`]); a new generation is a new catalogue, and the old
/// plans drop with it. Only the schema is planned: every call still walks its own arguments, and
/// still asks the host of every host they carry.
pub struct SchemaPlan {
    /// The schema's inspection weight, or why the schema alone already exceeds the budget.
    weight: Result<Weight, ArgWhy>,
    /// The schema's resource index, or why its identifiers cannot be indexed (read only once the
    /// weight passed and the arguments fit the budget, as before).
    references: Result<SchemaReferences, ArgWhy>,
    /// Each distinct `patternProperties` expression a walk has reached, compiled once.
    patterns: Patterns,
}

impl SchemaPlan {
    /// The plan of the schema written as `doc`.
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

/// Each distinct `patternProperties` expression, compiled once when a walk first reaches it (an
/// expression that does not compile is kept as `None`, and still refuses only when a key reaches
/// it). Keyed by the expression, so an entry answers the same for any schema that names it.
#[derive(Default)]
struct Patterns(std::sync::Mutex<BTreeMap<String, PatternSlot>>);

/// Shared by every occurrence of the same expression, including a failed compilation.
type PatternSlot = std::sync::Arc<std::sync::OnceLock<Option<json::SchemaCheck>>>;

/// [`guard`] with the schema half already planned: `plan` is [`SchemaPlan::new`] of `schema`.
///
/// # Errors
///
/// As [`guard`].
pub fn guard_planned(
    plan: &SchemaPlan,
    schema: &[u8],
    arguments: &Raw,
    judge: impl FnMut(&str) -> Option<u64>,
) -> Result<ArgScan, ArgRefusal> {
    guard_written(plan, schema, arguments.as_bytes(), judge)
}

/// The refusal that names no argument: a schema-side or work-bound defect.
fn refused_whole(why: ArgWhy) -> ArgRefusal {
    ArgRefusal {
        pointer: String::new(),
        declared_format: None,
        why,
    }
}

/// [`guard_planned`] over the schema and the arguments given as the bytes they are written as.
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
    // The pointer the walk builds as it descends: this guard call's, released with it.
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

/// The working buffers of ONE guard call: made with it, reused down the walk's levels, released
/// with it.
#[derive(Default)]
struct Work {
    /// The schema-node lists, one per nesting level in use.
    lists: std::cell::RefCell<Vec<Vec<Span>>>,
    /// The bytes a `patternProperties` expression is written into while compiling.
    pattern: std::cell::RefCell<Vec<u8>>,
    /// The bytes a property name is written into before the pattern engine reads it.
    key: std::cell::RefCell<Vec<u8>>,
}

impl Work {
    /// `f` over a cleared node list (one of this call's, or a new one while all are in use).
    fn nodes<R>(&self, f: impl FnOnce(&mut Vec<Span>) -> R) -> R {
        let spare = self.lists.borrow_mut().pop();
        let mut list = spare.unwrap_or_default();
        list.clear();
        let out = f(&mut list);
        self.lists.borrow_mut().push(list);
        out
    }
}

/// A schema node: where a value lies in the pinned schema's bytes.
type Node = Span;

/// The member `key` of the schema object `node`, where it lies (its last, as a tree keeps it).
fn get(doc: &[u8], node: Node, key: &str) -> Option<Node> {
    member(doc, node.start, key)
}

/// Bound the cross product before schema expansion, regex evaluation or reference searches.
/// References may search the entire schema, so their cost is included in the schema weight.
const MAX_INSPECTION_WORK: usize = 1_000_000;
/// What one value weighs against [`MAX_INSPECTION_WORK`]: its nodes (strings by length), the
/// reference keywords it holds, and the bytes of its `patternProperties` expressions.
#[derive(Clone, Copy, Debug, Default)]
struct Weight {
    nodes: usize,
    refs: usize,
    patterns: usize,
}

/// The [`Weight`] of the schema `doc`; `Err` where its depth or its nodes alone exceed the bound.
fn weigh(doc: &[u8]) -> Result<Weight, ArgWhy> {
    fn weight(doc: &[u8], node: Node, depth: usize, w: &mut Weight) -> Result<(), ArgWhy> {
        if depth > MAX_VALUE_DEPTH {
            return Err(ArgWhy::DepthExceeded);
        }
        let text_len = text(doc, node).map_or(0, |t| t.len());
        w.nodes = w.nodes.saturating_add(1 + text_len);
        if w.nodes > MAX_INSPECTION_WORK {
            return Err(ArgWhy::WorkExceeded);
        }
        let mut failed = None;
        if is_object(doc, node) {
            w.refs += REFERENCES
                .iter()
                .filter(|key| get(doc, node, key).is_some())
                .count();
            if let Some(p) = get(doc, node, "patternProperties").filter(|p| is_object(doc, *p)) {
                each_member(doc, p, |key, _| {
                    w.patterns = w.patterns.saturating_add(key.len());
                });
            }
            each_member(doc, node, |key, child| {
                if failed.is_some() {
                    return;
                }
                w.nodes = w.nodes.saturating_add(key.len());
                failed = if w.nodes > MAX_INSPECTION_WORK {
                    Some(ArgWhy::WorkExceeded)
                } else {
                    weight(doc, child, depth + 1, w).err()
                };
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

/// The node weight of `value` (the bytes it is written as), counted as [`weigh`] counts a tree's:
/// each node, a string by its length, an object's keys by theirs.
fn weigh_written(value: &[u8], depth: usize, nodes: &mut usize) -> Result<(), ArgWhy> {
    if depth > MAX_VALUE_DEPTH {
        return Err(ArgWhy::DepthExceeded);
    }
    let text = if value.first() == Some(&b'"') {
        text_of(value).map_or(0, |text| text.len())
    } else {
        0
    };
    *nodes = nodes.saturating_add(1 + text);
    if *nodes > MAX_INSPECTION_WORK {
        return Err(ArgWhy::WorkExceeded);
    }
    match value.first() {
        Some(b'{') => {
            // The wire scanner borrows one member at a time, including after the budget fails.
            let mut result = Ok(());
            busbar_plugin_sdk::spans::scan(value, 0, |member| {
                if result.is_err() {
                    return;
                }
                let Some(key) = text_of(member.raw_key) else {
                    result = Err(ArgWhy::WorkExceeded);
                    return;
                };
                *nodes = nodes.saturating_add(key.len());
                result = if *nodes > MAX_INSPECTION_WORK {
                    Err(ArgWhy::WorkExceeded)
                } else {
                    weigh_written(member.value().of(value), depth + 1, nodes)
                };
            })
            .ok_or(ArgWhy::WorkExceeded)?;
            result?;
        }
        Some(b'[') => {
            for child in elements(value).into_iter().flatten() {
                weigh_written(child, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether `arguments` may be walked against a schema of weight `schema`.
fn inspection_budget(schema: Weight, arguments: &[u8]) -> Result<(), ArgWhy> {
    let mut values = 0;
    weigh_written(arguments, 0, &mut values)?;
    let work = schema
        .nodes
        .saturating_mul(schema.refs + 1)
        .saturating_add(schema.patterns)
        .saturating_mul(values);
    if work > MAX_INSPECTION_WORK {
        Err(ArgWhy::WorkExceeded)
    } else {
        Ok(())
    }
}

/// The refusal of the string at `pointer`, naming the schema format that put it in scope.
fn refusal(pointer: &str, declared_format: Option<&str>, why: ArgWhy) -> ArgRefusal {
    let declared_format = declared_format.map(|f| crate::cold::owned!("{f}"));
    ArgRefusal {
        pointer: crate::cold::text(pointer),
        declared_format,
        why,
    }
}

const EXCERPT_BYTES: usize = 256;

/// A bounded diagnostic excerpt; do not copy hostile argument strings into errors wholesale.
/// Made only for a refusal.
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

/// The pinned schema, its resource index and the plan's compiled property patterns, for one walk.
struct Inspect<'a> {
    /// The pinned schema, as written.
    doc: &'a [u8],
    /// The pinned schema resource index.
    references: &'a SchemaReferences,
    /// Each distinct `patternProperties` expression, compiled once for the plan.
    patterns: &'a Patterns,
    /// This call's working buffers.
    work: Work,
}

/// The value-driven walk. The VALUE drives and the schema rides alongside, which is what lets the
/// undeclared detector see fields the schema never mentioned — a schema-driven walk cannot, by
/// construction, visit a field the schema omits.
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
                    if !names.is_empty()
                        && judge_declared(inspect.doc, &names, k.trim(), pointer, judge, scan)?
                    {
                        scan.strings_seen += 1;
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
            judge_string(inspect.doc, nodes, &s, pointer, judge, scan)
        } else {
            Ok(())
        }
    })
}

/// The refusal a failed judgement of the leaf at `pointer` becomes, naming the declared format.
fn refused_at<'p>(
    pointer: &'p str,
    declared_format: Option<&'p str>,
) -> impl FnOnce(ArgWhy) -> ArgRefusal + 'p {
    move |why| refusal(pointer, declared_format, why)
}

/// One string leaf: declared first, then the undeclared `http(s)://` detector. `nodes` is the
/// position's schema set already [`expanded`].
fn judge_string(
    doc: &[u8],
    nodes: &[Node],
    s: &str,
    pointer: &str,
    judge: &mut Judge<'_>,
    scan: &mut ArgScan,
) -> Result<(), ArgRefusal> {
    scan.strings_seen += 1;
    let trimmed = s.trim();
    if judge_declared(doc, nodes, trimmed, pointer, judge, scan)? {
        return Ok(());
    }
    if starts_with_http(trimmed) {
        scan.undeclared_judged += 1;
        return judge_argument(Urlish::AbsoluteUrl, trimmed, judge)
            .map_err(refused_at(pointer, None));
    }
    if let Some(found) = whatwg_host(s) {
        scan.undeclared_judged += 1;
        return match found {
            Some(host) => judge_host(&host, judge)
                .and_then(|()| judge_rfc_authority(&whatwg_cleaned(s), judge)),
            None => Err(ArgWhy::NoHost(excerpt(s))),
        }
        .map_err(refused_at(pointer, None));
    }
    Ok(())
}

/// Check all destination formats applied at this schema position. Only string values
/// take the additional undeclared-URL path; property names require an explicit declaration.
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

/// THE WHATWG SPECIAL SCHEMES: the six a WHATWG URL reader reads by the web rules (a backslash is a
/// slash, any run of slashes after the scheme is skipped, the authority ends at `/`, `\`, `?` or
/// `#`).
const SPECIAL_SCHEMES: [&str; 6] = ["http", "https", "ws", "wss", "ftp", "file"];

/// THE HOST A WHATWG URL READER FINDS IN `value`, read as a fetching client reads it, by the
/// contract's one URL reader (`busbar_plugin_sdk::net::parse_url`, the reader the host's own
/// destination guard reads with): leading and trailing C0 controls and spaces stripped, every tab
/// and newline removed, a backslash read as a slash under a special scheme and any run of slashes
/// after it skipped, the authority ended at `/`, `?`, `#` or `\`, the host percent-decoded.
/// All six WHATWG special schemes are read so: the contract reads `http`, `https`, `ws` and `wss`
/// itself, `ftp` is read as `http` is, and `file` by [`file_host`].
/// A host outside ASCII is judged as the punycode name a fetching client dials, as the client dials
/// it: `judge_host` maps every host it is handed through UTS-46 ([`dial_host`]).
/// `Some(Some(host))`: the value is a URL naming `host`, lower-cased. `Some(None)`: a URL no reader
/// accepts, refused rather than passed: it opens with any `scheme://`, or with a special scheme
/// and `:` and holds no ASCII whitespace or control character (a raw URL holds none, so prose such
/// as `http: the protocol` is not one), and no host could be read from it. `None`: it names no
/// host.
fn whatwg_host(value: &str) -> Option<Option<String>> {
    if !may_open_with_scheme(value) {
        return None;
    }
    whatwg_host_read(value)
}

/// Whether `value`, WHATWG-cleaned ([`whatwg_cleaned`]), opens with an RFC 3986 scheme and its `:`
/// (an ASCII letter, then letters, digits, `+`, `-` or `.`). Every reading [`whatwg_host_read`]
/// can answer other than `None` needs it: the contract's `parse_url` refuses a value without one
/// (`NoScheme`), every special scheme is one, and [`opens_with_authority`] asks for one before
/// `://` (the first `:` of a value whose first `:` is not the scheme's is no scheme character).
/// Cleaning never removes a `:`, so the scan stops at the first byte that settles it: prose (the
/// common string argument) at its first space, without the cleaned copy or a URL read.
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

/// [`whatwg_host`] read in full (the URL readers run).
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

/// The scheme of `cleaned` and what follows its `:`, when the scheme is a WHATWG special one (in any
/// case).
fn special_scheme(cleaned: &str) -> Option<(&str, &str)> {
    let (scheme, after) = cleaned.split_once(':')?;
    SPECIAL_SCHEMES
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
        .then_some((scheme, after))
}

/// Whether `cleaned` opens with an RFC 3986 scheme and `://`: a URL with an authority by its
/// spelling, whether or not a reader accepts the rest.
fn opens_with_authority(cleaned: &str) -> bool {
    cleaned.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    })
}

/// What a WHATWG reader finds after `file:`.
enum FileHost {
    /// No host: the value is a path (`file:/etc/x`, `file:///etc/x`).
    Path,
    /// The host the reader dials.
    Named(String),
    /// A host is spelled but no reader accepts it.
    Unread,
}

/// THE HOST OF A `file` URL, by the WHATWG file rule: a host follows only two slashes (either of
/// `/` and `\`), and runs to the next `/`, `\`, `?` or `#`; an empty one names no host.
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

/// THE HOST A `uri-reference` NAMES, under the WHATWG reading: an absolute one's own, or a relative
/// one resolved against a web base.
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

/// Whether the WHOLE value is an `http(s)` URL. Deliberately a prefix test on the whole trimmed
/// string rather than a search, so a URL merely mentioned inside free text does not make the whole
/// value one.
fn starts_with_http(v: &str) -> bool {
    v.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || v.get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

/// The WHATWG URL parser's first step, as a connecting stack applies it: leading and trailing C0
/// controls and spaces trimmed, then every tab, LF and CR removed (`ht\ttp://` is `http://`).
/// Borrowed unless a tab or newline sits inside the trimmed value.
fn whatwg_cleaned(v: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = v.trim_matches(|c: char| c <= '\u{1f}' || c == ' ');
    if !trimmed.contains(['\t', '\n', '\r']) {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    let mut cleaned = String::with_capacity(trimmed.len());
    without_breaks(&mut cleaned, trimmed);
    std::borrow::Cow::Owned(cleaned)
}

/// `text` written into `into` without its tabs, LFs and CRs.
fn without_breaks(into: &mut String, text: &str) {
    for c in text.chars() {
        if !matches!(c, '\t' | '\n' | '\r') {
            into.push(c);
        }
    }
}

/// Whether `cleaned` names the `http` or `https` scheme, in any case.
fn http_scheme(cleaned: &str) -> bool {
    cleaned
        .split_once(':')
        .is_some_and(|(s, _)| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
}

fn judge_argument(kind: Urlish, value: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    match kind {
        Urlish::AbsoluteUrl => judge_absolute(value, judge),
        Urlish::Reference => {
            let cleaned = whatwg_cleaned(value);
            if opens_with_authority(&cleaned) || http_scheme(&cleaned) {
                return judge_absolute(value, judge);
            }

            match reference_host(value) {
                Some(Some(host)) => judge_host(&host, judge),
                Some(None) => Err(ArgWhy::NoHost(excerpt(value))),
                None => Ok(()),
            }?;
            judge_rfc_authority(&cleaned, judge)
        }
        Urlish::Host => {
            if value.contains("://") || http_scheme(&whatwg_cleaned(value)) {
                return judge_absolute(value, judge);
            }
            judge_host(value, judge)?;
            joined(&["//", &*whatwg_cleaned(value)], |authority| {
                judge_rfc_authority(authority, judge)
            })
        }
    }
}

/// An absolute URL, read as a WHATWG parser reads it ([`whatwg_cleaned`]): the scheme allowlist,
/// then the host.
fn judge_absolute(url: &str, judge: &mut Judge<'_>) -> Result<(), ArgWhy> {
    let cleaned = whatwg_cleaned(url);
    if !http_scheme(&cleaned) {
        return Err(ArgWhy::Scheme(excerpt(url)));
    }

    let host = if cleaned.contains("://") {
        extract_normalized_host(&cleaned)
    } else {
        busbar_plugin_sdk::net::parse_url(&cleaned)
            .ok()
            .map(|p| p.host)
    }
    .ok_or_else(|| ArgWhy::NoHost(excerpt(url)))?;
    judge_host(&host, judge)?;
    judge_rfc_authority(&cleaned, judge)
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

/// The host, asked of the host's one judge (`dest.judge`):
/// the plane reads the host and holds no rule about it.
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

/// `host` asked of the judge as `dest`, then as the name a WHATWG host reader dials, when that
/// differs.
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

/// `f` over `parts`, written end to end into one text made for this reading and released after it.
fn joined<R>(parts: &[&str], f: impl FnOnce(&str) -> R) -> R {
    let mut text = String::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        text.push_str(part);
    }
    f(&text)
}

/// One host asked of the judge, its verdict rendered as the refusal.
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
        Some(verdict) => Err(ArgWhy::Refused(host, verdict)),
        None => Err(ArgWhy::Unjudged(host)),
    }
}

/// THE NAME A CONNECTING CLIENT DIALS for the host `raw`: read as a URL's host is read
/// ([`normalize_host`]), then, outside ASCII, mapped through UTS-46 by the contract's
/// `url_host_to_ascii`, with the one trailing root dot the
/// mapping can make dropped.
fn dial_host(raw: &str) -> Option<String> {
    let read = normalize_host(raw)?;
    if read.is_ascii() {
        return Some(read);
    }
    // A non-ASCII host is always mapped to a new name (only an ASCII one is handed back as it is).
    let std::borrow::Cow::Owned(mut host) = url_host_to_ascii(&read).ok()? else {
        return None;
    };
    if host.ends_with('.') {
        host.pop();
    }
    (!host.is_empty() && host.is_ascii()).then_some(host)
}

/// Normalize a bare host the same way a URL's host component is normalized, by routing it through
/// the same reader: an IPv6 literal is bracketed so the reader sees an authority rather than a
/// host:port, and everything else is passed as written.
fn normalize_host(raw: &str) -> Option<String> {
    if busbar_plugin_sdk::net::host_ip(raw).is_some_and(|ip| ip.is_ipv6()) {
        joined(&["https://[", raw, "]/"], extract_normalized_host)
    } else {
        joined(&["https://", raw, "/"], extract_normalized_host)
    }
}

/// Drop a `:port` suffix from an authority, leaving a bracketed IPv6 literal intact for
/// [`normalize_host`] to unwrap.
fn strip_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((left, _)) if !left.contains(':') => left,
        _ => authority,
    }
}

/// RFC 6901 token escaping: `~` becomes `~0` and `/` becomes `~1`, in that order, so a key
/// containing either cannot forge a different pointer than the one it is at.
/// The escaped token is written straight onto `pointer`, one character at a time.
fn push_token(pointer: &mut String, key: &str) {
    for c in key.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            c => pointer.push(c),
        }
    }
}

/// Every URL-ish `format` declared for this position, in declaration order. Overlapping property
/// patterns apply together, so a relative-reference declaration cannot mask a hostname declaration.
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

/// What a `format` keyword names, compared case-insensitively; `None` for one that is not URL-ish.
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

/// A schema node plus every subschema that applies at the SAME position, so a URL-ish format
/// hidden behind any of them is still found: the `allOf`/`anyOf`/`oneOf` branches, the
/// `if`/`then`/`else` arms, the `dependentSchemas` (and draft-7 `dependencies`) schemas, and the
/// target of every `$ref`/`$dynamicRef`/`$recursiveRef`, resolved inside the pinned resource index. Every arm counts,
/// whichever one a value would select, so a declaration cannot be hidden behind a condition. A node
/// is taken once, so a reference cycle ends instead of spending the budget; a reference that does
/// not resolve refuses ([`ArgWhy::SchemaRef`]) rather than leaving its declaration unread.
/// The nodes are appended to `out`.
fn expanded(inspect: &Inspect<'_>, schemas: &[Node], out: &mut Vec<Node>) -> Result<(), ArgWhy> {
    let mut seen = std::collections::BTreeSet::new();
    expand_into(inspect, schemas, out, &mut seen, MAX_COMBINATOR_DEPTH)
}

/// The keywords whose value is an array of subschemas applying at the same position.
const SAME_POSITION_LISTS: [&str; 3] = ["allOf", "anyOf", "oneOf"];

/// The keywords whose value is one subschema applying at the same position.
const SAME_POSITION_SINGLES: [&str; 3] = ["if", "then", "else"];

/// The keywords whose value maps a property name to a subschema applying at the same position.
const SAME_POSITION_MAPS: [&str; 2] = ["dependentSchemas", "dependencies"];

/// The keywords that name another schema to apply at the same position.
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

/// Index only schema-bearing keywords: example/default/enum objects are data, not resources.
/// All identifiers are unique within their resource scope. Ambiguity refuses the call. The index
/// holds where nodes lie in the schema's bytes, never the bytes, so it is built once per plan.
struct SchemaReferences {
    bases: BTreeMap<usize, std::sync::Arc<url::Url>>,
    resources: BTreeMap<String, Node>,
    anchors: BTreeMap<String, Node>,
    dynamic: Vec<(String, Node)>,
    recursive: Vec<Node>,
    identifier_bytes: usize,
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
        };
        // The pinned base, read for this index (one per tool's plan) and released with it.
        let base = url::Url::parse("https://schema.invalid/__pinned__/")
            .map(std::sync::Arc::new)
            .map_err(|_| ArgWhy::SchemaRef(crate::cold::owned!("schema base")))?;
        index
            .resources
            .insert(crate::cold::owned!("{}", base.as_str()), root);
        index.visit(doc, root, &base)?;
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

/// A URI fragment with its `%XX` escapes decoded; `None` for a malformed escape or a decoding that
/// is not UTF-8.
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
    let mut cache = None;
    let mut rules = Vec::with_capacity(nodes.len());
    for &node in nodes {
        let mut patterns = Vec::new();
        if let Some(entries) = get(doc, node, "patternProperties") {
            each_member(doc, entries, |pattern, child| {
                let cache = cache.get_or_insert_with(|| {
                    inspect
                        .patterns
                        .0
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                });
                let slot = match cache.get(pattern.as_ref()) {
                    Some(found) => found.clone(),
                    None => {
                        let slot = PatternSlot::default();
                        cache.insert(crate::cold::text(&pattern), slot.clone());
                        slot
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

/// One decoded key for all candidate expressions at this object position.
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

/// Detect an unescaped `\u{...}` Unicode code-point escape.
///
/// The SDK ECMA-262 translator rewrites any `\u` not followed by four hex digits to a literal `u`
/// (Annex B non-Unicode mode), which would silently turn `\u{...}` into an ordinary nonmatch
/// instead of matching the code point or failing closed.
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

/// Test-only occurrence counters: how many times the schema half of the guard ran, per test
/// thread.
#[cfg(test)]
pub(crate) mod counts {
    use std::cell::Cell;

    thread_local! {
        /// Weight walks of a pinned schema.
        pub(crate) static SCHEMA_WEIGHS: Cell<usize> = const { Cell::new(0) };
        /// Object member names converted for the pattern matcher.
        pub(crate) static PATTERN_KEYS: Cell<usize> = const { Cell::new(0) };
        /// `patternProperties` expressions compiled.
        pub(crate) static PATTERN_COMPILES: Cell<usize> = const { Cell::new(0) };
    }

    /// Count one occurrence on `counter`.
    pub(crate) fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
        counter.with(|c| c.set(c.get() + 1));
    }

    /// The occurrences counted on `counter` so far on this thread.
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
