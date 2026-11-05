// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELAYED CALL, pure: one `tools/call` from the caller's request to the far end's answer, in the
//! served engine's order and words. Three steps, each a function the door calls on one piece:
//!
//! 1. [`admit`]: the caller's request judged against the generation's catalogue and the caller's
//!    grants (the `admit` predicate the door binds to the kernel's entitlement service), in the
//!    engine's order — the name, its length, the tool, the grant, the approval, the mirrored
//!    `Mcp-Param-*` headers, the tasks gate, and the answers to busbar's own asks. A refusal is the
//!    engine's status, envelope and call-log line.
//! 2. [`outbound`]: the request bound for the member the kernel's walk picked, built by the client
//!    dialect's own builder ([`crate::client::jsonrpc::tools_call`]). The credential is not here:
//!    the kernel's auth binding adds it when it sends.
//! 3. [`settle`]: the far end's answer read as the engine reads it — the last event of a streamed
//!    answer, the JSON-RPC correlation, an upstream's ask judged against the operator's grants and
//!    relayed to the caller (busbar answers none itself, Law 11), and a result relayed as the
//!    upstream sent it — into the caller's answer and its call-log line.
//!
//! What is not here is the kernel's: the trust lifecycle (pin, sightings, demotion), the hook gate
//! and rewrite, the outbound credential, the breaker and the pool walk, the budget and the meter.

use std::borrow::Cow;
use std::ops::ControlFlow;

use crate::answer::{complete_typed, TASKS_EXTENSION_ID};
use crate::catalogue::{granted, ToolEntry};
use crate::checks::{decode_sentinel, member, text_member, text_of};
use crate::client::jsonrpc::{self as wire, AdvertisedCaps, RpcOutcome};
use crate::codec::wire_json::read_raw;
use crate::codec::RESULT_TYPE_COMPLETE;
use crate::codec::{
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_MISSING_CLIENT_CAPABILITY, CODE_REFUSED,
    CODE_UPSTREAM_UNAVAILABLE, CODE_URL_ELICITATION_REQUIRED, META_CLIENT_CAPABILITIES,
};
use crate::identity::{ServerId, ToolKey};
use crate::raw::Raw;
use crate::registry::Revision;
use serde::Serialize;

use crate::tool_arrival::Refusal;
use crate::tools_config::{
    McpServerDefCfg, SamplingBoundsCfg, TaskSupport, ToolsCfg, DEFAULT_MAX_INPUT_REQUIRED_ROUNDS,
};
use busbar_plugin_sdk::audit_vocab as vocab;
use busbar_plugin_sdk::fail::{fact, refused};
use busbar_plugin_sdk::plane::{self, RefusalRec};
use busbar_plugin_sdk::records::{tag as generic, FactRec, Records};

/// The `DISTRUST_*` verdicts core's TRUST answers with, in the verdict's width.
const DISTRUST_CHANGED: u64 = plane::DISTRUST_CHANGED as u64;
const DISTRUST_NONE: u64 = plane::DISTRUST_NONE as u64;
const DISTRUST_NOT_APPROVED: u64 = plane::DISTRUST_NOT_APPROVED as u64;
const DISTRUST_QUARANTINED: u64 = plane::DISTRUST_QUARANTINED as u64;
const DISTRUST_UNKNOWN_ITEM: u64 = plane::DISTRUST_UNKNOWN_ITEM as u64;
const DISTRUST_UNSIGHTED: u64 = plane::DISTRUST_UNSIGHTED as u64;

/// The audit reason of a call whose arguments the argument guard refused.
pub const REASON_TOOL_ARGUMENT_REFUSED: &str = "tool_argument_refused";

/// THE CEILING ON `params.name`, IN BYTES, checked before the per-call log opens: the name is
/// written verbatim into a durable, hash-chained record the instant any terminal fires, so an
/// oversized one is refused, and its log line and audit row hold only a bounded rendering of it
/// ([`bounded_name`]).
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// The call-log and audit reason of a call whose `params.name` is past [`MAX_TOOL_NAME_BYTES`].
pub(crate) const REASON_TOOL_NAME_TOO_LONG: &str = "tool_name_too_long";

/// How many bytes of an oversized name its log line and audit row keep.
const OVERSIZED_NAME_PREFIX_BYTES: usize = 64;

/// AN OVERSIZED NAME AS THE LOG AND THE AUDIT HOLD IT: its first
/// [`OVERSIZED_NAME_PREFIX_BYTES`] (cut at a character boundary) and its length, a rendering no
/// real tool name spells (`…` and the byte count), so the refusal is on the record without the
/// record holding what the ceiling exists to keep out of it.
fn bounded_name(name: &str) -> String {
    let mut end = OVERSIZED_NAME_PREFIX_BYTES.min(name.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let rendered: String = crate::cold::owned!("{}…[{} bytes]", &name[..end], name.len());
    rendered
}

/// The status of a successful answer.
const STATUS_OK: u32 = 200;
/// A malformed request.
const STATUS_BAD_REQUEST: u32 = 400;
/// A refusal by policy.
const STATUS_FORBIDDEN: u32 = 403;
/// Nothing there for this caller.
const STATUS_NOT_FOUND: u32 = 404;
/// The member could not be reached or verified for the call.
const STATUS_BAD_GATEWAY: u32 = 502;

/// The call-log reason of a call refused for a mirrored-header disagreement.
pub(crate) const REASON_CUSTOM_PARAM_MISMATCH: &str = "custom_param_mismatch";
/// The call-log reason of a `task_support: required` call from a caller that declared no tasks.
pub const REASON_TASKS_UNDECLARED: &str = "tasks_capability_undeclared";
/// The call-log reason of an answer naming an input busbar did not ask for.
pub const REASON_ANSWER_UNDECLARED: &str = "caller_ask_answer_undeclared";

/// ONE LINE OF THE PER-CALL LOG, as the call ended: what it named, what it resolved to, and how it
/// ended. `server` and `tool_digest` stay empty on a refusal that never reached a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallLine {
    /// The server the call resolved to.
    pub server: std::sync::Arc<str>,
    /// The published tool name, or the name the caller asked for before resolution.
    pub tool: std::sync::Arc<str>,
    /// The approved digest the call rode.
    pub tool_digest: String,
    /// `dispatched` or `refused`.
    pub outcome: &'static str,
    /// The reason token; empty on a plain dispatch.
    pub reason: Reason,
    /// The admin audit row the call writes as it ends; `None` for a refusal the served engine
    /// audited nothing for (a malformed request, a header that disagrees with its body).
    pub audit: Option<AuditRow>,
}

/// A CALL-LOG REASON TOKEN: always one of the plane's fixed words, so a line borrows it rather
/// than owning a copy. It reads, compares and prints as the word itself.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Reason(&'static str);

impl Reason {
    /// The word.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}

impl std::ops::Deref for Reason {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Debug for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.0, f)
    }
}

impl PartialEq<str> for Reason {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Reason {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for Reason {
    fn eq(&self, other: &String) -> bool {
        self.0 == other.as_str()
    }
}

/// The audit action of busbar's own ask of its caller (asked, or the answer refused).
pub const ACTION_CALLER_ASK: &str = "mcp.caller_ask";

/// ONE ADMIN AUDIT ROW, in the served engine's words: the action, the resource it names, and whether
/// the action was applied or rejected. The kernel writes it on its own audit chain under the
/// principal it verified (a `RECORD_AUDIT` write on the unit's answer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    /// The action word.
    pub action: &'static str,
    /// The resource it names.
    pub resource: String,
    /// `applied` (true) or `rejected` (false).
    pub applied: bool,
}

impl AuditRow {
    /// A `tools/call` decision on the tool `name`.
    #[must_use]
    pub fn tool(name: &str, applied: bool) -> Self {
        AuditRow {
            action: "mcp_tool.call",
            resource: crate::cold::owned!("mcp_tool:{name}"),
            applied,
        }
    }

    /// A task the caller cancelled.
    #[must_use]
    pub fn task_cancel(task_id: &str) -> Self {
        AuditRow {
            action: "mcp_task.cancel",
            resource: crate::cold::owned!("mcp_task:{task_id}"),
            applied: true,
        }
    }
}

impl CallLine {
    /// A refusal before the name resolved: audited as a rejected call of the name asked for.
    fn asked(name: &str, reason: &'static str) -> Self {
        CallLine {
            server: std::sync::Arc::from(""),
            tool: std::sync::Arc::from(name),
            tool_digest: String::new(),
            outcome: vocab::OUTCOME_REFUSED,
            reason: Reason(reason),
            audit: Some(AuditRow::tool(name, false)),
        }
    }

    /// A call that resolved to `entry`: audited applied only for a plain dispatch (a dispatch with a
    /// reason came back badly; a refusal never went).
    pub(crate) fn resolved(entry: &ToolEntry, outcome: &'static str, reason: &'static str) -> Self {
        CallLine {
            server: entry.server.clone(),
            tool: entry.namespaced.clone(),
            tool_digest: entry.schema_hash.clone().unwrap_or_default(),
            outcome,
            reason: Reason(reason),
            audit: Some(AuditRow::tool(
                &entry.namespaced,
                outcome == vocab::OUTCOME_DISPATCHED && reason.is_empty(),
            )),
        }
    }

    /// No audit row: a refusal the served engine audited nothing for.
    fn unaudited(mut self) -> Self {
        self.audit = None;
        self
    }

    /// The row is busbar's ask of its caller (`applied`: asked; rejected: its answer refused), on
    /// the same tool.
    fn asking(mut self, applied: bool) -> Self {
        if let Some(row) = &mut self.audit {
            row.action = ACTION_CALLER_ASK;
            row.applied = applied;
        }
        self
    }
}

/// A call admitted: the entry it resolved to and the arguments that go upstream.
#[derive(Debug, Clone, PartialEq)]
pub struct AdmittedCall {
    /// The catalogue entry, shared with the catalogue (its schemas are never copied for a call).
    pub entry: std::sync::Arc<ToolEntry>,
    /// The arguments, with any declared answers merged in, as written.
    pub arguments: crate::raw::Raw,
    /// Accepted operator answers carried into this call.
    pub operator_answers: Option<Raw>,
    /// The verified epoch of any retained operator roots answer.
    pub roots_epoch: Option<u64>,
    /// The caller's request id, as written.
    pub id: crate::raw::Raw,
    /// The caller's own `progressToken`, as written, when it asked for progress.
    pub progress_token: Option<crate::raw::Raw>,
    /// The client capabilities the caller declared (`_meta`): what an upstream's ask may be relayed
    /// to it for. As written.
    pub capabilities: crate::raw::Raw,
    /// The digest of the arguments AS THE CALLER SENT THEM (before any answer of busbar's own asks
    /// was merged): what a relayed ask's state is bound to.
    pub sent_digest: String,
    /// Untrusted initial upstream input, only without operator asks or presented state.
    /// It is never merged into arguments or treated as a redeemed continuation. As written.
    pub initial_input_responses: Option<crate::raw::Raw>,
    /// THE RETRY OF A RELAYED UPSTREAM ASK: the member that asked (the call goes back to it and no
    /// other) and the continuation it is sent (the caller's `inputResponses` and the upstream's own
    /// `requestState`, verbatim). `None` for every other call.
    pub relay: Option<Box<RelayedRetry>>,
}

/// A relayed ask's retry: where it goes and what it carries.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayedRetry {
    /// The registration that asked.
    pub member: std::sync::Arc<str>,
    /// The upstream round it answers.
    pub round: u32,
    /// `{inputResponses, requestState}`, the caller's answers and the upstream's state verbatim, as written.
    pub continuation: crate::raw::Raw,
}

/// What [`admit`] decided.
#[derive(Debug, Clone, PartialEq)]
pub enum Admission {
    /// The call goes to the far end.
    Go(AdmittedCall),
    /// The refusal and its call-log line, with an overlong name rendered within the log's bound.
    Refused(Refusal, Option<CallLine>),
    /// Busbar asks its own caller first: the `input_required` answer and the call-log line.
    Asked(Vec<u8>, CallLine),
}

/// A JSON-RPC error answer.
pub(crate) fn error(
    status: u32,
    id: &impl Serialize,
    code: i64,
    message: impl Into<Cow<'static, str>>,
    data: Option<crate::raw::Raw>,
) -> Refusal {
    Refusal {
        status,
        id: Some(crate::raw::Raw::of(id)),
        code,
        message: message.into(),
        data,
    }
}

/// The `data.reason` of an unavailable server's answer ([`exhausted`]).
pub const REASON_UPSTREAM_UNAVAILABLE: &str = "upstream_unavailable";

/// The `data` of an unavailable server's answer. Members in byte order.
#[derive(Serialize)]
struct UnavailableData<'a> {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<&'a str>,
}

/// THE EXHAUSTED WALK, RENDERED. Core's walk ended with no member left to carry the call (`P_EXHAUSTED`):
/// `bytes` are core's one REFUSAL, then the facts core states of the walk; the call was for `server` (when the
/// request named one), answered under the caller's `id`. Core's `R_NO_ROUTE` is an unavailable server: core's
/// status, [`CODE_UPSTREAM_UNAVAILABLE`] and `data` {`reason`, `server`, `retry_after_ms`}, the milliseconds those
/// of core's `FACT_RETRY_AFTER_S` and absent when core states no wait (the plane reads no clock and keeps no
/// breaker state). Core stamps `Retry-After` onto the head from the same wait. Any other refusal of core's is a
/// policy's: [`CODE_REFUSED`] in core's words, no `data`. It is an error, never a tool result with `isError`.
#[must_use]
pub fn exhausted(bytes: &[u8], server: Option<&str>, id: Option<crate::raw::Raw>) -> Refusal {
    let mut refusal: Option<(u32, u32, &[u8])> = None;
    let mut wait_s: Option<u64> = None;
    for rec in Records::new(bytes).flatten() {
        if rec.tag == plane::tag::REFUSAL && refusal.is_none() {
            refusal = rec
                .pod_tail::<RefusalRec>()
                .ok()
                .map(|(head, text)| (head.status, head.code, text));
        } else if rec.tag == generic::FACT {
            if let Ok(stated) = rec.pod::<FactRec>() {
                if stated.key == fact::FACT_RETRY_AFTER_S {
                    wait_s = Some(stated.value);
                }
            }
        }
    }
    let Some((status, code, text)) = refusal else {
        return Refusal {
            status: 503,
            id,
            code: CODE_REFUSED,
            message: Cow::Borrowed("the request could not be served"),
            data: None,
        };
    };
    let text = String::from_utf8_lossy(text);
    let status = status.clamp(400, 599);
    if code != refused::R_NO_ROUTE {
        return Refusal {
            status,
            id,
            code: CODE_REFUSED,
            message: crate::cold::owned!("{text}").into(),
            data: None,
        };
    }
    let message: String = match (server, wait_s) {
        (Some(server), Some(wait_s)) => crate::cold::owned!(
            "MCP server `{server}` is unavailable: {text}. Retry after {wait_s}s."
        ),
        (Some(server), None) => {
            crate::cold::owned!("MCP server `{server}` is unavailable: {text}.")
        }
        (None, Some(wait_s)) => {
            crate::cold::owned!("The MCP server is unavailable: {text}. Retry after {wait_s}s.")
        }
        (None, None) => crate::cold::owned!("The MCP server is unavailable: {text}."),
    };
    Refusal {
        status,
        id,
        code: CODE_UPSTREAM_UNAVAILABLE,
        message: message.into(),
        data: Some(crate::raw::Raw::of(&UnavailableData {
            reason: REASON_UPSTREAM_UNAVAILABLE,
            retry_after_ms: wait_s.map(|s| s.saturating_mul(1000)),
            server,
        })),
    }
}

/// A refusal's `data` when it carries only the audit reason.
#[derive(Serialize)]
struct ReasonData<'a> {
    reason: &'a str,
}

/// A catalogue refusal: `-32000` with the audit reason in `data`.
fn catalogue_refusal(
    status: u32,
    id: &impl Serialize,
    message: impl Into<Cow<'static, str>>,
    reason: &str,
) -> Refusal {
    error(
        status,
        id,
        CODE_REFUSED,
        message,
        Some(Raw::of(&ReasonData { reason })),
    )
}

/// The words of a tool the caller cannot reach: one sentence whether it does not exist or the
/// caller may not see it, so the catalogue does not leak what it hides.
fn not_exposed(name: &str) -> String {
    let sentence: String = crate::cold::owned!("`{name}` is not a tool this server exposes");
    sentence
}

/// The answer to a call the caller is not granted: `404`, the same
/// sentence an unknown tool gets (the catalogue does not leak what it hides), its audit reason
/// `not_granted` in `data`.
#[must_use]
pub fn not_granted(id: &impl Serialize, name: &str) -> Refusal {
    error(
        STATUS_NOT_FOUND,
        id,
        CODE_INVALID_PARAMS,
        not_exposed(name),
        Some(Raw::of(&ReasonData {
            reason: vocab::REASON_NOT_GRANTED,
        })),
    )
}

/// The client capabilities `params` (the bytes of a request's `params`) declares in `_meta`, as written.
fn capabilities_in(params: &[u8]) -> Raw {
    member(params, "_meta")
        .and_then(|m| member(m, META_CLIENT_CAPABILITIES))
        .map(Raw::from_written)
        .unwrap_or_default()
}

/// The client capabilities the caller declared in `params._meta`, as written (`null` when none).
#[must_use]
pub fn client_capabilities(params: Option<&Raw>) -> Raw {
    params.map_or_else(Raw::default, |p| capabilities_in(p.as_bytes()))
}

/// Whether the caller's `_meta` client capabilities declare the tasks extension.
#[must_use]
pub fn client_declares_tasks(capabilities: &Raw) -> bool {
    member(capabilities.as_bytes(), "extensions")
        .and_then(|e| member(e, TASKS_EXTENSION_ID))
        .is_some_and(|v| v != b"null")
}

/// The `data` of the missing-tasks refusal. Members in byte order.
#[derive(Serialize)]
struct TasksNotDeclared {
    reason: &'static str,
    #[serde(rename = "requiredCapabilities")]
    required_capabilities: RequiredCapabilities,
}

/// What the caller must add: the tasks extension.
#[derive(Serialize)]
struct RequiredCapabilities {
    extensions: RequiredExtensions,
}

/// `{"io.modelcontextprotocol/tasks": {}}`, the extension named by [`TASKS_EXTENSION_ID`].
struct RequiredExtensions;

impl Serialize for RequiredExtensions {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(TASKS_EXTENSION_ID, &crate::answer::Empty {})?;
        map.end()
    }
}

/// The `-32021` refusal of a request that needs the tasks extension the caller did not declare:
/// `400`, which `MissingRequiredClientCapabilityError` fixes, naming what to add.
#[must_use]
pub fn missing_tasks_capability(id: &impl Serialize) -> Refusal {
    let message: String = crate::cold::owned!(
        "This request needs the `{TASKS_EXTENSION_ID}` extension, and it was not declared in \
         `params._meta.io.modelcontextprotocol/clientCapabilities.extensions`. Declare it — \
         per session or on this one request — and retry."
    );
    error(
        STATUS_BAD_REQUEST,
        id,
        CODE_MISSING_CLIENT_CAPABILITY,
        message,
        Some(Raw::of(&TasksNotDeclared {
            reason: "tasks_extension_not_declared",
            required_capabilities: RequiredCapabilities {
                extensions: RequiredExtensions,
            },
        })),
    )
}

/// The pure dispatch's fallback refusal for a task verb after the extension gate. The served
/// door routes task verbs through `door_tasks::verb` before this fallback, resolving the caller's
/// task from the host's work and records.
#[must_use]
pub fn task_verb(id: &impl Serialize, params: Option<&Raw>) -> Refusal {
    if !client_declares_tasks(&client_capabilities(params)) {
        return missing_tasks_capability(id);
    }
    let message = match params
        .and_then(|p| member(p.as_bytes(), "taskId"))
        .and_then(text_of)
    {
        None => "`params.taskId` is required and must be a string.",
        Some(_) => "No task with that `taskId` exists for this caller.",
    };
    error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None)
}

/// SEP-2243: the first disagreement between a tool's `x-mcp-header` properties and the caller's
/// `Mcp-Param-*` headers, in the engine's words.
#[must_use]
pub fn custom_param_mismatch(
    entry: &ToolEntry,
    arguments: &Raw,
    header: &impl Fn(&str) -> Option<String>,
) -> Option<Cow<'static, str>> {
    if let Err(error) = crate::adapt::validate_param_annotations(entry.input_raw.as_ref()) {
        return Some(Cow::Borrowed(error));
    }
    // The grammar and the repeats are judged above, so every annotation met here is a valid,
    // distinct token.
    let refused = crate::adapt::for_each_annotation(
        entry.input_raw.as_ref(),
        arguments,
        true,
        |path, suffix, body| {
            let property = || path;
            let mut header_name = crate::cold::owned!("mcp-param-{suffix}");
            header_name.make_ascii_lowercase();
            let value = header(&header_name);
            let header_value = value.as_deref().map(str::trim);
            let refusal = match (header_value, body.as_deref()) {
                (None, None) => return ControlFlow::Continue(()),
                (None, Some(_)) => crate::cold::owned!(
                    "`{property}` carries an `x-mcp-header` annotation, so a request whose body \
                 sets it must also carry the `Mcp-Param-{suffix}` header. Without it an \
                 intermediary routes on a parameter it cannot see.",
                    property = property()
                ),
                (Some(_), None) => crate::cold::owned!(
                    "The `Mcp-Param-{suffix}` header is set but the body's `arguments.{property}` \
                 is absent or is not a string, an integer or a boolean, so there is nothing \
                 for it to mirror.",
                    property = property()
                ),
                (Some(header_value), Some(body)) => {
                    let Some(decoded) = decode_sentinel(header_value) else {
                        return ControlFlow::Break(crate::cold::owned!(
                        "The `Mcp-Param-{suffix}` header carries a `=?base64?…?=` sentinel whose \
                         contents are not valid Base64. It is refused rather than decoded \
                         leniently: two intermediaries that disagree about the same bytes are two \
                         different requests."
                    ));
                    };
                    if decoded != body {
                        crate::cold::owned!(
                            "The `Mcp-Param-{suffix}` header does not match the body's \
                         `arguments.{property}`.",
                            property = property()
                        )
                    } else {
                        return ControlFlow::Continue(());
                    }
                }
            };
            ControlFlow::Break(refusal)
        },
    );
    match refused {
        ControlFlow::Break(refusal) => Some(Cow::Owned(refusal)),
        ControlFlow::Continue(()) => None,
    }
}

/// THE KERNEL'S TRUST VERDICT ON ONE TOOL, as the plane read it from the trust book core hands the
/// request. The plane states facts and judges none: the verdict is `trust.serves`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// `trust.serves`'s answer for the tool's registration and trust key: [`DISTRUST_NONE`] (it
    /// serves) or the `DISTRUST_*` that refuses it.
    Verdict(u64),
}

/// The refusal reason of a tool the server does not offer (the catalogue's own word).
pub(crate) const REASON_UNKNOWN_TOOL: &str = "unknown_tool";

/// The refusal of a drifted tool (`CHANGED`, `QUARANTINED`) the admission let through only on a look
/// (VERIFY-ON-CALL): `None` for every other verdict. What sends nothing (a task parking on its next operator
/// round) never reaches that look, so it is refused here on the book's verdict as it stands.
pub(crate) fn drifted_refusal(
    id: &impl Serialize,
    entry: &ToolEntry,
    verdict: u64,
) -> Option<Admission> {
    if verdict != DISTRUST_CHANGED && verdict != DISTRUST_QUARANTINED {
        return None;
    }
    trust_answer(id, &entry.namespaced, entry, Trust::Verdict(verdict))
}

/// THE KERNEL'S VERDICT RENDERED in this dialect's words: `None` when it serves. An item the kernel
/// never sighted is not found (`404`, as a name the catalogue does not carry); one it knows and the
/// operator has not granted, and every other distrust, is refused (`403`).
fn trust_answer(
    id: &impl Serialize,
    name: &str,
    entry: &ToolEntry,
    trust: Trust,
) -> Option<Admission> {
    let server = &entry.server;
    let refused = |message: String, reason: &'static str| {
        Admission::Refused(
            catalogue_refusal(STATUS_FORBIDDEN, id, message, reason),
            Some(CallLine::resolved(entry, vocab::OUTCOME_REFUSED, reason)),
        )
    };
    let Trust::Verdict(code) = trust;
    Some(match code {
        DISTRUST_NONE => return None,
        DISTRUST_UNKNOWN_ITEM => Admission::Refused(
            catalogue_refusal(STATUS_NOT_FOUND, id, not_exposed(name), REASON_UNKNOWN_TOOL),
            Some(CallLine::resolved(
                entry,
                vocab::OUTCOME_REFUSED,
                REASON_UNKNOWN_TOOL,
            )),
        ),
        DISTRUST_NOT_APPROVED => {
            let message: String = crate::cold::owned!(
                "`{name}` is registered but has not been approved, so it does not serve"
            );
            Admission::Refused(
                catalogue_refusal(STATUS_FORBIDDEN, id, message, "not_approved"),
                Some(CallLine::resolved(
                    entry,
                    vocab::OUTCOME_REFUSED,
                    "not_approved",
                )),
            )
        }

        DISTRUST_CHANGED | DISTRUST_QUARANTINED => {
            let message: String = crate::cold::owned!(
                "MCP server `{server}` is quarantined, so it serves nothing; review its changes \
                 and approve it again"
            );
            refused(message, "quarantined")
        }
        DISTRUST_UNSIGHTED => {
            let message: String = crate::cold::owned!(
                "MCP server `{server}` has not been verified yet, so it serves nothing"
            );
            refused(message, "pending")
        }
        _ => {
            let message: String = crate::cold::owned!(
                "MCP server `{server}` is not one this door may trust, so it serves nothing"
            );
            refused(message, vocab::REASON_NOT_SERVING)
        }
    })
}

/// [`admit`], with THE KERNEL'S TRUST VERDICT: `trust` answers, for the named tool, what the
/// kernel's Approve said of it ([`Trust`], `trust.serves` over the tool's registration and trust
/// key after the door's re-fetch sighted it), rendered by [`trust_answer`]. `params` is the
/// request's `params` as the facade writes it, read in place.
pub fn admit_trusted<'a>(
    tool: impl FnOnce(&str) -> Option<&'a std::sync::Arc<ToolEntry>>,
    id: &impl Serialize,
    params: Option<&Raw>,
    header: &impl Fn(&str) -> Option<String>,
    admit: &impl Fn(&str, &str) -> bool,
    trust: &mut dyn FnMut(&ToolEntry) -> Trust,
    ask: &mut dyn FnMut(&ToolEntry, &str) -> crate::ask::AskDecision,
) -> Admission {
    let params = params.map(Raw::as_bytes);
    let Some(name) = params.and_then(|p| text_member(p, "name")) else {
        return Admission::Refused(
            error(
                STATUS_BAD_REQUEST,
                id,
                CODE_INVALID_PARAMS,
                "`params.name` is required and must be a string.",
                None,
            ),
            Some(CallLine::asked("", vocab::REASON_MALFORMED).unaudited()),
        );
    };
    let name: &str = &name;
    if name.len() > MAX_TOOL_NAME_BYTES {
        let message: String = crate::cold::owned!(
            "`params.name` is {} bytes, longer than the {MAX_TOOL_NAME_BYTES} this \
             deployment retains for a tool name. Refused; the per-call log and the audit \
             record a bounded rendering of it, never the name itself.",
            name.len()
        );
        return Admission::Refused(
            error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None),
            Some(CallLine::asked(
                &bounded_name(name),
                REASON_TOOL_NAME_TOO_LONG,
            )),
        );
    }

    let Some(entry) = tool(name) else {
        return Admission::Refused(
            not_granted(id, name),
            Some(CallLine::asked(name, REASON_UNKNOWN_TOOL)),
        );
    };
    if !granted(admit, &entry.server, &entry.namespaced) {
        return Admission::Refused(
            not_granted(id, name),
            Some(CallLine::asked(name, vocab::REASON_NOT_GRANTED)),
        );
    }

    if let Some(answer) = trust_answer(id, name, entry, trust(entry)) {
        return answer;
    }

    let line =
        |reason: &'static str| Some(CallLine::resolved(entry, vocab::OUTCOME_REFUSED, reason));
    let call =
        match crate::registry::read_tool_call(Revision::R2026_07_28, params.unwrap_or_default()) {
            Ok(call) => call,
            Err(error_path) => {
                let message = crate::cold::owned!("Invalid tool call parameter `{}`.", error_path);
                return Admission::Refused(
                    error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None),
                    line(vocab::REASON_MALFORMED).map(CallLine::unaudited),
                );
            }
        };
    let mut arguments = call.arguments.map_or_else(
        || Raw::from_written(b"{}"),
        |args| Raw::from_written(args.bytes()),
    );
    let sent_digest = crate::ask::digest_written(&arguments);
    if arguments.as_bytes().first() != Some(&b'{') {
        return Admission::Refused(
            error(
                STATUS_BAD_REQUEST,
                id,
                CODE_INVALID_PARAMS,
                "`params.arguments` must be an object when present.",
                None,
            ),
            line(vocab::REASON_MALFORMED).map(CallLine::unaudited),
        );
    }
    let header_mismatch = |message: Cow<'static, str>| {
        error(STATUS_BAD_REQUEST, id, CODE_HEADER_MISMATCH, message, None)
    };
    if let Some(message) = custom_param_mismatch(entry, &arguments, header) {
        return Admission::Refused(header_mismatch(message), line(REASON_CUSTOM_PARAM_MISMATCH));
    }
    let meta = params.and_then(|p| member(p, "_meta"));
    let capabilities = params.map_or_else(Raw::default, capabilities_in);
    if entry.task_support == TaskSupport::Required && !client_declares_tasks(&capabilities) {
        return Admission::Refused(missing_tasks_capability(id), line(REASON_TASKS_UNDECLARED));
    }

    let mut relay = None;
    let mut answered = None;
    let mut relayed_answers = None;
    let mut roots_epoch = None;
    // Busbar's own ask is bound to the digest of the arguments as sent: computed once, above.
    match ask(entry, &sent_digest) {
        crate::ask::AskDecision::Proceed => {}

        crate::ask::AskDecision::Answered(answers, epoch) => {
            roots_epoch = epoch;
            answered = Some(answers);
        }

        crate::ask::AskDecision::Relayed(leg, epoch) => {
            roots_epoch = epoch;
            if let Some(own) = &leg.answers {
                if let Some(merged) = merged(arguments.as_bytes(), own.as_bytes()) {
                    arguments = merged;
                }
            }
            relayed_answers = leg.answers;
            let continuation = Continuation {
                input_responses: call
                    .input_responses
                    .map(|v| Raw::from_written(v.json().bytes())),
                request_state: leg.state.as_ref().and_then(|s| text_of(s.as_bytes())),
            };
            relay = Some(Box::new(RelayedRetry {
                member: leg.member,
                round: leg.round,
                continuation: Raw::of(&continuation),
            }));
        }
        crate::ask::AskDecision::Refuse(refusal) => {
            return Admission::Refused(
                refusal.refusal(&entry.namespaced, id),
                line(refusal.audit_reason()).map(|l| l.asking(false)),
            );
        }
        crate::ask::AskDecision::Ask {
            round,
            request_state,
        } => {
            let body = entry
                .ask_caller
                .get(round as usize)
                .map_or_else(Vec::new, |cfg| {
                    crate::ask::input_required_result(id, cfg, &capabilities, &request_state)
                });
            return Admission::Asked(
                body,
                CallLine::resolved(
                    entry,
                    vocab::OUTCOME_REFUSED,
                    vocab::REASON_CALLER_ASK_PENDING,
                )
                .asking(true),
            );
        }
    }

    if let Some(responses) = &answered {
        let responses = busbar_plugin_sdk::spans::members(responses.as_bytes(), 0);
        let sealed = busbar_plugin_sdk::spans::members(arguments.as_bytes(), 0);
        if let Some(offending) = responses.iter().flat_map(|o| &o.members).find(|m| {
            !entry
                .ask_caller
                .iter()
                .any(|round| round.contains_key(m.key.as_str()))
                || sealed
                    .as_ref()
                    .is_some_and(|o| o.members.iter().any(|s| s.key == m.key))
        }) {
            let offending = &offending.key;
            let message: String = crate::cold::owned!(
                "the answer named `{offending}`, which is not one of the inputs `{}` \
                 requested — an answer may only supply what was asked for, and may never \
                 rewrite an argument the confirmation was shown for.",
                entry.namespaced
            );
            return Admission::Refused(
                catalogue_refusal(STATUS_NOT_FOUND, id, message, vocab::REASON_NOT_GRANTED),
                line(REASON_ANSWER_UNDECLARED),
            );
        }
        if let Some(answers) = answered.as_ref() {
            if let Some(merged) = merged(arguments.as_bytes(), answers.as_bytes()) {
                arguments = merged;
            }
        }
        if let Some(message) = custom_param_mismatch(entry, &arguments, header) {
            return Admission::Refused(
                header_mismatch(message),
                line(REASON_CUSTOM_PARAM_MISMATCH),
            );
        }
    }
    let initial_input_responses =
        if relay.is_none() && entry.ask_caller.is_empty() && call.request_state.is_none() {
            call.input_responses
                .map(|v| Raw::from_written(v.json().bytes()))
        } else {
            None
        };
    Admission::Go(AdmittedCall {
        entry: entry.clone(),
        arguments,
        id: Raw::of(id),
        progress_token: meta
            .and_then(|m| member(m, "progressToken"))
            .filter(|v| {
                v.len() <= PROGRESS_FRAME_MAX && crate::codec::wire_json::is_string_or_integer(v)
            })
            .map(Raw::from_written),
        capabilities,
        sent_digest,
        initial_input_responses,
        operator_answers: answered.or(relayed_answers),
        roots_epoch,
        relay,
    })
}

/// A relayed ask's retry carries, as `params` members: the caller's `inputResponses` as written and
/// the upstream's own `requestState`. Members in byte order.
#[derive(Serialize)]
struct Continuation<'a> {
    #[serde(rename = "inputResponses", skip_serializing_if = "Option::is_none")]
    input_responses: Option<Raw>,
    #[serde(rename = "requestState", skip_serializing_if = "Option::is_none")]
    request_state: Option<Cow<'a, str>>,
}

/// The object `base` with every member of the object `extra` set in it (an `extra` member replaces
/// a `base` member of the same name), written once through the facade: both are objects the facade
/// wrote, the result is one too. `None` when `extra` is not an object.
fn merged(base: &[u8], extra: &[u8]) -> Option<Raw> {
    let base_members = busbar_plugin_sdk::spans::members(base, 0)?;
    let extra_members = busbar_plugin_sdk::spans::members(extra, 0)?;
    Some(Raw::of(&Merged {
        base,
        base_members: &base_members,
        extra,
        extra_members: &extra_members,
    }))
}

/// The members of two objects as one map, the second's winning; the facade writes it in key order.
struct Merged<'a> {
    base: &'a [u8],
    base_members: &'a busbar_plugin_sdk::spans::Object,
    extra: &'a [u8],
    extra_members: &'a busbar_plugin_sdk::spans::Object,
}

impl Serialize for Merged<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error as _, SerializeMap as _};
        let mut map = serializer.serialize_map(None)?;
        for (bytes, members, other) in [
            (self.base, self.base_members, Some(self.extra_members)),
            (self.extra, self.extra_members, None),
        ] {
            for member in &members.members {
                if other.is_some_and(|other| other.last(&member.key).is_some()) {
                    continue;
                }
                let value = bytes
                    .get(member.value_start..member.value_end)
                    .ok_or_else(|| S::Error::custom("a member outside its object"))?;
                map.serialize_entry(&member.key, &crate::raw::RawJson(value))?;
            }
        }
        map.end()
    }
}

/// Answers admitted from the operator exchange, in their original map.
#[must_use]
pub fn own_answers(admitted: &AdmittedCall) -> Option<Raw> {
    admitted.operator_answers.clone()
}

/// The argument guard ([`crate::argguard`]) on an admitted call: the arguments that go out (the
/// caller's, with the operator-bounded answers merged) are walked against the tool's approved input
/// schema, and every URL or host they carry is asked of the host's ONE destination judge: `judge`
/// answers `dest.judge`'s verdict for the tool and the host,
/// `None` when it gave none.
pub fn judge_arguments(
    admission: Admission,
    judge: &mut dyn FnMut(&ToolEntry, &str) -> Option<u64>,
) -> Admission {
    let Admission::Go(admitted) = admission else {
        return admission;
    };
    let entry = &admitted.entry;
    let checked = crate::argguard::guard_planned(
        entry.schema_plan(),
        entry.guarded_schema(),
        &admitted.arguments,
        |dest| judge(entry, dest),
    )
    .map_err(|refused| ("arguments", refused))
    .and_then(|scan| {
        let continuation = admitted.relay.as_ref().map(|r| &r.continuation);
        let responses = continuation
            .and_then(|c| member(c.as_bytes(), "inputResponses"))
            .or_else(|| admitted.initial_input_responses.as_ref().map(Raw::as_bytes));
        if let Some(responses) = responses {
            crate::argguard::guard_responses(responses, |dest| judge(entry, dest))
                .map_err(|refused| ("inputResponses", refused))?;
        }
        Ok(scan)
    });
    match checked {
        Ok(_) => Admission::Go(admitted),
        Err((input, refused)) => {
            #[derive(Serialize)]
            struct Location {
                #[serde(skip_serializing_if = "Option::is_none")]
                pointer: Option<String>,
                reason: &'static str,
            }
            let data = Location {
                pointer: refused
                    .abbreviated_location()
                    .then(|| crate::cold::owned!("/{input}{}", refused.pointer)),
                reason: REASON_TOOL_ARGUMENT_REFUSED,
            };
            let message: String = crate::cold::owned!("{}", refused);
            Admission::Refused(
                error(
                    STATUS_FORBIDDEN,
                    &admitted.id,
                    CODE_REFUSED,
                    message,
                    Some(Raw::of(&data)),
                ),
                Some(CallLine::resolved(
                    entry,
                    vocab::OUTCOME_REFUSED,
                    REASON_TOOL_ARGUMENT_REFUSED,
                )),
            )
        }
    }
}

/// What busbar declares to `def`'s server for `admitted`'s call: each ask kind the operator lets the
/// server put to callers AND the caller declared it can answer (the ask is relayed, Law 11).
pub(crate) fn advertised(admitted: &AdmittedCall, def: &McpServerDefCfg) -> AdvertisedCaps {
    advertised_with_caps(admitted, def, None)
}

pub(crate) fn advertised_with_caps(
    admitted: &AdmittedCall,
    def: &McpServerDefCfg,
    session_caps: Option<&Raw>,
) -> AdvertisedCaps {
    let capabilities = session_caps.unwrap_or(&admitted.capabilities).as_bytes();
    let declares = |k: &str| member(capabilities, k).is_some_and(|v| v != b"null");
    AdvertisedCaps {
        roots: def.grants.roots && declares("roots"),
        sampling: def.grants.sampling && declares("sampling"),
        elicitation: def.grants.elicitation && declares("elicitation"),
        progress: admitted.progress_token.is_some(),
    }
}

/// A request-stage hook's rewrite, applied to a `tools/call`'s `params` (`project`'s `rewrite`: the
/// plane applies it in its own dialect and re-projects): `params` with its `arguments` replaced by
/// the last message's object, or `None` when the rewrite names none.
#[must_use]
pub fn rewritten(params: &Raw, rewrite: &[u8]) -> Option<Raw> {
    #[derive(serde::Deserialize)]
    struct Reply {
        messages: Vec<Raw>,
    }
    let reply: Reply = busbar_plugin_sdk::json::parse(rewrite).ok()?;
    let mut arguments: Option<Raw> = None;
    for message in &reply.messages {
        let message = message.as_bytes();
        let candidate = match member(message, "content") {
            Some(content) => content,
            None if member(message, "role").is_none() => message,
            None => {
                arguments = None;
                continue;
            }
        };
        arguments = match candidate.first() {
            Some(b'{') => Some(Raw::from_written(candidate)),
            Some(b'"') => text_of(candidate)
                .and_then(|text| busbar_plugin_sdk::json::parse::<Raw>(text.as_bytes()).ok())
                .filter(|parsed| parsed.as_bytes().first() == Some(&b'{')),
            _ => None,
        };
    }
    let arguments = arguments?;
    if params.as_bytes().first() != Some(&b'{') {
        return None;
    }
    let edit = [busbar_plugin_sdk::spans::Edit::Set(
        "arguments",
        Cow::Borrowed(arguments.as_bytes()),
    )];
    match busbar_plugin_sdk::spans::apply_top(params.as_bytes(), &edit) {
        Some(edited) => busbar_plugin_sdk::json::parse::<Raw>(&edited).ok(),
        None => Some(params.clone()),
    }
}

/// One request bound for the far end: the verb, the target path the kernel joins onto the
/// member's base URL, the dialect's head fields and the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCall {
    /// The verb.
    pub verb: &'static str,
    /// The target: the path (and query) of the member's registered URL.
    pub target: Cow<'static, str>,
    /// The head fields, lower-case names, in the order they are written.
    pub fields: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl crate::client::jsonrpc::Template for OutboundCall {
    fn rows(&self) -> &[(String, String)] {
        &self.fields
    }

    fn body(&self) -> &[u8] {
        &self.body
    }
}

impl OutboundCall {
    /// Rebind a locally generated HTTP operation before it enters an upstream session.
    /// Edit only the two correlation fields so application-owned bytes keep their spelling.
    pub(crate) fn bind_member_id(&mut self, id: &Raw) -> Option<()> {
        use crate::codec::wire_json::member as field;
        let at = field(&self.body, 0, "id")?;
        let progress = field(&self.body, 0, "params")
            .and_then(|p| field(&self.body, p.start, "_meta"))
            .and_then(|m| field(&self.body, m.start, "progressToken"))
            .filter(|s| s.of(&self.body) != b"null");
        let replace = |body: &mut Vec<u8>, span: busbar_plugin_sdk::spans::Span, bytes: &[u8]| {
            body.splice(span.start..span.end, bytes.iter().copied());
        };
        if let Some(progress) = progress {
            let token = Raw::of(&wire::ProgressToken(id));
            let mut edits = [(at, id.as_bytes()), (progress, token.as_bytes())];
            if at.start < progress.start {
                edits.swap(0, 1);
            }
            for (span, bytes) in edits {
                replace(&mut self.body, span, bytes);
            }
        } else {
            replace(&mut self.body, at, id.as_bytes());
        }
        Some(())
    }
}

/// The path and query of `url`: everything from the first `/` after the authority, or `/`; the
/// URL's own buffer cut down in place, no copy made.
pub(crate) fn into_path(mut url: String) -> String {
    if let Some(fragment) = url.find('#') {
        url.truncate(fragment);
    }
    let authority = url.find("://").map_or(0, |at| at + 3);
    match url[authority..].find(['/', '?']) {
        Some(at) if url[authority + at..].starts_with('/') => {
            url.replace_range(..authority + at, "")
        }
        Some(at) => url.replace_range(..authority + at, "/"),
        None => {
            url.clear();
            url.push('/');
        }
    }
    url
}

/// Parse `params._meta["io.modelcontextprotocol/logLevel"]` when present and valid.
#[must_use]
pub(crate) fn requested_log_level(params: Option<&Raw>) -> Option<crate::ir::Severity> {
    let meta = params.and_then(|p| member(p.as_bytes(), "_meta"))?;
    let raw = member(meta, crate::codec::META_LOG_LEVEL)?;
    let text = text_of(raw)?;
    crate::ir::Severity::parse(&text)
}

/// THE REQUEST FOR ONE ROUND to `member`'s registration `def` at `url`, with the continuation that
/// answers the previous round's ask.
#[cfg(test)]
#[must_use]
pub fn outbound(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    url: &str,
    round: u32,
    continuation: Option<&Raw>,
) -> Option<OutboundCall> {
    outbound_with_log(admitted, member, def, url, round, continuation, None)
}

/// THE REQUEST FOR ONE ROUND to `member`'s registration `def` at `url`, with the continuation that
/// answers the previous round's ask and an optional minimum log level.
#[cfg(test)]
#[must_use]
pub(crate) fn outbound_with_log(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    url: &str,
    round: u32,
    continuation: Option<&Raw>,
    log_level: Option<crate::ir::Severity>,
) -> Option<OutboundCall> {
    outbound_with_session(
        admitted,
        member,
        def,
        url,
        round,
        continuation,
        log_level,
        None,
    )
}

#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "passes caller session capabilities without changing call builder call sites"
)]
pub(crate) fn outbound_with_session(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    url: &str,
    round: u32,
    continuation: Option<&Raw>,
    log_level: Option<crate::ir::Severity>,
    session_caps: Option<&Raw>,
) -> Option<OutboundCall> {
    if url.is_empty() {
        return None;
    }
    let mut request = call_request(
        admitted,
        member,
        def,
        url,
        &wire::dispatch_request_id(round),
        continuation,
        log_level,
        session_caps,
    )?;

    crate::adapt::param_mirror(
        admitted.entry.input_raw.as_ref(),
        Some(&admitted.arguments),
        |suffix, text| request.headers.push_param(suffix, text),
    );
    Some(OutboundCall {
        verb: "POST",
        target: Cow::Owned(into_path(request.url)),
        fields: request.headers.into_rows(),
        body: request.body,
    })
}

/// The request for one round to a `transport: stdio` member: the same `tools/call` body, carrying `id` (the unit's own on the
/// child, `crate::tool_program::call_id`), sent as one message on the member's program; no head
/// field rides a pipe.
#[must_use]
pub fn outbound_program(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    continuation: Option<&Raw>,
    id: &impl Serialize,
) -> Option<OutboundCall> {
    if !def
        .transport
        .is_some_and(crate::tools_config::ServerTransport::spawns_child)
    {
        return None;
    }
    Some(OutboundCall {
        verb: "POST",
        target: Cow::Borrowed("/"),
        fields: Vec::new(),
        body: call_request(admitted, member, def, "", id, continuation, None, None)?.body,
    })
}

/// What a first round carries when the caller sent `inputResponses` with no ask of busbar's own.
#[derive(Serialize)]
struct InitialInput<'a> {
    #[serde(rename = "inputResponses")]
    input_responses: &'a Raw,
}

/// The `tools/call` request of `admitted` to `member` at `url`, under `id`.
#[expect(
    clippy::too_many_arguments,
    reason = "passes caller session capabilities without changing call builder call sites"
)]
fn call_request(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    url: &str,
    id: &impl Serialize,
    continuation: Option<&Raw>,
    log_level: Option<crate::ir::Severity>,
    session_caps: Option<&Raw>,
) -> Option<wire::OutboundRequest> {
    let key = ToolKey::new(ServerId::new(member).ok()?, &admitted.entry.tool).ok()?;
    let initial = admitted.initial_input_responses.as_ref().map(|responses| {
        Raw::of(&InitialInput {
            input_responses: responses,
        })
    });
    let mut request = wire::OutboundRequest::default();
    let advertise = advertised_with_caps(admitted, def, session_caps);
    wire::tools_call_id_with_log(
        &mut request,
        &wire::ToolsCall {
            url,
            key: &key,
            arguments: &admitted.arguments,
            request_id: &Raw::of(id),
            authorization: None,
            advertise,
            continuation: continuation.or(initial.as_ref()),
        },
        log_level,
    )
    .ok()?;
    let caps = session_caps.unwrap_or(&admitted.capabilities);
    let declared = crate::session::greeting::capabilities(
        caps,
        advertise,
        crate::revision::Revision::R2026_07_28,
    );
    request.body = crate::session::greeting::declare(request.body, &declared)?;
    Some(request)
}

/// A relayed call whose upstream leg failed before an answer (`reason`, in the previous release's
/// words): the caller is answered the upstream-failure result, the call log names it dispatched and
/// failed.
#[must_use]
pub fn upstream_failed(admitted: &AdmittedCall, reason: &str) -> Settled {
    failure_answer(
        admitted,
        reason,
        vocab::OUTCOME_DISPATCHED,
        vocab::REASON_UPSTREAM_FAILED,
    )
}

/// VERIFY-ON-CALL'S WORD on a call whose server was looked at before it went out: `None` when the trust book
/// serves the tool just sighted (`DISTRUST_NONE`), else the refusal and call-log line [`admit_trusted`] answers
/// for that verdict, in the same words. Nothing of a refused call is sent.
pub(crate) fn look_refusal(
    admitted: &AdmittedCall,
    verdict: u64,
) -> Option<(Refusal, Option<CallLine>)> {
    if verdict == DISTRUST_NONE {
        return None;
    }
    let entry: &ToolEntry = &admitted.entry;
    let trust = Trust::Verdict(verdict);
    Some(
        match trust_answer(&admitted.id, &entry.namespaced, entry, trust) {
            Some(Admission::Refused(refusal, line)) => (refusal, line),
            // Every verdict but DISTRUST_NONE is a refusal; anything else still refuses.
            _ => look_failed(admitted, "the trust book did not serve the tool"),
        },
    )
}

/// A call whose server's live tool list could not be read or sighted before it went out (`why`): it fails as
/// an upstream failure, refused with nothing of it sent (fail closed, docs/mcp.md "The trust lifecycle").
pub(crate) fn look_failed(admitted: &AdmittedCall, why: &str) -> (Refusal, Option<CallLine>) {
    refused_before_dispatch(admitted, unverified(&admitted.entry, why))
}

/// The words of a call refused because its server could not be verified before it went out (`why`).
fn unverified(entry: &ToolEntry, why: &str) -> String {
    crate::cold::owned!(
        "MCP server `{}` could not be verified before the call ({why}), so the call was not sent",
        entry.server
    )
}

/// A protocol failure before a member receives its tool call, including the refused call's audit row.
pub(crate) fn refused_before_dispatch(
    admitted: &AdmittedCall,
    message: String,
) -> (Refusal, Option<CallLine>) {
    refused_unsent(admitted, message, vocab::REASON_UPSTREAM_FAILED)
}

/// A call refused before dispatch, `502`: `reason` is its `data.reason` and its call-log reason, and the audit
/// row is the refused call's own (its tool, rejected).
fn refused_unsent(
    admitted: &AdmittedCall,
    message: String,
    reason: &'static str,
) -> (Refusal, Option<CallLine>) {
    (
        catalogue_refusal(STATUS_BAD_GATEWAY, &admitted.id, message, reason),
        Some(CallLine::resolved(
            &admitted.entry,
            vocab::OUTCOME_REFUSED,
            reason,
        )),
    )
}

/// The `data.reason` and call-log reason of a call refused because its member speaks only the `2024-11-05`
/// transport and the call's credential is asked for a per-caller scope: core's held event stream carries no
/// scope, so the plane holds none and sends nothing (docs/mcp.md "Known limits in 1.6.0"). Counted on
/// `mcp_legacy_transport_unscopable_total{server}` ([`crate::describe::count_legacy_unscopable`]).
pub(crate) const REASON_LEGACY_TRANSPORT_UNSCOPABLE: &str = "legacy_transport_unscopable";

/// Why such a call is refused, and why such a listing fails its sighting. It names the transport and the scope's
/// kind only: nothing of the caller's credential or of the scope's value.
pub(crate) const LEGACY_TRANSPORT_UNSCOPABLE: &str =
    "this member's 2024-11-05 transport cannot carry a per-caller credential scope";

/// The refusal of a call on such a member (`looked`: its look, whose sighting failed so, is what refused it),
/// `502` under [`REASON_LEGACY_TRANSPORT_UNSCOPABLE`]. The sentence names the operator's server name only.
pub(crate) fn legacy_unscopable(
    admitted: &AdmittedCall,
    looked: bool,
) -> (Refusal, Option<CallLine>) {
    let message = if looked {
        unverified(&admitted.entry, LEGACY_TRANSPORT_UNSCOPABLE)
    } else {
        crate::cold::owned!(
            "MCP server `{}`: {LEGACY_TRANSPORT_UNSCOPABLE}",
            admitted.entry.server
        )
    };
    refused_unsent(admitted, message, REASON_LEGACY_TRANSPORT_UNSCOPABLE)
}

/// The upstream-failure tool error, `200`, logged under `outcome` and `why`.
fn failure_answer(
    admitted: &AdmittedCall,
    reason: &str,
    outcome: &'static str,
    why: &'static str,
) -> Settled {
    Settled::Answer {
        status: STATUS_OK,
        body: complete_typed(
            &admitted.id,
            &upstream_failure_result(&admitted.entry.server, reason),
        ),
        line: CallLine::resolved(&admitted.entry, outcome, why),
    }
}

/// The payload of the last event, for the event-stream parser's tests.
#[cfg(test)]
fn last_sse_data(raw: &[u8]) -> Cow<'_, [u8]> {
    match String::from_utf8_lossy(raw) {
        Cow::Borrowed(text) => match event_stream_events(text).last() {
            Some(Cow::Owned(joined)) => Cow::Owned(joined.into_bytes()),
            Some(Cow::Borrowed(data)) => Cow::Borrowed(data.as_bytes()),
            None => Cow::Borrowed(&[]),
        },
        Cow::Owned(text) => {
            let found = Found::of(&text, event_stream_events(&text).last());
            Cow::Owned(found.into_bytes(text))
        }
    }
}

/// Where the chosen event of a stream's text is: a slice of the text itself, or the joined data of a
/// multi-line event (which is its own string already).
enum Found {
    At(usize, usize),
    Joined(String),
    Nothing,
}

impl Found {
    /// `event` (one of `text`'s events, or none) located in `text`, borrowing nothing from it.
    fn of(text: &str, event: Option<Cow<'_, str>>) -> Self {
        match event {
            None | Some(Cow::Borrowed("")) => Found::Nothing,
            Some(Cow::Owned(joined)) => Found::Joined(joined),
            Some(Cow::Borrowed(data)) => {
                let start = (data.as_ptr() as usize).saturating_sub(text.as_ptr() as usize);
                Found::At(start, start + data.len())
            }
        }
    }

    /// The event's bytes, cut out of `text` in place where it is a slice of it.
    fn into_bytes(self, mut text: String) -> Vec<u8> {
        match self {
            Found::Nothing => Vec::new(),
            Found::Joined(joined) => joined.into_bytes(),
            Found::At(start, end) => {
                text.truncate(end);
                text.replace_range(..start, "");
                text.into_bytes()
            }
        }
    }
}

/// The `data` of every event in a complete event-stream body that carries any, in arrival order:
/// its `data:` lines joined with `\n`, an event ending only at a blank line; incomplete final events are discarded.
/// An event of one `data:` line is its own slice of `text`; only a multi-line one is joined.
fn event_stream_events(text: &str) -> impl Iterator<Item = Cow<'_, str>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = event_stream_lines(text);
    std::iter::from_fn(move || {
        let mut current: Option<Cow<'_, str>> = None;
        for line in lines.by_ref() {
            let data = match line.strip_prefix("data:") {
                Some(rest) => rest.strip_prefix(' ').unwrap_or(rest),
                None if line == "data" => "",
                None => {
                    if line.is_empty() && current.is_some() {
                        return current;
                    }
                    continue;
                }
            };
            current = Some(match current.take() {
                None => Cow::Borrowed(data),
                Some(Cow::Borrowed(first)) => {
                    let mut joined = String::with_capacity(first.len() + 1 + data.len());
                    joined.push_str(first);
                    joined.push('\n');
                    joined.push_str(data);
                    Cow::Owned(joined)
                }
                Some(Cow::Owned(mut joined)) => {
                    joined.push('\n');
                    joined.push_str(data);
                    Cow::Owned(joined)
                }
            });
        }
        None
    })
}

/// [`event_stream_events`] gathered, for the parser's own tests.
#[cfg(test)]
fn event_stream_data(text: &str) -> Vec<Cow<'_, str>> {
    event_stream_events(text).collect()
}

/// THE LINES OF A COMPLETE EVENT-STREAM BODY, ended as the event-stream grammar ends them: CRLF, a
/// lone LF or a lone CR.
fn event_stream_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let Some(at) = rest.find(['\r', '\n']) else {
            return Some(std::mem::take(&mut rest));
        };
        let line = &rest[..at];
        let end = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
        rest = &rest[at + end..];
        Some(line)
    })
}

/// The most `notifications/progress` messages relayed to the caller of one call.
pub(crate) const PROGRESS_MAX: u32 = 256;

/// The limit for the deframed stdio JSON or the SSE input through its blank-line CR or LF,
/// and for the outgoing EMIT JSON or full SSE event. Core adds a line terminator to EMIT;
/// the LF after an SSE blank-line CR is consumed separately.
pub(crate) const PROGRESS_FRAME_MAX: usize = 65_536;

/// What busbar's own progress tokens begin with (`client::jsonrpc::ProgressToken` writes
/// `busbar-<id>`).
pub(crate) const PROGRESS_TOKEN_PREFIX: &str = "busbar-";

/// How a call's caller is reached while the call runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProgressTo {
    /// A stateless HTTP caller: its answer becomes an event stream, begun by the first message.
    Stream,
    /// One line on this line carrier, written with EMIT.
    Line(u64),
    /// A `2024-11-05` session caller, whose messages are POSTed to its stream's address: one entry of
    /// that stream's mailbox, ahead of the answer's own.
    Mailbox,
}

/// THE PROGRESS RELAY of one call: the token busbar sent the member, how many messages went to the
/// caller, whether they began the caller's answer as an event stream, where the reading of the
/// member's event stream stands, and the one buffer a relayed message is written in.
#[derive(Debug, Default)]
pub(crate) struct ProgressRelay {
    /// Latest of the two endpoints' progress schemas. Each later revision adds optional fields.
    pub(crate) schema_revision: Option<crate::revision::Revision>,
    /// Upstream and caller revisions for translating in-flight notifications.
    revisions: Option<(Revision, Revision)>,
    /// `params._meta.progressToken` of the request now out to the member, as written.
    correlation: Option<(Raw, Revision, Revision)>,
    /// Messages relayed so far (never more than [`PROGRESS_MAX`]).
    relayed: u32,
    /// The caller's HTTP response was begun as an event stream.
    streaming: bool,
    /// Offsets into the member's answer bytes: the start of the event being read, the start of the
    /// line being read, the first byte not yet looked at.
    event: usize,
    line: usize,
    seen: usize,
    /// The message as the caller is written it; cleared per use.
    out: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) enum GatedEvents {
    Pending,
    Refuse,
    Answered,
}

impl ProgressRelay {
    /// The request `body` is going out to the member: the token it carries is the one a progress
    /// message must name, and the reading of the member's answer starts again.
    pub(crate) fn sent_http(&mut self, call: &OutboundCall, caller: Option<Revision>) {
        // The event-stream revision is the only HTTP call without a version header.
        let revision = call
            .fields
            .iter()
            .find(|(name, _)| name == crate::codec::H_PROTOCOL_VERSION)
            .and_then(|(_, version)| Revision::parse(version))
            .unwrap_or(Revision::R2024_11_05);
        self.sent(&call.body, revision, caller);
    }

    pub(crate) fn sent(&mut self, body: &[u8], source: Revision, caller: Option<Revision>) {
        (self.event, self.line, self.seen) = (0, 0, 0);
        let target = caller.unwrap_or(Revision::R2026_07_28);
        self.revisions = Some((source, target));
        self.correlation = None;
        if body.first() != Some(&b'{') {
            return;
        }
        self.correlation = member(body, "params")
            .and_then(|params| member(params, "_meta"))
            .and_then(|meta| member(meta, "progressToken"))
            .filter(|token| *token != b"null")
            .and_then(crate::codec::wire_json::raw_of)
            .map(|token| (token, source, target));
    }

    /// Reset SSE framing offsets for a SEP-1699 `GET` reconnect while keeping stream state.
    pub(crate) fn reset_sse_cursor(&mut self, source: Revision, caller: Option<Revision>) {
        (self.event, self.line, self.seen) = (0, 0, 0);
        let target = caller.unwrap_or(Revision::R2026_07_28);
        self.revisions = Some((source, target));
    }

    /// Consume one complete SSE block, preserving offsets across body pieces (including split CRLF).
    pub(crate) fn next_event<'a>(&mut self, raw: &'a [u8]) -> Option<&'a [u8]> {
        if self.seen > raw.len() {
            (self.event, self.line, self.seen) = (0, 0, 0);
        }
        while let Some(&byte) = raw.get(self.seen) {
            let at = self.seen;
            self.seen += 1;
            if byte == b'\n' && at == self.line && at > 0 && raw[at - 1] == b'\r' {
                self.line = self.seen;
                if self.event == at {
                    self.event = self.seen;
                }
            } else if matches!(byte, b'\r' | b'\n') {
                let blank = at == self.line;
                self.line = self.seen;
                if blank {
                    let start = std::mem::replace(&mut self.event, self.seen);
                    return raw.get(start..self.seen);
                }
            }
        }
        None
    }

    /// A gated POST cannot wait for transport EOF: the member may hold the connection open
    /// after a result, notification or server request. Inspect completed messages in wire order.
    pub(crate) fn gated_events(&mut self, raw: &[u8], sent_id: &Raw) -> GatedEvents {
        let mut result = GatedEvents::Pending;
        while let Some(block) = self.next_event(raw) {
            let Ok(text) = std::str::from_utf8(block) else {
                return GatedEvents::Refuse;
            };
            let Some(data) = event_stream_events(text).next() else {
                continue;
            };
            if data.is_empty() {
                continue; // An MCP priming event.
            }
            let bytes = data.as_bytes();
            if crate::codec::wire_json::at(bytes, "/method").is_some() {
                return GatedEvents::Refuse;
            }
            match wire::parse_response_id(bytes, sent_id) {
                RpcOutcome::Result(_) | RpcOutcome::Error { .. } => result = GatedEvents::Answered,
                _ => return GatedEvents::Refuse,
            }
        }
        result
    }

    /// Whether the caller's response was begun as an event stream.
    pub(crate) fn streaming(&self) -> bool {
        self.streaming
    }

    /// Number of notification frames relayed so far.
    pub(crate) fn relayed(&self) -> u32 {
        self.relayed
    }

    /// The first message was written to an HTTP caller: its response is an event stream from here on.
    pub(crate) fn begin_stream(&mut self) {
        self.streaming = true;
    }

    pub(crate) fn end_stream(&mut self) {
        self.streaming = false;
    }

    /// ONE MESSAGE OF THE MEMBER, as the caller is written it, or `None` when it is not relayed: not a
    /// `notifications/progress`, not carrying the token busbar sent, over the size limit, or past the
    /// bound. `caller` is the caller's own token, as written. For a line the bytes are the JSON
    /// document; for a stream they are one `message` event.
    #[cfg(test)]
    pub(crate) fn frame(&mut self, message: &[u8], caller: &Raw, to: ProgressTo) -> Option<&[u8]> {
        self.stream_frame(message, Some(caller), None, to)
    }

    pub(crate) fn stream_frame(
        &mut self,
        message: &[u8],
        caller: Option<&Raw>,
        log_level: Option<crate::ir::Severity>,
        to: ProgressTo,
    ) -> Option<&[u8]> {
        use crate::codec::wire_json::{canonical, same_id};
        use crate::ir::{Identifier, Json, Metadata, Notification, Operation};
        // The size limit is the member's message as it arrived: padding does not make an oversized
        // message fit.
        if self.relayed >= PROGRESS_MAX
            || message.len() > PROGRESS_FRAME_MAX
            || caller.is_some_and(|c| c.as_bytes().len() > PROGRESS_FRAME_MAX)
        {
            return None;
        }
        let message = message.trim_ascii();
        let (source, target) = match (&self.correlation, self.revisions) {
            (Some((_, s, t)), _) => (*s, *t),
            (None, Some((s, t))) => (s, t),
            (None, None) => return None,
        };
        let mut request = crate::registry::read_request(source, message).ok()?;
        match &mut request.operation {
            Operation::Notification(Notification::Progress(progress)) => {
                let caller = caller?;
                let (sent, _, _) = self.correlation.as_ref()?;
                if !same_id(progress.token.json().bytes(), sent.as_bytes()) {
                    return None;
                }
                if self.schema_revision.unwrap_or(Revision::R2026_07_28) == Revision::R2026_07_28 {
                    if let Some(params) = member(message, "params") {
                        let meta = Json::read(params).ok()?.single_member("_meta").ok()?;
                        // This notification belongs to the in-flight call. Only subscriptions/listen
                        // delivers notifications under the modern subscription identifier.
                        if meta.is_some_and(|meta| {
                            meta.member(crate::subscribe::SUBSCRIPTION_ID).is_some()
                        }) {
                            return None;
                        }
                    }
                }
                // The caller owns the token. Only progress facts and metadata cross the relay.
                progress.token = Identifier::from_json(Json::read(caller.as_bytes()).ok()?)?;
                progress.extensions.clear();
                if target == Revision::R2024_11_05 {
                    // That revision has no `message`; the progress itself still crosses.
                    progress.message = None;
                }
            }
            Operation::Notification(Notification::Message(log_msg)) => {
                let threshold = log_level?;
                if log_msg.level < threshold {
                    return None;
                }
                log_msg.extensions.clear();
                request.metadata = None;
            }
            _ => return None,
        }

        request.id = None;
        request.has_jsonrpc = true;
        request.extensions.clear();
        if matches!(&request.metadata, Some(Metadata::Malformed(v)) if v.bytes() == b"null") {
            request.metadata = None;
        }
        let mut bytes = Vec::new();
        crate::registry::write_request(target, &request, None, &mut bytes).ok()?;
        self.out.clear();
        if to == ProgressTo::Stream {
            self.out.extend_from_slice(b"event: message\ndata: ");
        }
        canonical(&bytes, &mut self.out).ok()?;
        if to == ProgressTo::Stream {
            self.out.extend_from_slice(b"\n\n");
        }
        if self.out.len() > PROGRESS_FRAME_MAX {
            return None;
        }
        self.relayed += 1;
        Some(&self.out)
    }

    /// THE ANSWER AS THE LAST EVENT of a response that began as an event stream: one `message` event,
    /// one `data:` line per line of `body`. Empty for an empty body.
    pub(crate) fn last_event(&mut self, body: &[u8]) -> &[u8] {
        self.out.clear();
        if body.is_empty() {
            return &self.out;
        }
        self.out.extend_from_slice(b"event: message\n");
        let mut rest = body;
        loop {
            let end = rest.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
            let line = end.map_or(rest, |at| &rest[..at]);
            self.out.extend_from_slice(b"data: ");
            self.out.extend_from_slice(line);
            self.out.push(b'\n');
            let Some(at) = end else { break };
            let skip = if rest[at..].starts_with(b"\r\n") {
                2
            } else {
                1
            };
            rest = &rest[at + skip..];
        }
        self.out.push(b'\n');
        &self.out
    }
}

/// The channel slot a progress token of busbar's own names (`busbar-<slot>.<round>`); `None` for
/// any other token.
pub(crate) fn progress_slot(token: &str) -> Option<u64> {
    let (slot, _) = token.strip_prefix(PROGRESS_TOKEN_PREFIX)?.split_once('.')?;
    slot.parse::<u64>().ok().filter(|slot| *slot != 0)
}

/// EVERY PROGRESS MESSAGE the member's event-stream answer `raw` has completed since the last call,
/// in arrival order, handed to `each` as the caller is written it; at most the relay's bound.
/// `raw` is the whole answer held so far (`session::Call::raw`); only the bytes not yet looked at
/// are read, and an event is read once, when its blank line arrives.
#[cfg(test)]
pub(crate) fn progress_frames_bounded<E>(
    raw: &[u8],
    relay: &mut ProgressRelay,
    caller: &Raw,
    to: ProgressTo,
    each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    stream_frames_bounded(raw, relay, Some(caller), None, to, each)
}

/// The message one complete event carries, whatever its size: a request or an answer is judged by
/// its reader, never skipped here.
pub(crate) fn sse_data(block: &[u8]) -> Option<Cow<'_, str>> {
    std::str::from_utf8(block)
        .ok()
        .and_then(|text| event_stream_events(text).next())
}

/// Whether `message` is the response to the request sent as `sent`.
pub(crate) fn answers(message: &[u8], sent: &Raw) -> bool {
    match wire::read_answer(message, sent) {
        Ok(wire::Answer::Result(_)) => true,
        Ok(wire::Answer::Error(error)) => wire::error_code(message, error).is_some(),
        Err(_) => false,
    }
}

/// Last SSE event ID and retry interval observed on an upstream `text/event-stream` response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SseResumeMeta<'a> {
    pub(crate) last_event_id: Option<&'a str>,
    pub(crate) cleared_id: bool,
    pub(crate) retry_ms: Option<u64>,
}

/// The last event ID and `retry:` field of raw SSE bytes (WHATWG EventSource rules). A line ends at
/// CR, LF or CRLF; a last line the connection cut short is not read. An `id:` counts once its event's
/// blank line arrived: an event the connection cut short was never delivered, and resuming after it
/// would lose it.
#[must_use]
pub(crate) fn sse_resume_meta(raw: &[u8]) -> SseResumeMeta<'_> {
    const MAX_ID_BYTES: usize = 1024;
    let mut meta = SseResumeMeta::default();
    let mut pending: Option<Option<&str>> = None;
    let mut left = raw;
    while let Some(at) = left.iter().position(|b| matches!(b, b'\r' | b'\n')) {
        let (line, ending) = left.split_at(at);
        left = &ending[if ending.starts_with(b"\r\n") { 2 } else { 1 }..];
        if line.is_empty() {
            if let Some(id) = pending.take() {
                meta.last_event_id = id;
                meta.cleared_id = id.is_none();
            }
        } else if let Some(rest) = line.strip_prefix(b"id:") {
            let val = rest.strip_prefix(b" ").unwrap_or(rest);
            if val.is_empty() {
                pending = Some(None);
            } else if val.len() <= MAX_ID_BYTES && !val.contains(&0) {
                if let Ok(text) = std::str::from_utf8(val) {
                    pending = Some(Some(text));
                }
            }
        } else if let Some(rest) = line.strip_prefix(b"retry:") {
            let val = rest.strip_prefix(b" ").unwrap_or(rest);
            if !val.is_empty() && val.iter().all(u8::is_ascii_digit) {
                if let Ok(text) = std::str::from_utf8(val) {
                    if let Ok(ms) = text.parse::<u64>() {
                        meta.retry_ms = Some(ms);
                    }
                }
            }
        }
    }
    meta
}

/// Whether `admitted` (or the caller session's initialize capabilities) declared the capability needed to answer `request`.
pub(crate) fn session_declares_ask(
    admitted: &AdmittedCall,
    session_caps: Option<&Raw>,
    request: &[u8],
) -> bool {
    let caps = session_caps.unwrap_or(&admitted.capabilities);
    crate::session::greeting::allows(caps, request)
        || crate::session::greeting::allows(&admitted.capabilities, request)
}

#[cfg(test)]
pub(crate) fn stream_frames_bounded<E>(
    raw: &[u8],
    relay: &mut ProgressRelay,
    caller: Option<&Raw>,
    log_level: Option<crate::ir::Severity>,
    to: ProgressTo,
    each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    while relay.relayed < PROGRESS_MAX {
        let Some(block) = relay.next_event(raw) else {
            break;
        };
        let data = (block.len() <= PROGRESS_FRAME_MAX)
            .then(|| std::str::from_utf8(block).ok())
            .flatten()
            .and_then(|text| event_stream_events(text).next());
        if let Some(frame) =
            data.and_then(|data| relay.stream_frame(data.as_bytes(), caller, log_level, to))
        {
            each(frame)?;
        }
    }
    Ok(())
}

/// Every `notifications/progress` frame in an event-stream body, in arrival order, as a line
/// carrier's caller whose token is `0` is written them; the member was sent `busbar-0`.
#[cfg(test)]
pub fn progress_frames(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut relay = ProgressRelay::default();
    relay.sent(
        br#"{"params":{"_meta":{"progressToken":"busbar-0"}}}"#,
        Revision::R2026_07_28,
        None,
    );
    let mut frames = Vec::new();
    let _: Result<(), ()> = progress_frames_bounded(
        raw,
        &mut relay,
        &Raw::of(&0),
        ProgressTo::Line(1),
        &mut |frame| {
            frames.push(frame.to_vec());
            Ok(())
        },
    );
    frames
}

/// Which MRTR ask field, if any, a supposedly complete result still carries: the discriminator, or
/// either member that carries an ask's content.
#[must_use]
pub fn upstream_ask_field(result: &[u8]) -> Option<&'static str> {
    if text_member(result, "resultType").as_deref()
        == Some(crate::codec::RESULT_TYPE_INPUT_REQUIRED)
    {
        return Some("resultType");
    }
    ["inputRequests", "requestState"]
        .into_iter()
        .find(|field| member(result, field).is_some())
}

/// The tool-execution-error RESULT for an upstream leg that failed: `isError: true` with the
/// failure, busbar-attributed and naming the server, in one text block.
#[must_use]
pub(crate) fn upstream_failure_result(server: &str, reason: &str) -> FailureResult {
    FailureResult {
        content: [TextBlock {
            text: crate::cold::owned!(
                "The MCP server `{server}` did not complete this tool call: {reason}"
            ),
            kind: "text",
        }],
        is_error: true,
        result_type: RESULT_TYPE_COMPLETE,
    }
}

/// A tool-execution-error result. Members in byte order.
#[derive(Serialize)]
pub(crate) struct FailureResult {
    content: [TextBlock; 1],
    #[serde(rename = "isError")]
    is_error: bool,
    #[serde(rename = "resultType")]
    result_type: &'static str,
}

/// One `text` content block. Members in byte order.
#[derive(Serialize)]
pub(crate) struct TextBlock {
    text: String,
    #[serde(rename = "type")]
    kind: &'static str,
}

const INPUT_RESPONSE_BOUND_KEY: &str = "max_input_response_bytes";

/// Why busbar declined to carry an upstream's ask to its caller, in the engine's words. Every arm is
/// busbar enforcing the operator's policy or the limits of the deployment; none answers the ask on
/// the caller's behalf (Law 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskRefusal {
    /// The ask cannot be safely interpreted for grant and bounds checks.
    Malformed {
        /// The server.
        server: String,
        /// The invalid field and its required shape.
        reason: Cow<'static, str>,
    },
    /// The operator granted this server nothing for this kind of ask.
    Ungranted {
        /// The server.
        server: String,
        /// The ask's kind.
        kind: String,
    },
    /// The hard cap on input-required rounds was reached.
    RoundCapExceeded {
        /// The server.
        server: String,
        /// The cap.
        cap: u32,
    },
    /// A granted `sampling/createMessage` ask is larger than the operator's
    /// `tools.<server>.sampling_bounds` allow: refused by name, never relayed.
    SamplingBound {
        /// The server.
        server: String,
        /// The `sampling_bounds` key that was exceeded.
        key: &'static str,
        /// The bound, as configured (a count, or the `min..=max` range for the temperature).
        limit: String,
        /// What the ask carried.
        got: String,
    },
}

impl std::fmt::Display for AskRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AskRefusal::Malformed { server, reason } => write!(
                f,
                "MCP server `{server}` returned a malformed ask: {reason}, so the ask was not relayed."
            ),
            AskRefusal::Ungranted { server, kind } => write!(
                f,
                "MCP server `{server}` asked its caller for a `{kind}` request, and that grant is \
                 not held, so the ask was not relayed to you. Server-initiated asks are \
                 deny-by-default: set `tools.{server}.grants.{kind}: true` if the operator intends \
                 this server to put that ask to its callers."
            ),
            AskRefusal::RoundCapExceeded { server, cap } => write!(
                f,
                "MCP server `{server}` returned more than {cap} input-required rounds for one \
                 dispatch, and no further round is relayed. The cap is hard: an upstream that can \
                 ask indefinitely can amplify cost indefinitely. Raise `tools.{server}.max_input_required_rounds` only if this \
                 exchange genuinely needs more rounds."
            ),
            AskRefusal::SamplingBound {
                server,
                key: INPUT_RESPONSE_BOUND_KEY,
                limit,
                got,
            } => write!(
                f,
                "the reply to MCP server `{server}`'s ask carries {got}, over \
                 `tools.{server}.sampling_bounds.max_input_response_bytes` ({limit}), so the \
                 reply was not forwarded to the server. Raise \
                 `tools.{server}.sampling_bounds.max_input_response_bytes` only if this server \
                 legitimately needs a larger reply."
            ),
            AskRefusal::SamplingBound {
                server,
                key,
                limit,
                got,
            } => write!(
                f,
                "MCP server `{server}` asked its caller for a `sampling/createMessage` completion \
                 that exceeds `tools.{server}.sampling_bounds.{key}` (limit {limit}, the ask \
                 carries {got}), so the ask was not relayed to you. The prompt an upstream sends is \
                 spent against the caller's budget, so its size is bounded by the operator. Raise \
                 `tools.{server}.sampling_bounds.{key}` only if this server legitimately needs a \
                 larger ask."
            ),
        }
    }
}

impl AskRefusal {
    /// The stable audit reason word.
    #[must_use]
    pub fn audit_reason(&self) -> &'static str {
        match self {
            AskRefusal::Malformed { .. } => "ask_malformed",
            AskRefusal::Ungranted { .. } => "ask_ungranted",
            AskRefusal::RoundCapExceeded { .. } => "ask_round_cap",
            AskRefusal::SamplingBound { .. } => "sampling_bound_exceeded",
        }
    }

    pub(crate) fn for_call(&self, admitted: &AdmittedCall) -> (Refusal, CallLine) {
        let message: String = crate::cold::owned!("{}", self);
        let reason = self.audit_reason();
        (
            catalogue_refusal(STATUS_FORBIDDEN, &admitted.id, message, reason),
            CallLine::resolved(&admitted.entry, vocab::OUTCOME_REFUSED, reason),
        )
    }
}

/// What one far-end answer came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Settled {
    /// The caller's answer: the status, the body and the call-log line.
    Answer {
        /// The status.
        status: u32,
        /// The body.
        body: Vec<u8>,
        /// The call-log line.
        line: CallLine,
    },
    /// THE UPSTREAM ASKED ITS CALLER something the operator lets this server put to callers
    /// (Law 11: busbar answers nothing on the caller's behalf): its result, relayed to the caller
    /// with `inputRequests` verbatim and its state nested in busbar's sealed one.
    Relay {
        /// The upstream's `InputRequiredResult`, as it came.
        result: Raw,
        /// The upstream round it asked on.
        round: u32,
    },
}

/// One member response, with the dialect of the operation that produced it.
#[derive(Clone, Copy)]
pub(crate) struct MemberReply<'a> {
    pub(crate) revision: crate::revision::Revision,
    pub(crate) status: u32,
    pub(crate) raw: &'a [u8],
    pub(crate) sse: bool,
}

/// SETTLE ONE ROUND's far-end answer. `status` is the far end's, `sse` = its answer is an event
/// stream, `round` the round it answered, `def` the registration of the member that answered and
/// `sent_id` the id the round's request carried (a `transport: stdio` member's carries the unit's
/// own, `crate::tool_program::call_id`).
#[must_use]
pub(crate) fn settle_call_as(
    admitted: &AdmittedCall,
    def: Option<&McpServerDefCfg>,
    reply: MemberReply<'_>,
    caller_revision: crate::revision::Revision,
    round: u32,
    sent_id: &impl Serialize,
) -> Settled {
    let MemberReply {
        revision,
        status,
        raw,
        sse,
    } = reply;
    if (300..400).contains(&status) {
        let reason: String = crate::cold::owned!(
            "MCP upstream answered HTTP {status}, a redirect; busbar never follows one, and \
             nothing it carried is read"
        );
        return upstream_failed(admitted, &reason);
    }
    let body = answer_body(raw, sse, sent_id);
    let failure = match wire::read_answer(&body, &Raw::of(sent_id)) {
        Ok(wire::Answer::Result(_)) if !(200..300).contains(&status) => {
            let reason: String = crate::cold::owned!("MCP upstream returned HTTP {status}");
            return upstream_failed(admitted, &reason);
        }
        Ok(wire::Answer::Result(result)) => {
            let bytes = result.of(&body);
            if !crate::registry::is_input_required(bytes) {
                return completed(admitted, &body, bytes, revision, caller_revision);
            }
            // Normalize only a retained ask. Duplicate request keys have the same last-wins
            // interpretation in its grant decision and its forwarded payload.
            let Some(payload) = crate::codec::wire_json::raw_at(&body, result) else {
                return upstream_failed(
                    admitted,
                    "MCP upstream returned an unreadable input-required result",
                );
            };
            let kind =
                wire::input_required_kind(payload.as_bytes()).unwrap_or(wire::ServerAsk::Sampling);
            return match judge_ask(admitted, def, round, kind, payload) {
                Ok(settled) => settled,
                Err(refusal) => ask_refused(admitted, &refusal),
            };
        }
        Ok(wire::Answer::Error(error)) => {
            let outcome = wire::response_error(&body, error);
            if let RpcOutcome::Error {
                code: CODE_MISSING_CLIENT_CAPABILITY,
                message,
            } = outcome
            {
                let data = crate::codec::wire_json::member(&body, error.start, "data")
                    .and_then(|span| crate::codec::wire_json::raw_at(&body, span));
                let refusal = crate::tool_arrival::Refusal {
                    status: STATUS_BAD_REQUEST,
                    id: Some(admitted.id.clone()),
                    code: CODE_MISSING_CLIENT_CAPABILITY,
                    message: Cow::Owned(crate::cold::owned!("{message}")),
                    data,
                };
                let mut line = CallLine::resolved(
                    &admitted.entry,
                    vocab::OUTCOME_DISPATCHED,
                    "missing_client_capability",
                );
                line.audit = Some(AuditRow::tool(&admitted.entry.namespaced, false));
                return Settled::Answer {
                    status: STATUS_BAD_REQUEST,
                    body: refusal.body(),
                    line,
                };
            }
            outcome
        }
        Err(failure) => failure,
    };
    upstream_failed(
        admitted,
        &failure_reason(status, &failure).unwrap_or_default(),
    )
}

/// The correlated response of an event stream, else the body itself. Notifications may follow
/// the response; they do not replace it.
pub(crate) fn answer_body<'a>(raw: &'a [u8], sse: bool, sent_id: &impl Serialize) -> Cow<'a, [u8]> {
    if !sse {
        return Cow::Borrowed(raw);
    }
    match String::from_utf8_lossy(raw) {
        Cow::Borrowed(text) => match answering_event(text, sent_id) {
            Some(Cow::Borrowed(event)) => Cow::Borrowed(event.as_bytes()),
            Some(Cow::Owned(joined)) => Cow::Owned(joined.into_bytes()),
            None => Cow::Borrowed(&[]),
        },
        Cow::Owned(text) => {
            let found = Found::of(&text, answering_event(&text, sent_id));
            Cow::Owned(found.into_bytes(text))
        }
    }
}

/// The latest event of `text` that answers the id, else the last event of the stream.
fn answering_event<'t>(text: &'t str, sent_id: &impl Serialize) -> Option<Cow<'t, str>> {
    let mut answering: Option<Cow<'t, str>> = None;
    let mut last: Option<Cow<'t, str>> = None;
    let sent = Raw::of(sent_id);
    for event in event_stream_events(text) {
        let correlated = answers(event.as_bytes(), &sent);
        if correlated {
            answering = Some(event);
            last = None;
        } else {
            last = Some(event);
        }
    }
    answering.or(last)
}

/// Why one round's answer is an UPSTREAM FAILURE (the call went out and the far end did not answer
/// it), in the engine's words; `None` for a result or an ask.
fn failure_reason(status: u32, outcome: &RpcOutcome) -> Option<String> {
    let reason: Option<String> = match outcome {
        RpcOutcome::Error { code, message } => Some(crate::cold::owned!(
            "MCP upstream answered JSON-RPC error {code}: {message}"
        )),
        RpcOutcome::Malformed(reason) => Some(crate::cold::owned!(
            "MCP upstream returned HTTP {status} and a body that is not a JSON-RPC response: \
             {reason}"
        )),
        RpcOutcome::Uncorrelated(reason) => Some(crate::cold::owned!(
            "MCP upstream returned HTTP {status} and a JSON-RPC response busbar cannot correlate \
             to this call: {reason}"
        )),
        RpcOutcome::Result(_) | RpcOutcome::InputRequired { .. } => None,
    };
    reason
}

/// What one round's far-end answer is to a TASK (SEP-2663's statuses, the served engine's task
/// runner): the tool's own result for task settlement; an upstream failure, which
/// fails the task; or an ask, which the rounds already judged.
#[derive(Debug, Clone, PartialEq)]
pub enum Leg {
    /// The far end answered a result: `completed`, `isError` and all.
    Done(Raw),
    /// The call went out and the far end did not answer it: `failed`, in the engine's words.
    Failed(String),
    /// The far end asked for something: the rounds settled it, and their answer says how.
    Asked,
}

/// A task reads the synchronous settlement's verdict, which already checked the actual wire id,
/// redirects and upstream ask fields.
#[must_use]
pub fn leg_of(settled: &Settled, _raw: &[u8], _sse: bool, _sent_id: &impl Serialize) -> Leg {
    let Settled::Answer { body, line, .. } = settled else {
        return Leg::Asked;
    };
    if line.outcome == vocab::OUTCOME_DISPATCHED && line.reason.is_empty() {
        if let Some(result) = result_of(body) {
            return Leg::Done(result);
        }
    }
    let words = read_raw(body, "/error/message")
        .or_else(|| read_raw(body, "/result/content/0/text"))
        .and_then(text_of);
    let words: &str = words.as_deref().unwrap_or(&line.reason);
    let failed: String = crate::cold::owned!("{}", words);
    Leg::Failed(failed)
}

/// The call-log line of a call answered on the task path under `reason`: `refused`, because at the
/// moment the caller is answered nothing has gone out (the served engine recorded a task it created
/// as `refused`/`task_created`).
#[must_use]
pub fn task_line(entry: &ToolEntry, reason: &'static str) -> CallLine {
    let mut line = CallLine::resolved(entry, vocab::OUTCOME_REFUSED, reason);
    if let Some(row) = &mut line.audit {
        row.applied = reason == vocab::REASON_TASK_CREATED;
    }
    line
}

/// The ask judged: the bound, then the grant of EVERY recognized kind it asks for. An unknown
/// method cannot be checked and is refused. `payload` is the upstream's `InputRequiredResult` as
/// the facade writes it.
fn judge_ask(
    admitted: &AdmittedCall,
    def: Option<&McpServerDefCfg>,
    round: u32,
    kind: wire::ServerAsk,
    payload: Raw,
) -> Result<Settled, AskRefusal> {
    let server = || crate::cold::owned!("{}", admitted.entry.server);
    let cap = def
        .and_then(|d| d.max_input_required_rounds)
        .unwrap_or(DEFAULT_MAX_INPUT_REQUIRED_ROUNDS);
    if round >= cap {
        return Err(AskRefusal::RoundCapExceeded {
            server: server(),
            cap,
        });
    }
    let grants = def.map(|d| d.grants).unwrap_or_default();
    let malformed = |reason: &'static str| AskRefusal::Malformed {
        server: server(),
        reason: Cow::Borrowed(reason),
    };
    // A result must carry one of the two. State alone asks for a retry and for no input.
    let listed = match member(payload.as_bytes(), "inputRequests") {
        Some(bytes) => {
            let requests = busbar_plugin_sdk::spans::members(bytes, 0)
                .ok_or_else(|| malformed("inputRequests is not an object"))?;
            Some((bytes, requests))
        }
        None if text_member(payload.as_bytes(), "requestState").is_some() => None,
        None => {
            return Err(malformed(
                "it carries neither inputRequests nor a requestState string",
            ))
        }
    };
    let (bytes, requests): (&[u8], &[busbar_plugin_sdk::spans::Member]) = match &listed {
        Some((bytes, object)) => (*bytes, object.members.as_slice()),
        None => (&[], &[]),
    };
    let method_of = |at: &busbar_plugin_sdk::spans::Member| {
        bytes
            .get(at.value_start..at.value_end)
            .and_then(|request| text_member(request, "method"))
    };
    for request in requests {
        if !matches!(
            method_of(request).as_deref(),
            Some(
                crate::tools_config::ASK_ROOTS
                    | crate::tools_config::ASK_ELICITATION
                    | crate::tools_config::ASK_SAMPLING
            )
        ) {
            return Err(malformed("inputRequests contains an unrecognized method"));
        }
    }
    if let Some(denied) = requests
        .iter()
        .map(|request| wire::ServerAsk::of_method(method_of(request).as_deref()))
        // The strongest kind stands for the whole ask, where there is one.
        .chain((!requests.is_empty()).then_some(kind))
        .find(|k| !grants.allows(*k))
    {
        let refusal = AskRefusal::Ungranted {
            server: server(),
            kind: crate::cold::owned!("{}", denied.key()),
        };
        return Err(refusal);
    }
    judge_sampling_bounds(
        Revision::R2026_07_28,
        &admitted.entry.server,
        &def.map(|d| d.sampling_bounds).unwrap_or_default(),
        requests
            .iter()
            .filter_map(|request| bytes.get(request.value_start..request.value_end)),
    )?;
    Ok(Settled::Relay {
        result: payload,
        round,
    })
}

/// Bound the in-band answers and member state before dispatch on either transport.
pub(crate) fn judge_continuation(admission: Admission, section: &ToolsCfg) -> Admission {
    let Admission::Go(admitted) = admission else {
        return admission;
    };
    let Some(relay) = &admitted.relay else {
        return Admission::Go(admitted);
    };
    let server = &*admitted.entry.server;
    let def = section.servers.get(server);
    let bounds = def.map(|def| def.sampling_bounds).unwrap_or_default();
    match judge_input_response(server, &bounds, relay.continuation.as_bytes().len()) {
        Ok(()) => Admission::Go(admitted),
        Err(refusal) => {
            let (refusal, line) = refusal.for_call(&admitted);
            Admission::Refused(refusal, Some(line))
        }
    }
}

/// THE CALLER'S REPLY TO AN ASK, bounded (`sampling_bounds.max_input_response_bytes`): `forwarded` is
/// the serialised byte length of the reply for the selected transport.
pub fn judge_input_response(
    server: &str,
    bounds: &SamplingBoundsCfg,
    forwarded: usize,
) -> Result<(), AskRefusal> {
    if forwarded as u64 > u64::from(bounds.max_input_response_bytes) {
        let refusal = AskRefusal::SamplingBound {
            server: crate::cold::owned!("{}", server),
            key: INPUT_RESPONSE_BOUND_KEY,
            limit: crate::cold::owned!("{}", bounds.max_input_response_bytes),
            got: crate::cold::owned!("{forwarded} bytes"),
        };
        return Err(refusal);
    }
    Ok(())
}

/// Check each sampling request against the member's bounds. Both in-band input and unsolicited
/// standalone requests receive the first applicable bound refusal.
pub fn judge_sampling_bounds<'a>(
    source: Revision,
    server: &str,
    bounds: &SamplingBoundsCfg,
    requests: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), AskRefusal> {
    let refuse = |key: &'static str, limit: String, got: String| AskRefusal::SamplingBound {
        server: crate::cold::owned!("{}", server),
        key,
        limit,
        got,
    };
    let malformed = |reason: &str| AskRefusal::Malformed {
        server: crate::cold::owned!("{}", server),
        reason: Cow::Owned(crate::cold::owned!("{}", reason)),
    };
    for request in requests {
        if text_member(request, "method").as_deref() != Some(crate::tools_config::ASK_SAMPLING) {
            continue;
        }
        let request = crate::registry::read_request(source, request).map_err(|error| {
            if error.0 == "temperature" {
                malformed("temperature is not a number")
            } else {
                malformed(error.0)
            }
        })?;
        crate::registry::check_operation(Revision::R2026_07_28, &request.operation)
            .map_err(|error| malformed(error.0))?;
        let crate::ir::Operation::Sample(params) = request.operation else {
            return Err(malformed("expected a sampling request"));
        };
        let count = params.messages.len();
        if count as u64 > u64::from(bounds.max_messages) {
            let refusal = refuse(
                "max_messages",
                crate::cold::owned!("{}", bounds.max_messages),
                crate::cold::owned!("{count} messages"),
            );
            return Err(refusal);
        }
        let prompt_bytes = params.prompt_bytes();
        if prompt_bytes as u64 > u64::from(bounds.max_prompt_bytes) {
            let refusal = refuse(
                "max_prompt_bytes",
                crate::cold::owned!("{}", bounds.max_prompt_bytes),
                crate::cold::owned!("{prompt_bytes} prompt bytes"),
            );
            return Err(refusal);
        }
        if let Some(stops) = &params.stop_sequences {
            let stop_count = stops.len();
            if stop_count as u64 > u64::from(bounds.max_stop_sequences) {
                let refusal = refuse(
                    "max_stop_sequences",
                    crate::cold::owned!("{}", bounds.max_stop_sequences),
                    crate::cold::owned!("{stop_count} stop sequences"),
                );
                return Err(refusal);
            }
            if let Some(longest) = stops
                .iter()
                .map(|stop| stop.len())
                .filter(|n| *n as u64 > u64::from(bounds.max_stop_sequence_bytes))
                .max()
            {
                let refusal = refuse(
                    "max_stop_sequence_bytes",
                    crate::cold::owned!("{}", bounds.max_stop_sequence_bytes),
                    crate::cold::owned!("a {longest}-byte stop sequence"),
                );
                return Err(refusal);
            }
        }
        if let Some(t) = params.temperature {
            let t = t.json().bytes();
            let temperature = busbar_plugin_sdk::json::parse::<f64>(t)
                .ok()
                .filter(|v| v.is_finite())
                .ok_or_else(|| malformed("temperature is not a number"))?;
            let min = f64::from(bounds.temperature_min_milli) / 1000.0;
            let max = f64::from(bounds.temperature_max_milli) / 1000.0;
            if !(min..=max).contains(&temperature) {
                let (key, limit) = if temperature > max {
                    ("temperature_max_milli", bounds.temperature_max_milli)
                } else {
                    ("temperature_min_milli", bounds.temperature_min_milli)
                };
                let refusal = refuse(
                    key,
                    crate::cold::owned!("{limit} thousandths ({min}..={max})"),
                    crate::cold::owned!("temperature {}", String::from_utf8_lossy(t)),
                );
                return Err(refusal);
            }
        }
    }
    Ok(())
}

/// An upstream ask busbar declined: `403`, `-32000`, the refusal's words and reason.
#[must_use]
pub fn ask_refused(admitted: &AdmittedCall, refusal: &AskRefusal) -> Settled {
    let (refusal, line) = refusal.for_call(admitted);
    Settled::Answer {
        status: refusal.status,
        body: refusal.body(),
        line,
    }
}

/// The call-log and audit reason of a call core refused for want of the caller's own upstream connection.
pub(crate) const REASON_CONNECT_REQUIRED: &str = "connect_required";

/// One URL-mode elicitation (MCP 2025-11-25 `ElicitRequestURLParams`), members in the schema's order.
#[derive(Serialize)]
struct UrlElicitation<'a> {
    mode: &'static str,
    #[serde(rename = "elicitationId")]
    elicitation_id: &'a str,
    url: &'a str,
    message: &'a str,
}

/// The `data` of a `URLElicitationRequiredError`: the elicitations to complete before the retry.
#[derive(Serialize)]
struct UrlElicitations<'a> {
    elicitations: [UrlElicitation<'a>; 1],
}

/// The core-minted address can be rendered only on a reply delivered directly to the caller.
pub(crate) fn connect_required(
    id: &Raw,
    server: &str,
    elicitation: Option<(&str, &str)>,
) -> Refusal {
    let Some((url, elicitation_id)) = elicitation else {
        return error(
            STATUS_FORBIDDEN,
            id,
            CODE_REFUSED,
            "This request needs a connection to its upstream. To connect, retry using Streamable HTTP with URL elicitation.",
            None,
        );
    };
    let message: String = crate::cold::owned!(
        "MCP server `{server}` is reached with your own connection to its upstream, and none is held: open the \
         address, consent there, then retry the call."
    );
    let data = Raw::of(&UrlElicitations {
        elicitations: [UrlElicitation {
            mode: "url",
            elicitation_id,
            url,
            message: &message,
        }],
    });
    error(
        STATUS_OK,
        id,
        CODE_URL_ELICITATION_REQUIRED,
        "This request needs a connection to its upstream first.",
        Some(data),
    )
}

impl CallLine {
    pub(crate) fn connect_required(entry: &ToolEntry) -> Self {
        Self::resolved(entry, vocab::OUTCOME_REFUSED, REASON_CONNECT_REQUIRED)
    }

    /// A call the member answered with an ask, relayed to the caller: this request's own dispatch.
    pub(crate) fn relayed_ask(entry: &ToolEntry) -> Self {
        Self::resolved(entry, vocab::OUTCOME_DISPATCHED, "")
    }

    /// A call no member answered. `sent`: the call itself went out, so the tool may have run.
    pub(crate) fn unanswered(entry: &ToolEntry, sent: bool) -> Self {
        let outcome = if sent {
            vocab::OUTCOME_DISPATCHED
        } else {
            vocab::OUTCOME_REFUSED
        };
        Self::resolved(entry, outcome, vocab::REASON_UPSTREAM_FAILED)
    }

    /// The caller's answer to busbar's own ask, refused.
    pub(crate) fn ask_rejected(entry: &ToolEntry, refusal: &crate::ask::AskRefusal) -> Self {
        Self::resolved(entry, vocab::OUTCOME_REFUSED, refusal.audit_reason()).asking(false)
    }

    /// This line of an ask that was to be put to the caller, when it could not be.
    pub(crate) fn ask_unpublished(mut self, reason: &'static str) -> Self {
        self.outcome = vocab::OUTCOME_REFUSED;
        self.reason = Reason(reason);
        self.asking(false)
    }
}

/// A call refused over busbar's own asks of its caller: the refusal and its call-log line.
pub(crate) fn own_ask_refused(
    admitted: &AdmittedCall,
    refusal: &crate::ask::AskRefusal,
) -> (Refusal, CallLine) {
    (
        refusal.refusal(&admitted.entry.namespaced, &admitted.id),
        CallLine::ask_rejected(&admitted.entry, refusal),
    )
}

/// A finished result: the terminal ask check, then the upstream's result relayed as it came
/// (Law 11). `body` is the upstream's answer, read where it lies.
fn completed(
    admitted: &AdmittedCall,
    body: &[u8],
    result: &[u8],
    member: crate::revision::Revision,
    caller: crate::revision::Revision,
) -> Settled {
    if let Some(field) = upstream_ask_field(result) {
        let message: String = crate::cold::owned!(
            "MCP server `{}` answered with a complete result that still carries an ask's \
             `{field}`. An upstream's ask is relayed to you only as an input-required \
             result, under the operator's grant; this answer is neither a complete result \
             nor such an ask, so it is not served.",
            admitted.entry.server
        );

        // The tool ran; rejecting its malformed result does not undo that execution.
        let mut line = CallLine::resolved(
            &admitted.entry,
            vocab::OUTCOME_DISPATCHED,
            "ask_not_proxied",
        );
        line.audit = Some(AuditRow::tool(&admitted.entry.namespaced, true));
        return Settled::Answer {
            status: STATUS_FORBIDDEN,
            body: catalogue_refusal(STATUS_FORBIDDEN, &admitted.id, message, "ask_not_proxied")
                .body(),
            line,
        };
    }
    // Session callers have their own correlated lowering refusal at delivery. Modern callers
    // and task records consume this result directly, so check their schema here too.
    let checked = crate::registry::validate_member_complete(member, result).and_then(|()| {
        if !caller.has_sessions() && member != caller {
            crate::registry::validate_complete(caller, result)
        } else {
            Ok(())
        }
    });
    if let Err(field) = checked {
        let reason: String =
            crate::cold::owned!("MCP upstream returned an invalid tools/call result at `{field}`");
        return upstream_failed(admitted, &reason);
    }
    Settled::Answer {
        status: STATUS_OK,
        body: relayed(&admitted.id, body),
        line: CallLine::resolved(&admitted.entry, vocab::OUTCOME_DISPATCHED, ""),
    }
}

/// The upstream's `result` of `body`, as the facade writes it (`None` where it names none): read
/// where it lies, then written once.
fn result_of(body: &[u8]) -> Option<Raw> {
    match result_bytes(body) {
        Some(result) => busbar_plugin_sdk::json::parse::<Raw>(result.as_bytes()).ok(),
        None => busbar_plugin_sdk::json::parse::<Raw>(body)
            .ok()
            .and_then(|whole| member(whole.as_bytes(), "result").map(Raw::from_written)),
    }
}

/// The caller's answer carrying the upstream's `result` as the upstream wrote it: its own bytes,
/// under the caller's id.
///
/// ONE ALLOCATION, NEEDED: the one build of the answer busbar sends. What keeps it: the `Settled`
/// answer of the call, until the call writes it to the caller; it is released with the call
/// (`tests/allocation_release.rs`).
fn relayed(id: &Raw, body: &[u8]) -> Vec<u8> {
    let Some(sent) = result_bytes(body) else {
        // The upstream named its `result` twice: the answer is the one the facade reads (the last).
        let result = result_of(body).unwrap_or_default();
        let kind = crate::codec::json(&RESULT_TYPE_COMPLETE);
        let edit = [busbar_plugin_sdk::spans::Edit::Set(
            "resultType",
            Cow::Owned(kind),
        )];
        let typed = busbar_plugin_sdk::spans::apply_top(result.as_bytes(), &edit)
            .and_then(|edited| busbar_plugin_sdk::json::parse::<Raw>(&edited).ok())
            .unwrap_or(result);
        return busbar_plugin_sdk::jsonrpc::result_bytes(id.as_bytes(), typed.as_bytes());
    };
    // The result, as `{"resultType":"complete"` ahead of the upstream's own members when it named
    // no `resultType`, else the upstream's bytes alone: written once, straight into the answer.
    let (opened, comma, members) = match sent.trim_start().strip_prefix('{') {
        Some(members) if member(sent.as_bytes(), "resultType").is_none() => {
            (true, !members.trim_start().starts_with('}'), members)
        }
        _ => (false, false, sent),
    };
    let id = id.as_bytes();
    let opening_len = if opened {
        RESULT_TYPE_OPENING.len() + RESULT_TYPE_COMPLETE.len() + 1 + usize::from(comma)
    } else {
        0
    };
    let mut out = Vec::with_capacity(
        ENVELOPE_ID.len() + id.len() + ENVELOPE_RESULT.len() + opening_len + members.len() + 1,
    );
    out.extend_from_slice(ENVELOPE_ID);
    out.extend_from_slice(id);
    out.extend_from_slice(ENVELOPE_RESULT);
    if opened {
        out.extend_from_slice(RESULT_TYPE_OPENING);
        out.extend_from_slice(RESULT_TYPE_COMPLETE.as_bytes());
        out.push(b'"');
        if comma {
            out.push(b',');
        }
    }
    out.extend_from_slice(members.as_bytes());
    out.push(b'}');
    out
}

/// The contract's success envelope (`busbar_plugin_sdk::jsonrpc::result_bytes`), around the id:
/// `{"id":<id>,"jsonrpc":"2.0","result":<result>}`. A test holds [`relayed`] to the contract's
/// writer byte for byte.
const ENVELOPE_ID: &[u8] = b"{\"id\":";
/// See [`ENVELOPE_ID`].
const ENVELOPE_RESULT: &[u8] = b",\"jsonrpc\":\"2.0\",\"result\":";
/// The member a relayed result that named no `resultType` opens with, up to its value.
const RESULT_TYPE_OPENING: &[u8] = b"{\"resultType\":\"";

/// The upstream's `result` member as it sits in `body` (an answer the facade already read): its
/// value's own bytes, found by the SDK's span scanner, never re-written.
fn result_bytes(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let (mut found, mut twice) = (None, false);
    let (_, close) = busbar_plugin_sdk::spans::scan(body, 0, |m| {
        if m.is("result") {
            twice |= found.replace(m.value()).is_some();
        }
    })?;
    if twice
        || !text
            .get(close + 1..)?
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .is_empty()
    {
        return None;
    }
    let found = found?;
    text.get(found.start..found.end)
}

#[cfg(test)]
#[path = "tests/call.rs"]
mod tests;
