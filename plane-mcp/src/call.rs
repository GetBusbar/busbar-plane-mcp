// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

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

use serde_json::{json, Map, Value};

use crate::answer::TASKS_EXTENSION_ID;
use crate::catalogue::{complete, granted, Catalogue, ToolEntry};
use crate::checks::decode_sentinel;
use crate::client::jsonrpc::{self as wire, AdvertisedCaps, RpcOutcome};
use crate::codec::RESULT_TYPE_COMPLETE;
use crate::codec::{
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_MISSING_CLIENT_CAPABILITY, CODE_REFUSED,
    META_CLIENT_CAPABILITIES,
};
use crate::identity::{ServerId, ToolKey};

use crate::tool_arrival::Refusal;
use crate::tools_config::{
    McpServerDefCfg, SamplingBoundsCfg, TaskSupport, DEFAULT_MAX_INPUT_REQUIRED_ROUNDS,
};
use busbar_contract::abi::host::service::{
    DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED,
    DISTRUST_UNKNOWN_ITEM, DISTRUST_UNSIGHTED,
};
use busbar_contract::vocab;

/// The audit reason of a call whose arguments the argument guard refused.
pub const REASON_TOOL_ARGUMENT_REFUSED: &str = "tool_argument_refused";

/// THE CEILING ON `params.name`, IN BYTES, checked before the per-call log opens: the name is
/// written verbatim into a durable, hash-chained record the instant any terminal fires, so an
/// oversized one is refused, and its log line and audit row hold only a bounded rendering of it
/// ([`bounded_name`]).
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// The call-log and audit reason of a call whose `params.name` is past [`MAX_TOOL_NAME_BYTES`].
pub const REASON_TOOL_NAME_TOO_LONG: &str = "tool_name_too_long";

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
    #[expect(
        clippy::disallowed_methods,
        reason = "error: an oversized name is rendered only on its refusal"
    )]
    let rendered: String = format!("{}…[{} bytes]", &name[..end], name.len());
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

/// The call-log reason of a call refused for a mirrored-header disagreement.
pub const REASON_CUSTOM_PARAM_MISMATCH: &str = "custom_param_mismatch";
/// The call-log reason of a `task_support: required` call from a caller that declared no tasks.
pub const REASON_TASKS_UNDECLARED: &str = "tasks_capability_undeclared";
/// The call-log reason of an answer naming an input busbar did not ask for.
pub const REASON_ANSWER_UNDECLARED: &str = "caller_ask_answer_undeclared";
/// The call-log reason of a call that NEVER LEFT ITS QUEUE: it waited its turn on a stdio member's
/// child (another call held it) and its deadline passed first.
pub const REASON_QUEUE_DEADLINE: &str = "queue_deadline";

/// ONE LINE OF THE PER-CALL LOG, as the call ended: what it named, what it resolved to, and how it
/// ended. `server` and `tool_digest` stay empty on a refusal that never reached a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallLine {
    /// The server the call resolved to.
    pub server: String,
    /// The published tool name, or the name the caller asked for before resolution.
    pub tool: String,
    /// The approved digest the call rode.
    pub tool_digest: String,
    /// `dispatched` or `refused`.
    pub outcome: &'static str,
    /// The reason token; empty on a plain dispatch.
    pub reason: Cow<'static, str>,
    /// The admin audit row the call writes as it ends; `None` for a refusal the served engine
    /// audited nothing for (a malformed request, a header that disagrees with its body).
    pub audit: Option<AuditRow>,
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
            resource: format!("mcp_tool:{name}"),
            applied,
        }
    }

    /// Busbar's ask of its caller for the prompt `namespaced`.
    #[must_use]
    pub fn prompt_ask(namespaced: &str, applied: bool) -> Self {
        AuditRow {
            action: ACTION_CALLER_ASK,
            resource: format!("mcp_prompt:{namespaced}"),
            applied,
        }
    }

    /// A task the caller cancelled.
    #[must_use]
    pub fn task_cancel(task_id: &str) -> Self {
        AuditRow {
            action: "mcp_task.cancel",
            resource: format!("mcp_task:{task_id}"),
            applied: true,
        }
    }
}

impl CallLine {
    /// A refusal before the name resolved: audited as a rejected call of the name asked for.
    fn asked(name: &str, reason: &'static str) -> Self {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a call refused before resolution logs the name it asked for"
        )]
        let tool: String = name.to_string();
        CallLine {
            server: String::new(),
            tool,
            tool_digest: String::new(),
            outcome: vocab::OUTCOME_REFUSED,
            reason: Cow::Borrowed(reason),
            audit: Some(AuditRow::tool(name, false)),
        }
    }

    /// A call that resolved to `entry`: audited applied only for a plain dispatch (a dispatch with a
    /// reason came back badly; a refusal never went).
    fn resolved(entry: &ToolEntry, outcome: &'static str, reason: &'static str) -> Self {
        CallLine {
            server: entry.server.clone(),
            tool: entry.namespaced.clone(),
            tool_digest: entry.schema_hash.clone().unwrap_or_default(),
            outcome,
            reason: Cow::Borrowed(reason),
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
    /// The catalogue entry.
    pub entry: ToolEntry,
    /// The arguments, with any declared answers merged in.
    pub arguments: Value,
    /// The caller's request id.
    pub id: Value,
    /// The caller's own `progressToken`, when it asked for progress.
    pub progress_token: Option<Value>,
    /// The client capabilities the caller declared (`_meta`): what an upstream's ask may be relayed
    /// to it for.
    pub capabilities: Value,
    /// The digest of the arguments AS THE CALLER SENT THEM (before any answer of busbar's own asks
    /// was merged): what a relayed ask's state is bound to.
    pub sent_digest: String,
    /// Untrusted initial upstream input, only without operator asks or presented state.
    /// It is never merged into arguments or treated as a redeemed continuation.
    pub initial_input_responses: Option<Value>,
    /// THE RETRY OF A RELAYED UPSTREAM ASK: the member that asked (the call goes back to it and no
    /// other) and the continuation it is sent (the caller's `inputResponses` and the upstream's own
    /// `requestState`, verbatim). `None` for every other call.
    pub relay: Option<Box<RelayedRetry>>,
}

/// A relayed ask's retry: where it goes and what it carries.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayedRetry {
    /// The registration that asked.
    pub member: String,
    /// The upstream round it answers.
    pub round: u32,
    /// `{inputResponses, requestState}`, the caller's answers and the upstream's state verbatim.
    pub continuation: Value,
    /// A stdio child's own requests the caller answered: each answer goes back to the child under
    /// its request id, and the call the child still owes is read on ([`crate::ask::ChildLeg`]).
    pub child: Option<crate::ask::ChildLeg>,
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
    /// Answered here and never sent: the upstream-failure tool error of a call whose server the
    /// door's live re-fetch could not reach, and the call-log line.
    Unreached(Vec<u8>, CallLine),
}

/// A JSON-RPC error answer.
pub(crate) fn error(
    status: u32,
    id: &Value,
    code: i64,
    message: String,
    data: Option<Value>,
) -> Refusal {
    // busbar:expect(bp::clone_alloc, reason = "error: a refusal's body echoes the request id")
    let id = Some(id.clone());
    Refusal {
        status,
        id,
        code,
        message,
        data,
    }
}

/// A catalogue refusal: `-32000` with the audit reason in `data`.
fn catalogue_refusal(status: u32, id: &Value, message: String, reason: &str) -> Refusal {
    error(
        status,
        id,
        CODE_REFUSED,
        message,
        Some(json!({ "reason": reason })),
    )
}

/// The words of a tool the caller cannot reach: one sentence whether it does not exist or the
/// caller may not see it, so the catalogue does not leak what it hides.
fn not_exposed(name: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the sentence of a refused call names the tool"
    )]
    let sentence: String = format!("`{name}` is not a tool this server exposes");
    sentence
}

/// The answer to a call the caller is not granted: `404`, the same
/// sentence an unknown tool gets (the catalogue does not leak what it hides), its audit reason
/// `not_granted` in `data`.
#[must_use]
pub fn not_granted(id: &Value, name: &str) -> Refusal {
    error(
        STATUS_NOT_FOUND,
        id,
        CODE_INVALID_PARAMS,
        not_exposed(name),
        Some(json!({"reason": vocab::REASON_NOT_GRANTED})),
    )
}

/// The client capabilities the caller declared in `params._meta` (`null` when none).
#[must_use]
pub fn client_capabilities(params: Option<&Value>) -> Value {
    params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
        .cloned()
        .unwrap_or(Value::Null)
}

/// Whether the caller's `_meta` client capabilities declare the tasks extension.
#[must_use]
pub fn client_declares_tasks(capabilities: &Value) -> bool {
    capabilities
        .get("extensions")
        .and_then(|e| e.get(TASKS_EXTENSION_ID))
        .is_some_and(|v| !v.is_null())
}

/// The `-32021` refusal of a request that needs the tasks extension the caller did not declare:
/// `400`, which `MissingRequiredClientCapabilityError` fixes, naming what to add.
#[must_use]
pub fn missing_tasks_capability(id: &Value) -> Refusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal's sentence names the undeclared extension"
    )]
    let message: String = format!(
        "This request needs the `{TASKS_EXTENSION_ID}` extension, and it was not declared in \
         `params._meta.io.modelcontextprotocol/clientCapabilities.extensions`. Declare it — \
         per session or on this one request — and retry."
    );
    error(
        STATUS_BAD_REQUEST,
        id,
        CODE_MISSING_CLIENT_CAPABILITY,
        message,
        Some(json!({
            "reason": "tasks_extension_not_declared",
            "requiredCapabilities": { "extensions": { TASKS_EXTENSION_ID: {} } },
        })),
    )
}

/// The pure dispatch's fallback refusal for a task verb after the extension gate. The served
/// door routes task verbs through `door_tasks::verb` before this fallback, resolving the caller's
/// task from the host's work and records.
#[must_use]
pub fn task_verb(id: &Value, params: Option<&Value>) -> Refusal {
    if !client_declares_tasks(&client_capabilities(params)) {
        return missing_tasks_capability(id);
    }
    let message = match params.and_then(|p| p.get("taskId")).and_then(Value::as_str) {
        None => "`params.taskId` is required and must be a string.",
        Some(_) => "No task with that `taskId` exists for this caller.",
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a task verb refused after the extension gate"
    )]
    let message: String = message.to_string();
    error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None)
}

/// SEP-2243: the first disagreement between a tool's `x-mcp-header` properties and the caller's
/// `Mcp-Param-*` headers, in the engine's words.
#[must_use]
pub fn custom_param_mismatch(
    entry: &ToolEntry,
    arguments: &Value,
    header: &impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if let Err(error) = crate::adapt::validate_param_annotations(entry.input_schema.as_ref()) {
        return Some(error);
    }
    let annotated = crate::adapt::annotated_params(entry.input_schema.as_ref());
    for (at, (path, suffix)) in annotated.iter().enumerate() {
        if !crate::adapt::param_suffix_valid(suffix) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a malformed annotation is refused in words"
            )]
            let refusal: String =
                "The tool's `x-mcp-header` annotation is not a nonempty HTTP field-name token."
                    .to_string();
            return Some(refusal);
        }
        if annotated[..at]
            .iter()
            .any(|(_, seen)| seen.eq_ignore_ascii_case(suffix))
        {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: a repeated annotation is refused in words"
            )]
            let refusal: String =
                "The tool's `x-mcp-header` annotations repeat a header name after case folding."
                    .to_string();
            return Some(refusal);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the dotted property is spelled only in a mismatch's refusal"
        )]
        let property = || path.join(".");

        let mut header_name = format!("mcp-param-{suffix}");
        header_name.make_ascii_lowercase();
        let value = header(&header_name);
        let header_value = value.as_deref().map(str::trim);
        let body = crate::adapt::argument_at(arguments, path).and_then(crate::adapt::param_text);
        match (header_value, body.as_deref()) {
            (None, None) => continue,
            (None, Some(_)) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal names the property and its header"
                )]
                let refusal: String = format!(
                    "`{property}` carries an `x-mcp-header` annotation, so a request whose body \
                     sets it must also carry the `Mcp-Param-{suffix}` header. Without it an \
                     intermediary routes on a parameter it cannot see.",
                    property = property()
                );
                return Some(refusal);
            }
            (Some(_), None) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal names the header and its property"
                )]
                let refusal: String = format!(
                    "The `Mcp-Param-{suffix}` header is set but the body's `arguments.{property}` \
                     is absent or is not a string, an integer or a boolean, so there is nothing \
                     for it to mirror.",
                    property = property()
                );
                return Some(refusal);
            }
            (Some(header_value), Some(body)) => {
                let Some(decoded) = decode_sentinel(header_value) else {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "error: the refusal names the header whose sentinel is not Base64"
                    )]
                    let refusal: String = format!(
                        "The `Mcp-Param-{suffix}` header carries a `=?base64?…?=` sentinel whose \
                         contents are not valid Base64. It is refused rather than decoded \
                         leniently: two intermediaries that disagree about the same bytes are two \
                         different requests."
                    );
                    return Some(refusal);
                };
                if decoded != body {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "error: the refusal names the header and its property"
                    )]
                    let refusal: String = format!(
                        "The `Mcp-Param-{suffix}` header does not match the body's \
                         `arguments.{property}`.",
                        property = property()
                    );
                    return Some(refusal);
                }
            }
        }
    }
    None
}

/// THE KERNEL'S TRUST VERDICT ON ONE TOOL, as the door read it on the route leg after its live
/// re-fetch (route, re-fetch and sight, the kernel's Approve, serve). The door states
/// facts and judges none: the verdict is `trust.serves`'s, and the only answer the door renders on
/// its own is the fact that its re-fetch failed, which leaves nothing to sight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// `trust.serves`'s answer for the tool's registration and trust key: [`DISTRUST_NONE`] (it
    /// serves) or the `DISTRUST_*` that refuses it.
    Verdict(u64),
    /// The live re-fetch could not reach the server, with the reason: reported to the kernel as an
    /// unreachable sighting (its last verdict stands), and the call fails as an upstream failure.
    Unreached(String),
}

/// The refusal reason of a tool the server does not offer (the catalogue's own word).
pub const REASON_UNKNOWN_TOOL: &str = "unknown_tool";

/// THE KERNEL'S VERDICT RENDERED in this dialect's words: `None` when it serves. An item the kernel
/// never sighted is not found (`404`, as a name the catalogue does not carry); one it knows and the
/// operator has not granted, and every other distrust, is refused (`403`).
fn trust_answer(id: &Value, name: &str, entry: &ToolEntry, trust: Trust) -> Option<Admission> {
    let server = &entry.server;
    let refused = |message: String, reason: &'static str| {
        Admission::Refused(
            catalogue_refusal(STATUS_FORBIDDEN, id, message, reason),
            Some(CallLine::resolved(entry, vocab::OUTCOME_REFUSED, reason)),
        )
    };
    let code = match trust {
        Trust::Verdict(code) => code,
        Trust::Unreached(reason) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: an unreachable server's failure names why"
            )]
            let why: String =
                format!("busbar could not reach it to verify its tool list: {reason}");
            return Some(Admission::Unreached(
                complete(id, upstream_failure_result(server, &why)),
                CallLine::resolved(entry, vocab::OUTCOME_REFUSED, vocab::REASON_UPSTREAM_FAILED),
            ));
        }
    };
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
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the unapproved tool"
            )]
            let message: String =
                format!("`{name}` is registered but has not been approved, so it does not serve");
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
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the quarantined server"
            )]
            let message: String = format!(
                "MCP server `{server}` is quarantined, so it serves nothing; review its changes \
                 and approve it again"
            );
            refused(message, "quarantined")
        }
        DISTRUST_UNSIGHTED => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the unverified server"
            )]
            let message: String =
                format!("MCP server `{server}` has not been verified yet, so it serves nothing");
            refused(message, "pending")
        }
        _ => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the untrusted server"
            )]
            let message: String = format!(
                "MCP server `{server}` is not one this door may trust, so it serves nothing"
            );
            refused(message, vocab::REASON_NOT_SERVING)
        }
    })
}

/// THE GRANT AND THE KERNEL'S VERDICT of an entry already resolved, as [`admit_trusted`] asks
/// them and in its words: what a task's continuation asks again of the entry it actually sends (a
/// pool's twin included) at the moment it sends it.
pub(crate) fn admits_entry(
    entry: &ToolEntry,
    admit: &impl Fn(&str, &str) -> bool,
    trust: Trust,
) -> Result<(), String> {
    if !granted(admit, &entry.server, &entry.namespaced) {
        return Err(not_exposed(&entry.namespaced));
    }
    if let Trust::Unreached(reason) = &trust {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an unreachable server's refusal names it and why"
        )]
        let refusal: String = format!(
            "The MCP server `{}` did not complete this tool call: busbar could not reach it to \
             verify its tool list: {reason}",
            entry.server
        );
        return Err(refusal);
    }
    match trust_answer(&Value::Null, &entry.namespaced, entry, trust) {
        None => Ok(()),
        Some(Admission::Refused(refusal, _)) => Err(refusal.message),
        Some(_) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the untrusted server"
            )]
            let refusal: String = format!(
                "MCP server `{}` is not one this door may trust, so it serves nothing",
                entry.server
            );
            Err(refusal)
        }
    }
}

/// [`admit`], with THE KERNEL'S TRUST VERDICT: `trust` answers, for the named tool, what the
/// kernel's Approve said of it ([`Trust`], `trust.serves` over the tool's registration and trust
/// key after the door's re-fetch sighted it), rendered by [`trust_answer`].
pub fn admit_trusted(
    catalogue: &Catalogue,
    id: &Value,
    params: Option<&Value>,
    header: &impl Fn(&str) -> Option<String>,
    admit: &impl Fn(&str, &str) -> bool,
    trust: &mut dyn FnMut(&ToolEntry) -> Trust,
    ask: &mut dyn FnMut(&ToolEntry, &Value) -> crate::ask::AskDecision,
) -> Admission {
    let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a call without a name is refused in words"
        )]
        let message: String = "`params.name` is required and must be a string.".to_string();
        return Admission::Refused(
            error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None),
            Some(CallLine::asked("", vocab::REASON_MALFORMED).unaudited()),
        );
    };
    if name.len() > MAX_TOOL_NAME_BYTES {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an oversized name is refused with its length"
        )]
        let message: String = format!(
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
    let mut arguments = params
        .and_then(|p| p.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let sent_digest = crate::ask::digest_arguments(&arguments);

    let Some(entry) = catalogue.tool(name) else {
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
    if !arguments.is_object() {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: arguments that are not an object are refused in words"
        )]
        let message: String = "`params.arguments` must be an object when present.".to_string();
        return Admission::Refused(
            error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None),
            line(vocab::REASON_MALFORMED).map(CallLine::unaudited),
        );
    }
    let header_mismatch =
        |message: String| error(STATUS_BAD_REQUEST, id, CODE_HEADER_MISMATCH, message, None);
    if let Some(message) = custom_param_mismatch(entry, &arguments, header) {
        return Admission::Refused(
            header_mismatch(message),
            line(REASON_CUSTOM_PARAM_MISMATCH).map(CallLine::unaudited),
        );
    }
    let meta = params.and_then(|p| p.get("_meta"));
    let capabilities = client_capabilities(params);
    if entry.task_support == TaskSupport::Required && !client_declares_tasks(&capabilities) {
        return Admission::Refused(missing_tasks_capability(id), line(REASON_TASKS_UNDECLARED));
    }

    let mut relay = None;
    let mut answered = None;
    match ask(entry, &arguments) {
        crate::ask::AskDecision::Proceed => {}

        crate::ask::AskDecision::Answered(answers) => answered = Some(answers),

        crate::ask::AskDecision::Relayed(leg) => {
            if let (Some(own), Some(merged)) = (leg.answers, arguments.as_object_mut()) {
                for (key, value) in own {
                    merged.insert(key, value);
                }
            }
            let mut continuation = Map::new();
            if let Some(responses) = params.and_then(|p| p.get("inputResponses")) {
                continuation.insert("inputResponses".to_string(), responses.clone());
            }
            if let Some(state) = leg.state {
                continuation.insert("requestState".to_string(), state);
            }
            relay = Some(Box::new(RelayedRetry {
                member: leg.member,
                round: leg.round,
                continuation: Value::Object(continuation),
                child: leg.child,
            }));
        }
        crate::ask::AskDecision::Refuse(refusal) => {
            return Admission::Refused(
                refusal.refusal(id),
                line(refusal.audit_reason()).map(|l| l.asking(false)),
            );
        }
        crate::ask::AskDecision::Ask {
            asks,
            request_state,
        } => {
            return Admission::Asked(
                crate::ask::input_required_result(id, &asks, &request_state),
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
        let sealed = arguments.as_object();
        if let Some(offending) = responses.keys().find(|k| {
            !entry
                .ask_caller
                .iter()
                .any(|round| round.contains_key(k.as_str()))
                || sealed.is_some_and(|o| o.contains_key(k.as_str()))
        }) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the undeclared answer and the tool"
            )]
            let message: String = format!(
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
        if let Some(merged) = arguments.as_object_mut() {
            for (key, value) in responses {
                merged.insert(key.clone(), value.clone());
            }
        }
        if let Some(message) = custom_param_mismatch(entry, &arguments, header) {
            return Admission::Refused(
                header_mismatch(message),
                line(REASON_CUSTOM_PARAM_MISMATCH).map(CallLine::unaudited),
            );
        }
    }
    let initial_input_responses = if relay.is_none()
        && entry.ask_caller.is_empty()
        && params.and_then(|p| p.get("requestState")).is_none()
    {
        match params.and_then(|p| p.get("inputResponses")) {
            Some(value) if !value.is_object() => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: input responses that are not an object are refused in words"
                )]
                let message: String = "`params.inputResponses` must be an object.".to_string();
                return Admission::Refused(
                    error(STATUS_BAD_REQUEST, id, CODE_INVALID_PARAMS, message, None),
                    line(vocab::REASON_MALFORMED).map(CallLine::unaudited),
                );
            }
            value => value.cloned(),
        }
    } else {
        None
    };
    Admission::Go(AdmittedCall {
        entry: entry.clone(),
        arguments,
        id: id.clone(),
        progress_token: meta
            .and_then(|m| m.get("progressToken"))
            .filter(|v| !v.is_null())
            .cloned(),
        capabilities,
        sent_digest,
        initial_input_responses,
        relay,
    })
}

/// BUSBAR'S OWN ANSWERS `admitted` goes out with: its arguments under the keys its tool's
/// `ask_caller` rounds declare, as merged.
#[must_use]
pub fn own_answers(admitted: &AdmittedCall) -> Option<Map<String, Value>> {
    let arguments = admitted.arguments.as_object()?;
    let own: Map<String, Value> = admitted
        .entry
        .ask_caller
        .iter()
        .flat_map(|round| round.keys())
        .filter_map(|key| Some((key.clone(), arguments.get(key)?.clone())))
        .collect();
    (!own.is_empty()).then_some(own)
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
    let undeclared;
    let schema = match &entry.input_schema {
        Some(schema) => schema,
        None => {
            undeclared = json!({ "type": "object" });
            &undeclared
        }
    };
    let checked = crate::argguard::guard(schema, &admitted.arguments, |dest| judge(entry, dest))
        .and_then(|scan| {
            if let Some(responses) = admitted
                .relay
                .as_ref()
                .and_then(|r| r.continuation.get("inputResponses"))
                .or(admitted.initial_input_responses.as_ref())
            {
                crate::argguard::guard(&Value::Null, responses, |dest| judge(entry, dest))?;
            }
            Ok(scan)
        });
    match checked {
        Ok(_) => Admission::Go(admitted),
        Err(refused) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the argument guard's refusal is rendered in words"
            )]
            let message: String = refused.to_string();
            Admission::Refused(
                catalogue_refusal(
                    STATUS_FORBIDDEN,
                    &admitted.id,
                    message,
                    REASON_TOOL_ARGUMENT_REFUSED,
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
fn advertised(admitted: &AdmittedCall, def: &McpServerDefCfg) -> AdvertisedCaps {
    let declares = |k: &str| admitted.capabilities.get(k).is_some_and(|v| !v.is_null());
    AdvertisedCaps {
        roots: def.grants.roots && declares("roots"),
        sampling: def.grants.sampling && declares("sampling"),
        elicitation: def.grants.elicitation && declares("elicitation"),
        progress: admitted.progress_token.is_some(),
    }
}

/// THE `{tool, arguments}` PROJECTION of a `tools/call` body, as the hook kind reads an invocation:
/// the published name and the arguments as the caller sent them, moved out of the parsed request.
/// `None` for any other body.
#[must_use]
pub fn invocation(request: Value) -> Option<busbar_contract::ir::invoke::InvokeReq> {
    let mut document = busbar_contract::ir::invoke::InvokeReq {
        tool: String::new(),
        arguments: request,
        extra: Default::default(),
    };
    let request = &mut document.arguments;
    if request.get("method")?.as_str()? != crate::codec::METHOD_TOOLS_CALL {
        return None;
    }
    let params = request.get_mut("params")?;
    let Value::String(tool) = params.get_mut("name")?.take() else {
        return None;
    };
    Some(busbar_contract::ir::invoke::InvokeReq {
        tool,
        arguments: params
            .get_mut("arguments")
            .map_or_else(|| json!({}), Value::take),
        extra: busbar_contract::ir::SourceScopedExtra::default(),
    })
}

/// A request-stage hook's rewrite, applied to a `tools/call` (`project`'s `rewrite`: the plane
/// applies it in its own dialect and re-projects).
#[must_use]
pub fn rewritten(request: &mut Value, rewrite: &[u8]) -> Option<()> {
    let reply: Value = crate::codec::wire_json::parse(rewrite).ok()?;
    let mut arguments: Option<Value> = None;
    for message in reply.get("messages")?.as_array()? {
        let candidate = match message.get("content") {
            Some(content) => content,
            None if message.get("role").is_none() => message,
            None => {
                arguments = None;
                continue;
            }
        };
        let resolved = match candidate {
            Value::Object(_) => Some(candidate.clone()),
            Value::String(text) => crate::codec::wire_json::parse_str(text)
                .ok()
                .filter(Value::is_object),
            _ => None,
        };
        arguments = resolved;
    }
    let arguments = arguments?;
    if request.get("method").and_then(Value::as_str) != Some(crate::codec::METHOD_TOOLS_CALL) {
        return None;
    }
    let params = request.get_mut("params")?.as_object_mut()?;
    params.insert("arguments".to_string(), arguments);
    Some(())
}

/// One request bound for the far end: the verb, the target path the kernel joins onto the
/// member's base URL, the dialect's head fields and the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundCall {
    /// The verb.
    pub verb: &'static str,
    /// The target: the path (and query) of the member's registered URL.
    pub target: String,
    /// The head fields, lower-case names, in the order they are written.
    pub fields: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// The path and query of `url`: everything from the first `/` after the authority, or `/`.
#[must_use]
pub fn path_of(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    match rest.find(['/', '?']) {
        Some(at) if rest[at..].starts_with('/') => rest[at..].to_string(),
        Some(at) => format!("/{}", &rest[at..]),
        None => "/".to_string(),
    }
}

/// [`path_of`] on a URL already owned: its own buffer cut down to the path and query in place,
/// no copy made.
fn into_path(mut url: String) -> String {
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

/// THE REQUEST FOR ONE ROUND to `member`'s registration `def`, with the continuation that answers
/// the previous round's ask.
#[must_use]
pub fn outbound(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    round: u32,
    continuation: Option<&Value>,
) -> Option<OutboundCall> {
    if def.url.is_empty() {
        return None;
    }
    let mut request = call_request(
        admitted,
        member,
        def,
        &def.url,
        wire::dispatch_request_id(round),
        continuation,
    )?;

    for (name, value) in crate::adapt::param_mirror(
        admitted.entry.input_schema.as_ref(),
        Some(&admitted.arguments),
    ) {
        let mut name = name;
        name.make_ascii_lowercase();
        request.headers.push((name, value));
    }
    Some(OutboundCall {
        verb: "POST",
        target: into_path(request.url),
        fields: request.headers,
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
    continuation: Option<&Value>,
    id: impl Into<Value>,
) -> Option<OutboundCall> {
    if !def
        .transport
        .is_some_and(crate::tools_config::ServerTransport::spawns_child)
    {
        return None;
    }
    Some(OutboundCall {
        verb: "POST",
        target: "/".to_string(),
        fields: Vec::new(),
        body: call_request(admitted, member, def, "", id, continuation)?.body,
    })
}

/// The `tools/call` request of `admitted` to `member` at `url`, under `id`.
fn call_request(
    admitted: &AdmittedCall,
    member: &str,
    def: &McpServerDefCfg,
    url: &str,
    id: impl Into<Value>,
    continuation: Option<&Value>,
) -> Option<wire::OutboundRequest> {
    let key = ToolKey::new(ServerId::new(member).ok()?, &admitted.entry.tool).ok()?;
    let initial = admitted
        .initial_input_responses
        .as_ref()
        .map(|responses| serde_json::json!({ "inputResponses": responses }));
    Some(wire::tools_call_id(
        url,
        &key,
        &admitted.arguments,
        &id.into(),
        None,
        advertised(admitted, def),
        continuation.or(initial.as_ref()),
    ))
}

/// A relayed call that was NEVER SENT: it waited its turn on its member and its deadline passed first
/// (`reason`, the sentence the caller reads).
#[must_use]
pub fn never_sent(admitted: &AdmittedCall, reason: &str) -> Settled {
    failure_answer(
        admitted,
        reason,
        vocab::OUTCOME_REFUSED,
        REASON_QUEUE_DEADLINE,
    )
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

/// The upstream-failure tool error, `200`, logged under `outcome` and `why`.
fn failure_answer(
    admitted: &AdmittedCall,
    reason: &str,
    outcome: &'static str,
    why: &'static str,
) -> Settled {
    Settled::Answer {
        status: STATUS_OK,
        body: complete(
            &admitted.id,
            upstream_failure_result(&admitted.entry.server, reason),
        ),
        line: CallLine::resolved(&admitted.entry, outcome, why),
    }
}

/// The payload of the LAST `data:` field in an event-stream body: a POST answered as a stream may
/// carry progress ahead of the response, and the response is what the stream was opened to
/// deliver.
#[must_use]
pub fn last_sse_data(raw: &[u8]) -> Vec<u8> {
    match event_stream_data(&String::from_utf8_lossy(raw)).last() {
        Some(Cow::Owned(joined)) => joined.into_bytes(),
        Some(Cow::Borrowed(data)) => data.as_bytes().to_vec(),
        None => Vec::new(),
    }
}

/// The `data` of every event in a complete event-stream body that carries any, in arrival order:
/// its `data:` lines joined with `\n`, an event ending only at a blank line; incomplete final events are discarded.
/// An event of one `data:` line is its own slice of `text`; only a multi-line one is joined.
fn event_stream_data(text: &str) -> impl Iterator<Item = Cow<'_, str>> {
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
                Some(Cow::Borrowed(first)) => Cow::Owned([first, data].join("\n")),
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

/// THE LINES OF A COMPLETE EVENT-STREAM BODY, ended as the event-stream grammar ends them: CRLF, a
/// lone LF or a lone CR (the rule `client::compat::EventReader` reads a live stream by).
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

/// Every `notifications/progress` frame in an event-stream body, in arrival order: the one
/// server-originated frame busbar relays to its own caller.
#[must_use]
#[cfg(test)]
pub fn progress_frames(raw: &[u8]) -> Vec<Value> {
    progress_frames_bounded(raw, usize::MAX)
}

pub(crate) fn progress_frames_bounded(raw: &[u8], limit: usize) -> Vec<Value> {
    use crate::client::peer::{NotificationEffect, ServerMessage};
    event_stream_data(&String::from_utf8_lossy(raw))
        .filter_map(|d| crate::codec::wire_json::parse_str(d.trim()).ok())
        .filter(|frame| {
            matches!(
                crate::client::peer::classify(frame),
                Some(ServerMessage::Notification(n)) if n.effect() == NotificationEffect::RelayProgress
            )
        })
        .take(limit)
        .collect()
}

/// Which MRTR ask field, if any, a supposedly complete result still carries: the discriminator, or
/// either member that carries an ask's content.
#[must_use]
pub fn upstream_ask_field(value: &Value) -> Option<&'static str> {
    let obj = value.as_object()?;
    if obj.get("resultType").and_then(|v| v.as_str())
        == Some(crate::codec::RESULT_TYPE_INPUT_REQUIRED)
    {
        return Some("resultType");
    }
    ["inputRequests", "requestState"]
        .into_iter()
        .find(|field| obj.contains_key(*field))
}

/// The tool-execution-error RESULT for an upstream leg that failed: `isError: true` with the
/// failure, busbar-attributed and naming the server, in one text block.
#[must_use]
pub fn upstream_failure_result(server: &str, reason: &str) -> Value {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: an upstream failure names the server and why"
    )]
    let text: String =
        format!("The MCP server `{server}` did not complete this tool call: {reason}");
    json!({
        "resultType": RESULT_TYPE_COMPLETE,
        "isError": true,
        "content": [{
            "type": "text",
            "text": text,
        }],
    })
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
        reason: String,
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
    /// The deployment cannot seal the state the relayed ask is answered under (no signing key).
    NoSealer {
        /// The server.
        server: String,
    },
    /// The ask could not be carried to the caller: the work handle a stdio child's ask is
    /// correlated under could not be opened.
    Unavailable {
        /// The server.
        server: String,
        /// Why.
        reason: String,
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
            AskRefusal::NoSealer { server } => write!(
                f,
                "MCP server `{server}` asked for input that would be relayed to you, but this \
                 deployment has no `auth.signing_key` and cannot seal the `requestState` a relayed \
                 ask is answered under. The ask is refused rather than relayed with unprotected \
                 state."
            ),
            AskRefusal::Unavailable { server, reason } => write!(
                f,
                "the ask MCP server `{server}` made could not be relayed to busbar's caller: \
                 {reason}"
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
            AskRefusal::NoSealer { .. } => "ask_no_sealer",
            AskRefusal::Unavailable { .. } => "ask_unavailable",
            AskRefusal::SamplingBound { .. } => "sampling_bound_exceeded",
        }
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
        result: Value,
        /// The upstream round it asked on.
        round: u32,
        /// A stdio child's own requests, when that is what asked: `result` is then their
        /// `inputRequests`, each verbatim ([`crate::tool_program::relayed_asks`]).
        child: Option<crate::ask::ChildLeg>,
    },
}

/// SETTLE ONE ROUND's far-end answer. `status` is the far end's, `sse` = its answer is an event
/// stream, `round` the round it answered, `def` the registration of the member that answered and
/// `sent_id` the id the round's request carried (a `transport: stdio` member's carries the unit's
/// own, `crate::tool_program::call_id`).
#[must_use]
pub fn settle_call_as(
    admitted: &AdmittedCall,
    def: Option<&McpServerDefCfg>,
    status: u32,
    raw: &[u8],
    sse: bool,
    round: u32,
    sent_id: impl Into<Value>,
) -> Settled {
    if (300..400).contains(&status) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a redirect is refused with its status"
        )]
        let reason: String = format!(
            "MCP upstream answered HTTP {status}, a redirect; busbar never follows one, and \
             nothing it carried is read"
        );
        return upstream_failed(admitted, &reason);
    }
    let sent_id = sent_id.into();
    let body = answer_body(raw, sse, &sent_id);
    match wire::parse_response_id(&body, &sent_id) {
        RpcOutcome::Result(value) => completed(admitted, &value, &body),
        failure @ (RpcOutcome::Error { .. }
        | RpcOutcome::Malformed(_)
        | RpcOutcome::Uncorrelated(_)) => upstream_failed(
            admitted,
            &failure_reason(status, &failure).unwrap_or_default(),
        ),
        RpcOutcome::InputRequired { kind } => {
            let payload = crate::codec::wire_json::parse(&body)
                .ok()
                .and_then(|mut v| v.get_mut("result").map(Value::take))
                .unwrap_or_else(|| json!({}));
            match judge_ask(admitted, def, round, kind, payload) {
                Ok(settled) => settled,
                Err(refusal) => ask_refused(admitted, &refusal),
            }
        }
    }
}

/// The correlated response of an event stream, else the body itself. Notifications may follow
/// the response; they do not replace it.
pub(crate) fn answer_body(raw: &[u8], sse: bool, sent_id: &Value) -> Vec<u8> {
    if sse {
        let text = String::from_utf8_lossy(raw);
        let events: Vec<Cow<'_, str>> = event_stream_data(&text).collect();
        events
            .iter()
            .rev()
            .find(|event| {
                matches!(
                    wire::parse_response_id(event.as_bytes(), sent_id),
                    RpcOutcome::Result(_)
                        | RpcOutcome::InputRequired { .. }
                        | RpcOutcome::Error { .. }
                )
            })
            .or_else(|| events.last())
            .map_or_else(Vec::new, |event| event.as_bytes().to_vec())
    } else {
        raw.to_vec()
    }
}

/// Why one round's answer is an UPSTREAM FAILURE (the call went out and the far end did not answer
/// it), in the engine's words; `None` for a result or an ask.
fn failure_reason(status: u32, outcome: &RpcOutcome) -> Option<String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: an upstream failure is reported in words"
    )]
    let reason: Option<String> = match outcome {
        RpcOutcome::Error { code, message } => Some(format!(
            "MCP upstream answered JSON-RPC error {code}: {message}"
        )),
        RpcOutcome::Malformed(reason) => Some(format!(
            "MCP upstream returned HTTP {status} and a body that is not a JSON-RPC response: \
             {reason}"
        )),
        RpcOutcome::Uncorrelated(reason) => Some(format!(
            "MCP upstream returned HTTP {status} and a JSON-RPC response busbar cannot correlate \
             to this call: {reason}"
        )),
        RpcOutcome::Result(_) | RpcOutcome::InputRequired { .. } => None,
    };
    reason
}

/// What one round's far-end answer is to a TASK (SEP-2663's statuses, the served engine's task
/// runner): the tool's own result, which the task inlines as it came; an upstream failure, which
/// fails the task; or an ask, which the rounds already judged.
#[derive(Debug, Clone, PartialEq)]
pub enum Leg {
    /// The far end answered a result: `completed`, `isError` and all.
    Done(Value),
    /// The call went out and the far end did not answer it: `failed`, in the engine's words.
    Failed(String),
    /// The far end asked for something: the rounds settled it, and their answer says how.
    Asked,
}

/// A task reads the synchronous settlement's verdict, which already checked the actual wire id,
/// redirects and upstream ask fields.
#[must_use]
pub fn leg_of(settled: &Settled, raw: &[u8], sse: bool, sent_id: impl Into<Value>) -> Leg {
    let Settled::Answer { body, line, .. } = settled else {
        return Leg::Asked;
    };
    if line.outcome == vocab::OUTCOME_DISPATCHED && line.reason.is_empty() {
        if let Some(result) =
            crate::codec::wire_json::parse(&answer_body(raw, sse, &sent_id.into()))
                .ok()
                .and_then(|v| v.get("result").cloned())
        {
            return Leg::Done(result);
        }
    }
    let answer = crate::codec::wire_json::parse(body).unwrap_or(Value::Null);
    let words = answer
        .pointer("/error/message")
        .or_else(|| answer.pointer("/result/content/0/text"))
        .and_then(Value::as_str)
        .unwrap_or(&line.reason);
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a task's failed leg keeps the failure's words"
    )]
    let failed: String = words.to_string();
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
/// method cannot be checked and is refused.
fn judge_ask(
    admitted: &AdmittedCall,
    def: Option<&McpServerDefCfg>,
    round: u32,
    kind: wire::ServerAsk,
    payload: Value,
) -> Result<Settled, AskRefusal> {
    let server = || admitted.entry.server.clone();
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
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a malformed ask is refused in words"
    )]
    let requests = payload
        .get("inputRequests")
        .and_then(Value::as_object)
        .ok_or_else(|| AskRefusal::Malformed {
            server: server(),
            reason: "inputRequests is not an object".to_string(),
        })?;
    for request in requests.values() {
        if !matches!(
            request.get("method").and_then(Value::as_str),
            Some(
                crate::tools_config::ASK_ROOTS
                    | crate::tools_config::ASK_ELICITATION
                    | crate::tools_config::ASK_SAMPLING
            )
        ) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: an ask of an unknown method is refused in words"
            )]
            let refusal = AskRefusal::Malformed {
                server: server(),
                reason: "inputRequests contains an unrecognized method".to_string(),
            };
            return Err(refusal);
        }
    }
    if let Some(denied) = requests
        .values()
        .map(|r| wire::ServerAsk::of_method(r.get("method").and_then(Value::as_str)))
        .chain(std::iter::once(kind))
        .find(|k| !grants.allows(*k))
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an ungranted ask is refused naming its kind"
        )]
        let refusal = AskRefusal::Ungranted {
            server: server(),
            kind: denied.key().to_string(),
        };
        return Err(refusal);
    }
    judge_sampling_bounds(
        &admitted.entry.server,
        &def.map(|d| d.sampling_bounds).unwrap_or_default(),
        requests.values(),
    )?;
    Ok(Settled::Relay {
        result: payload,
        round,
        child: None,
    })
}

/// THE CALLER'S REPLY TO AN ASK, bounded (`sampling_bounds.max_input_response_bytes`): `forwarded` is
/// the serialised byte length of exactly what would be sent upstream.
pub fn judge_input_response(
    server: &str,
    bounds: &SamplingBoundsCfg,
    forwarded: usize,
) -> Result<(), AskRefusal> {
    if forwarded as u64 > u64::from(bounds.max_input_response_bytes) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: an oversized reply is refused naming its bound"
        )]
        let refusal = AskRefusal::SamplingBound {
            server: server.to_string(),
            key: INPUT_RESPONSE_BOUND_KEY,
            limit: bounds.max_input_response_bytes.to_string(),
            got: format!("{forwarded} bytes"),
        };
        return Err(refusal);
    }
    Ok(())
}

/// The one judgement of a relayed ask's size, shared by the http path
/// ([`judge_ask`]) and the stdio relay (the door's child-ask judgement): every request whose
/// `method` is `sampling/createMessage` is measured against the server's `sampling_bounds`, and the
/// first bound it exceeds is returned as a named refusal.
pub fn judge_sampling_bounds<'a>(
    server: &str,
    bounds: &SamplingBoundsCfg,
    requests: impl IntoIterator<Item = &'a Value>,
) -> Result<(), AskRefusal> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a bound's refusal names the server"
    )]
    let refuse = |key: &'static str, limit: String, got: String| AskRefusal::SamplingBound {
        server: server.to_string(),
        key,
        limit,
        got,
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a malformed ask's refusal names the server and the field"
    )]
    let malformed = |reason: &str| AskRefusal::Malformed {
        server: server.to_string(),
        reason: reason.to_string(),
    };
    for request in requests {
        if request.get("method").and_then(Value::as_str) != Some(crate::tools_config::ASK_SAMPLING)
        {
            continue;
        }
        let params = request
            .get("params")
            .and_then(Value::as_object)
            .ok_or_else(|| malformed("sampling params is not an object"))?;
        let messages = match params.get("messages") {
            None => None,
            Some(Value::Array(messages)) => Some(messages),
            Some(_) => return Err(malformed("sampling messages is not an array")),
        };
        let count = messages.map_or(0, Vec::len);
        if count as u64 > u64::from(bounds.max_messages) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal states the bound and the count"
            )]
            let refusal = refuse(
                "max_messages",
                bounds.max_messages.to_string(),
                format!("{count} messages"),
            );
            return Err(refusal);
        }
        let mut prompt_bytes = match params.get("systemPrompt") {
            None => 0,
            Some(Value::String(prompt)) => prompt.len(),
            Some(_) => return Err(malformed("sampling systemPrompt is not a string")),
        };
        for message in messages.into_iter().flatten() {
            if !message.is_object() {
                return Err(malformed("a sampling message is not an object"));
            }
            let content = message.get("content");
            let parts: &[Value] = match content {
                Some(Value::Array(parts)) => parts,
                Some(one) => std::slice::from_ref(one),
                None => &[],
            };
            for part in parts {
                let bytes = match (
                    part.get("type").and_then(Value::as_str),
                    part.get("text").and_then(Value::as_str),
                ) {
                    (Some("text"), Some(text)) => text.len(),
                    _ => crate::codec::json_len(part),
                };
                prompt_bytes = prompt_bytes.saturating_add(bytes);
            }
        }
        if prompt_bytes as u64 > u64::from(bounds.max_prompt_bytes) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal states the bound and the prompt's size"
            )]
            let refusal = refuse(
                "max_prompt_bytes",
                bounds.max_prompt_bytes.to_string(),
                format!("{prompt_bytes} prompt bytes"),
            );
            return Err(refusal);
        }
        if let Some(stops) = params.get("stopSequences") {
            let stops = stops
                .as_array()
                .ok_or_else(|| malformed("sampling stopSequences is not an array"))?;
            if stops.iter().any(|stop| !stop.is_string()) {
                return Err(malformed("a sampling stop sequence is not a string"));
            }
            if stops.len() as u64 > u64::from(bounds.max_stop_sequences) {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal states the bound and the count"
                )]
                let refusal = refuse(
                    "max_stop_sequences",
                    bounds.max_stop_sequences.to_string(),
                    format!("{} stop sequences", stops.len()),
                );
                return Err(refusal);
            }
            if let Some(longest) = stops
                .iter()
                .filter_map(Value::as_str)
                .map(str::len)
                .filter(|n| *n as u64 > u64::from(bounds.max_stop_sequence_bytes))
                .max()
            {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal states the bound and the longest stop"
                )]
                let refusal = refuse(
                    "max_stop_sequence_bytes",
                    bounds.max_stop_sequence_bytes.to_string(),
                    format!("a {longest}-byte stop sequence"),
                );
                return Err(refusal);
            }
        }
        if let Some(t) = params.get("temperature") {
            let temperature = t
                .as_f64()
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
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal states the range and the temperature"
                )]
                let refusal = refuse(
                    key,
                    format!("{limit} thousandths ({min}..={max})"),
                    format!("temperature {t}"),
                );
                return Err(refusal);
            }
        }
    }
    Ok(())
}

/// The call-log line of a call whose upstream's ask was relayed to its caller: it went out and was
/// answered (`dispatched`, `ask_relayed`), audited as busbar's ask of its caller, applied.
#[must_use]
pub fn relayed_line(entry: &ToolEntry) -> CallLine {
    CallLine::resolved(entry, vocab::OUTCOME_DISPATCHED, "ask_relayed").asking(true)
}

/// The call-log line of a relayed ask's retry refused under `reason` (its state, or the work handle
/// it is correlated under): audited as busbar's ask of its caller, rejected.
#[must_use]
pub fn retry_refused_line(entry: &ToolEntry, reason: &'static str) -> CallLine {
    CallLine::resolved(entry, vocab::OUTCOME_REFUSED, reason).asking(false)
}

/// An upstream ask busbar declined: `403`, `-32000`, the refusal's words and reason.
#[must_use]
pub fn ask_refused(admitted: &AdmittedCall, refusal: &AskRefusal) -> Settled {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a declined ask is refused in words"
    )]
    let message: String = refusal.to_string();
    forbidden(admitted, message, refusal.audit_reason())
}

/// `admitted`'s call refused after it went out: `403`, `-32000`, `message` and `reason`.
fn forbidden(admitted: &AdmittedCall, message: String, reason: &'static str) -> Settled {
    Settled::Answer {
        status: STATUS_FORBIDDEN,
        body: catalogue_refusal(STATUS_FORBIDDEN, &admitted.id, message, reason).body(),
        line: CallLine::resolved(&admitted.entry, vocab::OUTCOME_REFUSED, reason),
    }
}

/// A finished result: the terminal ask check, then the upstream's result relayed as it came
/// (Law 11).
fn completed(admitted: &AdmittedCall, value: &Value, body: &[u8]) -> Settled {
    if let Some(field) = upstream_ask_field(value) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a complete result carrying an ask is refused naming the field"
        )]
        let message: String = format!(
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
    Settled::Answer {
        status: STATUS_OK,
        body: relayed(&admitted.id, value, body),
        line: CallLine::resolved(&admitted.entry, vocab::OUTCOME_DISPATCHED, ""),
    }
}

/// The caller's answer carrying the upstream's `result` as the upstream wrote it: its own bytes,
/// under the caller's id.
fn relayed(id: &Value, value: &Value, body: &[u8]) -> Vec<u8> {
    let Some(sent) = result_bytes(body) else {
        // busbar:expect(bp::clone_alloc, reason = "error: a body whose result span cannot be read is re-serialized")
        let value = value.clone();
        return complete(id, value);
    };
    let result = match sent.trim_start().strip_prefix('{') {
        Some(members) if value.get("resultType").is_none() => {
            let mut out = format!("{{\"resultType\":\"{RESULT_TYPE_COMPLETE}\"");
            if !members.trim_start().starts_with('}') {
                out.push(',');
            }
            out.push_str(members);
            std::borrow::Cow::Owned(out)
        }
        _ => std::borrow::Cow::Borrowed(sent),
    };
    busbar_contract::jsonrpc::result_bytes(&crate::codec::json(id), result.as_bytes())
}

/// The upstream's `result` member as it sits in `body` (an answer serde_json already read): its
/// value's own bytes, found by the SDK's span scanner, never re-written.
fn result_bytes(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let (mut found, mut twice) = (None, false);
    let (_, close) = busbar_contract::spans::scan(body, 0, |m| {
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
