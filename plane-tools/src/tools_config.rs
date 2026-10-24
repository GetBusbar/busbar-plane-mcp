// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `tools:` SECTION: the MCP plane's config grammar, and the one place its values are judged.
//! Which plane an entry is on is decided by the map it is written in; `hooks` and
//! `upstream_credentials` are reserved at the section level as on every plane. A published wire
//! name resolves to exactly one `(server, tool)`, enforced by [`validate_published_names`].

use busbar_plugin_sdk::json::{json, Value};
crate::use_json_traits!(JsonContainerTrait, JsonValueTrait);
use busbar_plugin_sdk::{config::UpstreamCreds, section::read_section};

use serde::{Deserialize, Serialize};

use crate::reads::MAX_READ_SELECTOR_BYTES;

/// `tools.<server>.grants`: whether the operator lets a server put each ask to callers, consulted
/// on every relay. All false at construction; deny-by-default is a property of the type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRequestGrants {
    /// The server may ask for `sampling/createMessage`: relayed to the caller, who runs the
    /// completion or not; busbar runs none on its behalf.
    #[serde(default)]
    pub sampling: bool,
    /// The server may ask for `elicitation/create`, relayed as `sampling`.
    #[serde(default)]
    pub elicitation: bool,
    /// The server may ask for `roots/list`, relayed as `sampling`.
    #[serde(default)]
    pub roots: bool,
}

impl ServerRequestGrants {
    /// Whether the operator lets this server put `ask` to callers.
    pub fn allows(&self, ask: crate::ir::AskKind) -> bool {
        match ask {
            crate::ir::AskKind::Sampling => self.sampling,
            crate::ir::AskKind::Elicitation => self.elicitation,
            crate::ir::AskKind::Roots => self.roots,
        }
    }
}

/// The separator between a server id and a tool name in the `{server}_{tool}` namespaced routing
/// key. Stated once because it is the ROUTING KEY: the catalogue builds it, the scope
/// grant `mcp_tool` names it, and dispatch parses nothing back out of it.
pub(crate) const NAMESPACE_SEP: &str = "_";

/// `{server}_{tool}`: the routing key. One function, so the catalogue, the grant value and every
/// operator-facing rendering are the same string by construction.
pub fn namespaced(server: &str, capability: &str) -> String {
    format!("{server}{NAMESPACE_SEP}{capability}")
}

/// The config section this plane owns: `tools:`.
pub const SECTION: &str = "tools";

/// The singular noun for one registration in the section, as refusals name it.
const SUBJECT_NOUN: &str = "MCP server";

/// `elicitation/create`: an ask for the caller's input.
pub const ASK_ELICITATION: &str = "elicitation/create";

/// `sampling/createMessage`: an ask for a completion.
pub const ASK_SAMPLING: &str = "sampling/createMessage";

/// `roots/list`: an ask for the roots the caller exposes.
pub const ASK_ROOTS: &str = "roots/list";

/// THE CLOSED SET of methods a `tools_allow.<tool>.ask_caller` round may name. Boot refuses any
/// other: dispatch would silently drop it and the confirmation gate with it.
pub(crate) const ASK_METHODS: &[&str] = &[ASK_ELICITATION, ASK_SAMPLING, ASK_ROOTS];

/// `tools.<server>.pin.mechanism`: which authenticity root this registration has. The `Mcp` prefix
/// keeps the config-schema fingerprint's flat ident map from clashing with a sibling plane's.
/// `cert_spki` and `mtls` pin the FAR END'S KEY: the host seals it into the registration's member
/// route and the connector refuses every connection whose server presents another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpPinMechanism {
    /// A manifest issuer's public key. This build verifies no MCP manifest signature, so this
    /// mechanism authenticates nothing and registrations using it are refused. Use `cert_spki`
    /// or `mtls` for a network peer, or `local_program` for a host-launched stdio program.
    PinnedPubkey,
    /// The endpoint's certificate key, pinned: the host seals it into the registration's member
    /// route and the connector refuses, before a request byte is written, a connection whose
    /// server presents another key (and any connection that is not secured). Not
    /// trust-on-first-use: the key is the operator's, written before the first contact.
    CertSpki,
    /// A client-certificate-authenticated (mutual TLS) binding: the far end's key is pinned as under
    /// `cert_spki`, and busbar presents the registration's `tls.client_identity:` in the handshake.
    /// The operator's config word for it is fixed by the explicit rename below.
    #[serde(rename = "mtls")]
    ClientCertBinding,
    /// The host launched the operator's configured stdio program under its exact private grant.
    /// The key is the configured absolute command path, not a digest or executable-byte claim.
    LocalProgram,
    /// NO authenticity root. Registrable, never approvable — low-risk dev use has to be spelled out
    /// loud rather than inferred from an absent field.
    Unpinned,
}

impl McpPinMechanism {
    /// The config token, for diagnostics. Deliberately the same string `serde` accepts.
    pub fn token(self) -> &'static str {
        match self {
            McpPinMechanism::PinnedPubkey => "pinned_pubkey",
            McpPinMechanism::CertSpki => "cert_spki",
            McpPinMechanism::ClientCertBinding => "mtls",
            McpPinMechanism::LocalProgram => "local_program",
            McpPinMechanism::Unpinned => "unpinned",
        }
    }
}

/// `tools.<server>.pin` — the out-of-band operator-supplied trust root.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerPinCfg {
    /// Which root this is. REQUIa pin whose mechanism is inferred is a pin whose meaning
    /// changes when the code that infers it changes.
    pub mechanism: McpPinMechanism,
    /// The operator-supplied material. Under `local_program`, exactly the configured absolute command
    /// path (not a digest); the host verifies launch custody, not executable bytes. Under
    /// `pinned_pubkey`, a manifest issuer's public key. Never under `cert_spki` or `mtls`: the far end's
    /// key pin is core's `tls.pin_spki`, and a `key` written there is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// `tools.<server>.tls` — this HTTPS member's TLS identity, in core's upstream grammar
/// (`upstreams.<name>.tls`, docs/configuration.md): `pin_spki`, `trust` and `client_identity`.
///
/// Core owns these values and judges them (each pin a SHA-256 SubjectPublicKeyInfo digest, any match
/// passing on top of chain, name and validity verification; `trust` an operator CA for this upstream
/// only).
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpTlsCfg {
    /// The far end's key pins (core's `tls.pin_spki`): `sha256:<64 hex>`, `<64 hex>`,
    /// `sha256/<base64>` or its plain base64 alias, of the certificate's SubjectPublicKeyInfo.
    #[serde(default)]
    pub pin_spki: Vec<String>,
    /// A nonempty PEM certificate bundle trusted for this upstream only (core's `tls.trust`).
    /// Public certificates, never a private key or secret ref.
    #[serde(default)]
    pub trust: Option<String>,
    /// busbar's client certificate (PEM chain and key, one secret reference; core's
    /// `tls.client_identity`).
    #[serde(default, deserialize_with = "optional_reference")]
    pub client_identity: Option<Value>,
}

impl McpTlsCfg {
    /// The PEM bundle trusted for this member.
    #[must_use]
    pub fn trust_pem(&self) -> Option<&str> {
        self.trust.as_deref()
    }

    /// Whether busbar presents a client certificate from this block.
    #[must_use]
    pub fn presents_identity(&self) -> bool {
        // Core's generic secret pass walks this subtree and resolves every reference position; the plane keeps it
        // verbatim and never reads the reference's shape. Present = configured.
        self.client_identity
            .as_ref()
            .is_some_and(|reference| !is_none_reference(reference))
    }
}

/// `tools.<server>.tools_allow.<tool>` — one approved tool, and the slot its approved schema hash
/// lives in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAllowCfg {
    /// Full approved tool metadata, including MCP Apps UI metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    /// The APPROVED schema/description hash; empty = pending, which does not serve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_hash: Option<String>,
    /// The description busbar publishes; never an input to routing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The approved input JSON Schema. A missing root type becomes `object` in the catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    /// The tool's OUTPUT JSON Schema, published as `outputSchema`; the operator's, never the
    /// upstream's, and never checked against results. Absent = none published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    /// The wire name busbar publishes (and `mcp_tool:` grants name); absent = `{server}_{tool}`.
    /// When core requests a derived scope, this must also be one RFC 6749 scope token.
    /// Uniqueness is [`validate_published_names`]'s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_as: Option<String>,
    /// The input BUSBAR asks its own caller for before it dispatches this tool. ABSENT ⇒ no ask,
    /// which is deny-by-default and is every deployment that has not opted in. See [`AskEntryCfg`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ask_caller: Vec<AskRoundCfg>,
    /// SEP-2663: whether a `tools/call` may, or must, be answered with a task. See [`TaskSupport`].
    #[serde(default, skip_serializing_if = "TaskSupport::is_none")]
    pub task_support: TaskSupport,
    /// The input busbar asks its caller for from INSIDE the task (SEP-2663 `inputRequests`); requires
    /// [`task_support`](Self::task_support) other than `none`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_ask_caller: Vec<AskRoundCfg>,
}

/// `tools.<server>.tools_allow.<tool>.task_support`: SEP-2663's registration-time declaration.
/// `required` refuses a caller that did not declare the extension with `-32021`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskSupport {
    /// Answered synchronously, always. The default, so nothing changes for a config that says
    /// nothing.
    #[default]
    None,
    /// A task when the caller declared the extension; a synchronous result when it did not.
    Optional,
    /// A task always, and `-32021` for a caller that cannot receive one.
    Required,
}

impl TaskSupport {
    /// Serde skip predicate — `none` is the default, so writing it back out would put a key into
    /// every serialised tool that no operator typed.
    pub fn is_none(&self) -> bool {
        matches!(self, TaskSupport::None)
    }

    /// Whether a `tools/call` on this tool creates a task, given what the caller declared.
    ///
    /// The caller's declaration is read from the ONE place this revision puts it —
    /// `params._meta['io.modelcontextprotocol/clientCapabilities']` — so a session-level
    /// declaration and SEP-2575's per-request override are literally the same field and cannot
    /// disagree.
    pub fn creates_task(&self, client_declared: bool) -> bool {
        match self {
            TaskSupport::None => false,
            TaskSupport::Optional | TaskSupport::Required => client_declared,
        }
    }
}

/// `tools.<server>.prompts_allow.<name>`: one exposed prompt, markup-normalised on the way out.
/// `template:` (one text message) or `messages:` (typed), never both.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PromptAllowCfg {
    /// The description busbar publishes for the prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The prompt TEMPLATE returned by `prompts/get`. Templates sit in the sanitization set
    /// alongside tool output, because a template is exactly as injectable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// The input BUSBAR asks its own caller for before it renders this prompt. Same grammar and
    /// same deny-by-default-by-absence as `tools_allow`'s — one grammar, two paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ask_caller: Vec<AskRoundCfg>,
    /// The TYPED form: the `PromptMessage` list `prompts/get` returns verbatim. Absent ⇒ the
    /// `template:` form. Every text field in it is markup-normalised on the way out, exactly as
    /// `template:` is — a second way to put text into a model's context must not be a second way
    /// past the strip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<PromptMessageCfg>,
}

/// ONE ROUND of `ask_caller`: the `inputRequests` key to the request busbar makes.
pub type AskRoundCfg = indexmap::IndexMap<String, AskEntryCfg>;

/// `tools.<server>.{tools,prompts}_allow.<name>.ask_caller[<round>].<key>`: ONE request busbar
/// makes of its own caller, composed only from the operator's literal bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AskEntryCfg {
    /// `elicitation/create`, `sampling/createMessage` or `roots/list` — the closed set
    /// `mrtr.mdx:184-192` names. Anything else is never sent: it names no capability a caller could
    /// have declared, and `mrtr.mdx:246` forbids sending an ask the caller has not declared.
    pub method: String,
    /// The request `params`, EXACTLY as the operator wrote them. Opaque to busbar and never
    /// inspected; what validates them is the caller's own schema check on receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// `tools.<server>.prompts_allow.<name>.messages[]` — ONE typed message.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PromptMessageCfg {
    /// The message's role, `user` or `assistant` (default `user`).
    #[serde(default = "default_prompt_role")]
    pub role: String,
    /// The message's content.
    pub content: PromptContentCfg,
}

fn default_prompt_role() -> String {
    "user".to_string()
}

/// One content block, internally tagged by `type`, refusing unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptContentCfg {
    /// Plain text. The same thing `template:` produces, available inside the typed form so a prompt
    /// that carries an image can also carry the sentence that asks about it.
    Text {
        /// The text.
        text: String,
    },
    /// Base64 image data. `mime_type` is REQUIa client cannot render bytes it has not been told
    /// the type of, and guessing one from the payload would be busbar deciding what the operator
    /// meant.
    Image {
        /// The base64 image bytes.
        data: String,
        /// The image's media type.
        mime_type: String,
    },
    /// Base64 audio data, same rule.
    Audio {
        /// The base64 audio bytes.
        data: String,
        /// The audio's media type.
        mime_type: String,
    },
    /// An EMBEDDED RESOURCE — content carried inline in the prompt rather than fetched.
    Resource {
        /// The embedded resource.
        resource: PromptResourceCfg,
    },
}

/// The resource a `type: resource` content block embeds; its `uri` is an identifier, not a promise.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PromptResourceCfg {
    /// The resource's URI.
    pub uri: String,
    /// The resource's media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// The resource's text content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Base64, and mutually exclusive with `text` for the same reason [`ResourceAllowCfg`]'s pair is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

/// `tools.<server>.resources_allow.<uri>` — one exposed resource, markup-normalised on the way out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceAllowCfg {
    /// The name busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The description busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The media type busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// The content `resources/read` returns. In the sanitization set for the same reason as prompt
    /// templates: it re-enters model context verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The BASE64 content `resources/read` returns: exclusive with `text:`, never markup-normalised,
    /// checked to decode at boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

/// `tools.<server>.resource_templates_allow.<uri-template>`: one exposed RESOURCE TEMPLATE (RFC
/// 6570 level 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceTemplateAllowCfg {
    /// The name busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The description busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The media type busbar publishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// The content, its `{param}` placeholders substituted from the URI asked for. No `blob:`: a blob
    /// cannot carry a substitution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// `tools.<server>.sampling_bounds`: the size bounds on a relayed `sampling/createMessage` ask
/// ; past any bound it is refused by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamplingBoundsCfg {
    /// The most `messages` one ask may carry. Default 64; zero is refused.
    pub max_messages: u32,
    /// The most bytes the system prompt plus every message's content (a text part's text, any other
    /// part as serialised) may total. Default 65536; zero is refused.
    pub max_prompt_bytes: u32,
    /// The most `stopSequences` one ask may name. Default 8.
    pub max_stop_sequences: u32,
    /// The most bytes any one stop sequence may be. Default 64.
    pub max_stop_sequence_bytes: u32,
    /// The lowest `temperature` an ask may name, in thousandths. Default 0.
    pub temperature_min_milli: u32,
    /// The highest `temperature` an ask may name, in thousandths. Default 2000 (`2.0`).
    pub temperature_max_milli: u32,
    /// The most serialised bytes the caller's reply to an ask (its `inputResponses`, with the
    /// `requestState` it carries) may total before it is forwarded to the upstream. Default
    /// 1048576; zero is refused.
    pub max_input_response_bytes: u32,
}

impl Default for SamplingBoundsCfg {
    fn default() -> Self {
        Self {
            max_messages: 64,
            max_prompt_bytes: 64 * 1024,
            max_stop_sequences: 8,
            max_stop_sequence_bytes: 64,
            temperature_min_milli: 0,
            temperature_max_milli: 2000,
            max_input_response_bytes: 1024 * 1024,
        }
    }
}

impl SamplingBoundsCfg {
    /// The bounds well-formed, or the offending key named.
    pub fn validate(&self, at: &str) -> Result<(), String> {
        if self.max_messages == 0 {
            return Err(format!(
                "{at}: `sampling_bounds.max_messages: 0` would refuse every sampling ask. Set a \
                 positive count (default 64), or leave \
                 `grants.sampling` unset to refuse the ask kind outright."
            ));
        }
        if self.max_prompt_bytes == 0 {
            return Err(format!(
                "{at}: `sampling_bounds.max_prompt_bytes: 0` would refuse every sampling ask. Set \
                 a positive byte count (default 65536), or leave \
                 `grants.sampling` unset to refuse the ask kind outright."
            ));
        }
        if self.max_input_response_bytes == 0 {
            return Err(format!(
                "{at}: `sampling_bounds.max_input_response_bytes: 0` (the key \
                 `tools.<server>.sampling_bounds.max_input_response_bytes`) would refuse every \
                 reply to an ask, so no ask could be answered. Set a positive byte count (default \
                 1048576), or leave the grants unset to refuse the ask \
                 kinds outright."
            ));
        }
        if self.temperature_min_milli > self.temperature_max_milli {
            return Err(format!(
                "{at}: `sampling_bounds.temperature_min_milli: {}` is greater than \
                 `sampling_bounds.temperature_max_milli: {}`; the range (in thousandths) is \
                 empty and every ask naming a temperature would be refused.",
                self.temperature_min_milli, self.temperature_max_milli
            ));
        }
        Ok(())
    }
}

/// The DEFAULT cap on input-required rounds per logical dispatch: a hard cap.
pub const DEFAULT_MAX_INPUT_REQUIRED_ROUNDS: u32 = 3;

/// The DEFAULT cap on rounds busbar may ask its own caller for, per capability.
pub const DEFAULT_MAX_CALLER_ASK_ROUNDS: u32 = 3;

/// The registration key holding its tool approvals (`tools_allow:`), declared to the kernel as its
/// item-approvals trust key.
const TOOL_APPROVALS_KEY: &str = "tools_allow";

/// THE DEFAULT BUDGET of a fetch this door makes of a server that writes no `timeout:` (30 s,
/// `docs/mcp.md`'s `timeout` row).
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 30_000;

/// THE DEFAULT `verify_ttl:` of a server that writes none (5 s, `docs/mcp.md`'s `verify_ttl` row): the
/// longest one verification of its live tool list is reused on the `tools/call` path.
pub const DEFAULT_VERIFY_TTL_MS: u64 = 5_000;

/// One entry in the top-level `tools:` map: one registered external MCP server (operator intent only).
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerDefCfg {
    /// MCP Apps gateway policy for this member.
    #[serde(default)]
    pub apps: crate::apps::AppsCfg,
    /// The remote MCP endpoint. Required for `streamable_http`, refused for `stdio` (see [`validate_server`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// `transport: stdio` only: the absolute path of the binary busbar spawns (no `PATH`, no shell).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// `transport: stdio` only: the child's argument vector, verbatim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// `transport: stdio` only: the child's WHOLE environment (it is spawned with a cleared one).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, ChildEnvValue>,
    /// `transport: stdio` only: the child's working directory, absolute. Absent = busbar's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// The out-of-band trust root. Required, even when `unpinned`.
    pub pin: ServerPinCfg,
    /// This HTTPS member's TLS identity in core's grammar ([`McpTlsCfg`]: key pins, an operator CA,
    /// a client certificate). Core judges and enforces it; name, validity and chain verification
    /// always run. Refused for plaintext HTTP and stdio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<McpTlsCfg>,
    /// `<n><s|m|h|d>`: the longest an observation is reused before verify-on-call re-fetches. Absent =
    /// the kernel's default (5s); `0` = every call. Judged by the kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_ttl: Option<String>,
    /// `<n><s|m|h|d>`: the budget of one outbound leg to this server. Kernel-owned; this door reads it
    /// only for its own fetches ([`Self::timeout_ms`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// The approved tools, as a MAP so each carries its approved schema hash.
    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
    pub tools_allow: indexmap::IndexMap<String, ToolAllowCfg>,
    /// The exposed prompts — MCP-specific superset, not one of the locked core keys.
    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
    pub prompts_allow: indexmap::IndexMap<String, PromptAllowCfg>,
    /// The exposed resources, keyed by URI — MCP-specific superset, likewise.
    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
    pub resources_allow: indexmap::IndexMap<String, ResourceAllowCfg>,
    /// The exposed resource TEMPLATES, keyed by URI template.
    #[serde(default, skip_serializing_if = "indexmap::IndexMap::is_empty")]
    pub resource_templates_allow: indexmap::IndexMap<String, ResourceTemplateAllowCfg>,
    /// The transport this registration speaks; absent = streamable HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<ServerTransport>,
    /// The server-initiated request grants. Absent ⇒ all denied.
    #[serde(default)]
    pub grants: ServerRequestGrants,
    /// The cap on input-required rounds per logical dispatch. Absent ⇒
    /// [`DEFAULT_MAX_INPUT_REQUIRED_ROUNDS`]. `0` is legal and means "never relay one".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_required_rounds: Option<u32>,
    /// The cap on rounds busbar may ask its own caller for, per capability. Absent =
    /// [`DEFAULT_MAX_CALLER_ASK_ROUNDS`]; `0` disables every `ask_caller` on this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_caller_ask_rounds: Option<u32>,
    /// How large one relayed `sampling/createMessage` ask may be; absent = the defaults.
    #[serde(default)]
    pub sampling_bounds: SamplingBoundsCfg,
    /// The outbound credential mode; overrides the section-level default (SCALAR = OVERRIDE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_credentials: Option<busbar_plugin_sdk::config::UpstreamCreds>,
    /// Hooks attached to this server by bare name; adds to the section-level `tools.hooks:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<String>,
    /// Core owns this entry's connection: its url, tls, client identity, program and credentials are core's
    /// `upstreams:` config (`CORE_CFG(UPSTREAM)`), so the plane neither holds nor validates them.
    #[serde(default)]
    pub core_upstream: bool,
    /// Core requests derived scopes for this upstream; the plane states them on each call.
    #[serde(default)]
    pub exchanges_token: bool,
    /// Negotiate and keep an upstream session matching each caller session's MCP revision when
    /// the caller uses a session revision (`2025-06-18` or `2025-11-25`).
    #[serde(default)]
    pub match_caller_session: bool,
}

pub(crate) fn server_match_caller_session(def: &McpServerDefCfg) -> bool {
    def.match_caller_session
}

/// `tools.<server>.transport` — the MCP transport generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerTransport {
    /// HTTP: the stateless shape, session revisions, and negotiated legacy HTTP+SSE.
    StreamableHttp,
    /// A locally spawned child process, newline-delimited JSON-RPC on its stdin and stdout.
    Stdio,
}

impl ServerTransport {
    /// Whether a registration on this transport is reached by spawning a child (the one question
    /// the grammar asks of the transport: the `structure-lint` gate bans branching on it).
    pub fn spawns_child(self) -> bool {
        match self {
            ServerTransport::StreamableHttp => false,
            ServerTransport::Stdio => true,
        }
    }
}

/// ONE VALUE in a stdio child's environment: a literal, or a secret reference resolved at spawn.
/// A literal, read only until `open` hands the child environment to core upstream config.
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ChildEnvValue {
    /// A literal value; first, so a scalar is never read as a reference.
    Plain(String),
    /// A secret reference (`{ env: K }` / `{ file: P }`): an opaque subtree kept verbatim. Core's generic secret pass
    /// resolves every reference position in the plugin's settings; the plane never matches on its shape.
    Secret(#[serde(deserialize_with = "reference")] Value),
}

/// A secret reference is an object or a string; a number, a bool or an array is no reference.
fn reference<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    use serde::de::Error as _;
    let value = <Value as serde::Deserialize>::deserialize(d)?;
    if value.is_object() || value.is_str() {
        Ok(value)
    } else {
        Err(D::Error::custom(
            "a secret reference is an object or a string",
        ))
    }
}

/// [`reference`] where the key may be absent or null.
fn optional_reference<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    use serde::de::Error as _;
    let value = <Option<Value> as serde::Deserialize>::deserialize(d)?;
    match value {
        Some(v) if !(v.is_null() || v.is_object() || v.is_str()) => Err(D::Error::custom(
            "a secret reference is an object or a string",
        )),
        // One reference names the one module that resolves it; a map of several (`cert:` and `key:`
        // apart) is not core's `tls.client_identity` spelling.
        Some(v) if v.is_object() && v.get("module").is_none() => Err(D::Error::custom(
            "a secret reference object names its `module`",
        )),
        other => Ok(other),
    }
}

/// Whether a reference names no secret at all (null, `"none"`, `{ module: none }`): the old `SecretRef::None`.
/// Nothing else of the reference is read; core's secret pass owns the rest.
fn is_none_reference(reference: &Value) -> bool {
    reference.is_null()
        || reference.as_str() == Some("none")
        || reference.get("module").and_then(|m| m.as_str()) == Some("none")
}

/// `Debug` by hand: a literal has no bytes to show; a reference names where the value lives.
impl std::fmt::Debug for ChildEnvValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildEnvValue::Plain(_) => f.write_str("Plain(<redacted>)"),
            ChildEnvValue::Secret(_) => f.write_str("Secret(<reference>)"),
        }
    }
}

/// The top-level `tools:` map, carrying the two `RESERVED_SECTION_KEYS`
/// alongside the servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolsCfg {
    /// The ALL-MCP attach list (the reserved `tools.hooks:` key). LIST ⇒ ADDITIVE.
    pub all_server_hooks: Vec<String>,
    /// The ALL-MCP `upstream_credentials:` default. SCALAR ⇒ OVERRIDE.
    pub all_server_upstream_credentials: Option<busbar_plugin_sdk::config::UpstreamCreds>,
    /// The registrations. Insertion-ordered, so catalogue construction and every operator-facing
    /// listing are deterministic rather than hash-ordered.
    pub servers: indexmap::IndexMap<String, McpServerDefCfg>,
}

impl ToolsCfg {
    /// The Apps approval digests: every approved tool whose metadata carries UI must hold the versioned definition and
    /// metadata digest. This hashes, so it is NOT part of `read` or the offline check (core runs CHECK on a host that
    /// denies crypto, often before open); `open` runs it after the host table is installed.
    ///
    /// # Errors
    /// The first approval whose digest is not the versioned one, in the plane's own words.
    pub fn validate_apps_digests(&self) -> Result<(), String> {
        for (name, def) in &self.servers {
            let at = format!("`tools.{name}`");
            for (tool, allow) in &def.tools_allow {
                if crate::apps::tool_meta(allow.meta.as_ref(), def.apps.allow_legacy_resource_meta)
                    .map_err(|e| format!("{at}: `tools_allow.{tool}.meta`: {e}"))?
                    .is_none()
                {
                    continue;
                }
                let expected = crate::apps::digest(
                    tool,
                    allow.description.as_deref().unwrap_or(""),
                    allow.input_schema.as_ref().unwrap_or(&json!({})),
                    allow.meta.as_ref(),
                    def.apps.allow_legacy_resource_meta,
                )
                .map_err(|e| format!("{at}: `tools_allow.{tool}`: {e}"))?;
                if allow
                    .schema_hash
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty() && h.trim() != expected)
                {
                    return Err(format!("{at}: Apps approval requires the versioned definition and metadata digest {expected}"));
                }
            }
        }
        Ok(())
    }

    /// The effective upstream-credential mode for one server (SCALAR ⇒ OVERRIDE).
    pub fn effective_upstream_credentials(&self, server: &str) -> Option<UpstreamCreds> {
        self.servers
            .get(server)
            .and_then(|d| d.upstream_credentials)
            .or(self.all_server_upstream_credentials)
    }

    /// THE SECTION READ: the shape through the JSON facade, then the value-level rules OUTSIDE serde
    /// (RULING E8, option 2). The facade answers a serde refusal in its fixed words only (it never
    /// echoes a value), so a rule judged inside `Deserialize` reached the operator as "JSON value does
    /// not match the expected type". Judged here, each refusal is the plane's own sentence, naming the
    /// registration and the key, never a value.
    ///
    /// # Errors
    /// The facade's fixed text for a shape the types do not read; otherwise the first rule's own reason.
    pub fn read(text: &[u8]) -> Result<Self, String> {
        // The engine's section read: the reserved names, the `hooks:` and `upstream_credentials:`
        // knobs and each registration's shape, every refusal in its own words and quoting no value.
        let section = read_section::<McpServerDefCfg>(text, SECTION, SUBJECT_NOUN, |_, _| Ok(()))?;
        let cfg = ToolsCfg {
            all_server_hooks: section.hooks,
            all_server_upstream_credentials: section.upstream_credentials,
            servers: section.entries,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// The value-level rules over every registration, in the order the section read them: each
    /// entry's [`validate_server`], then each entry's connection rules under its effective mode.
    ///
    /// # Errors
    /// The first refusal, in the plane's own words.
    pub fn validate(&self) -> Result<(), String> {
        for (name, def) in &self.servers {
            validate_server(name, def)?;
        }
        for (name, def) in &self.servers {
            validate_connection(
                name,
                def,
                def.upstream_credentials
                    .or(self.all_server_upstream_credentials),
            )?;
        }
        Ok(())
    }
}

fn validate_connection(
    name: &str,
    def: &McpServerDefCfg,
    mode: Option<UpstreamCreds>,
) -> Result<(), String> {
    let at = format!("tools.{name}");
    if def.apps.enabled
        && (def.transport.is_some_and(ServerTransport::spawns_child)
            || mode != Some(UpstreamCreds::Connection))
    {
        return Err(format!(
            "{at}: Apps currently requires an HTTP per-user connection"
        ));
    }
    if mode != Some(UpstreamCreds::Connection) {
        return Ok(());
    }
    if def.transport.is_some_and(ServerTransport::spawns_child)
        || ((!def.core_upstream || !def.url.is_empty())
            && !url::Url::parse(&def.url).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
            }))
    {
        return Err(format!(
            "{at}: `upstream_credentials: connection` requires an HTTPS MCP endpoint"
        ));
    }
    if !def.core_upstream {
        return Err(format!(
            "{at}: a per-user connection requires a core-owned upstream registration"
        ));
    }
    // Core has already judged and consumed the consent registration. The plane checks only
    // the effective mode and transport needed for its Apps policy.
    Ok(())
}

/// The keys that describe a child process, refused on a registration reached over the network.
fn refuse_child_keys(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    for (key, present) in [
        ("command:", def.command.is_some()),
        ("args:", !def.args.is_empty()),
        ("env:", !def.env.is_empty()),
        ("cwd:", def.cwd.is_some()),
    ] {
        if present {
            return Err(format!(
                "{at}: `{key}` describes a child process to spawn, and this registration is \
                 reached over the network. Set `transport: stdio` if busbar should launch this \
                 server, or drop the key."
            ));
        }
    }
    Ok(())
}

/// Which endpoint keys this registration may carry: the two transports take disjoint halves of the
/// grammar, and everything spawn-related is checked here at boot.
fn validate_endpoint(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    if !def.transport.is_some_and(ServerTransport::spawns_child) {
        refuse_child_keys(at, def)?;
        if def.url.trim().is_empty() {
            return Err(format!("{at}: `url:` must name the MCP server's endpoint"));
        }

        if !(def.url.starts_with("https://") || def.url.starts_with("http://")) {
            return Err(format!(
                "{at}: `url:` must be an http:// or https:// endpoint"
            ));
        }
        if def.url.starts_with("http://")
            && matches!(
                def.pin.mechanism,
                McpPinMechanism::CertSpki | McpPinMechanism::ClientCertBinding
            )
        {
            return Err(format!(
                "{at}: `pin.mechanism: {}` authenticates the far end's TLS key, but `url:` is \
                 `http://`, which has no TLS handshake to verify. Use `https://`, or explicitly \
                 `unpinned` if the server has no TLS endpoint.",
                def.pin.mechanism.token()
            ));
        }
        return Ok(());
    }

    if !def.url.trim().is_empty() {
        return Err(format!(
            "{at}: `transport: stdio` reaches no address, so `url:` cannot be honoured. A \
             registration carrying both has named two different servers; drop one."
        ));
    }
    let Some(program) = def.command.as_deref().filter(|c| !c.is_empty()) else {
        return Err(format!(
            "{at}: `transport: stdio` needs `command:` — the absolute path of the binary busbar \
             spawns as this server. There is no default and busbar will not guess one."
        ));
    };
    if program.trim() != program {
        return Err(format!("{at}: `command:` has leading or trailing whitespace; write the exact absolute path without padding"));
    }

    if !std::path::Path::new(program).is_absolute() {
        return Err(format!(
            "{at}: `command: {program}` must be an ABSOLUTE path. A bare name is resolved through \
             `PATH`, which would let whoever controls busbar's environment choose the binary that \
             runs instead of you."
        ));
    }
    if let Some(dir) = def.cwd.as_deref() {
        if dir.trim() != dir {
            return Err(format!("{at}: `cwd:` has leading or trailing whitespace; write the exact absolute path without padding"));
        }
        if !std::path::Path::new(dir).is_absolute() {
            return Err(format!(
                "{at}: `cwd: {dir}` must be an ABSOLUTE path. A relative one is resolved against \
                 whatever directory busbar was started in, which is not a thing this file can see."
            ));
        }
    }
    for name in def.env.keys() {
        if name.is_empty() || name.contains('=') || name.contains('\0') {
            return Err(format!(
                "{at}: `env:` name `{name}` is not a usable environment variable name — it must be \
                 non-empty and contain neither `=` nor a NUL byte."
            ));
        }
    }

    if def.upstream_credentials.is_some() {
        return Err(format!(
            "{at}: `upstream_credentials:` selects how busbar credentials a NETWORK hop, and \
             `transport: stdio` makes none. A child process's credential belongs in `env:`."
        ));
    }
    Ok(())
}

/// Public CA configuration must have a secured network handshake to affect.
fn validate_tls(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    let Some(tls) = &def.tls else {
        return Ok(());
    };
    if def.transport.is_some_and(ServerTransport::spawns_child) {
        return Err(format!(
            "{at}: `tls:` cannot be used on `transport: stdio`, which has no TLS handshake"
        ));
    }
    if !def.url.starts_with("https://") {
        return Err(format!(
            "{at}: `tls:` requires an `https://` endpoint; a plaintext connection cannot use CA certificates"
        ));
    }
    if tls
        .trust
        .as_deref()
        .is_some_and(|pem| pem.trim().is_empty())
    {
        return Err(format!(
            "{at}: `tls.trust:` must be a nonempty PEM certificate bundle"
        ));
    }
    for (i, pin) in tls.pin_spki.iter().enumerate() {
        if !spki_digest(pin) {
            return Err(format!(
                "{at}: `tls.pin_spki[{i}]` is not a SHA-256 SubjectPublicKeyInfo digest; write \
                 `sha256/<base64>` of the 32-byte digest, or 64 hex digits optionally prefixed \
                 `sha256:`"
            ));
        }
    }
    if tls.trust_pem().is_none() && tls.pin_spki.is_empty() && !tls.presents_identity() {
        return Err(format!(
            "{at}: `tls:` names nothing; write `pin_spki:`, `trust:` or `client_identity:`, or drop it"
        ));
    }
    // The host's existing operator-CA parser validates certificate PEM/DER and seals only public
    // DER anchors before boot or apply publishes this member. The plane does not duplicate PKI.
    Ok(())
}

/// A key pin as core's `tls.pin_spki` reads one (`upstreams/entry.rs` `spki_digest`): `sha256:<64 hex>`
/// or `<64 hex>`, either case; or `sha256/<base64>` of 32 bytes and its plain base64 alias.
fn spki_digest(text: &str) -> bool {
    let hex = text.strip_prefix("sha256:").unwrap_or(text);
    if hex.len() == 64 {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    busbar_plugin_sdk::net::canonical_key_pin(text).is_ok()
}

/// THE CLIENT IDENTITY, matched against the pin's mechanism.
///
/// `mtls` means the server is served behind mutual TLS: a registration that says so and names no
/// certificate is refused at the server's handshake (`CertificateRequired`), on the first call,
/// rather than here where the operator is. Where there is no handshake to present one in (`http://`,
/// stdio), `validate_tls` refuses the `tls:` block that would carry it.
fn validate_client_identity(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    let presents = def.tls.as_ref().is_some_and(McpTlsCfg::presents_identity);
    if def.pin.mechanism == McpPinMechanism::ClientCertBinding && !presents {
        return Err(format!(
            "{at}: `pin.mechanism: mtls` needs `tls.client_identity:` — one reference to the PEM \
             chain and private key busbar PRESENTS to this server. `mtls` means the server is served \
             behind mutual TLS, and a client with nothing to present is refused at the handshake \
             with `CertificateRequired`, not at the pin."
        ));
    }
    Ok(())
}

/// Refuse an ask method outside [`ASK_METHODS`], an empty round, or non-object `params`:
/// dispatch would drop or fail it, and the gate with it.
fn refuse_unknown_ask_methods(
    at: &str,
    family: &str,
    capability: &str,
    field: &str,
    rounds: &[AskRoundCfg],
) -> Result<(), String> {
    for (round, entries) in rounds.iter().enumerate() {
        if entries.is_empty() {
            return Err(format!(
                "{at}: `{family}.{capability}.{field}[{round}]` is empty; remove the empty round \
                 or add at least one ask"
            ));
        }
        for (key, entry) in entries {
            if !ASK_METHODS.contains(&entry.method.as_str()) {
                return Err(format!(
                    "{at}: `{family}.{capability}.{field}[{round}].{key}.method` is `{}`, which is \
                     not one of the three client-side methods an ask may name ({}). A method \
                     outside that set names no capability a caller could declare, so it would be \
                     dropped at dispatch and this confirmation gate would never be shown.",
                    entry.method,
                    ASK_METHODS.join(", ")
                ));
            }
            if entry.params.as_ref().is_some_and(|p| !p.is_object()) {
                return Err(format!(
                    "{at}: `{family}.{capability}.{field}[{round}].{key}.params` must be a JSON \
                     object when present"
                ));
            }
        }
    }
    Ok(())
}

impl McpServerDefCfg {
    /// Whether core owns this entry's connection: the written `core_upstream` flag, or an entry that
    /// names neither a `url` nor a `command` (there is nothing for the plane to dial or spawn).
    #[must_use]
    pub fn is_core_upstream(&self) -> bool {
        self.core_upstream || (self.url.is_empty() && self.command.is_none())
    }

    /// The budget of one fetch this door makes of the server, milliseconds: its `timeout:` as the
    /// kernel judged it (the one reading, `busbar_plugin_sdk::section::entry_timeout_ms`), else
    /// [`DEFAULT_UPSTREAM_TIMEOUT_MS`].
    #[must_use]
    pub fn timeout_ms(&self) -> u64 {
        self.timeout
            .as_deref()
            .and_then(|t| busbar_plugin_sdk::section::entry_timeout_ms(t).ok())
            .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT_MS)
    }

    /// How long one verification of the server's live tool list is reused on the `tools/call` path,
    /// milliseconds: its `verify_ttl:` (`<n><s|m|h|d>`, `0s` = every call), else
    /// [`DEFAULT_VERIFY_TTL_MS`]. `None` for a value that is not such a duration (refused at load by
    /// [`validate_server`]).
    #[must_use]
    pub fn verify_ttl_ms(&self) -> Option<u64> {
        match self.verify_ttl.as_deref() {
            None => Some(DEFAULT_VERIFY_TTL_MS),
            Some(written) => busbar_plugin_sdk::duration::parse_duration_secs(written)
                .ok()
                .map(|secs| secs.saturating_mul(1_000)),
        }
    }
}

/// The rules that need only the transport, the pin's mechanism and the child-process keys. Those stay
/// in the plane's bag when core has consumed the connection, so they hold for every registration.
fn validate_transport(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    if !def.transport.is_some_and(ServerTransport::spawns_child) {
        refuse_child_keys(at, def)?;
    }
    if def.transport.is_some_and(ServerTransport::spawns_child)
        && matches!(
            def.pin.mechanism,
            McpPinMechanism::CertSpki | McpPinMechanism::ClientCertBinding
        )
    {
        return Err(format!("{at}: stdio has no TLS connection to authenticate `cert_spki` or `mtls`; use `local_program` with its actual host launch receipt, or explicitly `unpinned` without approval"));
    }
    if def.pin.mechanism == McpPinMechanism::LocalProgram
        && !def.transport.is_some_and(ServerTransport::spawns_child)
    {
        return Err(format!("{at}: `pin.mechanism: local_program` authenticates only a host-launched `transport: stdio` program"));
    }
    Ok(())
}

/// A configured-launch root is confined to a host-owned stdio program. The public material names
/// only its path; the host privately enforces arguments, environment and explicit working directory.
fn validate_local_program(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    if def.pin.mechanism != McpPinMechanism::LocalProgram {
        return Ok(());
    }
    let command = def.command.as_deref().unwrap_or_default();
    if command.contains('\0') || def.pin.key.as_deref() != Some(command) {
        return Err(format!("{at}: `local_program` needs `pin.key:` equal to the exact configured absolute `command:` path; it is not an executable or environment digest"));
    }
    let Some(cwd) = def.cwd.as_deref() else {
        return Err(format!("{at}: `local_program` needs an explicit absolute `cwd:` that the host applies from its private launch grant"));
    };
    if cwd.contains('\0') || !std::path::Path::new(cwd).is_absolute() {
        return Err(format!(
            "{at}: `local_program` needs an explicit absolute `cwd:` without NUL bytes"
        ));
    }
    Ok(())
}

/// The JSON Schema `type` keyword is a primitive type name or a nonempty set of them.
fn schema_types_valid(value: &Value) -> bool {
    let type_name = |v: &Value| {
        matches!(
            v.as_str(),
            Some("null" | "boolean" | "object" | "array" | "number" | "string" | "integer")
        )
    };
    if type_name(value) {
        return true;
    }
    let Some(types) = value.as_array() else {
        return false;
    };
    let mut seen = std::collections::BTreeSet::new();
    !types.is_empty()
        && types
            .iter()
            .all(|item| type_name(item) && seen.insert(item.as_str()))
}

/// The root fields MCP tool schemas expose across revisions. Subschemas and extension keywords
/// remain the operator's. The optional settings fields already decode JSON null as absent.
fn validate_tool_schema(schema: &Value) -> Result<(), &'static str> {
    if !schema.is_object() {
        return Err("expected a JSON Schema object");
    }
    if schema.get("type").is_some_and(|t| !schema_types_valid(t)) {
        return Err(
            "`type` must name a JSON Schema type or a nonempty array of distinct type names",
        );
    }
    if schema.get("$schema").is_some_and(|v| !v.is_str()) {
        return Err("`$schema` must be a string");
    }
    if schema.get("properties").is_some_and(|props| {
        props.as_object().is_none_or(|obj| {
            obj.iter()
                .any(|(_, prop)| !prop.is_object() && !prop.is_boolean())
        })
    }) {
        return Err("`properties` must map names to object or boolean schemas");
    }
    if schema.get("required").is_some_and(|required| {
        required
            .as_array()
            .is_none_or(|a| a.iter().any(|item| !item.is_str()))
    }) {
        return Err("`required` must be an array of strings");
    }
    Ok(())
}

/// Refuse an answer key a later round uses again: the answers of all rounds become the call's
/// arguments under their keys, so one of the caller's two answers would be lost.
fn refuse_repeated_answer_keys(
    at: &str,
    family: &str,
    capability: &str,
    rounds: &[AskRoundCfg],
) -> Result<(), String> {
    let mut keys = std::collections::BTreeSet::new();
    for key in rounds.iter().flat_map(|round| round.keys()) {
        if !keys.insert(key) {
            return Err(format!(
                "{at}: `{family}.{capability}.ask_caller` repeats answer key `{key}`; give each question a distinct key"
            ));
        }
    }
    Ok(())
}

/// THE VALUE-LEVEL RULES for one `tools:` entry, run at boot and by the admin write path alike.
pub fn validate_server(name: &str, def: &McpServerDefCfg) -> Result<(), String> {
    let at = format!("`tools.{name}`");
    def.apps
        .validate()
        .map_err(|e| format!("{at}: `apps`: {e}"))?;
    if def.apps.enabled
        && (def.resources_allow.keys().any(|u| u.starts_with("ui://"))
            || def
                .resource_templates_allow
                .keys()
                .any(|u| u.starts_with("ui://")))
    {
        return Err(format!("{at}: Apps UI resources require exact apps.resources policies, not local resources or URI templates"));
    }
    if name.contains(NAMESPACE_SEP) {
        return Err(format!(
            "{at}: an MCP server id may not contain `{NAMESPACE_SEP}`. The id is the first half of \
             the `{{server}}{NAMESPACE_SEP}{{tool}}` namespaced routing key; with a \
             separator inside it, two different (server, tool) pairs render the SAME key and one \
             `mcp_tool` scope grant silently names both. Tool names may contain `{NAMESPACE_SEP}` \
             (the canonical `read_file` does) — only the id may not. Rename the server, e.g. \
             `{}`.",
            name.replace(NAMESPACE_SEP, "-")
        ));
    }

    let id = crate::identity::ServerId::new(name).map_err(|e| format!("{at}: {e}"))?;

    if def.pin.mechanism == McpPinMechanism::PinnedPubkey {
        return Err(format!("{at}: `pinned_pubkey` authenticates nothing in this build because no MCP manifest signature is verified; use `cert_spki` or `mtls` to authenticate the far end"));
    }
    // The far end's key pin is core's `tls.pin_spki`: a `pin.key` beside `cert_spki`/`mtls` would read as a pin
    // that nothing compares, so it is refused rather than ignored.
    if def.pin.key.is_some()
        && matches!(
            def.pin.mechanism,
            McpPinMechanism::CertSpki | McpPinMechanism::ClientCertBinding
        )
    {
        return Err(format!(
            "{at}: `pin.key:` is not read under `pin.mechanism: {}`; the far end's key is pinned by \
             core, in `tls.pin_spki:`. Keep only `pin.mechanism:` here.",
            def.pin.mechanism.token()
        ));
    }
    if def.pin.key.is_some() && def.pin.mechanism == McpPinMechanism::Unpinned {
        return Err(format!(
            "{at}: `pin.key:` is never verified under `pin.mechanism: unpinned`, so it reads as \
             protection that does not exist. Pin the far end's key in `tls.pin_spki:` with \
             `cert_spki`, or drop the key."
        ));
    }

    if !def.is_core_upstream() {
        validate_endpoint(&at, def)?;
    }
    validate_transport(&at, def)?;
    if !def.is_core_upstream() {
        validate_local_program(&at, def)?;
    }
    if let Some(timeout) = &def.timeout {
        busbar_plugin_sdk::section::entry_timeout_ms(timeout)
            .map_err(|_| format!("{at}: invalid `timeout:` duration"))?;
    }
    if def.verify_ttl_ms().is_none() {
        return Err(format!(
            "{at}: invalid `verify_ttl:` duration (`<n><s|m|h|d>`, `0s` = re-verify every call)"
        ));
    }
    def.sampling_bounds.validate(&at)?;
    if !def.is_core_upstream() {
        validate_client_identity(&at, def)?;
    }
    if !def.is_core_upstream() {
        validate_tls(&at, def)?;
    }

    for (tool, allow) in &def.tools_allow {
        if let Some(schema) = &allow.input_schema {
            validate_tool_schema(schema)
                .and_then(|()| {
                    if schema
                        .get("type")
                        .is_some_and(|t| t.as_str() != Some("object"))
                    {
                        return Err("the root `type` must be `object`");
                    }
                    crate::adapt::validate_param_annotations(Some(&crate::raw::Raw::of(schema)))
                })
                .map_err(|reason| format!("{at}: `tools_allow.{tool}.input_schema`: {reason}"))?;
        }
        if let Some(schema) = &allow.output_schema {
            validate_tool_schema(schema)
                .map_err(|reason| format!("{at}: `tools_allow.{tool}.output_schema`: {reason}"))?;
        }
        if let Some(ui) =
            crate::apps::tool_meta(allow.meta.as_ref(), def.apps.allow_legacy_resource_meta)
                .map_err(|e| format!("{at}: `tools_allow.{tool}.meta`: {e}"))?
        {
            if !def.apps.enabled {
                return Err(format!("{at}: UI metadata requires apps.enabled"));
            }
            if let Some(uri) = crate::apps::resource_uri(&ui) {
                if !def.apps.resources.contains_key(&*uri) {
                    return Err(format!(
                        "{at}: UI resource requires an apps.resources policy"
                    ));
                }
            }
        }
        validate_capability_name(&at, TOOL_APPROVALS_KEY, tool)?;
        crate::identity::ToolKey::new(id.clone(), tool)
            .map_err(|e| format!("{at}: `tools_allow.{tool}`: {e}"))?;
        let ask_cap = def
            .max_caller_ask_rounds
            .unwrap_or(DEFAULT_MAX_CALLER_ASK_ROUNDS) as usize;
        for (field, rounds) in [
            ("ask_caller", &allow.ask_caller),
            ("task_ask_caller", &allow.task_ask_caller),
        ] {
            refuse_unknown_ask_methods(&at, TOOL_APPROVALS_KEY, tool, field, rounds)?;
            if ask_cap > 0 && rounds.len() > ask_cap {
                return Err(format!(
                    "{at}: `{TOOL_APPROVALS_KEY}.{tool}.{field}` has {} rounds, which exceeds \
                     `max_caller_ask_rounds` ({ask_cap})",
                    rounds.len()
                ));
            }
        }
        refuse_repeated_answer_keys(&at, TOOL_APPROVALS_KEY, tool, &allow.ask_caller)?;

        if !allow.task_ask_caller.is_empty() && allow.task_support.is_none() {
            return Err(format!(
                "{at}: `tools_allow.{tool}.task_ask_caller:` is the input busbar asks its caller for \
                 from INSIDE a task, and `task_support:` is absent or `none`, so this tool never \
                 creates one. The ask would never be emitted. Set `task_support: optional` (or \
                 `required`), or move the rounds to `ask_caller:` for the synchronous exchange."
            ));
        }

        // Each operator answer becomes one named argument and is retained across all task rounds.
        let mut task_keys: std::collections::BTreeSet<_> = allow
            .ask_caller
            .iter()
            .flat_map(|round| round.keys())
            .collect();
        let sync_keys = task_keys.len();
        for key in allow.task_ask_caller.iter().flat_map(|round| round.keys()) {
            if !task_keys.insert(key) {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.task_ask_caller` repeats answer key `{key}`; give each question a distinct key"
                ));
            }
            if task_keys.len() - sync_keys > crate::tool_tasks::MAX_TASK_ANSWERS {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.task_ask_caller` exceeds the limit of {} answer keys per task",
                    crate::tool_tasks::MAX_TASK_ANSWERS
                ));
            }
        }

        if let Some(publish_as) = &allow.publish_as {
            if publish_as.trim().is_empty() {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.publish_as:` is empty. It is the wire name busbar \
                     publishes for this tool and the value an `mcp_tool:` grant names; an empty one \
                     can be neither called nor granted. Give it a name, or drop the key to publish \
                     the default `{name}{NAMESPACE_SEP}{tool}`."
                ));
            }
            if publish_as.trim() != publish_as.as_str() {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.publish_as: {publish_as:?}` has leading or trailing \
                     whitespace. The published name is compared byte-for-byte against a caller's \
                     `tools/call` name and against an `mcp_tool:` grant, so padding that an operator \
                     cannot see would make both silently miss. Write it without the spaces."
                ));
            }

            if def.exchanges_token
                && !publish_as
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
            {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.publish_as: {publish_as:?}` must be one RFC 6749 \
                     scope token when requests carry a derived scope. Use printable ASCII without \
                     spaces, double quotes or backslashes; the published name is sent unchanged \
                     as one scope, so a space would request more than one scope."
                ));
            }
        }
    }
    for (prompt, allow) in &def.prompts_allow {
        validate_capability_name(&at, "prompts_allow", prompt)?;
        refuse_unknown_ask_methods(
            &at,
            "prompts_allow",
            prompt,
            "ask_caller",
            &allow.ask_caller,
        )?;
        refuse_repeated_answer_keys(&at, "prompts_allow", prompt, &allow.ask_caller)?;
        validate_prompt(&at, prompt, allow)?;
    }
    for (uri, allow) in &def.resources_allow {
        if uri.trim().is_empty() {
            return Err(format!("{at}: `resources_allow:` has an empty URI key"));
        }

        if allow.text.is_some() && allow.blob.is_some() {
            return Err(format!(
                "{at}: `resources_allow.{uri}` declares both `text:` and `blob:`. Those are the two \
                 ALTERNATIVE forms of one resource's contents, and a server that carried both would \
                 be leaving a client to choose which of the operator's two answers to believe. Keep \
                 one."
            ));
        }
        if let Some(blob) = &allow.blob {
            validate_base64(&at, &format!("resources_allow.{uri}.blob"), blob)?;
        }
    }
    for (template, allow) in &def.resource_templates_allow {
        let names = validate_uri_template(&at, template)?;

        if let Some(text) = &allow.text {
            if !names.iter().any(|n| text.contains(&format!("{{{n}}}"))) {
                return Err(format!(
                    "{at}: `resource_templates_allow.{template}` has `text:` that substitutes none \
                     of its parameters ({names:?}), so every expansion answers identical bytes. That \
                     is a concrete resource behind a URI wildcard, and the wildcard approves a whole \
                     shape for no benefit — declare it in `resources_allow:` instead, or use the \
                     parameter."
                ));
            }
        }
    }

    Ok(())
}

/// Where a published wire name CAME FROM, so a collision error can name both sides the way the
/// operator will have to fix them: one of them is a line they typed, the other may be a name nobody
/// typed at all.
struct PublishedName {
    server: String,
    /// The map the capability is declared in: `tools_allow`, `prompts_allow`, `resources_allow`
    /// or `resource_templates_allow`.
    family: &'static str,
    /// The capability's key in that map: a tool or prompt name, a URI or a URI template.
    capability: String,
    /// `true` when the name came from `publish_as:`, `false` when it is the `{server}_{tool}`
    /// default. Carried rather than re-derived, because re-deriving means comparing the name to
    /// `namespaced(server, tool)` and getting the wrong answer for the one config where it matters:
    /// `publish_as:` set to exactly the default.
    overridden: bool,
}

impl PublishedName {
    /// The half of the error message that describes ONE claimant.
    fn describe(&self) -> String {
        let Self {
            server,
            family,
            capability,
            overridden,
        } = self;
        if *overridden {
            format!("`tools.{server}.{family}.{capability}.publish_as:`")
        } else {
            format!(
                "the default `{{server}}{NAMESPACE_SEP}{{tool}}` name of \
                 `tools.{server}.{family}.{capability}`"
            )
        }
    }
}

/// THE UNIQUENESS INVARIANT, once, over the WHOLE registry: one published wire name resolves to
/// exactly one `(server, capability)`.
///
/// Also checks that tools, prompts and concrete resources fit their request selector byte limits.
///
/// EVERY CAPABILITY, not only tools. A prompt, a resource and a resource template are published
/// under `{server}_{name}` too, and each is admitted by an `mcp_tool:` grant on that published name
/// (`catalogue::Catalogue::grants`): a tool published as `bar_greet` on server `foo` and a prompt
/// `greet` on server `bar` would make one `mcp_tool: bar_greet` grant admit both.
///
/// This is the validation that replaces the guarantee `{server}_{tool}` used to give by
/// construction, so it has to be TOTAL in both directions or it is not a replacement:
///
/// 1. It walks EVERY tool of EVERY server, building each one's published name — the `publish_as:`
///    override where there is one, the namespaced default where there is not.
/// 2. It compares against that whole set. **Not overrides against each other.** The collision that
///    a naive check misses is an override against a DEFAULT: `publish_as: foo_bar` on any server
///    collides with server `foo`'s tool `bar`, and nobody typed `foo_bar` on the `foo` side for the
///    naive check to compare it with. An implementation that only compared overrides to overrides
///    would accept that config and look correct doing it.
///
/// A collision is refused rather than resolved. Resolving it — last-writer-wins, or an automatic
/// suffix — would leave one wire name pointing at a `(server, tool)` the operator did not choose,
/// and because the engine's `crate::catalogue` keys the `mcp_tool` grant on the published name, that
/// silently moves an authorization decision. A boot refusal an operator reads is strictly better
/// than a dispatch an hour later that reaches the wrong upstream.
///
/// Called from core's config resolve, through this plane's `check` / `open` validation
/// (the substrate's plane-section seam), the ONE point every path converges on: boot,
/// `busbar --validate`, the admin config-apply rebuild and the admin dry-run validate endpoint all
/// run it over the EFFECTIVE registry (file base + applied overlay). Deliberately NOT called from
/// `ToolsCfg`'s `Deserialize`: that sees only the file, so a server added through the API would
/// never be compared against it — a check that looked total and was not.
pub fn validate_published_names(cfg: &ToolsCfg) -> Result<(), String> {
    let mut published: std::collections::BTreeMap<String, PublishedName> =
        std::collections::BTreeMap::new();
    for (server, def) in &cfg.servers {
        let tools = def.tools_allow.iter().map(|(tool, allow)| {
            let name = allow
                .publish_as
                .clone()
                .unwrap_or_else(|| namespaced(server, tool));
            (name, TOOL_APPROVALS_KEY, tool, allow.publish_as.is_some())
        });
        let prompts = def
            .prompts_allow
            .keys()
            .map(|k| (namespaced(server, k), "prompts_allow", k, false));
        let resources = def
            .resources_allow
            .keys()
            .map(|k| (namespaced(server, k), "resources_allow", k, false));
        let templates = def
            .resource_templates_allow
            .keys()
            .map(|k| (namespaced(server, k), "resource_templates_allow", k, false));
        for (name, family, capability, overridden) in
            tools.chain(prompts).chain(resources).chain(templates)
        {
            match family {
                TOOL_APPROVALS_KEY if name.len() > crate::call::MAX_TOOL_NAME_BYTES => {
                    return Err(format!("`tools.{server}.{family}.{capability}` publishes a name of {} bytes, longer than the {} bytes `tools/call` accepts; shorten the name or set `publish_as`", name.len(), crate::call::MAX_TOOL_NAME_BYTES));
                }
                "prompts_allow" if name.len() > MAX_READ_SELECTOR_BYTES => {
                    return Err(format!(
                        "`tools.{server}.{family}.{capability}` publishes a name of {} bytes, \
                         longer than the {MAX_READ_SELECTOR_BYTES} bytes `prompts/get` accepts",
                        name.len()
                    ));
                }
                "resources_allow" if capability.len() > MAX_READ_SELECTOR_BYTES => {
                    return Err(format!(
                        "`tools.{server}.{family}.{capability}` has a URI of {} bytes, \
                         longer than the {MAX_READ_SELECTOR_BYTES} bytes `resources/read` accepts",
                        capability.len()
                    ));
                }
                _ => {}
            }
            let claim = PublishedName {
                server: server.clone(),
                family,
                capability: capability.clone(),
                overridden,
            };
            if let Some(prior) = published.get(&name) {
                return Err(format!(
                    "`tools`: two capabilities would both be published as `{name}` — {} and {}. \
                     A published name is the wire name busbar's listings emit, the name a call or \
                     read dispatches on, AND the value an `mcp_tool:` grant names, so one name \
                     meaning two (server, capability) pairs would make one grant silently \
                     authorize both. busbar refuses to boot rather than pick one. Change or remove \
                     a `publish_as:`, or rename one capability.",
                    prior.describe(),
                    claim.describe(),
                ));
            }
            published.insert(name, claim);
        }
    }
    Ok(())
}

/// A capability name must be non-empty (it may contain the separator).
fn validate_capability_name(at: &str, field: &str, name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err(format!("{at}: `{field}:` has an empty name key"));
    }
    Ok(())
}

/// The VALUE rules for one `prompts_allow` entry: one form, a legal role, and decodable media.
fn validate_prompt(at: &str, name: &str, allow: &PromptAllowCfg) -> Result<(), String> {
    if allow.template.is_some() && !allow.messages.is_empty() {
        return Err(format!(
            "{at}: `prompts_allow.{name}` declares both `template:` and `messages:`. Those are the \
             two ALTERNATIVE spellings of what one prompt says — `template:` is the single-text \
             form, `messages:` is the typed form — and honouring one silently would make the answer \
             depend on which branch runs first. Keep one."
        ));
    }
    for (i, message) in allow.messages.iter().enumerate() {
        if !matches!(message.role.as_str(), "user" | "assistant") {
            return Err(format!(
                "{at}: `prompts_allow.{name}.messages[{i}].role` is `{}`; a PromptMessage role is \
                 `user` or `assistant`.",
                message.role
            ));
        }
        let field = format!("prompts_allow.{name}.messages[{i}]");
        match &message.content {
            PromptContentCfg::Text { .. } => {}
            PromptContentCfg::Image { data, .. } | PromptContentCfg::Audio { data, .. } => {
                validate_base64(at, &format!("{field}.data"), data)?;
            }
            PromptContentCfg::Resource { resource } => {
                if resource.uri.trim().is_empty() {
                    return Err(format!("{at}: `{field}.resource.uri` must not be empty"));
                }
                if resource.text.is_some() && resource.blob.is_some() {
                    return Err(format!(
                        "{at}: `{field}.resource` declares both `text:` and `blob:`; those are the \
                         two alternative forms of one resource's contents. Keep one."
                    ));
                }
                if let Some(blob) = &resource.blob {
                    validate_base64(at, &format!("{field}.resource.blob"), blob)?;
                }
            }
        }
    }
    Ok(())
}

/// A base64 value that does not decode is refused at boot.
fn validate_base64(at: &str, field: &str, value: &str) -> Result<(), String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| {
            format!(
                "{at}: `{field}` is not valid standard base64 ({e}). A client is told these bytes \
                 are media of a declared type; bytes that do not decode are not media."
            )
        })?;
    Ok(())
}

/// THE URI-TEMPLATE RULES: RFC 6570 level 1 (`{name}`) only, since the higher levels match
/// differently and a mis-match would serve content under an approval nobody gave. Its parameter names.
fn validate_uri_template<'t>(at: &str, template: &'t str) -> Result<Vec<&'t str>, String> {
    if template.trim().is_empty() {
        return Err(format!(
            "{at}: `resource_templates_allow:` has an empty URI-template key"
        ));
    }
    let mut rest = template;
    let mut names: Vec<&str> = Vec::new();
    while let Some(open) = rest.find('{') {
        if rest[..open].contains('}') {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` has a `}}` with no matching `{{`"
            ));
        }
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` has a `{{` with no matching `}}`"
            ));
        };
        let name = &after[..close];
        if name.is_empty() {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` has an empty `{{}}` parameter"
            ));
        }
        if !name.split('.').all(|part| {
            !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` uses `{{{name}}}`, which is not an RFC \
                 6570 LEVEL 1 parameter. busbar implements level 1 (simple string expansion) only: \
                 an operator (`+`, `#`, `.`, `/`, `;`, `?`, `&`, `*`) expands AND MATCHES differently, and a \
                 matcher that accepted the syntax without the semantics would resolve some URIs to \
                 the wrong template — which is content served under an approval nobody gave."
            ));
        }
        if names.contains(&name) {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` names `{{{name}}}` twice. Two \
                 occurrences of one parameter can be expanded with two different values, and this \
                 matcher would then have to decide which one the URI meant."
            ));
        }
        names.push(name);
        rest = &after[close + 1..];
        // A final placeholder without a literal suffix is matched without another recursive call.
        let recursive_steps = names.len() - usize::from(rest.is_empty());
        if recursive_steps > crate::catalogue::MAX_TEMPLATE_DEPTH {
            return Err(format!(
                "{at}: `resource_templates_allow.{template}` exceeds the resource matcher depth of {}",
                crate::catalogue::MAX_TEMPLATE_DEPTH
            ));
        }
        if rest.starts_with('{') {
            return Err(format!(
                "{at}: adjacent URI-template parameters need a literal separator"
            ));
        }
    }
    if names.is_empty() {
        return Err(format!(
            "{at}: `resource_templates_allow.{template}` names no `{{parameter}}`, so it is a \
             concrete URI. Declare it in `resources_allow:`."
        ));
    }
    if rest.contains('}') {
        return Err(format!(
            "{at}: `resource_templates_allow.{template}` has a `}}` with no matching `{{`"
        ));
    }
    // The matcher requires a nonempty binding. Each `{name}` can shrink to one byte.
    let min_uri_bytes = template.len() - names.iter().map(|name| name.len() + 1).sum::<usize>();
    if min_uri_bytes > MAX_READ_SELECTOR_BYTES {
        return Err(format!(
            "{at}: `resource_templates_allow.{template}` expands to at least {min_uri_bytes} bytes, \
             longer than the {MAX_READ_SELECTOR_BYTES} bytes `resources/read` accepts"
        ));
    }
    Ok(names)
}

#[cfg(test)]
#[path = "tests/tools_grammar.rs"]
mod tools_grammar;
