// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `tools:` SECTION: the MCP plane's config grammar, and the one place its values are judged.
//! Which plane an entry is on is decided by the map it is written in; `hooks` and
//! `upstream_credentials` are reserved at the section level as on every plane. A published wire
//! name resolves to exactly one `(server, tool)`, enforced by [`validate_published_names`].

use busbar_contract::json::{json, Value};
use busbar_contract::{config::UpstreamCreds, section::split_section};

use serde::{Deserialize, Serialize};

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
    /// `cert_spki`, and busbar presents the registration's `client_identity:` in the handshake.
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
    /// The operator-supplied material. Under `cert_spki` and `mtls`, the far end's key pin: the
    /// SHA-256 of its certificate's SubjectPublicKeyInfo in standard base64
    /// (`busbar_contract::transport::trust::key_pin`'s spelling, the string the connector compares
    /// the observed key against). Under `local_program`, exactly the configured absolute command
    /// path (not a digest); the host verifies launch custody, not executable bytes. Under
    /// `pinned_pubkey`, a manifest issuer's public key. Absent only for `unpinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// `tools.<server>.client_identity` — THE CERTIFICATE BUSBAR PRESENTS to this server's endpoint.
///
/// A SIBLING of `pin:`, not a field inside it: `pin:` says how busbar knows the server is the one
/// the operator meant, this says how the server knows the connection is busbar's. The host reads
/// it as the unchanged sibling of the http need's structured TLS selector
/// ([`crate::statement::TLS_FROM`]), resolves both
/// references once, and the connector presents the certificate on every connection to the server.
///
/// Both fields are SECRET REFERENCES (`{env: ..}`, `{file: ..}` or a `kind: secret` module), the
/// spelling busbar's own inbound `tls:` uses: there is no way to write PEM bytes here, so a private
/// key never sits in a config dump, a `--validate` output or an admin read.
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIdentityCfg {
    /// PEM certificate chain busbar presents, leaf first.
    pub cert: busbar_contract::secret_ref::SecretRef,
    /// PEM private key for `cert:` (PKCS#8, PKCS#1 or SEC1).
    pub key: busbar_contract::secret_ref::SecretRef,
}

/// `Eq` is asserted rather than derived because [`busbar_contract::secret_ref::SecretRef`] derives
/// only `PartialEq`; every field compares structurally and none is a float, and the registration
/// this rides in must be comparable so a config apply can be recognised as a no-op.
impl Eq for ClientIdentityCfg {}

/// `tools.<server>.tls` — this HTTPS member's TLS identity, in core's upstream grammar
/// (`upstreams.<name>.tls`, docs/configuration.md): `pin_spki`, `trust` and `client_identity`.
///
/// Core owns these values: the migrator hands them to core exactly as written and core judges them
/// (each pin a SHA-256 SubjectPublicKeyInfo digest, any match passing on top of chain, name and
/// validity verification; `trust` an operator CA for this upstream only). `ca_cert_pem` is the
/// 1.5.x spelling of `trust`, moved there by the migrator; writing both is refused.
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
    /// The 1.5.x spelling of [`Self::trust`]; the migrator moves it to core's `tls.trust`.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    /// busbar's client certificate (PEM chain and key, one secret reference; core's
    /// `tls.client_identity`).
    #[serde(default)]
    pub client_identity: Option<busbar_contract::secret_ref::SecretRef>,
}

impl McpTlsCfg {
    /// The PEM bundle trusted for this member, whichever spelling wrote it.
    #[must_use]
    pub fn trust_pem(&self) -> Option<&str> {
        self.trust.as_deref().or(self.ca_cert_pem.as_deref())
    }

    /// Whether busbar presents a client certificate from this block.
    #[must_use]
    pub fn presents_identity(&self) -> bool {
        self.client_identity
            .as_ref()
            .is_some_and(|r| !matches!(r, busbar_contract::secret_ref::SecretRef::None))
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
    /// The tool's JSON Schema, echoed verbatim in `tools/list`. Opaque to busbar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    /// The tool's OUTPUT JSON Schema, published as `outputSchema`; the operator's, never the
    /// upstream's, and never checked against results. Absent = none published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    /// The wire name busbar publishes (and `mcp_tool:` grants name); absent = `{server}_{tool}`.
    /// With `token_exchange:`, this must also be one RFC 6749 scope token.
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
    /// busbar's client certificate for this server ([`ClientIdentityCfg`]). REQUIRED under
    /// `pin.mechanism: mtls`, optional under the other mechanisms, refused on an `http://` url and
    /// on `transport: stdio` (neither has a TLS handshake to present it in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_identity: Option<ClientIdentityCfg>,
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
    /// The RFC 8707 audience of an OUTBOUND token for this server (not busbar's own audience).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// The server-initiated request grants. Absent ⇒ all denied.
    #[serde(default)]
    pub grants: crate::client::jsonrpc::ServerRequestGrants,
    /// RFC 8693 token exchange for this upstream; absent = no credential. The scope is derived per call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_exchange: Option<TokenExchangeCfg>,
    /// Public upstream registration for per-user OAuth authorization-code enrollment with PKCE.
    /// Required exactly when the effective `upstream_credentials` mode is `connection`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<McpOAuthCfg>,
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
    pub upstream_credentials: Option<busbar_contract::config::UpstreamCreds>,
    /// Hooks attached to this server by bare name; adds to the section-level `tools.hooks:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<String>,
    /// Set by `open`'s conversion: this entry's url, tls, client identity, program and credentials are core's
    /// `upstreams:` config (`CORE_CFG(UPSTREAM)`), so the plane neither holds nor validates them.
    #[serde(default)]
    pub core_upstream: bool,
    /// Set by `open`'s conversion for an entry that carried a `token_exchange:`: its credential is core's
    /// (`upstreams.<server>.auth`), and the plane states the derived scope on each call.
    #[serde(default)]
    pub exchanges_token: bool,
}

/// Explicit public-client registration at one upstream OAuth issuer. Endpoints are operator
/// configured; metadata discovery and confidential-client authentication are not implied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct McpOAuthCfg {
    /// Exact authorization-server issuer (HTTPS, no query or fragment).
    pub issuer: String,
    /// Exact OAuth resource indicator, which may differ from the configured MCP request URL.
    pub resource: String,
    /// Public client's registered upstream identifier.
    pub client_id: String,
    /// Exact registered redirect URI; HTTPS or an HTTP loopback redirect.
    pub redirect_uri: String,
    /// Operator-pinned HTTPS browser authorization endpoint.
    pub authorization_endpoint: String,
    /// Operator-pinned HTTPS token endpoint.
    pub token_endpoint: String,
    /// OAuth scope tokens shown to the user for explicit consent.
    #[serde(default)]
    pub scopes: std::collections::BTreeSet<String>,
}

impl McpOAuthCfg {
    /// The exact public consent binding consumed by the connection lifecycle.
    pub fn binding(&self) -> crate::connections::AuthorizationBinding {
        crate::connections::AuthorizationBinding {
            issuer: self.issuer.clone(),
            resource: self.resource.clone(),
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
        }
    }
}

/// `tools.<server>.token_exchange`: the RFC 8693 exchange busbar performs before it calls this
/// upstream. No `scope:`: it is derived from the caller's grant.
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenExchangeCfg {
    /// The operator's authorization server token endpoint (HTTPS, or HTTP to a loopback host, vetted at boot).
    pub token_url: String,
    /// BUSBAR'S OWN token, the subject of the exchange, never the caller's.
    pub subject_token: busbar_contract::secret_ref::SecretRef,
    /// RFC 8693 section 2.1 `subject_token_type`; defaults to an access token.
    #[serde(default = "default_subject_token_type")]
    pub subject_token_type: String,
}

/// `Eq` asserted: `SecretRef` derives only `PartialEq`, and no field is a float.
impl Eq for TokenExchangeCfg {}

fn default_subject_token_type() -> String {
    "urn:ietf:params:oauth:token-type:access_token".to_string()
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
#[derive(Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum ChildEnvValue {
    /// A literal value; first, so a scalar is never read as a reference.
    Plain(String),
    /// A secret reference (`{ env: K }` / `{ file: P }`), resolved by the built-in resolver at spawn.
    Secret(busbar_contract::secret_ref::SecretRef),
}

/// `Eq` asserted: `SecretRef` derives only `PartialEq`, and no field is a float.
impl Eq for ChildEnvValue {}

/// `Debug` by hand: a literal has no bytes to show; a reference names where the value lives.
impl std::fmt::Debug for ChildEnvValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildEnvValue::Plain(_) => f.write_str("Plain(<redacted>)"),
            ChildEnvValue::Secret(r) => f.debug_tuple("Secret").field(r).finish(),
        }
    }
}

/// Whether `url` is plaintext `http://` to a LOOPBACK host (`localhost`, `*.localhost`, `127/8`,
/// `::1`): the one plaintext a registration's own URL may use at 1.6.0. Every other host needs
/// https; a per-destination plaintext opt-in in core's `advanced.allow_destinations` arrives later.
pub(crate) fn http_to_loopback(url: &str) -> bool {
    let Ok(parts) = busbar_contract::net::parse_url(url) else {
        return false;
    };
    if !parts.scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let host = parts
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match busbar_contract::net::host_ip(&host) {
        Some(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Some(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => host == "localhost" || host.ends_with(".localhost"),
    }
}

/// A URL safe for diagnostics: any possible userinfo suppresses the entire URL.
pub(crate) fn url_for_display(url: &str) -> std::borrow::Cow<'_, str> {
    // Malformed URLs have no trustworthy authority boundary. Never echo a possible credential.
    if url.contains('@') {
        std::borrow::Cow::Borrowed("<redacted URL>")
    } else {
        std::borrow::Cow::Borrowed(url)
    }
}

/// THE REFUSAL OF `upstream_credentials: passthrough` ON THIS PLANE, as the section default (the
/// Statement tail's `caller_credential_refusal`: the kernel reads that reserved key and emits this
/// sentence verbatim).
///
/// `passthrough` lends the caller's VERIFIED front-door credential (the one the auth gate took
/// from the caller: their busbar virtual key, or a token whose audience is busbar) to the
/// registration's outbound auth call, presented as its bearer. That credential authenticates the
/// caller TO busbar; handed to an MCP server it is a working busbar credential in a third party's
/// hands, which is the token-passthrough pattern the MCP authorization spec forbids. The word stays
/// reserved (the vocabulary is the same on every plane); the value is refused, never accepted and
/// quietly turned into something else.
const REFUSE_PASSTHROUGH_SECTION: &str =
    "`tools.upstream_credentials: passthrough` is refused: it would present each caller's own \
     busbar credential (the virtual key or busbar-audience token they authenticated to busbar \
     with) to every MCP server that does not spell its own mode, and a caller's busbar credential \
     never travels upstream. Use `token_exchange:` on a registration (busbar exchanges its own \
     subject token for a down-scoped token bound to that server's `aud:`), or `own` (the default: \
     busbar presents no caller credential).";

/// The refusal of a registration's own `passthrough` (at `at`), naming the exchange it sits
/// beside when it states one.
fn refuse_passthrough(at: &str, exchanged: bool) -> String {
    let beside = if exchanged {
        " It also contradicts this registration's `token_exchange:`, which mints busbar's own \
         down-scoped credential: the two are never combined, and neither is silently dropped."
    } else {
        ""
    };
    format!(
        "{at}: `upstream_credentials: passthrough` is refused: it would present the caller's own \
         busbar credential (the virtual key or busbar-audience token they authenticated to busbar \
         with) to this MCP server, and a caller's busbar credential never travels upstream.{beside} \
         Use `token_exchange:` (busbar exchanges its own subject token for a down-scoped token \
         bound to this server's `aud:`), or `own` (the default: busbar presents no caller \
         credential)."
    )
}

/// The refusal of a section-level `passthrough` default, naming every registration it would lend
/// the caller's credential to, and every `token_exchange:` it would have overridden.
fn refuse_section_passthrough(lent: &[&str], exchanging: &[&str]) -> String {
    let named = |names: &[&str]| {
        names
            .iter()
            .map(|n| format!("`tools.{n}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut text = REFUSE_PASSTHROUGH_SECTION.to_string();
    if !lent.is_empty() {
        text.push_str(&format!(" It would apply to {}.", named(lent)));
    }
    if !exchanging.is_empty() {
        text.push_str(&format!(
            " It would also override the `token_exchange:` of {}: a section default never \
             silently drops a registration's exchange.",
            named(exchanging)
        ));
    }
    text
}

/// The top-level `tools:` map, carrying the two `RESERVED_SECTION_KEYS`
/// alongside the servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolsCfg {
    /// The ALL-MCP attach list (the reserved `tools.hooks:` key). LIST ⇒ ADDITIVE.
    pub all_server_hooks: Vec<String>,
    /// The ALL-MCP `upstream_credentials:` default. SCALAR ⇒ OVERRIDE.
    pub all_server_upstream_credentials: Option<busbar_contract::config::UpstreamCreds>,
    /// The registrations. Insertion-ordered, so catalogue construction and every operator-facing
    /// listing are deterministic rather than hash-ordered.
    pub servers: indexmap::IndexMap<String, McpServerDefCfg>,
}

impl ToolsCfg {
    /// The effective upstream-credential mode for one server (SCALAR ⇒ OVERRIDE).
    pub fn effective_upstream_credentials(&self, server: &str) -> Option<UpstreamCreds> {
        self.servers
            .get(server)
            .and_then(|d| d.upstream_credentials)
            .or(self.all_server_upstream_credentials)
    }
}

impl<'de> Deserialize<'de> for ToolsCfg {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let section = split_section::<D, McpServerDefCfg>(
            deserializer,
            SECTION,
            SUBJECT_NOUN,
            validate_server,
        )?;

        if section.upstream_credentials == Some(UpstreamCreds::Passthrough) {
            let exchanging: Vec<&str> = section
                .entries
                .iter()
                .filter(|(_, d)| d.token_exchange.is_some() && d.upstream_credentials.is_none())
                .map(|(n, _)| n.as_str())
                .collect();
            let lent: Vec<&str> = section
                .entries
                .iter()
                .filter(|(_, d)| d.upstream_credentials.is_none())
                .map(|(n, _)| n.as_str())
                .collect();
            return Err(serde::de::Error::custom(refuse_section_passthrough(
                &lent,
                &exchanging,
            )));
        }

        for (name, def) in &section.entries {
            validate_connection(
                name,
                def,
                def.upstream_credentials.or(section.upstream_credentials),
            )
            .map_err(serde::de::Error::custom)?;
        }

        Ok(ToolsCfg {
            all_server_hooks: section.hooks,
            all_server_upstream_credentials: section.upstream_credentials,
            servers: section.entries,
        })
    }
}

fn validate_connection(
    name: &str,
    def: &McpServerDefCfg,
    mode: Option<UpstreamCreds>,
) -> Result<(), String> {
    let at = format!("tools.{name}");
    if mode != Some(UpstreamCreds::Connection) {
        return if def.oauth.is_some() {
            Err(format!(
                "{at}: `oauth:` requires effective `upstream_credentials: connection`"
            ))
        } else {
            Ok(())
        };
    }
    if def.transport.is_some_and(ServerTransport::spawns_child) || !secure_oauth_url(&def.url) {
        return Err(format!(
            "{at}: `upstream_credentials: connection` requires an HTTPS MCP endpoint"
        ));
    }
    if def.token_exchange.is_some() {
        return Err(format!(
            "{at}: `upstream_credentials: connection` cannot be combined with `token_exchange:`"
        ));
    }
    let oauth = def.oauth.as_ref().ok_or_else(|| format!("{at}: `upstream_credentials: connection` requires `oauth:` public registration metadata"))?;
    if !crate::connections::valid_binding(&oauth.binding())
        || !secure_oauth_url(&oauth.authorization_endpoint)
        || !secure_oauth_url(&oauth.token_endpoint)
        || oauth
            .scopes
            .iter()
            .any(|scope| !crate::connections::valid_scope(scope))
    {
        return Err(format!(
            "{at}: invalid `oauth:` issuer, resource, redirect, client, endpoints or scope tokens"
        ));
    }
    if def.aud.as_ref().is_some_and(|aud| aud != &oauth.resource) {
        return Err(format!("{at}: `aud:` must exactly match `oauth.resource:`"));
    }
    Ok(())
}

fn secure_oauth_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

/// Which endpoint keys this registration may carry: the two transports take disjoint halves of the
/// grammar, and everything spawn-related is checked here at boot.
fn validate_endpoint(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    if !def.transport.is_some_and(ServerTransport::spawns_child) {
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
        if def.url.trim().is_empty() {
            return Err(format!("{at}: `url:` must name the MCP server's endpoint"));
        }

        if !(def.url.starts_with("https://") || def.url.starts_with("http://")) {
            return Err(format!(
                "{at}: `url:` must be an http:// or https:// endpoint, got `{}`",
                url_for_display(&def.url)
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

    for (set, why) in [
        (
            def.token_exchange.is_some(),
            "`token_exchange:` has no carrier on `transport: stdio` — a pipe has no header \
             block to put a bearer token in. Give the child its credential through `env:`, which is \
             the channel a child process actually reads one from.",
        ),
        (
            def.aud.is_some(),
            "`aud:` is the RFC 8707 resource indicator for an OUTBOUND token, and \
             `transport: stdio` mints none. Drop it.",
        ),
        (
            def.upstream_credentials.is_some(),
            "`upstream_credentials:` selects how busbar credentials a NETWORK hop, and \
             `transport: stdio` makes none. A child process's credential belongs in `env:`.",
        ),
    ] {
        if set {
            return Err(format!("{at}: {why}"));
        }
    }
    if def.client_identity.is_some() {
        return Err(format!(
            "{at}: `client_identity:` is a TLS client certificate, and `transport: stdio` makes no \
             handshake to present it in. Drop it."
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
    if tls.trust.is_some() && tls.ca_cert_pem.is_some() {
        return Err(format!(
            "{at}: `tls.trust:` and `tls.ca_cert_pem:` both name this server's trusted CA; \
             `ca_cert_pem` is the 1.5.x spelling of `trust`. Write it once, as `tls.trust:`."
        ));
    }
    for (field, pem) in [("trust", &tls.trust), ("ca_cert_pem", &tls.ca_cert_pem)] {
        if pem.as_deref().is_some_and(|pem| pem.trim().is_empty()) {
            return Err(format!(
                "{at}: `tls.{field}:` must be a nonempty PEM certificate bundle"
            ));
        }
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
    if !tls.pin_spki.is_empty()
        && def.pin.key.is_some()
        && matches!(
            def.pin.mechanism,
            McpPinMechanism::CertSpki | McpPinMechanism::ClientCertBinding
        )
    {
        return Err(format!(
            "{at}: the far end's key is pinned twice, as `pin.key:` and as `tls.pin_spki:`; \
             write it once, in `tls.pin_spki:` (core's pin), and keep only `pin.mechanism:`."
        ));
    }
    if tls.presents_identity() && def.client_identity.is_some() {
        return Err(format!(
            "{at}: busbar's client certificate is written twice, as `client_identity:` and as \
             `tls.client_identity:`; write it once, as `tls.client_identity:`."
        ));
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
    busbar_contract::transport::trust::canonical_key_pin(text).is_ok()
}

/// THE CLIENT IDENTITY, matched against the pin's mechanism and the url's scheme.
///
/// `mtls` means the server is served behind mutual TLS: a registration that says so and names no
/// certificate is refused at the server's handshake (`CertificateRequired`), on the first call,
/// rather than here where the operator is. And a client certificate is a TLS-handshake object:
/// over `http://` there is no handshake to present it in, so one written there would read as a
/// protection that is not applied.
fn validate_client_identity(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    let presents =
        def.client_identity.is_some() || def.tls.as_ref().is_some_and(McpTlsCfg::presents_identity);
    if def.pin.mechanism == McpPinMechanism::ClientCertBinding && !presents {
        return Err(format!(
            "{at}: `pin.mechanism: mtls` needs `client_identity:` — the `cert:` and `key:` \
             references to the certificate busbar PRESENTS to this server (or core's \
             `tls.client_identity:`, one reference to the PEM chain and key). `mtls` means the server \
             is served behind mutual TLS, and a client with nothing to present is refused at the \
             handshake with `CertificateRequired`, not at the pin."
        ));
    }
    if def.client_identity.is_some() && def.url.starts_with("http://") {
        return Err(format!(
            "{at}: `client_identity:` is a TLS client certificate and `url:` is `http://`, which \
             has no handshake to present it in. Name an `https://` endpoint, or drop the identity."
        ));
    }
    Ok(())
}

/// Refuse an ask method outside [`ASK_METHODS`]: dispatch would drop it, and the gate with it.
fn refuse_unknown_ask_methods(
    at: &str,
    family: &str,
    capability: &str,
    field: &str,
    rounds: &[AskRoundCfg],
) -> Result<(), String> {
    for (round, entries) in rounds.iter().enumerate() {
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
    /// kernel judged it (the one reading, `busbar_contract::section::entry_timeout_ms`), else
    /// [`DEFAULT_UPSTREAM_TIMEOUT_MS`].
    #[must_use]
    pub fn timeout_ms(&self) -> u64 {
        self.timeout
            .as_deref()
            .and_then(|t| busbar_contract::section::entry_timeout_ms(t).ok())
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
            Some(written) => busbar_contract::duration::parse_duration_secs(written)
                .ok()
                .map(|secs| secs.saturating_mul(1_000)),
        }
    }
}

/// A configured-launch root is confined to a host-owned stdio program. The public material names
/// only its path; the host privately enforces arguments, environment and explicit working directory.
fn validate_local_program(at: &str, def: &McpServerDefCfg) -> Result<(), String> {
    if def.transport.is_some_and(ServerTransport::spawns_child)
        && matches!(
            def.pin.mechanism,
            McpPinMechanism::CertSpki | McpPinMechanism::ClientCertBinding
        )
    {
        return Err(format!("{at}: stdio has no TLS connection to authenticate `cert_spki` or `mtls`; use `local_program` with its actual host launch receipt, or explicitly `unpinned` without approval"));
    }
    if def.pin.mechanism != McpPinMechanism::LocalProgram {
        return Ok(());
    }
    if !def.transport.is_some_and(ServerTransport::spawns_child) {
        return Err(format!("{at}: `pin.mechanism: local_program` authenticates only a host-launched `transport: stdio` program"));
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

/// THE VALUE-LEVEL RULES for one `tools:` entry, run at boot and by the admin write path alike.
pub fn validate_server(name: &str, def: &McpServerDefCfg) -> Result<(), String> {
    let at = format!("`tools.{name}`");
    def.apps.validate()?;
    if def.apps.enabled
        && (def.resources_allow.keys().any(|u| u.starts_with("ui://"))
            || def
                .resource_templates_allow
                .keys()
                .any(|u| u.starts_with("ui://")))
    {
        return Err(format!("{at}: Apps UI resources require exact apps.resources policies, not local resources or URI templates"));
    }
    if def.apps.enabled && (def.transport == Some(ServerTransport::Stdio) || def.oauth.is_none()) {
        return Err(format!(
            "{at}: Apps currently requires an HTTP per-user connection"
        ));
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

    if !def.is_core_upstream() {
        validate_endpoint(&at, def)?;
    }
    if !def.is_core_upstream() {
        validate_local_program(&at, def)?;
    }
    if let Some(timeout) = &def.timeout {
        busbar_contract::section::entry_timeout_ms(timeout)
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

    if def.upstream_credentials == Some(UpstreamCreds::Passthrough) {
        return Err(refuse_passthrough(&at, def.token_exchange.is_some()));
    }

    for (tool, allow) in &def.tools_allow {
        if let Some(ui) =
            crate::apps::tool_meta(allow.meta.as_ref(), def.apps.allow_legacy_resource_meta)?
        {
            if !def.apps.enabled {
                return Err(format!("{at}: UI metadata requires apps.enabled"));
            }
            let expected = crate::apps::digest(
                tool,
                allow.description.as_deref().unwrap_or(""),
                allow.input_schema.as_ref().unwrap_or(&json!({})),
                allow.meta.as_ref(),
                def.apps.allow_legacy_resource_meta,
            )?;
            if allow
                .schema_hash
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty() && h.trim() != expected)
            {
                return Err(format!("{at}: Apps approval requires the versioned definition and metadata digest {expected}"));
            }
            if let Some(uri) = crate::apps::resource_uri(&ui) {
                if !def.apps.resources.contains_key(&*uri) {
                    return Err(format!(
                        "{at}: UI resource requires an apps.resources policy"
                    ));
                }
            }
        }
        if let Some(schema) = &allow.input_schema {
            crate::adapt::validate_param_annotations(Some(&crate::raw::Raw::of(schema)))
                .map_err(|reason| format!("{at}: `tools_allow.{tool}.input_schema`: {reason}"))?;
        }
        validate_capability_name(&at, TOOL_APPROVALS_KEY, tool)?;
        crate::identity::ToolKey::new(id.clone(), tool)
            .map_err(|e| format!("{at}: `tools_allow.{tool}`: {e}"))?;
        for (field, rounds) in [
            ("ask_caller", &allow.ask_caller),
            ("task_ask_caller", &allow.task_ask_caller),
        ] {
            refuse_unknown_ask_methods(&at, TOOL_APPROVALS_KEY, tool, field, rounds)?;
        }

        if !allow.task_ask_caller.is_empty() && allow.task_support.is_none() {
            return Err(format!(
                "{at}: `tools_allow.{tool}.task_ask_caller:` is the input busbar asks its caller for \
                 from INSIDE a task, and `task_support:` is absent or `none`, so this tool never \
                 creates one. The ask would never be emitted. Set `task_support: optional` (or \
                 `required`), or move the rounds to `ask_caller:` for the synchronous exchange."
            ));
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

            if def.token_exchange.is_some()
                && !publish_as
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
            {
                return Err(format!(
                    "{at}: `tools_allow.{tool}.publish_as: {publish_as:?}` must be one RFC 6749 \
                     scope token when `token_exchange:` is configured. Use printable ASCII without \
                     spaces, double quotes or backslashes; the published name is sent unchanged \
                     as one OAuth scope, so a space would request more than one scope."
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

    if let Some(tx) = &def.token_exchange {
        if !(tx.token_url.starts_with("https://") || http_to_loopback(&tx.token_url)) {
            return Err(format!(
                "{at}: `token_exchange.token_url:` must be https (it receives busbar's own subject \
                 token); plaintext http is permitted only to a loopback host (`localhost`, \
                 `127.0.0.1`, `[::1]`). Got `{}`.",
                url_for_display(&tx.token_url)
            ));
        }

        if def.aud.is_none() {
            return Err(format!(
                "{at}: `token_exchange:` requires `aud:` — the RFC 8707 resource indicator the \
                 exchanged token is audience-bound to. A token minted for one upstream must not be \
                 spendable at another."
            ));
        }
    }

    if let Some(aud) = def.aud.as_deref() {
        let valid = url::Url::parse(aud).is_ok_and(|uri| {
            matches!(uri.scheme(), "https" | "http")
                && uri.host_str().is_some()
                && uri.fragment().is_none()
                && uri.username().is_empty()
                && uri.password().is_none()
        }) && (aud.starts_with("https://") || aud.starts_with("http://"))
            && !aud
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\');
        if !valid {
            return Err(format!(
                "{at}: `aud:` is an RFC 8707 resource indicator and must be an absolute http(s) \
                 URI without a fragment or userinfo"
            ));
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
/// Called from core's config resolve, through this section's `validate_registry` (the substrate's
/// plane-section seam) — the ONE point every path converges on: boot,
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
            if family == TOOL_APPROVALS_KEY && name.len() > crate::call::MAX_TOOL_NAME_BYTES {
                return Err(format!("`tools.{server}.{family}.{capability}` publishes a name of {} bytes, longer than the {} bytes `tools/call` accepts; shorten the name or set `publish_as`", name.len(), crate::call::MAX_TOOL_NAME_BYTES));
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
    Ok(names)
}

#[cfg(test)]
#[path = "tests/tools_grammar.rs"]
mod tools_grammar;
