# Tools over MCP

Busbar is an MCP server, and a governed gateway in front of the MCP tool servers you already run. An agent connects to Busbar exactly as it connects to any OAuth 2.1 protected resource: with no credential first, which earns a `401` carrying the discovery document's URL; it follows that to your identity provider, comes back with a token, and from there every tool call rides the machinery a model request already rides — the caller's key, its grants, its budget, hooks, the audit chain, and the circuit breaker.

This page is the operator's reference for the plane: what a deployment gets by turning it on, the complete configuration grammar and every boot refusal, how identity is established, how a caller's grants decide what it can see and call, the two transports, what a tripped upstream returns, and what the plane emits.

The plane is built in its own repository, GetBusbar/busbar-plane-mcp, and pinned into this build as a git dependency. Source paths on this page written as a bare file name (`tools_config.rs`, `call.rs`, ...) are in that repository's `plane-tools/src/` unless another repository is named; paths starting `crates/` are in this repository.

Cross-references: [Circuit breaker](/docs/circuit-breaker/) (the one FSM, on all three planes) · [Configuration](/docs/configuration/) (field reference) · [Observability](/docs/observability/) (the metric families) · [Hooks](/docs/hooks/) (attaching your own logic) · [Operations](/docs/operations/) (running it).

---

## What the plane is

Busbar sits on both sides of MCP at once, and the two directions are configured by two different sections.

**Busbar as the MCP server** is the `mcp:` block. Its presence mounts an MCP endpoint, an RFC 9728 protected-resource metadata document, and nothing else. On the stateless revision Busbar answers `server/discover`, `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/templates/list`, `resources/read`, `completion/complete`, the SEP-2663 task methods (`tasks/get`, `tasks/update`, `tasks/cancel`) and `subscriptions/listen` (`codec.rs`). A session-revision client opens with `initialize`, and its session dispatches `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/templates/list`, `resources/read` and `completion/complete`, answers `ping`, and answers `resources/subscribe`, `resources/unsubscribe` and `logging/setLevel` from the session's own state (`adapt.rs`). Anything else answers JSON-RPC `-32601`.

**Busbar as an MCP client** is the `tools:` section. Each entry registers one upstream tool server: where it is, what authenticity root it is pinned to, which of its tools you have approved, and what credential Busbar spends to reach it.

The two are independent. `mcp:` with no `tools:` is a correctly configured MCP server with an empty catalogue. `tools:` with no `mcp:` registers upstreams that nothing inbound can reach — no route is mounted, so nothing can call them over MCP.

### A deployment with no `mcp:` block gains nothing

This is a property of the boot path rather than a claim about defaults: a plane whose section is not configured is not mounted (the `law7-unconfigured-*` black-box cases hold this for each plane). With no `mcp:`:

- no ingress route and no metadata route exist in the route table, so a `POST /mcp` is an ordinary unclaimed path that falls through to the residual models plane;
- no MCP claim is mounted, so the RFC 8707 audience check bound to the MCP mount never runs;
- nothing inbound can reach a `tools:` registration, because nothing inbound is mounted.

There is **no background job to switch off**: an upstream is re-verified lazily, on the `tools/call` path (verify-on-call — see [Tool and agent trust](/docs/tool-and-agent-trust/)), so a registration nothing calls is never reached. An absent `mcp:` block closes the inbound door, and with no inbound call there is nothing to trigger an outbound fetch. If you want no traffic to a registration at all, remove the registration.

A plane exists because it is configured, not because its name appears in a path.

---

## Connecting a documentation server

To give a support team access to Microsoft Learn, enable the `microsoft-learn-mcp` catalog entry and register it by name. This format-2 fragment selects the connection. Configure the MCP endpoint, tool approval and caller grants for the deployment separately.

```yaml
providers:
  microsoft-learn-mcp: { api_key: none }
tools:
  format: 2
  servers:
    learn:
      provider: microsoft-learn-mcp
      pin: { mechanism: unpinned }
```

This service accepts unauthenticated requests upstream. For a service that needs a shared bearer, bind its `providers.<name>.auth` to a named outbound auth instance. Reading a tool result uses the tools plane's revision-neutral representation of content blocks. Unsupported content on a path that requires output screening must be refused.

## Configuration

### The `mcp:` block

`deny_unknown_fields`: a typo'd key fails boot (`endpoint.rs`).

| Key | Type | Required | Default | What it is |
|---|---|---|---|---|
| `canonical_uri` | string | **yes** | — | The RFC 8707 resource indicator: the absolute URI naming this deployment's MCP endpoint. It is the exact `aud` every inbound token must carry. Its path **must be `/mcp`**; any other path refuses boot. |
| `authorization_servers` | list of strings | no | `[]` | RFC 9728 `authorization_servers` (OPTIONAL in RFC 9728): the issuer identifiers permitted to mint tokens for this resource, the answer a credential-less client came for when the chain requires a credential. A deployment whose chain admits callers presenting none (`auth: { chain: [anonymous] }`) lists none. The plane carries no auth policy: an empty list is no refusal; a malformed entry is. |
| `scopes_supported` | list of strings | no | `[]` | RFC 9728 `scopes_supported`. **Advisory metadata only** — authorization is decided by the caller's grant, never by this list. |
| `allowed_origins` | list of strings | no | `[]` | Browser origins accepted on the ingress, for the `2026-07-28` `Origin` MUST. Empty means no browser origin is accepted, **loopback included**: `http://localhost:PORT` is admitted only when listed here, on every listener (a tunnel or a rebound name reaches a public listener from a loopback peer, so no origin is trusted for its address). For cross-origin browser access, the CORS responder or front proxy must also allow that origin. A request carrying no `Origin` (every non-browser client) is unaffected. |

The **mount path is fixed at `/mcp`**; it is not configurable. The plane's inbound paths are compile-time claims, and `/mcp` (with its discovery document) is the one it claims. `canonical_uri` chooses the scheme, host and port the audience names, and its path must be `/mcp` (a trailing slash is accepted and mounts at the same place). A `canonical_uri` naming any other path, including a nested one such as `https://gateway.example.com/api/mcp` or a differently cased one such as `/MCP`, is a boot refusal, so the path a client posts to and the identifier its token is bound to cannot drift apart.

```yaml
mcp:
  canonical_uri: https://gateway.example.com/mcp
  authorization_servers:
    - https://login.example.com
  scopes_supported: [mcp.tools.read, mcp.tools.call]
  allowed_origins: []
```

That mounts the plane's served routes (`door.rs`, `ROUTES`; the claims are in `tool_claims.rs`) — `GET` and `DELETE` are separate entries sharing one row here because they share one answer:

| Route | Auth | What it is |
|---|---|---|
| `GET /.well-known/oauth-protected-resource/mcp` | **none** | RFC 9728 §3.1 metadata. The one open route on this plane — every caller who needs it is by definition one that has no token yet. |
| `POST /mcp` | chain | The endpoint. JSON-RPC 2.0. |
| `GET /mcp`, `DELETE /mcp` | chain | The session revisions (2025-11-25, 2025-06-18): a GET naming `Mcp-Session-Id` opens that session's event stream, a DELETE naming it ends it; a session another key presents is `404`. A GET accepting `text/event-stream` with no session and no `MCP-Protocol-Version` opens the 2024-11-05 event stream. Any other GET or DELETE is `405`. Behind the chain, so a credential-less caller on a chain that requires a credential gets the `401` challenge instead of a description of the surface. |
| `POST /mcp/tasks/run` | chain | A task's continuation (SEP-2663), nested by the unit that created the task: it runs under the principal its work handle recorded, and only once. |

The metadata path is the well-known prefix with the resource's path appended **after** it, per RFC 9728's path-insertion rule (`endpoint.rs`). Getting that backwards 404s every compliant client's discovery. The document Busbar renders carries `resource` always, `authorization_servers` and `scopes_supported` when non-empty, and `bearer_methods_supported: ["header"]`, with `Cache-Control: public, max-age=3600` (`crates/busbar-kernel/src/ingress/protocol.rs`). `bearer_methods_supported` is not configurable: Busbar accepts a bearer in the `Authorization` header and nowhere else, on every plane.

### Boot refusals: the `mcp:` block

Every one of these stops the process. An tools plane that is half-configured is worse than one that is absent, because it answers.

| Refusal | Condition | Source |
|---|---|---|
| `mcp.canonical_uri is required` | absent or empty | `migrate.rs` |
| `… is not an absolute http(s) URI` | not `http://` / `https://` with a non-empty authority | `migrate.rs` |
| `… carries a query or fragment` | a `?` or `#` anywhere in the URI | `migrate.rs` |
| `… has no path` | path is empty or `/` — mounting at `/` would claim every path in the deployment | `migrate.rs` |
| `… but the MCP endpoint is served only at` `` `/mcp` `` | the path is anything but `/mcp`, trailing slashes aside | `migrate.rs` |
| `mcp.authorization_servers[{index}] must be an absolute http(s) URI with a host` | the issuer at the zero-based list index has an invalid HTTP(S) URL | `migrate.rs` |

**There is no MCP-only auth refusal.** Auth is core's and plane-agnostic: the `mcp:` block is judged by the same chain, the same role bindings and the same budgets as every other plane. An empty `auth.chain` is refused for every plane alike ("auth.chain is empty: no verifier, so nobody could be admitted"; BUSBAR-3116, the MCP-only refusal this section used to describe, is retired). To serve callers that present no credential, name it: `auth: { chain: [anonymous] }`. The anonymous caller is then narrowed by `role_bindings.anonymous` exactly as on the models plane: each of its roles must name a scope (`allowed_mcp_servers`, `allowed_pools`, ...), admin scopes and verbs are refused, it sees and calls only the servers its binding grants, and its usage is billed to that binding's budget. See [Anonymous callers](#anonymous-callers-auth-chain-anonymous).

### The `tools:` section

In the legacy configuration, `tools:` holds named registrations and the section defaults below.
Canonical format 2 places the registrations under `servers`. Core owns pool policy and
the MCP plane binds HTTP calls to the named registration (see [Pool routing](#pool-routing)).

| Reserved section key | Type | Combine rule |
|---|---|---|
| `tools.hooks` | list of bare hook names | **ADDITIVE** — union with each server's own `hooks:`, deduped in declaration order (`tools_config.rs`) |
| `tools.upstream_credentials` | `own` \| `connection` | Legacy section default when supplied. An explicit registration value overrides it (`tools_config.rs`). |

Naming a server `hooks` or `upstream_credentials` is refused at parse with a message naming the reservation, and the refusal for a reserved key holding a *mapping* fires **before** the typed lifts so you read "that name is reserved" rather than "expected a sequence" (`split_section`, `crates/busbar-contract/src/section.rs`).

#### `tools.<server>` — one registered upstream

`deny_unknown_fields`: a typo'd key fails boot rather than silently un-pinning a server (`tools_config.rs`).

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `pin` | object | **yes** | — | The out-of-band trust root. Required even when it is `unpinned`. |
| `pin.mechanism` | `cert_spki` \| `mtls` \| `local_program` \| `unpinned` | **yes** | — | A pin whose mechanism is inferred is a pin whose meaning changes when the inference changes. `cert_spki` and `mtls` are checked **on top of** certificate chain validation, never instead of it: the server's certificate must still chain to a root Busbar trusts for it (the bundled public roots plus this registration's `tls.trust`), and the pin then narrows that chain to one key. The key itself is core's `tls.pin_spki`. `local_program` authenticates a host-launched `transport: stdio` program only. `pinned_pubkey` is refused until MCP manifest signatures are verified (`tools_config.rs`, BUSBAR-9007). |
| `pin.key` | string | required for `local_program`; **refused** for `cert_spki` and `mtls` (the far end's key is `tls.pin_spki`) and for `unpinned` | — | For `local_program`, the exact absolute `command:` path. |
| `tls` | object | no; HTTPS members only | absent | This server's TLS identity in core's upstream grammar (`upstreams.<name>.tls`, [configuration](/docs/configuration/)), the same keys on every plane. Core judges each value as written; a key outside the three below is refused. |
| `tls.pin_spki` | list of strings | no | absent | The far end's key pins: the SHA-256 of the server certificate's whole SubjectPublicKeyInfo, as `sha256/<base64>` (or its plain base64 alias) or `sha256:<64 hex>` (or the 64 hex digits alone). Any match passes, on top of chain, name and validity verification, never instead of it. A `pin.key` beside `cert_spki` or `mtls` is refused: the key is written here. |
| `tls.trust` | string (PEM certificate bundle) | no | absent | Extra public trust roots for this server alone, added to the bundled public roots. The chain, name and validity are still verified, and any pin is still checked on top. Public certificates only, never a private key or a secret reference. See [A self-signed upstream](#a-self-signed-upstream). |
| `tls.client_identity` | secret reference | required under `pin.mechanism: mtls` | absent | One reference to the PEM certificate chain and private key busbar presents to this server. |
| `transport` | `streamable_http` \| `stdio` | no | `streamable_http` | See [Transports](#transports). |
| `url` | string | **yes** for `streamable_http`; **refused** for `stdio` | `""` | `http://` or `https://`. |
| `command` | string | **yes** for `stdio`; **refused** otherwise | — | ABSOLUTE path of the binary Busbar spawns. |
| `args` | list of strings | no; **refused** on non-stdio | `[]` | The child's argv, verbatim. Never split on spaces. |
| `env` | map of name → string \| secret ref | no; **refused** on non-stdio | `{}` | The child's WHOLE environment. |
| `cwd` | string | no; **refused** on non-stdio | Busbar's own | Absolute. |
| `verify_ttl` | `<n><s\|m\|h\|d>` | no | `5s` (`tools_config.rs`) | The longest a successful HTTP verification may be reused by the same plane instance. `0s` requires live verification on every eligible HTTP call. Stdio calls verify on their attached child channel. See [Tool and agent trust](/docs/tool-and-agent-trust/). |
| `timeout` | `<n><s\|m\|h\|d>` | no | `30s` (the core's default for a tool-server registration, `DEFAULT_ENTRY_TIMEOUT_MS` in `crates/busbar-contract/src/section.rs`) | Wall-clock budget for one outbound leg (the tool call; separately, the tool-list fetch and the RFC 8693 exchange). `0` is refused. |
| `tools_allow` | map of tool name → object | no | `{}` | The allowed tools and how each is published. Allowing a tool approves nothing: its approved digest is core's, at `trust.tools.<server>.items.<tool>` (see below). |
| `prompts_allow` | map of prompt name → object | no | `{}` | |
| `resources_allow` | map of URI → object | no | `{}` | |
| `resource_templates_allow` | map of URI template → object | no | `{}` | RFC 6570 **level 1 only**. |
| `grants` | object of three booleans | no | all `false` | `sampling`, `elicitation`, `roots` — which asks this upstream may put to your callers. A granted ask is relayed to the caller; Busbar answers none itself. |
| `allow_private` | bool | no | `false` | Lets this registration's own private, loopback or link-local host be reached. It is judged for this registration alone and widens nothing else; a cloud-metadata address stays refused whatever is written. |
| `provider` | name of a `providers:` entry | no | absent | The registration takes its connection (url or command, `auth`, `tls`, `allow_private`) from a library entry whose `protocol` is `mcp` (see [Registering a server](#registering-a-server)). Beside it the registration states only this plane's own keys; it may not restate the entry's protocol or credential. |
| `max_input_required_rounds` | u32 | no | `3` (`tools_config.rs`) | Cap on the rounds of an UPSTREAM's asks Busbar relays to its caller, per dispatch. `0` means never. |
| `max_caller_ask_rounds` | u32 | no | `3` (`tools_config.rs`) | Cap on rounds Busbar asks ITS OWN CALLER for. The rounds a task parks for count as well. `0` is an operator kill switch for every `ask_caller` on this server. |
| `sampling_bounds` | object | no | see below | Input-side bounds on a relayed `sampling/createMessage` ask. An ask past any bound is refused by name (`sampling_bound_exceeded`), never relayed. |
| `upstream_credentials` | `own` \| `connection` | no. Refused on `stdio` | Legacy section value when supplied. Core otherwise follows the auth binding's style. | `own` uses the core-configured upstream credential or token exchange, when configured. `connection` uses the caller's separately consented OAuth grant through `auth.connection` and requires HTTPS and host connection services. MCP refuses `passthrough` at both levels. |
| `hooks` | list of bare names | no | `[]` | Adds to `tools.hooks:`. |

**`tools_allow.<tool>`** (`tools_config.rs`):

| Key | Type | Default | Notes |
|---|---|---|---|
| `schema_hash` | string | absent | **Approves nothing.** A tool is approved only at `trust.tools.<server>.items.<tool>`. An allowed tool with no approval there is `pending` and does not serve. |
| `description` | string | absent | The OPERATOR's description, published in the catalogue. Markup-normalised on the way out. Never an input to a routing decision. |
| `input_schema` | JSON object | absent | Published as `inputSchema`. Busbar supplies the root `"type":"object"` when omitted and uses the same schema for the argument guard. The full default is `{"type":"object"}`. The Apps approval digest uses the configured input before this normalization. |
| `output_schema` | JSON object | absent | Published as `outputSchema` on 2026-07-28. The 2025 revisions publish it when its root declares `"type":"object"`. The 2024 revision omits it. The caller receives the upstream’s `structuredContent` and judges it against the published schema. |
| `publish_as` | string | absent | Overrides the default published wire name `<server>_<tool>`. This is the value `tools/list` emits, the value `tools/call` dispatches on, **and the value an `mcp_tool:` grant must name** — so setting it changes who can call the tool. |
| `ask_caller` | list of rounds | `[]` | What Busbar asks its own caller for, synchronously (SEP-2322), before dispatching. |
| `task_support` | `none` \| `optional` \| `required` | `none` | SEP-2663. `required` refuses a client that did not declare the tasks extension with `-32021` before the handler runs. |
| `task_ask_caller` | list of rounds | `[]` | The same ask, from INSIDE a task. Requires `task_support` other than `none`. Use a distinct answer key for every question across all rounds, up to 48 keys per task. |

One round of `ask_caller` is a map from a server-assigned key to `{method, params?}`. `method` is one of `elicitation/create`, `sampling/createMessage`, `roots/list`. **`params` is cloned verbatim onto the wire — there is no templating and no substitution**, structurally, so an upstream's value can never flow into a demand Busbar makes in its own name (`tools_config.rs`). A round is put to a caller only when the caller declares every capability it asks for; otherwise the call is refused and names what is missing. An answer key may be used once across all rounds of a capability: a repeated key refuses boot.

**`sampling_bounds`** (`tools_config.rs`): `max_messages` (default `64`; `0` refused), `max_prompt_bytes` (system prompt plus every message's content, default `65536`; `0` refused), `max_stop_sequences` (default `8`), `max_stop_sequence_bytes` (default `64`), `temperature_min_milli` / `temperature_max_milli` (thousandths, default `0` / `2000`; min above max is refused), and `max_input_response_bytes` (the caller's reply to an ask, with the `requestState` it carries, default `1048576`; `0` refused).

**`prompts_allow.<name>`**: `description`, `template` (text form), `messages` (typed form: `role` ∈ `user`\|`assistant`, default `user`; content `text` / `image` / `audio` / `resource`), `ask_caller`. `template:` and `messages:` are alternatives — declaring both is refused.

**`resources_allow.<uri>`**: `name`, `description`, `mime_type`, `text`, `blob` (base64). `text:` and `blob:` are alternatives — declaring both is refused, and a `blob` that does not decode is refused at boot.

**`resource_templates_allow.<template>`**: `name`, `description`, `mime_type`, `text`. There is deliberately no `blob:`.


#### Registering a server

A registration states where the server is in one of two forms. Both are judged by core's one connection resolver, and the plane's own bag holds the same thing either way: this plane's keys, never a url, `auth` or `tls`.

The library form names an entry of the top-level `providers:` library. The entry belongs to this plane when its `protocol` is `mcp` (the one upstream dialect word this plane declares) or when it states no protocol, since this is a single-word plane. It carries the connection and its `auth` binding; core refuses a reference to an entry whose protocol is another plane's, naming the entry, its protocol and both blocks.

```yaml
providers:
  anthropic-mcp:
    protocol: mcp
    url: https://mcp.anthropic.example/mcp
    auth: anthropic-mcp-outbound           # the binding (token exchange, OAuth) is the entry's, not the registration's
    tls: { pin_spki: ["sha256/…"] }        # the far end's key; a connection key, so the entry's too

tools:
  docs:
    provider: anthropic-mcp                # the connection comes from the entry
    pin: { mechanism: cert_spki }          # stays on the registration
    tools_allow:                           # stays on the registration
      search_docs: {}
```

The inline form writes the same connection keys in the registration (`url`, `auth`, `tls`, `allow_private`), as the example below does. A registration naming `provider:` may not restate the entry's `protocol`, credential or style keys.

When a canonical HTTP registration omits `upstream_credentials`, core follows the auth binding.
`auth.connection` selects per-caller credentials. Shared credentials and token exchange use
`own`. An explicit mode must agree with the binding.

`pin` and `tools_allow` (with `prompts_allow`, `resources_allow`, `grants`, `hooks` and the other keys of the table above) stay on the registration: they say what this deployment trusts and publishes, not how to reach the server. Configure token exchange and its resource indicator in core's `auth.token_exchange`. Configure per-user OAuth in `auth.connection`. See [Per-user upstream connections](connections.md).

```yaml
tools:
  hooks: [pii-guard]                       # fires for every registered server

  acme:
    url: https://tools.acme.example/mcp
    tls: { pin_spki: ["sha256/…"] }        # canonical; the plain base64 alias is accepted too
    pin: { mechanism: cert_spki }
    verify_ttl: 5s
    timeout: 30s
    auth: acme-outbound                    # a binding core resolves; never token_exchange or aud here
    tools_allow:
      search_code:
        description: Search the code index.   # allowed; approved in core's trust below: serves
      send_email: {}                       # allowed, nothing approved: pending, does NOT serve
    hooks: [acme-audit]                    # ADDS to tools.hooks

trust:                                     # core's approvals (docs/configuration.md, `trust`)
  tools:
    acme:
      items:
        search_code: "sha256:…"            # the approved digest of the tool as acme spells it
```

**Approvals live in core's trust, not in this section.** A tool is approved at
`trust.tools.<server>.items.<tool>`: the tool's name as the server spells it (not its published
`<server>_<tool>` or `publish_as` name) mapped to the one digest approved, `sha256:` and 64 hex digits
(the digest is defined under [The trust lifecycle](#the-trust-lifecycle-pins-hashes-drift-and-quarantine)).
That is the only place core's Approve reads; the plane states the tool and the digest it sighted and
core judges them. `tools_allow` says which tools are allowed and how they are published; an allowed
tool with no approval in core's trust is `pending` and does not serve. `tools_allow.<tool>.schema_hash`
approves nothing.

#### A self-signed upstream

A `cert_spki` pin does not stand in for a chain: a server whose certificate chains to no root Busbar trusts is refused at the handshake, before the pin is looked at, with `invalid peer certificate: UnknownIssuer: the server's certificate does not chain to a root busbar trusts for this destination ...`. To pin a self-signed server, make its certificate a leaf (`CA:FALSE`; a `CA:TRUE` certificate served as the leaf is refused with `CaUsedAsEndEntity`), configure that certificate as the server's own root in `tls.trust`, and pin its key in `tls.pin_spki`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -keyout server.key -out server.crt -subj "/CN=tools.internal" \
  -addext basicConstraints=critical,CA:FALSE -addext subjectAltName=DNS:tools.internal
# tls.pin_spki: the SHA-256 of the certificate's SubjectPublicKeyInfo
echo "sha256/$(openssl x509 -in server.crt -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64)"
```

```yaml
tools:
  internal:
    url: https://tools.internal/mcp
    tls:
      trust: |
        -----BEGIN CERTIFICATE-----
        ...                                  # server.crt
        -----END CERTIFICATE-----
      pin_spki: ["sha256/…"]                 # the line printed above
    pin: { mechanism: cert_spki }
```

### MCP Apps

Each HTTP member may enable the [2026-01-26 Apps extension](https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx)
with `apps.enabled: true`. Set `upstream_credentials: connection` for Apps alongside the member's
OAuth registration. Downstream clients negotiate `io.modelcontextprotocol/ui` in an HTTP
session's `initialize` capabilities, including on the 2024-11-05 message address.
Stateless and line clients keep the model projection. The HTTP `initialize` response
advertises the MIME types shared by the client and enabled members. The gateway records
that decision for the session and applies current member policy on each request. Older
session records use the model projection. To negotiate Apps, open a new HTTP session or
initialize again on an existing 2024-11-05 message address. Defaults are:

```yaml
apps:
  enabled: false
  spec_version: 2026-01-26
  mime_types: [text/html;profile=mcp-app]
  max_resource_bytes: 1048576
  allow_legacy_resource_meta: false
  resources:
    ui://example/view:
      ui: {} # Exact approved resource _meta.ui; absent CSP has restrictive host defaults.
      # digest: sha256:<digest of decoded HTML bytes> # Optional immutable content pin.
```

Put approved tool metadata in `tools_allow.<tool>.meta`, matching the upstream `_meta`.
`meta.ui.resourceUri` must name an exact entry in `apps.resources`; local `resources_allow`
and URI templates do not serve Apps HTML. `meta.ui.visibility` defaults to `[model, app]`.
An Apps session receives all authorized tools and their metadata. Ordinary clients never see
or call app-only tools. The authenticated downstream host must distinguish app-origin calls
from model-origin calls and enforce same-server app visibility; the gateway cannot establish
that distinction from a standard `tools/call` or a caller-supplied origin flag.

Apps approvals use a domain-separated version-one SHA-256 digest over the definition,
effective visibility, resource identity and full metadata. Legacy definition-only approvals
cannot approve Apps tools. Tool metadata drift fails the existing trust check. Existing
non-Apps tool hashes remain unchanged. The deprecated flat resource key is accepted only
with the explicit compatibility setting; conflicting old/new resource identities fail.

UI resource addresses are opaque, session-specific `ui://busbar/...` mappings. The same
upstream URI stays separate across members, users, sessions, effective MIME profiles,
public tool names and approval generations. An address lasts an hour and is renewed each time its tool is called or it is read. After a mapping format update, fetch its
tool listing or tool reply again to obtain the current address. Dynamic reads use MCP
`resources/read` through the member's governed per-user connection. The gateway checks
the caller's grants for the mapped server and public tool, and the underlying tool's trust
verdict, before forwarding. It asks for all three decisions again after validating the reply
and releases the HTML only when all three allow it. The release uses the session admitted at
the start of the read. Core governs upstream OAuth credentials when making the fetch. The
gateway preserves HTML bytes and approved CSP and permissions. Resource policies admit exact
HTTPS/WSS origins and supported permission names. The gateway refuses drift, unsupported MIME,
invalid base64, non-UTF-8 or oversized content.
Resources without a content pin carry `_meta["io.busbar/mutable"]: true`. UI-only resources
are discovered through tool metadata and may be omitted from `resources/list`.

The gateway does not execute HTML. Browser rendering, HTML interpretation and sandbox/CSP
enforcement remain the host's responsibility. Protocol fixture coverage is not a claim of
interoperability with an external rendering host.

Stateless task results from an Apps-enabled member use the model projection when the task
completes. Results from other members retain their ordinary tool content. Completed records
written before this change carry no producer policy and are returned as stored until their
five-minute terminal retention expires.

### Boot refusals: the `tools:` section

All of these are checked by `validate_server` / `validate_endpoint`, which is called from **both** the config file's `Deserialize` and the admin write path, so the API refuses exactly what the file refuses (`tools_config.rs`).

| Refusal | Condition |
|---|---|
| server id may not contain `_` | the id is the first half of the `<server>_<tool>` routing key; with a separator inside it two different `(server, tool)` pairs render the same key and one `mcp_tool` grant silently names both. **Tool names may contain `_`** — only the id may not |
| `command:` / `args:` / `env:` / `cwd:` on a network registration | those describe a child process |
| `url:` missing / not http(s) on a network registration | |
| `url:` present on `transport: stdio` | the registration named two different servers |
| `command:` missing on `transport: stdio` | there is no default and Busbar will not guess one |
| `command:` not an absolute path | a bare name is resolved through `PATH`, so whoever controls Busbar's environment chooses the binary. Checked with `Path::is_absolute`, which is platform-correct (a drive-relative `\foo` on Windows is refused for the same reason) |
| `cwd:` not absolute | |
| `env:` name empty, or containing `=` or NUL | not a variable an exec can carry |
| `upstream_credentials:` on `stdio` | stdio makes no network hop |
| `local_program` with no `pin.key` equal to `command:` | a pin with nothing to verify with is not a pin |
| `pin.key` beside `cert_spki` or `mtls` | the far end's key is core's `tls.pin_spki`; a key nothing compares reads as protection that does not exist |
| `pin.mechanism: unpinned` carrying `pin.key` | key material never verified against reads as protection that does not exist |
| `verify_ttl:` unparseable | parsed at boot so it lands on the operator, not on a silent fallback later |
| `timeout:` unparseable, or `0` | zero would refuse every call before it was sent. There is deliberately no spelling for "unlimited" |
| `task_ask_caller:` with `task_support` absent or `none` | the ask could never be emitted |
| `publish_as:` empty, or with leading/trailing whitespace | it is compared byte-for-byte against a `tools/call` name and against an `mcp_tool:` grant |
| empty `tools_allow` / `prompts_allow` name key, empty `resources_allow` URI key | |
| `prompts_allow.<n>` declares both `template:` and `messages:` | two alternative spellings of one prompt |
| `messages[i].role` not `user` or `assistant` | |
| base64 that does not decode (`image.data`, `audio.data`, `resource.blob`, `resources_allow.<uri>.blob`) | |
| `resources_allow.<uri>` declares both `text:` and `blob:` | |
| a resource template using anything above RFC 6570 level 1 (`+ # / ? & *`), an unbalanced brace, an empty `{}`, a duplicated parameter, or no parameter at all | a matcher that accepted level-3 syntax with level-1 semantics would resolve some URIs to the wrong template — content served under an approval nobody gave |
| `resource_templates_allow.<t>.text:` substitutes none of the template's parameters | a concrete resource behind a URI wildcard |
| a `hooks:` entry that is not a bare name, or that reaches onto another section (`pools.x`, `agents.y`) | |

Two more refusals run over the **whole** effective registry (file base + admin overlay), in `config::resolve`:

- **Published-name uniqueness.** Two tools that would both be published as one wire name refuse boot, naming both claimants. The check compares every published name against every other, *including* an override against another server's default — the collision a naive overrides-only check misses (`validate_published_names`, `tools_config.rs`). A collision is refused rather than resolved, because the published name is what an `mcp_tool:` grant names, so resolving it would silently move an authorization decision.
- **Dangling hook references.** A hook a `tools:` entry names must exist in the one top-level `hooks:` map (`crates/busbar-kernel/src/config/mod.rs`). A dropped reference is an operator believing a control is attached that is not.

### Pool routing

Core owns pool policy in the top-level `pools:` map. The MCP plane admits a call against the
registration identified by the published tool name. For an HTTP attempt, it declines any
different member offered by the host before contacting it (`session.rs`). A matching approved
digest attests the tool definition. The call remains bound to its admitted registration, including
its grants, trust state and connection.

---

## Authentication and identity

### Anonymous callers: `auth.chain: [anonymous]`

Auth is core's and plane-agnostic: whatever `auth: { chain: [anonymous] }` does for the models plane, it does for this one. A caller presenting no credential is admitted as the principal `anonymous`, narrowed by `role_bindings.anonymous` (each role must name a scope; admin scopes and verbs are refused), and billed to its binding's budget and pool. `initialize`, `tools/list` and `tools/call` serve within the grant: `tools/list` lists only the servers the binding grants (`allowed_mcp_servers`), and a call outside it is refused by the plane's grant check, exactly as for a key. Per-caller state is isolated by the server-issued handle, never by the shared subject: a session's records live under its `Mcp-Session-Id` (see [Inbound: streamable HTTP](#inbound-streamable-http)), so two anonymous sessions never read or resume each other's. A credential-less caller on a stateless request has no session handle, so nothing caller-scoped is kept for it. With `anonymous` in the chain there is no `401` to answer, so `authorization_servers` may be empty; the RFC 9728 document is still served.

### The discovery loop

An MCP client arrives with no credential. It gets `401` with an RFC 6750 `WWW-Authenticate: Bearer` challenge carrying a `resource_metadata` parameter — the **absolute** URL of this deployment's protected-resource document, because a client with no credential also has no reason to trust its own reconstruction of your origin (`endpoint.rs`, `crates/busbar-kernel/src/auth/challenge.rs`). It reads that document, finds `authorization_servers`, does ordinary OAuth against your IdP, and comes back with a token.

The challenge distinguishes two cases and clients branch on the difference. No credential presented at all earns a **bare** challenge with no `error` parameter — RFC 6750 §3.1 is explicit that this case omits it, because the bare challenge means *authenticate* — while a credential that was presented and failed earns `error="invalid_token"`. They are not collapsed (`crates/busbar-kernel/src/auth/challenge.rs`, `crates/busbar-kernel/src/auth/mod.rs`). A principal that authenticates but carries no grant on this resource gets `insufficient_scope`.

### What Busbar issues, and what it does not

**With `mcp:` alone, Busbar issues nothing.** It is an OAuth 2.1 *resource server*. The tokens are minted by your existing IdP (Okta, Entra, Auth0) and nothing in the tools plane mints one.

Two consequences that bite operators:

- **A Busbar virtual key does not work on the MCP endpoint.** Busbar's own signed `bbk_…` tokens carry an optional audience claim, and the verifier enforces the plane boundary in both directions: a token with no audience is admissible only on the plain data plane, and a token presented on an audience-checked ingress must carry exactly that audience. A key minted through `SigningKey::mint` carries `aud: None`, so it is refused here with an audience mismatch. There is no release surface that mints an audience-bound `bbk_` token: `mint_for_audience` is compiled only under `cfg(any(test, feature = "test-support"))` (`crates/busbar-kernel/src/governance/signing.rs`).
- **An opaque bearer is refused.** An IdP that issues opaque reference tokens presents a credential with no readable claims, so Busbar cannot establish that it was minted for Busbar. The honest answer to "I cannot tell" on a confused-deputy defence is refusal (`crates/busbar-kernel/src/auth/audience.rs`). Until token introspection exists, an IdP that issues opaque tokens cannot serve this plane — and you find that out from a clear refusal rather than from an audience check that silently was not happening.

If you do not have an IdP you can register clients in, the separate **`oauth_as:` block** makes Busbar an authorization server as well, serving pre-registration, Client ID Metadata Documents and dynamic client registration, and issuing RFC 9068 `at+jwt` access tokens whose `aud` is one of Busbar's own protected resources (`crates/busbar-kernel/src/oauth_as/`). That is a different plane with its own configuration and is out of scope here. Its operator approval pages (device verification and consent) live on the admin listener at `/oauth/device` and `/oauth/consent`, which requires a loopback `admin_listen`; see the [1.6 migration guide](https://github.com/GetBusbar/busbar/blob/main/docs/migration-1.6.md).

### The audience check

This is the load-bearing one, and it is the difference between a gateway and an open relay. Without it, a token an agent legitimately obtained for some *other* resource — a token your IdP happily issued, for a service that has nothing to do with Busbar — is spendable here against Busbar's pools, budget and upstream credentials.

Busbar compares the token's `aud` for **equality** against `mcp.canonical_uri`, and refuses anything else including a token that carries no audience at all. Never prefix, never suffix, never case-insensitively: a resource indicator is an opaque identifier, and treating it as a namespace is how `https://gw.example.com/mcp` starts admitting tokens minted for `https://gw.example.com/mcp-staging` (`crates/busbar-kernel/src/auth/audience.rs`). RFC 7519's single-string and array forms of `aud` are both accepted.

The check lives beside the **mount**, not in a handler, so every path behind that door inherits it and a route added later cannot forget it. For a token Busbar did not mint, core makes its own determination *before* the auth chain runs, and only ever to refuse: an unverified `aud` read is sound here precisely because the result can only narrow what is admitted, never widen it (`crates/busbar-kernel/src/auth/audience.rs`).

`canonical_uri` is operator-configured rather than derived from the request's `Host`. Deriving it from the request would let a caller choose its own audience by sending a header, which turns the defence into a formality.

### `Origin` and DNS rebinding

`2026-07-28` makes `Origin` validation a MUST. Busbar refuses a request carrying an `Origin` that is not in `mcp.allowed_origins` with `403`; a request carrying no `Origin` — which is every non-browser client — is unaffected, and no origin is admitted implicitly: a loopback origin (`http://localhost:6274`, `http://127.0.0.1:6274`) is refused `403` unless listed in `mcp.allowed_origins`, on a loopback listener as on a public one. Migration: an operator who relied on implicit localhost lists it. The threat is a page on an attacker's origin resolving a name to Busbar's loopback address and driving the tool plane with the user's ambient credentials.

---

## What a caller can see and call

The caller's grants determine which tools are eligible for listing. Two scope kinds gate this plane (`door.rs`):

| Scope kind | Grants | Named as |
|---|---|---|
| `mcp_server` | may this caller reach this upstream at all | the `tools:` registration id |
| `mcp_tool` | may it reach this capability | the **published wire name** — `<server>_<tool>` by default, or the `publish_as:` override |

**Both must pass, for every capability** — a tool, a prompt, a resource and a template alike. A key scoped to one tool on a server must not acquire the rest by having been let through the door (`catalogue.rs`).

```yaml
# on the virtual key
allowed_scopes:
  - { kind: mcp_server, value: acme }
  - { kind: mcp_tool,   value: acme_search_code }
```

### Listed and served are two different answers

The **listing** (`tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`) checks
both grants. `tools/list` can show a pending tool with no approved hash. Trust verdicts for drift
or quarantine hide tools from the listing (`session.rs`, `admin.rs`). Dispatch requires approval.

The **dispatch** (`tools/call`) is admitted in order — the name and its length (at most 256 bytes), the tool, the grants, the kernel's trust verdict, the mirrored headers, the tasks gate and the answers to Busbar's own asks — and then the call's arguments are judged by the argument guard (`call.rs`). It refuses a call with:

| Meaning | Status | Audit reason |
|---|---|---|
| no such published name, or an item the kernel never sighted | `404` | `unknown_tool` |
| this caller is not granted the server or the tool. **Rendered with the same words as an unknown tool** — a caller learns only that there is nothing there for it | `404` | `not_granted` |
| registered, but no schema hash approved: pending | `403` | `not_approved` |
| the server has not been verified yet | `403` | `pending` |
| the upstream offers an approved tool at a different digest, or the server is quarantined | `403` | `quarantined` |
| any other distrust | `403` | `not_serving` |
| an argument names a URL or host the argument guard refuses, one that cannot be resolved included (`argguard.rs`) | `403`, `-32000` | `tool_argument_refused` |

An unreachable server or malformed live listing prevents dispatch and returns HTTP `502`
with reason `upstream_failed`.
If the caller lacks the required OAuth grant during the first verification, Busbar returns HTTP
`200` with JSON-RPC error `-32042` and a consent URL. For a granted caller, a known tool in
quarantine returns `403`.

The catalogue is built once per config generation from that generation's `tools:` section, so an approval is visible from the generation that carries it and from no earlier one (`catalogue.rs`, `tool_door.rs`).

### Routing binds identity, never description

A catalogue entry is keyed on `(server-id, published name, schema-hash)`. The description is the **operator's**, carried for display, markup-normalised on the way out, and never an input to a routing decision (`tools_config.rs`, `catalogue.rs`). Publishing the operator's text rather than the upstream's is what keeps an upstream from rewriting the instructions a model reads. `outputSchema` follows the same rule: it comes from the operator and is published when the negotiated revision supports its shape. In session revisions, Boolean schemas in the root `properties` map of either tool schema are written as their object equivalents (`{}` for `true` and `{"not":{}}` for `false`). Busbar does not validate an upstream's `structuredContent` against it or replace a result that does not match; the upstream's result reaches the caller as it came, and the caller judges it (THE DESIGN Law 11).

Descriptions, prompt templates and resource contents (the text Busbar serves from its own section) are markup-normalised: `<IMPORTANT>`, `<system>` and HTML-like tags are stripped before the text re-enters model context (`sanitize.rs`). A tool's result is not: it is the upstream's data and reaches the caller as the upstream sent it (THE DESIGN Law 11); markup policy on results is a response-rewrite hook. **This is a floor, not a claim that injection is handled.** "now call `transfer_funds`" carries no markup and survives unchanged, by design — there is nothing to strip. Semantic injection is a hook residual and a model-alignment problem; Busbar reduces the markup-shaped attack surface of its own text.

---

## Transports

A transport is not a wire format. Every MCP transport carries the same JSON-RPC 2.0 message shape, which is why the plane needs no superset IR.

### Inbound: streamable HTTP

MCP is one dialect with dated revisions, and the plane speaks four of them, inbound and outbound (`revision.rs`, in GetBusbar/busbar-plane-mcp):

| Revision | Opened by | Sessions | `MCP-Protocol-Version` header | Carried as |
|---|---|---|---|---|
| `2026-07-28` | nothing: every request is whole | none | required | `POST /mcp` only |
| `2025-11-25` | `initialize` | yes | required | `POST /mcp`, plus the session's `GET` stream and `DELETE` |
| `2025-06-18` | `initialize` | yes | required | `POST /mcp`, plus the session's `GET` stream and `DELETE` |
| `2024-11-05` | `initialize` | yes | none | an event stream (`GET /mcp`) whose first event names the address messages are POSTed to. It carries no resource updates, so `initialize` declares no `resources.subscribe` |

`2025-03-26` is not implemented: it is the only revision that allows batched bodies, and a client that asks for it in `initialize` is answered with `2025-11-25`, the latest session revision, which the spec's negotiation rule permits. Session initialization requires `protocolVersion`, `capabilities` and the client implementation’s `name` and `version`. A client requesting `2024-11-05` directly on the Streamable HTTP endpoint receives HTTP 400 so it can open the legacy GET stream and initialize on its announced message address. Session streams of `2025-11-25` and `2025-06-18` resume after `Last-Event-ID`, and a resumed stream continues the numbering of the one it replaces. `initialize` is answered once the session is stored: `503` when it could not be. `DELETE` answers `404` only for a session that is not there, and `503` when the store could not end it.

**The stateless revision (`2026-07-28`, SEP-2243/SEP-2575):**

- **No `initialize` handshake and no protocol session.** Every request is self-describing, carrying its protocol version and the client's capabilities in `params._meta`.
- **The server-to-client channel is a method**: `subscriptions/listen` is an ordinary POST whose response is a long-lived stream of notifications (`subscribe.rs`). A principal admitted through `auth.role_bindings` keeps its subscription for as long as a binding still grants it: removing the binding, or narrowing it to no pools, ends the stream with `identity_not_live` on the next frame, and a changed pool or group applies from that frame on. Each stream takes one step a second: it tells of every accepted URI and list that changed since the last one, and only of servers the caller is granted.
- **`Mcp-Method` mirrors the body's `method` on every request**, and `Mcp-Name` mirrors the target name on `tools/call`, `resources/read` and `prompts/get`. Both are required. A header that disagrees with the body is `400` with `-32020`, because a proxy routing on the header while the server executes the body is a request-smuggling primitive.
- **`MCP-Protocol-Version` must equal the body `_meta` protocol version** — same `-32020` on mismatch. A `_meta` that is absent or incomplete is a *different* failure and answers `-32602` with `400`: that is a defect in the request's own params, not two readings of one request disagreeing.

An unsupported protocol version answers `-32022`.

**The session revisions:** sessions are bound to the caller's key and bounded per owner in count and bytes (`door_sessions.rs`, `tool_sessions.rs`). A session request whose `MCP-Protocol-Version` disagrees with its session's revision is `400`. Under `auth: { chain: [anonymous] }` every caller presenting no credential is the one principal `anonymous`, so its sessions are not bound to a key: each session's records are keyed by its own `Mcp-Session-Id` (the plane states it to core as the session's handle; core derives the caller scope from it alone). The id is 16 bytes from the engine's CSPRNG, so a session is reached only by presenting its id: a guessed id, or one another anonymous caller holds and this one does not, is `404`, and nothing lists sessions across callers. The count and byte bounds per owner apply to `anonymous` as one owner.

### Inbound: `busbar --stdio`

For an MCP host that runs Busbar as a child process (Claude Desktop-class), `busbar --stdio` serves the one configured plane line route on Busbar's own stdin and stdout, newline-delimited JSON-RPC, and **binds no listener at all** — a child that opened ports would be a network server its supervisor never asked for. Core owns the whole command line: a plane or any other plugin defines no flag, and `--stdio` is the one switch for every plane that serves a line route. It is refused (exit 1) unless exactly one admitted plane serves a line route, takes no value, and does not combine with a command that exits. Each line is its own unit. The unreleased `--mcp-stdio` spelling is not accepted; see the [migration guide](https://github.com/GetBusbar/busbar/blob/main/docs/migration-1.6.md#command-line).

The **same boot** runs: config load, plugin preflight, governance and the flusher. Every line read from stdin is fed to the same serve sequence the HTTP endpoint runs, with the same envelope rules and the same dispatch, so a request the HTTP plane would refuse is refused here with the same code and the same sentence (`line.rs`). The mirrored routing headers are synthesised from the body — a pipe has no header block and no intermediary — so a body defect stays a body defect rather than being converted into a header defect.

**Governance is bound once, at boot, for the whole session.** A stdio caller presents no per-request bearer, so `BUSBAR_<INSTANCE>_STDIO_CREDENTIAL` carries the same credential the HTTP plane accepts (`<INSTANCE>` is the plane instance's name, upper-cased, with every character that is not a letter or digit written as `_`), judged by the same sequence: the RFC 8707 audience pre-filter against `mcp.canonical_uri`, then the configured auth chain, then the one identity resolution the HTTP middleware itself calls (end to end in `dist/default/tests/mcp_stdio_serve.rs`). A credential the HTTP door would refuse is refused here; one it would admit binds the session to the same principal, the same budgets, the same audit attribution and the same hooks. **A configured chain with no credential, or a refused one, is a refusal to serve** — nonzero exit, a sentence on stderr — exactly as the HTTP door answers `401`.

The credential rides an environment variable and not a flag, because argv is world-readable on most platforms and an MCP host's `env` block already has exactly this shape.

The identity is **frozen for the life of the session**: a key revoked mid-session keeps being honoured until the process ends. The party able to end the session is the party that started it, and killing the child *is* the revocation — which no network peer can say of an HTTP stream.

Busbar's log stream is always stderr, so stdout carries the MCP channel and nothing else (`busbar_kernel::observability::init_logging`).

`--stdio` requires the plane instance that serves the line route (the `mcp:` block, for the tools plane). Two transport-local belts bound live asks: a 30-second timeout on one ask, after which the original `input_required` result is written as the answer, and a cap of 8 live MRTR rounds per request on top of the operator's own `max_caller_ask_rounds` (`line.rs`). `subscriptions/listen` works as it does over HTTP, one notification a line, until `notifications/cancelled` names its request.

### Outbound: `transport: streamable_http`

The default, and the only network transport. The leg carries a credential selected under the **inbound caller's** grant. Busbar sends an upstream the stateless `2026-07-28` request first; only when the upstream refuses it does the client open a session with `initialize` (latest session revision first), and an upstream that refuses `initialize` too is reached on the `2024-11-05` event stream. Such an upstream cannot be used with a per-caller credential scope ([Known limits in 1.6.0](#known-limits-in-160)). An upstream that answers in the stateless revision is remembered as such and never renegotiated (`revision.rs`, `client/negotiate.rs`, `door_sessions.rs`, `door_legacy.rs`).

### Outbound: `transport: stdio`

Busbar spawns a local MCP server that has no URL — a filesystem, database or git server. The SSRF guard is the defence on the HTTP wire and has nothing to say about a child process, so `validate_endpoint` stands in its place, at boot, where the operator who wrote it is standing (`tools_config.rs`). The spawn itself is the host's (`crates/busbar-core-connector/src/hostio.rs`, `crates/busbar-core-connector/src/program.rs`). Four decisions, each fail-closed:

1. **No shell, ever.** The program goes to `Command::new` and the arguments through `.args()`. There is no `sh -c`, no string split on spaces, and therefore no metacharacter with meaning. An operator who wants a shell writes `/bin/sh` as the program.
2. **The program is an absolute path**, refused at boot otherwise. A bare name is resolved through `PATH`, which would make the binary that actually runs a property of the environment Busbar was started in rather than of the file you wrote.
3. **The environment is not inherited.** `env_clear()` runs first and only the named `env:` entries are put back. Busbar's own process environment holds provider API keys, store credentials and admin tokens; handing that set to an operator-configured child would make every stdio registration a credential-exfiltration primitive, silently. A value that is itself a secret is written as a secret reference. It is **resolved when the registration loads** (boot, and every config apply) and held in Busbar's own records, never in the config snapshot. A spawn — the first tool call, or a restart after the child exits — uses the held value and resolves nothing, because a secret source can block for its whole deadline and a spawn is serving a request. Busbar re-resolves held values off the request path every 60 seconds; this interval is fixed and there is no setting for it. **A rotated secret reaches the first NEW child after the next refresh**, so at most 60 seconds after the rotation, or at the next config apply. A running child keeps the environment it was spawned with. A reference that stops resolving at a refresh refuses every spawn after it; Busbar never hands a child a stale value (`crates/busbar-core-connector/src/spawn_env.rs`).
4. **The arguments come from config only.** Nothing on the dispatch path can add to, reorder or substitute into them — a tool call's `arguments` reach the child as JSON on its stdin, which is data, and never as argv.

In canonical format 2 the child is one `command:` object and its environment is `command.env`. Core treats every `env` value as a secret position: a literal is lifted out of the file, a reference stays a reference. The position is `/servers/<id>/command/env/<NAME>`, and `/servers/*/command/env/*` over every server. Not `/s/env/API_KEY`.

```yaml
tools:
  format: 2
  servers:
    files:
      command:
        argv: [/usr/local/bin/files-mcp]
        env:
          API_KEY: { env: FILES_API_KEY }   # /servers/files/command/env/API_KEY
      pin: { mechanism: unpinned }
```

> **Windows operators must name more variables than unix ones, and the reason is the OS.** On unix an empty environment is a working environment. On Windows the process environment is load-bearing for the platform itself (`SystemRoot`, `windir` during DLL resolution and Winsock init) and interpreter-based children want `PATH`, `TEMP`/`TMP` and often `APPDATA`. An `env_clear()`ed child on Windows can fail to start, or start and fail on its first socket. The posture is not relaxed — it is the same secret on both platforms — so a Windows `env:` block is explicit about the platform variables the child needs. This is reasoned rather than observed; see the note in [operations.md](/docs/operations/).

**The child is long-lived, not a fire-and-forget spawn.** One child runs per registration; it is spawned on the first call that needs it, and every later call leases the same running process, its messages correlated by JSON-RPC id. Each spawn is a new *generation*, and the plane runs the MCP `initialize` handshake once per generation before it sends that child a call. A child that ends ends every call leased on it, and the next call spawns it anew. A registration that is removed or whose program changes takes no new lease, and its child is killed once its last lease closes (`crates/busbar-core-connector/src/program.rs`; `tool_program.rs`, `door_program.rs`).

**The restart policy is a circuit breaker, not a retry loop.** A child that crashes on startup will crash on every startup, so an unbounded restart loop against a broken binary is a fork bomb with a config file behind it. Exponential backoff from the crash count, capped, and a trip that stops restarting entirely past a threshold inside a window, until the registration is declared anew. The supervisor is core's, part of the stdio carrier (`crates/busbar-kernel/src/channels/respawn.rs`):

| Knob | Value | Configurable |
|---|---|---|
| first backoff after a crash | 100 ms | no |
| longest backoff (after the 4th end; the 5th trips) | 800 ms | no |
| ends that stop the restarts | 5 | no |
| the window they are counted over | 60 s | no |

A successful start **does not clear the crash history** — a child that crashes, restarts, serves one call and crashes again is crash-looping, and clearing the window on every successful start is how a breaker is written that never trips. The history ages out by time. The supervisor outlives the child, deliberately: it is keyed by the registration's supervision key, which the host keeps while the registration's program is unchanged across config applies, so supervision resets only when the registration is new — never for a sibling registration running the same program, and never for a changed secret value under an unchanged registration (`crates/busbar-kernel/src/channels/respawn.rs`).

Defaults are chosen to make a crash-looping child visible within seconds rather than to maximise availability: an MCP server that will not start is a configuration error, and hiding it behind retries delays the fix.

---

## The trust lifecycle: pins, hashes, drift and quarantine

Tool identity on this plane is `(server, tool, schema-hash)`. Two things have to be approved before a tool serves: the server's **pin** (its authenticity root) and the tool's **schema hash**.

A registration with no authenticity root (`pin.mechanism: unpinned`) is registrable and **approves nothing**: the approval is an authenticity root plus, per tool, the approved digest, and a registration with no root has no approval to match (`trust.rs`). An allowed tool with no approval at `trust.tools.<server>.items.<tool>` is `pending` and does not dispatch.

When verification is due, Busbar fetches the server's live tool list and hashes each tool from
the name, description and input schema the upstream sends. The kernel records that observation
in its trust book and decides whether the call can proceed (`session.rs`, `trust.rs`,
`crates/busbar-kernel/src/trust/`). An unreachable server or malformed listing prevents dispatch.
The fetch is the call's own attempt, so a server that is down, overloaded or refusing Busbar's
credential fails that attempt as it would fail the call: the kernel's walk counts it on the
server's breaker, moves to the next member of a failover pool, and when no member is left the
caller gets the `503`/`-32030` of [What a tripped upstream returns](#what-a-tripped-upstream-returns).
A list that was answered but cannot be verified is refused `502` as an upstream failure.
If the caller lacks the required upstream OAuth grant on first verification, Busbar returns HTTP `200`
with JSON-RPC error `-32042` and the consent URL. See [Tool and agent trust](/docs/tool-and-agent-trust/)
and [Per-user upstream connections](connections.md).

Verify-on-call can fetch for an approved tool awaiting its first observation or a serving tool whose
previous verification is stale. Each plane instance tracks its own successful HTTP verifications.
It treats a missing timestamp, a failed clock read or a clock that moved backwards as stale.
Within `verify_ttl` it can reuse a completed verification. Concurrent calls that find verification
due can each send a listing. `verify_ttl` defaults to `5s` and `0s` requires verification on every
eligible HTTP call. A `transport: stdio` server is verified from its own child: once the child is
initialized on the channel the call attaches, it is asked for its live tool list, and only the
trust book serving the tool on that list writes the call to the child.

An eligible call to a `transport: stdio` registration fetches `tools/list` on the attached child
channel before writing the tool call. After the trust check succeeds, it sends the call on that
same channel. Stdio verification leaves the shared HTTP freshness timestamp untouched
(`session.rs`, `look_judged` and `channel_call`).

**A persisted quarantine survives a restart.** Core records the demotion and replays it at boot
(`crates/busbar-kernel/src/trust/demotion.rs`). Calls to a changed or quarantined tool are refused
before verify-on-call, so retrying after restoring the upstream leaves the refusal in place.
Use the admin `connect` operation to record a fresh observation, review the current definition,
and explicitly reapprove a tool whose definition drifted.

> **Stated gap.** Drift has two axes and the fetch path observes one of them. The **capability** axis (digests over name, description and input schema) is fully observed. The **identity** axis is not: an MCP hop through the host connector presents no certificate key the plane could compare a `cert_spki`/`mtls` pin against, so the trust view reports `pin_changed: false` and a certificate rotation is invisible to it (`trust.rs`).

### Operator surfaces

| Route | Scope | What it does |
|---|---|---|
| `connect` operation under the kind-instance admin mount | mutation | **Reaches the network.** Fetches the upstream's live tool list, re-hashes it, records the observation, and audits whatever it found. It does **not** approve anything — adopting what was seen is a separate, explicit act, precisely so a poisoned capability list cannot be adopted by the same call that fetched it. |
| Instance trust changes view | read | The trust view, computed from the last observation. Contacts nothing; safe to poll. |
| Instance health view | read | Can Busbar use this server right now, and if not, why. `serving` is true while the last look succeeded and at least one approved tool is served, even when `state` is `quarantined` because the server offers a tool nobody approved. Contacts nothing. |

The plane states these verbs and their OpenAPI fragment (`door.rs`, `ADMIN_OPENAPI`); the admin API mounts them (`crates/busbar-core-admin/src/v1/json/mod.rs`) and the shared sequence is `crates/busbar-core-admin/src/planeverbs.rs`. `connect` is audited; the two reads are not. A registration missing from either the catalogue or config answers the same `404` — two answers a caller could tell apart would be an existence oracle.

**There is no `/tools/{name}/approve` verb.** Approval is core's: write the observed digest into `trust.tools.<server>.items.<tool>` in config (docs/configuration.md, `trust`), or decide it through core's admin trust API (`/api/v1/admin/trust`). The plane has no approval slot of its own. (The agents plane has an `approve` verb because a card fingerprint has no config slot the operator fills in advance.)

---

## What a tripped upstream returns

The circuit breaker runs on all three planes. There is one FSM and no second state machine: an MCP tool server is a cell on the same breaker a model lane sits on, keyed `tool:<server-id>` (`crates/busbar-kernel/src/store/vocab.rs`). Closed → Open → HalfOpen, the same two-stage disposition pipeline, the same exponential cooldown, the same single-flight half-open recovery probe. See [circuit-breaker.md](/docs/circuit-breaker/) for the state machine itself.

**The breaker is consulted before any socket.** The plane states the called server as its unit's route, and the kernel's plane driver walks that route through the breaker cells before every attempt — the same walk the models plane's lanes take (`crates/busbar-kernel/src/plane_driver/far_end.rs`). A tripped server is a refusal the caller sees now, not a dispatch.

A tripped server answers:

- HTTP **`503 Service Unavailable`**
- a **`Retry-After`** header, in seconds, populated from the cell's own remaining cooldown — an exact number rather than a guess
- a JSON-RPC **error** with code **`-32030`**, and structured `data`:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32030,
    "message": "MCP server `acme` is unavailable: its circuit breaker is open after repeated failures; busbar did not dispatch this call. Retry after 12s.",
    "data": { "reason": "upstream_unavailable", "server": "acme", "retry_after_ms": 12000 }
  }
}
```

(`tool_door.rs`.) When the call *was* dispatched and the server did not answer within its `timeout:`, the same `503` and `-32030` say so instead: "it did not answer this call within the server's timeout; busbar dispatched it and stopped waiting".

**It is an error, never a tool result with `isError: true`.** MCP's `isError` means *the tool ran and it failed*. A tripped breaker means *the call never happened*. Returning the second as the first tells the calling model that a tool executed and reported a failure, and the model then reasons from a lie and may report that false result onward as fact. `-32030` sits in JSON-RPC 2.0 §5.1's implementation-defined `-32000..-32099` band because each reserved code is wrong for a specific reason: `-32603` says Busbar broke (it did not), `-32601` says the tool does not exist (it does), `-32602` blames the caller (`codec.rs`).

Core owns the breaker policy for MCP registrations. Trip thresholds and cooldowns follow the
host's effective breaker settings, and core accounts for upstream `Retry-After` when the plane
reports it. During verify-on-call, if a native HTTP session handshake returns `429` or `503`
before the tool call has gone out, the plane reports the status class and upstream delay to core.
If the member issued a session ID, the plane first requests its release. A handshake refusal
after dispatch is returned as a tool diagnostic. See [Circuit breaker](/docs/circuit-breaker/) for configuration.

The HTTP call remains bound to its named registration. If the host exhausts the walk after that
registration's breaker refuses the attempt, the caller gets the `503` with any `Retry-After`
reported by core (`session.rs`).

**Timeouts are a bound the upstream cannot lengthen by choosing to be slow.** `timeout:` is per server, default 30 s, and there is deliberately no spelling for "unlimited": a leg that cannot time out holds a concurrency slot for as long as the upstream chooses. A registration that writes no `timeout:` is held to the 30 s default by the kernel's walk itself, the same bound a written one sets (`crates/busbar/src/root/door_steps.rs`, `DoorPools`); a call it cuts is answered with the `503`/`-32030` above, in words that say the call was dispatched and the server's timeout ran out. The 30 s default is the tool plane's alone: a registration on another plane, such as an A2A agent, that writes no `timeout:` is bounded by its pool's whole budget (120 s by default), not 30 s.

### Other refusals on this plane

| Code | Status | When |
|---|---|---|
| `-32000` | varies | A governance refusal: well-formed request, method exists, server declined by policy (`codec.rs`). |
| `-32000` | `502` | `data.reason` `legacy_transport_unscopable`: the server speaks only the 2024-11-05 transport and the call's credential is asked for a per-caller scope; nothing is sent ([Known limits in 1.6.0](#known-limits-in-160), `call.rs`). |
| `-32020` | `400` | A mirrored routing header disagrees with the body (`codec.rs`, `checks.rs`). |
| `-32021` | `400` | The caller did not declare a client capability a `task_support: required` tool needs; `data.requiredCapabilities` names it. The status is fixed by the spec, not chosen (`call.rs`). |
| `-32022` | `400` | Unsupported protocol version; `data` carries `requested` and `supported` (`checks.rs`). |
| `-32030` | `503` | The upstream's breaker is open. |
| `-32042` | `200` | MCP `URLElicitationRequiredError`: the registration uses each caller's own connection (`upstream_credentials: connection`) and this caller holds none. `data.elicitations` holds one URL-mode elicitation whose `url` is Busbar's consent address for this caller, as minted; open it, consent, retry (`docs/connections.md`, `call.rs`). |
| `-32601` | `404` (stateless), `200` (session) | Unknown method. Read the JSON-RPC error on session responses (`tool_arrival.rs`, `sessions.rs`). |
| `-32602` | `400` | Structurally wrong params, including an absent or incomplete `params._meta`. |

---

## Observability

The tools plane emits on **its own pair of request families** — `busbar_plane_requests_total` and `busbar_plane_request_duration_seconds`, which carry a `plane` label — from a layer on the mount rather than a call in the handler (`crates/busbar-kernel/src/ingress/observe.rs`). These are kept separate from the model plane's `busbar_requests_total` / `busbar_request_duration_seconds` precisely so those stay byte-identical to 1.5.4 (no `plane` label).

| Metric | Type | Labels | On this plane |
|---|---|---|---|
| `busbar_plane_requests_total` | counter | `plane`, `ingress_protocol`, `pool`, `outcome` | `plane="tools"`, `ingress_protocol="jsonrpc"`, `pool="unresolved"` |
| `busbar_plane_request_duration_seconds` | histogram | `plane`, `ingress_protocol`, `pool` | same |

`pool` reads `unresolved` because the door counts the request **before** its routing target is resolved, and handing the door a caller-supplied tool name would be an unbounded label — one valid credential could mint a new time series per distinct tool name, which is the memory-exhaustion DoS the sentinel exists to close (`crates/busbar-kernel/src/ingress/observe.rs`). Narrowing it to the configured server name is future work and belongs where the target is resolved.

`sum by (plane) (rate(busbar_plane_requests_total[5m]))` answers "which mounted plane is this traffic on". Existing model-plane panels over `busbar_requests_total` keep working unchanged; to span all planes in one query, sum `busbar_requests_total` and `busbar_plane_requests_total` together.

**A refusal issued before any handler runs is counted too.** The audience-bound `401`, an oversized-body `413`, a `404` — all of them reach no handler, and counting them here is the case an operator most needs to see and the one a handler-level emit could never reach (`crates/busbar-kernel/src/ingress/observe.rs`).

The plane reports one counter of its own (core records it with its `kind` and `instance` labels): `mcp_legacy_transport_unscopable_total{server}`, every call, look or listing refused because the server speaks only the 2024-11-05 transport and the credential is asked for a per-caller scope ([Known limits in 1.6.0](#known-limits-in-160)). `server` is the registered name, bounded by your configuration.

The client leg lands on the shared upstream families, which are emitted on every plane rather than only the model one (`crates/busbar-kernel/src/telemetry.rs`): `busbar_upstream_attempts_total{pool,lane}`, `busbar_upstream_failures_total{pool,lane,disposition}`. Both labels are operator-configured and therefore bounded.

**There is no `operation` metric label, on this plane or any other.** `OpShape::as_str()` — `invoke`, `catalogue`, `fetch`, `task`, `subscribe`, `control` — is a closed internal vocabulary describing the *shape* of an exchange (`crates/busbar-contract/src/operation.rs`). `Operation::name()` is a different thing: the word the wire calls a verb (`crates/busbar-contract/src/operation.rs`). No metric family carries either (`crates/busbar-kernel/src/telemetry.rs`). See [observability.md](/docs/observability/) for the full metric table.

Metrics are opt-in: with no `module: prometheus` instance under `export:`, Busbar installs no recorder and mounts no `/metrics`.

---

## Governance

Everything a model-plane request already got applies to a tool call unchanged.

**Budgets and metering.** A tool call is admitted against the caller's key through the same kernel admission the LLM path uses, so a tool call and a model call land in the same budget window; a budget refusal names the budget and carries `Retry-After` (`tool_door.rs`). The plane reports and the kernel writes: the plane declares two meter classes, `tool_calls` (flat, one per answered call) and `bytes` (the length of the answer), and reports them once a server has answered a relayed `tools/call`. A call whose upstream never answered reports neither class, because nothing was measured (`tool_meta.rs`). When the plane sends a `tools/call` to its server it also states the call's expected use, one `tool_calls`, so a budget on `tool_calls` reserves the call before it goes out and settles at what was reported. Governance disabled ⇒ no key, no budget, nothing charged — the same posture the LLM path takes.

**Hooks.** `tools.hooks:` ∪ `tools.<server>.hooks:` attach to the **dispatch** path — never the catalogue. What a caller may *see* is decided by grants and nothing else; a hook decides what a caller may *do*. A hook sees a `tools/call` as one turn of tool arguments (the `{tool, arguments}` body, and for a content-granted hook the arguments as a `user` turn); a request-stage rewrite is applied before the call is projected, and a veto is answered with reason `hook_rejected` and the name of the hook that vetoed it (`tool_door.rs`).

**Audit.** Refusals and outcomes are audited through the one core chain; the plane's audit resource kind is `mcp_server` and its action words are prefixed with it (`door.rs`).

**The per-call log.** Every inbound `tools/call` terminal is written as one audit row (`mcp_tool.call` on `mcp_tool:<name>`, applied or rejected; `mcp.caller_ask` for busbar's own ask of its caller) on core's hash-chained audit chain, under the principal core verified (`session.rs` `record_line`). The plane keeps no log of its own: core refuses an instance-wide record write from a caller's request, so the per-call fact rides the audit row and nothing else.

What is written: every `tools/call` terminal — the dispatched result, every refusal (admission, dispatch-time re-validation, header mismatch, the tasks gate, the caller-ask gate, the budget, the egress gate, the upstream's own refusal; a request with no `params.name` names no tool and is not audited), and the creation of an asynchronous task. What is **not** written: `prompts/get` and `resources/read` (the record's `tool` field is the tool routing key, and inventing a value for a prompt would put a name there no `mcp_tool:` grant can name); the round structure of a multi-round exchange (one inbound request, one record); and the task's own later upstream leg.

The claim is **tamper-evidence, not tamper-prevention.** A chain detects an altered, reordered, inserted or removed record after the fact; it does not stop one, and a host compromised at the moment of writing can rewrite a whole chain consistently and it will verify. Prevention means shipping the records off-box. A chain break is *reported*, never repaired by deleting the record — deleting a record whose chain does not verify would turn a detection control into a deletion primitive.

Core holds and presents the upstream credential after admitting the inbound caller. In
`own` mode, core uses the operator-configured credential if present. With `auth.token_exchange`,
core exchanges Busbar's configured subject token for the target resource and the plane derives the
requested scope from the caller's tool grants (`tool_scope.rs`). In `connection` mode core uses
the separately consented OAuth grant for that verified caller. MCP refuses `passthrough`.

**In-band input requests go to the caller.** An upstream can return an `input_required` result from a call Busbar made. `grants.{sampling,elicitation,roots}` decides whether that server may put the ask to your callers at all — every kind the ask names must be granted, or the call is refused (`ask_ungranted`). A granted ask reaches the caller with the upstream's `inputRequests` exactly as sent, under Busbar's own sealed `requestState`, which nests the upstream's state and binds it to that caller, that call (tool and arguments) and the server that asked. The caller's retry is a new request with its own admission: the state is checked and spent once, the call goes back to that same server and no other, and the caller's `inputResponses` and the upstream's own state are handed to it verbatim. Busbar only declares a capability upstream that both the grant and the caller declare. A result that still carries an ask after the relay decision is refused (`ask_not_proxied`). Busbar's own `ask_caller:` rounds are resolved first, as before (`call.rs`, `ask.rs`).

The same rule holds where there is no request waiting to carry the ask back. **Inside a task** (SEP-2663), an upstream's ask parks the task `input_required` with the upstream's `inputRequests` verbatim, under Busbar's sealed state (bound to the caller, the tool and the server that asked, nesting the upstream's own); `tasks/get` shows the asks and `tasks/update` answers them. Once every key is answered the task continues as a new unit: the call goes back to that same server with the caller's answers and the upstream's state, verbatim, and the state is spent once. The answers never become tool arguments (`door_tasks.rs`). The answers a task holds are bounded at 230,400 bytes in all; a larger update is refused and the task keeps waiting.

**Interactive requests from a stdio child.** A stateless child can return `input_required` in its tool result. Busbar checks the requested inputs, seals the member’s state, and sends the caller’s answers in a subsequent `tools/call`. Line callers can receive these in-band asks as live requests.

A standalone `sampling/createMessage`, `elicitation/create`, or `roots/list` on a child’s input stream requires a reply on the original command attachment. A later HTTP request or reply line has its own admission. The host exposes no authenticated transfer of the original outstanding request. Busbar returns `-32001` with `child_continuation_unavailable` under the child’s request ID for an otherwise granted standalone ask and keeps the ordinary tool call open. A task commits a terminal failure. Ungranted asks, sampling bounds, and `ping` retain their own responses. Busbar omits standalone interactive capabilities from session initialization. A member that speaks only the 2024-11-05 transport is answered the same way on its event stream: `ping` is replied to, and every interactive request is refused. Old native child continuation handles receive a refusal before redemption or member dispatch. Supporting them requires a host handoff that binds the live original admission, command attachment and pending request, and consumes the caller-authorized reply once.

---

## Known limits in 1.6.0

**A server that speaks only the 2024-11-05 transport cannot be used with a per-caller credential scope; use the shared credential or a server that speaks the current transport.**

A per-caller scope is the one `auth.token_exchange` asks for: each request's token is narrowed to the caller's tool grants, stated on the request. The 2024-11-05 transport delivers every message from the server over one event stream (`GET`) that Busbar holds for the session, and that held stream carries no per-call scope, so it would reach the server under a credential the call was not asked under. Busbar refuses instead of sending it:

- **a tool call** is answered `502`, JSON-RPC `-32000`, `data.reason` `legacy_transport_unscopable`, message ``MCP server `<name>`: this member's 2024-11-05 transport cannot carry a per-caller credential scope``. When the call's first use verifies the server's tool list, the message reads ``MCP server `<name>` could not be verified before the call (this member's 2024-11-05 transport cannot carry a per-caller credential scope), so the call was not sent``. The audit row is the refused call's own (`mcp_tool.call`, rejected) and the call log carries the same reason word.
- **a connect or health probe** fails its sighting with that sentence (`failure` on `/tools/{name}/changes` and `/tools/{name}/health`).

Nothing is sent: no stream is held and no `GET` reaches the server. The refusal names the server only by the name you registered; nothing of the caller's credential or of the scope's value appears in the message or the counter, and the audit row names only the called tool, as every refused call's row does. Each refusal adds 1 to `mcp_legacy_transport_unscopable_total{server}` (see [Observability](#observability)). Without a per-caller scope (the registration's shared credential), the stream and every message ride the one shared credential and the server is served as before.

---

## Conformance

Busbar's MCP conformance is checked by two instruments that live in the plane's own repository, GetBusbar/busbar-plane-mcp, and run in that repository's CI against a Busbar binary with the plane dropped in:

- the **official conformance suite** at a pinned version, run against a pinned third-party SDK (the control leg) and against Busbar (the subject leg);
- an **independent adversarial/seam battery** (`testing/mcp-conformance/` in that repository), written from the published specification and likewise run as control and subject.

Two rules make the numbers mean something. **Control legs run always**: a battery that cannot judge a known-good third-party peer cannot be trusted to judge Busbar, and a red control is a finding about the harness, never about Busbar. **Subject legs are armed or red**: a disarmed subject leg proves the suite works and proves nothing about Busbar, so "not armed, so not run" is a failure. Once armed, a run producing fewer than the revision's full required scenario set fails: set equality, never a floor.
