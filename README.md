<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-plane-tools

First-party signed kind:plane plugin cdylib: the mcp plane, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `plane` | `mcp` | `busbar-plane-tools-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-plane-tools` is busbar's `kind: plane` plugin for the Model Context Protocol. It serves
busbar's MCP endpoint (`POST /mcp`, its protected-resource metadata document, and the task-run
route) to MCP clients speaking revisions `2026-07-28` (stateless), `2025-11-25`, `2025-06-18` and
`2024-11-05` (event stream), and relays each admitted `tools/call` to the MCP server the operator
registered, over HTTP or a `transport: stdio` child. Each call is held to the operator's approvals
and the caller's grants; the server's tool list is re-verified before a call (verify-on-call).

## Config

Canonical format 2 places registrations under `servers`. This image declares `/servers/*` to core.
The authored registration carries core's `url` or `command: {argv, env?, cwd?, pin?}`, `tls`, `auth`,
`upstream_credentials`, and optional boolean `allow_private` (default false). Core consumes these fields
before validating or opening the plane. The remaining fields describe MCP protocol policy.
When an HTTP registration omits `upstream_credentials`, core uses the auth binding's style.
`auth.connection` selects the caller's own upstream connection. Shared credentials and token exchange
use `own`. An explicit mode must agree with the binding.
There is no top-level core `upstreams:` section. `allow_private` is inapplicable to stdio;
network permission applies only to that registration and never admits metadata or arbitrary tool URLs.
A client identity is one secret reference containing the certificate chain and private key PEM;
legacy separate certificate/key references refuse migration with bundle guidance.

The following describes the older input shape accepted for boot migration:


- `tools:` (the section the plane declares): one entry per registered MCP server, keyed by its id,
  and two reserved keys.
  - `<id>.url` or `<id>.transport: stdio` with `command`, `args`, `env`, `cwd`: where the server is.
  - `<id>.pin`: `cert_spki` or `mtls` authenticates the server's certificate key.
    `local_program` identifies a host-launched stdio program as described below. `unpinned`
    declares no authenticity root and cannot approve tools. `pinned_pubkey` is refused because
    this build verifies no MCP manifest signature.
  - `<id>.client_identity`: the 1.5.x spelling of busbar's client certificate (separate `cert` and
    `key` references); the migration refuses it and names the current form, one secret reference
    to the PEM chain and key at `tls.client_identity`.
  - `<id>.tls`: this HTTPS server's TLS identity in core's upstream grammar
    (`upstreams.<name>.tls`, the same keys on every plane): `pin_spki` (a list of SHA-256
    SubjectPublicKeyInfo digests, any match passing, checked on top of chain/name/validity
    verification, never instead of it), `trust` (a public PEM certificate bundle trusted for this
    server only) and `client_identity` (one secret reference to the PEM chain and key busbar
    presents). The migration hands them to core exactly as written; core validates them before boot
    or reload publishes the registration. `ca_cert_pem` is the 1.5.x spelling of `trust` and a
    `cert_spki`/`mtls` `pin.key` the 1.5.x spelling of one `pin_spki` entry: both are moved there,
    and writing a value in both spellings is refused. Plaintext HTTP and stdio reject `tls:` rather
    than silently ignoring it. An absent `tls:` keeps existing trust unchanged.
    The bundle does not widen the destination policy or another server's trust. Changing it on reload
    changes new connections; retained work keeps its previous generation's scoped trust until it ends.
  - `<id>.tools_allow`, `prompts_allow`, `resources_allow`, `resource_templates_allow`: what it may
    publish.
  - `<id>.provider`: the name of a `providers:` library entry with `protocol: mcp` (or no protocol), which
    supplies the connection (url or command, `auth`, `tls`); the registration keeps `pin` and `tools_allow`.
    The exchange, its resource indicator (`token_exchange`, `aud`) and any OAuth binding are the entry's `auth`,
    not registration keys; an older registration that writes them is converted at boot migration.
  - `<id>.verify_ttl`, `timeout`, `grants`,
    `max_input_required_rounds`, `max_caller_ask_rounds`, `sampling_bounds`,
    `upstream_credentials`, `hooks`: the per-server rules.
  - Private destinations: per-registration `allow_private` is a core-owned boolean, absent = false. A host a tool argument names is always judged strictly:
    it is never admitted to a private, loopback or cloud-metadata address. `token_exchange.token_url`
    is `https://`, or `http://` to a loopback host only.
  - `tools.hooks` attaches hooks to every server. A legacy registration without its own credential
    mode inherits `tools.upstream_credentials` when the section supplies it. MCP accepts `own` and
    `connection` and refuses `passthrough`.
- `mcp:` (owned beside it, and it selects the plane on its own): the endpoint block.
  - `canonical_uri`: the endpoint's RFC 8707 resource URI (its path is `/mcp`).
  - `authorization_servers`: the issuers that may mint tokens for it (optional; empty is no refusal, a malformed entry is).
  - `scopes_supported`: advisory scopes for the metadata document.
  - `allowed_origins`: browser origins admitted; exact entries only, loopback is not implicit (list `http://localhost:PORT`).

An unknown key in either section is refused. `validate` judges both; a reload judges `mcp:` again
and refuses a malformed one, but keeps the endpoint `open` read.


### MCP Apps gateway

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
public tool names and approval generations. After a mapping format update, fetch its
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

### Host-launched stdio identity

A `transport: stdio` server can use `pin.mechanism: local_program`. Its `pin.key` must equal
its configured absolute `command` path exactly, and it must configure an explicit absolute
`cwd`. This mechanism is confined to the host-owned program need; an HTTP registration cannot
use it. Stdio refuses `cert_spki` and `mtls` because no TLS handshake authenticates their keys.
The host runs the command directly with the admitted arguments and a cleared environment,
resolves only its admitted environment references, and applies the admitted working directory.

The host supplies the first successful lease head only after it has observed a live program
handle from a successful spawn under that same ticket and checked supplier grant. The plane
requires one canonical `generation`, `program-instance`, and base64 `program-identity` field
from that head before sending a greeting or observing tools. A governed call or child reply
opens with the expected checked incarnation and generation; the host compares them against the
current live program before flushing any request body. A replacement or respawn refuses that
open instead of receiving bytes owed to the earlier child. The plane also validates the actual
call lease head before accepting its response. The identity
contains only the configured command path. The private grant binds arguments, environment,
and working directory; no public recipe hash or secret fingerprint is emitted. Missing,
duplicate, unsuccessful, noncanonical, mismatched, repeated, or retired receipts refuse the
exchange. Program incarnations are nonzero and never reused within a live host process; changing the launch recipe creates
a new incarnation, so greeting and request caches cannot reuse an earlier recipe's generation.
A rooted child reply additionally requires the originating plane's locally owned live work handle;
a durable work row or a sealed numeric pair cannot transfer child custody to a fresh plane or
host process.

This authenticates the operator's configured launch under the host grant. It assumes the selected
stdio carrier preserves the host's framing semantics. It does not attest executable bytes, an
inode, signatures, script contents, or arbitrary malicious carrier payloads. Keep the executable
and its inputs under the operator's control. Tool content still requires the usual observation
and approval; a valid launch receipt grants no tool approval on its own.

## Input and resource limits

Malformed endpoint URIs, protocol headers and tool parameter-header annotations are refused before
dispatch. The destination policy checks both tool arguments and URL-bearing replies to relayed
asks. Schema references must resolve inside the registered schema; an exhausted inspection budget
refuses the request rather than inspecting only part of it.

Stdio servers must return a valid initialization result for a supported session revision or,
after an initialization error, valid discovery advertising the supported modern revision before
receiving tool requests. Negotiation currently tries initialization first to preserve supported
session servers that do not answer requests before initialization. This differs from the modern
specification's discovery-first recommendation; a modern server that does not answer initialization
cannot be negotiated by this path. A partial host write is resumed from its remaining bytes.

Local rendered responses are limited to 64 MiB, with bounded normalization work. Task-record
listings retain at most 16 MiB and 16,384 rows per lookup. The local approval replay ledger holds
65,536 live nonces; when full it refuses new approvals until entries expire, without forgetting
previously spent approvals.

## Diagnostics

| code | slug | when |
|---|---|---|
| 7108 | `mcp-legacy-stream-ungoverned` | a `2024-11-05` event stream opened while the deployment runs the ungoverned chain (sessions unisolated); raised once per instance, and audited by the host |

## Build

```bash
cargo build --release -p busbar-plane-tools-plugin --features dropped-in
```

## Tests

```bash
cargo test --workspace --locked
```

## License

Apache-2.0. See [LICENSE](LICENSE).

Canonical TLS identity example: `tls: {client_identity: {module: file, settings: {path: /run/secrets/client.pem}}}`. The referenced file contains both certificate chain and private key PEM. Split-identity migration refusal leaves the authored source unchanged; combine the PEM material under operator custody and update the reference before retrying.
