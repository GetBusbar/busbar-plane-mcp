# Tool and agent trust: verify-on-call

MCP tool calls and A2A agent delegations must pass **verify-on-call** before dispatch. Busbar
compares the upstream's advertised definition with the fingerprint you approved, using a fresh
observation or fetching the definition when verification is due. Busbar refuses dispatch when
tool or agent drift is detected.

This page is the operator's reference for that model: what a fingerprint is, how verify-on-call
bounds staleness, how concurrent verification affects upstream load, and which trust states
require operator action.

Cross-references: [MCP](/docs/mcp/) (the tool plane) · [A2A](/docs/a2a/) (the agent plane) ·
[Configuration](/docs/configuration/) (field reference) · [Diagnostics](/docs/diagnostics/).

---

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 340" role="img" aria-label="Approval is checked before execution. Per-tool contract drift stays refused until explicit reapproval; registration recovery is separate." style="width:100%;height:auto;font-family:ui-sans-serif,system-ui,sans-serif">
<title>Approval is checked before execution</title><defs><marker id="trust-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 Z" fill="#a3e635"/></marker></defs>
<rect width="960" height="340" rx="12" fill="#111a2e"/><text x="32" y="38" fill="#e6edf7" font-size="20" font-weight="700">Approval is checked before execution</text>
<rect x="32.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="130.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Discover</text>
<text x="130.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Read tool or agent</text>
<text x="130.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Compute fingerprint</text>
<path d="M234.0 130 H258.0" stroke="#a3e635" stroke-width="2" marker-end="url(#trust-arrow)"/>
<rect x="265.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#a3e635" stroke-width="2"/>
<text x="363.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Approve + pin</text>
<text x="363.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Operator review</text>
<text x="363.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Record contract</text>
<path d="M467.0 130 H491.0" stroke="#a3e635" stroke-width="2" marker-end="url(#trust-arrow)"/>
<rect x="498.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="596.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Verify on call</text>
<text x="596.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Freshness policy</text>
<text x="596.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Compare fingerprint</text>
<path d="M700.0 130 H724.0" stroke="#a3e635" stroke-width="2" marker-end="url(#trust-arrow)"/>
<rect x="731.0" y="76" width="197.0" height="108" rx="10" fill="#1a2740" stroke="#2c3a52" stroke-width="2"/>
<text x="829.5" y="105" text-anchor="middle" fill="#e6edf7" font-size="17" font-weight="700">Dispatch</text>
<text x="829.5" y="133" text-anchor="middle" fill="#94a3b8" font-size="14">Approved contract</text>
<text x="829.5" y="154" text-anchor="middle" fill="#94a3b8" font-size="14">Caller grant</text>
<path d="M596.5 184 V226" stroke="#f87171" stroke-width="2"/><rect x="451.5" y="226" width="290" height="54" rx="8" fill="#271e2a" stroke="#f87171"/><text x="596.5" y="259" text-anchor="middle" fill="#fca5a5" font-size="15" font-weight="600">Changed approved tool: refuse</text>
<text x="32" y="318" fill="#94a3b8" font-size="14">Per-tool contract drift stays refused until explicit reapproval; registration recovery is separate.</text></svg>

## The fingerprint: name + args + description

A remote tool is a function the model calls, and an agent is a card that advertises skills. What the
model reads to decide *how* to call — the tool's **name**, its **argument schema**, and its
**description** — is exactly what an attacker would change to redirect it. So Busbar pins all three
in one fingerprint:

- **MCP** hashes name + description + input schema into one per-tool `sha256:` digest over a
  canonical rendering, so re-ordering a schema's keys is not drift but changing one character of a
  description is (the tools plane plugin, `busbar-plane-tools`: `trust.rs`, `tool_digest`).
- **A2A** pins the card: a signed card is verified against the operator's out-of-band issuer key,
  or a transport-pinned mechanism (`cert_spki`, `mtls`) checks the key the serving hop presented, as
  the connector observed it; either way the card document's fingerprint is what is approved
  (`busbar-plane-a2a`: `card_trust.rs`). A registration with `pin.mechanism: unpinned` has no
  authenticity root, so it can never be approved and never serves.

The plane only reports what it saw. The verdict is the kernel's: the plane records each sighting on
the kernel's trust book and asks it whether the call may go; a first sighting is refused until you
approve it on `/admin/trust`, and a changed fingerprint is quarantined
(`crates/busbar-kernel/src/trust/book.rs`, `judge`). You approve that fingerprint once.
Verify-on-call re-compares it on every call.

> A digest over the received bytes would raise false drift on a meaningless re-order and teach you
> that drift alerts are noise. The canonical rendering is what makes "the description changed" and
> "the schema grew a field" real signals and "the keys sorted differently" a non-event.

---

## Verify-on-call, bounded by `verify_ttl`

Before dispatching an eligible `tools/call` to an HTTP upstream or an A2A delegation,
Busbar checks the age of the upstream's last observation:

- **Fresh** (`now - fetched_at < verify_ttl`): reuse the snapshot, compare, dispatch.
- **Stale** (`now - fetched_at >= verify_ttl`): re-fetch the upstream's advertised surface, re-hash
  it, and compare against what you approved. MCP sends `tools/list` and A2A fetches the agent card.

`verify_ttl` is the **longest an observation may be reused** on the request path. It defaults to
**5 seconds** on both planes. The intrinsic verify→dispatch race is already milliseconds to seconds,
so sub-second precision buys nothing; five seconds bounds worst-case drift-serving to seconds while
staying off the request's own latency for the common (fresh) case.

There is **no background timer and no sweep**. Verify-on-call is lazy: between calls nothing runs, and
an upstream nobody calls is never fetched. The bound is a max-staleness ceiling, not a schedule.

The config keys:

| Plane | Key | Default |
| --- | --- | --- |
| MCP (`tools:`) | `verify_ttl` | `5s` |
| A2A (`agents:`) | `reverify_ttl` | `5s` |

(The two keys keep their plane-native spellings; the admin API projects both under one view field, so
the concept is one across the planes.)

### Concurrent verification

On the agents plane, when many delegations hit a stale card at the same instant, exactly **one** look
runs per agent and every other caller waits for its verdict rather than fetching again; a look
abandoned before it lands releases its waiters to look again (`busbar-plane-a2a`: `agent_door.rs`,
`verify_agent_on_call`). Upstream load is then held to about one card fetch per `reverify_ttl` per
agent regardless of caller count.

Concurrent MCP calls that find an HTTP registration due for verification can each issue their
own `tools/list`. A successful verification can satisfy later calls within `verify_ttl` in the
same plane instance.

An eligible call to a `transport: stdio` registration lists tools on the attached child channel
before dispatch. The successful call continues on that channel. The listing leaves the shared
HTTP freshness timestamp untouched.

A clock that moved backwards, or a clock read that fails, is treated as stale, never as fresh, so a
corrected or tampered clock cannot make an observation permanently fresh
(`crates/busbar-kernel/src/trust/reverify.rs`, `Due::ClockWentBackwards`).

### `list_changed` may only mark stale, never adopt

An upstream's own `notifications/tools/list_changed` is attacker-controlled in both timing and
content. Busbar reads its *timing* only: an accepted, rate-limited notification marks the server's
snapshot stale so the **next** call re-verifies against the authoritative `tools/list`. The
notification's body is never read, and the notification can never itself install, approve or
promote anything (`busbar-plane-tools`: `client/peer.rs`, `NotificationEffect`).

---

## Fail-closed

An unreachable upstream or malformed verification response prevents dispatch. Detected
fingerprint drift quarantines the tool and blocks dispatch. If the caller lacks the upstream OAuth
grant on MCP's first verification, the response carries the consent URL in JSON-RPC
error `-32042` with HTTP `200`. See [Per-user upstream connections](connections.md).

The fetch is the call's own attempt. An upstream that is down, overloaded or refusing Busbar's
credential fails that attempt exactly as it would fail the call: the breaker counts it, a failover
pool moves to its next member, and a walk with no member left answers `503` with `-32030` (see
[What a tripped upstream returns](/docs/mcp/#what-a-tripped-upstream-returns)). A tool list that was
answered but cannot be verified is refused `502`.

This is the same fail-closed floor a first-ever call takes: a server nobody has verified is verified
before it can serve, not served on trust.

---

## The one honest limit

Verify-on-call checks the **advertised surface** — the name, arguments and description you approved,
all in the fingerprint. It cannot check what a server *does* when invoked. A server that keeps an
identical surface and changes its behaviour on the backend is invisible to any proxy that sits in
front of it, Busbar included.

That residual risk is bounded by per-backend credential scoping, egress/SSRF policy (where a call
may go), and the audit chain (what happened). The credential choices differ by plane:

- **MCP:** In `own` mode, core uses the operator-configured upstream credential, when present.
  With `auth.token_exchange`, core exchanges Busbar's configured subject token for a target-scoped
  token narrowed to the caller's tool grants. `auth.connection` selects per-caller mode when
  `upstream_credentials` is omitted and uses the caller's separately consented upstream OAuth
  grant. This mode requires HTTPS and host connection services. Core accepts one auth form per
  upstream binding.
- **A2A:** `upstream_credentials: own` uses the operator-configured `upstream_credential:` for the
  target agent, leased for the hop. Without that configuration, the hop carries no credential.

Both planes refuse caller-credential passthrough: the caller's Busbar credential stays at Busbar.
The maximally true claim is
**"verified against the surface you approved, before every call"** — not a guarantee about the
upstream's runtime behaviour.

---

## The knob

`verify_ttl` (MCP) / `reverify_ttl` (A2A) is the only knob over **detection**, deliberately. There
is no key that slows detection below what it bounds, none that delays a quarantine, and no per-server
"skip if it failed last time" — every one of those would be a window an upstream could open for
itself by misbehaving.

A2A has one more key, `recovery_backoff:`, which works in the other direction: after drift is
observed, a clean answer is disbelieved for that long before the agent is trusted again. It can only
keep an agent refused longer, never serve one sooner.

- **`0s`** makes every eligible request verify live. A2A still coalesces concurrent card fetches.
- **The `5s` default** gives each plane instance up to five seconds to reuse a successful
  HTTP verification. Concurrent MCP calls can each fetch when that observation expires.
- **A larger value is an explicit security downgrade.** It widens the window in which a rug-pulled
  tool can be dispatched before the next call re-verifies. The first-boot migration carries an old
  MCP `refresh_ttl:` value over to `verify_ttl:` unchanged and warns loudly that its meaning changed
  from a background cadence (old default `6h`) to a request-path staleness bound — a `6h` value that
  was a fine sweep cadence is a six-hour drift-serving window as a `verify_ttl`.

---

## In one sentence

> MCP grants can expose pending tools in `tools/list`, and every tool call and agent delegation
> requires approval to dispatch.
