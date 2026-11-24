# Per-user upstream connections

Qualification checkpoint: the interface below describes the current implementation;
the complete browser callback followed by a successful caller-bound tool call is
not yet qualified on the selected 1.6 candidate. See
[connection qualification](connection-qualification.md) for source pins, CI evidence,
the verification-refusal correction and remaining owner dependencies.

Configure `auth.connection` on the core-owned upstream registration under `servers.<id>`.
This binding selects per-caller mode. You can omit `upstream_credentials` or set it to
`connection`. The caller consents at Busbar, which keeps the grant for that verified
caller only and handles PKCE, the code exchange, refresh and revocation. The block carries
`issuer`, `resource`, `client_id`, `redirect_uri`, `authorization_endpoint`, `token_endpoint`
and `scopes`.
The MCP and authorization endpoints must use HTTPS (a registered loopback HTTP redirect
is allowed). A connection registration excludes stdio and cannot be combined with token
exchange on the same registration.

## How a caller connects

Core owns the connection, not the tools plane. When a caller has yet to connect, Busbar
answers a `tools/call` to a connection registration with HTTP `200` and the MCP 2025-11-25
`URLElicitationRequiredError` (`-32042`), including on the first verification attempt:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32042,
    "message": "This request needs a connection to its upstream first.",
    "data": {
      "elicitations": [
        {
          "mode": "url",
          "elicitationId": "kQ4c9V0tY2xZ7mWb3aRn1g",
          "url": "https://gateway.example.com/auth/connect?id=...",
          "message": "MCP server `github` is reached with your own connection to its upstream, and none is held: open the address, consent there, then retry the call."
        }
      ]
    }
  }
}
```

The `url` is the address Busbar minted for this caller and this upstream, handed over
exactly as minted and written nowhere else (no log line, no audit row). It is single
use and short lived, and it names nothing of the caller, the upstream or a credential.
Opening it in a browser where the same caller is signed in to Busbar starts the
upstream login; a visitor who is not that caller is shown a security check and no
login begins, so a link passed to someone else never binds their upstream account to
the caller. When the upstream redirects back, Busbar stores the grant, and the caller
retries the call.

The 1.5.5 `connections/authorize`, `connections/callback`, `connections/refresh`,
`connections/revoke` and `connections/discover` methods are no longer served: they
answer `-32601` (method not found). Consent binds to the verified caller at Busbar's
own address instead of to a code a client relays, and refresh happens on use.

Normal `tools/list` remains grant-filtered. Calls are partitioned by the verified
caller. Client-supplied `user`, `client_id` or `clientInfo` does not establish
identity. Two applications sharing one Busbar credential share one connection; use
separate credentials for separate consent. A connection never falls back to a shared
credential and never forwards the inbound token.

Core seals grants in the configured store. Keeping a connection across restart or
replicas requires the same durable store, at-rest key and binding names. A memory
store loses grants on process restart. The older, process-local MCP implementation's
blanket requirement to enroll again after restart does not describe durable core
custody. A store-reader fixture is not proof of a real binary restart.
