# MCP connection qualification — 1.6 candidate

Checkpoint: 22 November 2026, MCP-CONNECTION-QUALIFICATION round 1.
**The complete connect-account → successful user-authorized tool call remains
unqualified on the selected candidate.** A successful website build is not
connection acceptance evidence. Source, intent and executed results follow.

## Source identity

| Component | Immutable snapshot |
| --- | --- |
| Built website | marketing `e766eeb6a2d9ae92d5d2d89ce96c31f37d89558c`, pipeline 35857, successful build job 126046 |
| Website engine source | `bf5a82ce42406a52d5daa4335d97ff8636bf9e71`, build `upstream-revision.json` |
| Website MCP source | `9ca3a580a34ac2c5f7f27bca74a479a000a4c7d4`, same build manifest |
| Website MCP declared SDK | `87b5d5fa1042d26aa1fcfece65f036fe8ee254ec`, archived MCP `Cargo.toml` |
| Integration engine (`origin/line/engine`) | `aed47a235c45d9381c40a799c9a2a6a1f6736d7d` |
| Card baseline (`origin/card/LINE-HEAD`) | `bee19dce7b56fbea359a6329b0bf09bd8371afba` |
| MCP selected by both engine snapshots | `5d214fe67fe3888e42e3b983863e189aa66120eb`, `scripts/ci-product-pins.json` and `dist/default/Cargo.toml` |
| Fleet SDK named by both snapshots | `c7d7883cd987e0611ae46d14ce8242a9f06325e0`, `scripts/ci-product-pins.json` |
| Selected MCP standalone SDK | `cd197d58219f573fa55505d22ccc37a435809ea0`, `.busbar-ref`; distinct from the assembled engine |
| Plugin baseline for this correction | `2ae77b845a0a8f70475c328febaf21f1d1a1a963`, same standalone SDK |

[Website build 126046](https://github.com/example-private/marketing/-/jobs/126046)
has its MCP source archive retained with the audit evidence. Fetching the old MCP
SHA from the current GitLab remote returned “not our ref”; the archive supplied
the historical test and manifests. No substitute revision was silently used.
These are development/candidate snapshots, not a promoted release:
`release/plugin-pins.tsv` in the inspected engine contains no tagged plugin rows.

## Current interface, identity and restart

The selected plugin serves no `connections/*` verb (`tests/flows.rs`
`x02_no_connections_verb_is_served_core_owns_the_connection`). Core owns the connection. The current engine
fixture configures `auth.connection` and makes an ordinary authorized `tools/call`.
Without a grant, core supplies the opaque consent URL rendered as MCP `-32042`.
Core's keyed `GET /auth/connect` compares the verified visiting subject with the
subject that requested the connection. The browser must authenticate as that
caller; possession of the URL, or client-supplied `user`, `client_id` or
`clientInfo`, does not establish that identity.

The callback is public because the provider redirects without a Busbar credential.
Core instead consumes stored single-use login state and delegates completion to
the configured auth instance. See engine `crates/busbar/src/root/connect_mount.rs`
and `crates/busbar-kernel/src/connections/{store,connect_url,callback}.rs`.
Grants are sealed in the configured store and bound to plane, instance, verified
subject and upstream. Restart/replica reuse requires the same durable store,
at-rest key and binding names. Memory storage does not survive a process restart.
The historical MCP implementation's process-local limits and mandatory reenrollment
after every restart must not be applied to all current core deployments.

## Executed evidence and coverage boundaries

* Historical website-source test:
  `plane-mcp/tests/root/connections.rs::actual_mcp_tls_connections_isolate_bob_joe_refresh_and_revoke`.
  It exercises callback replay, Bob/Joe TLS credentials and catalogues, legitimate
  calls, refresh rotation and revoke isolation. Its docs record callback
  `credential_unavailable`, then a targeted core correction without a full rerun.
  It invokes removed RPCs and is not a current-candidate acceptance receipt.
* Current engine functional scenario:
  `dist/default/tests/e2e_caller_connection.rs::e2e_caller_connection_a_call_with_no_connection_answers_core_s_connect_url_and_only_its_caller_begins_the_login`.
  It tests no bare upstream dispatch, wrong-caller rejection, single-use URLs and
  an authenticated PKCE redirect. It stops at the redirect, before the provider
  callback and any successful connected tool call.
* [Pipeline 34961, job 120698](https://github.com/GetBusbar/busbar/-/jobs/120698)
  failed that scenario at line 465: HTTP 502, `upstream_failed`, “could not be
  verified before the call”, instead of HTTP 200. Retained failout establishes
  the failure even though the pipeline summary says success. Absence from a later
  failure list is not a positive receipt.
* This correction handles `R_CONNECT_REQUIRED` before verification or protocol
  negotiation consumes the exchange error. It ends the pending look without
  approving or dispatching the tool. New plugin flow regression
  `a_connection_required_during_the_first_look_preserves_core_s_consent_url`
  requires the exact consent URL, one response, unchanged distrust, no tool call
  and no URL in audit/emitted records after duplicate and late pieces. Red and
  fix branches are submitted together; their CI results are pending.
* Engine `crates/busbar-plugin-test/tests/c_mcp_connect.rs::connect_core_arms`
  covers PKCE/callback, grant replacement, revoke, issuer mismatch and rebuilding
  a reader over shared storage using a fake auth port. `e2e_mcp_upstream_auth`
  separately checks a configured shared bearer on a TLS peer. Neither proves the
  complete per-user product journey or a real binary restart.

Qualification still needs an assembled-candidate receipt for the browser callback
then a successful caller-bound tool call, cross-caller refusal and restart under
the documented storage configuration. Preserve positive and negative controls.
Record engine, plugin, effective SDK, job and capability results together after
integration. No local build or tests were run in this round.

## Existing owner dependency and S14 boundary

CAPT-CONFORMANCE-S14 owns official MCP client conformance. Pipeline 35452,
[job 123450](https://github.com/GetBusbar/busbar-plane-mcp/-/jobs/123450),
ran 733 plugin tests: 731 passed, both `no_auth_vocabulary` tests failed. Its
recorded owner dependency is authorization to move remaining OAuth configuration,
schema and plugin-facing auth responsibilities to core (`tools_config.rs`,
`settings.schema.json`, `describe.rs`, `migrate.rs`). This card has no SEAM/ABI
authorization and leaves those contracts unchanged. S14's separate SDK correction
removed its `W_SIGHT` compile failure; that is not browser-flow qualification.

S14 also records the unresolved intended scope of upstream metadata discovery,
DCR/CIMD, authentication-method selection, scope step-up and SEP1034 defaults.
Those official-client checks are not duplicated, filtered or waived here. The
refusal correction uses the existing contract and does not settle those owner
decisions or imply every official-client behavior is in the 1.6 release scope.

## Apps approval policy and rendering responsibilities

Apps are configured off by default. Enabling Apps and negotiating
`io.modelcontextprotocol/ui` are separate from approving resources and tools.
Exact URI, MIME type, `_meta.ui` security metadata and visibility participate in
policy; tool approval binds definition, effective visibility, resource identity
and metadata. Definition-only approvals cannot authorize an Apps tool. Content
digests are optional; unpinned mutable resources are marked mutable. Metadata
drift, unsupported MIME and unapproved resources are refused.

Source capability checks include `capability_negotiation_intersects_operator_and_session_support`,
`apps_approval_digest_binds_resource_visibility_and_security_metadata`,
`resource_csp_drift_and_unsafe_security_metadata_are_refused`, and
`a_caller_without_the_extension_sees_no_ui_metadata_and_no_mapping_is_made`.
Their existence is not a CI pass at the selected pin. The full Apps journey still
depends on connection and auth-ownership qualification.

The client renders HTML and enforces sandboxing, CSP and permissions. It must
distinguish model-origin from app-origin calls and enforce app-only visibility;
a standard `tools/call` or caller-supplied origin flag cannot establish that
distinction for the gateway. Gateway metadata/resource tests do not establish
external rendering-client interoperability; no such receipt is claimed here.
