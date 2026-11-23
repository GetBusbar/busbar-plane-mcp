#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -eu -o pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/h2-lib.sh"
trap h2_stop EXIT
export MCP_OUTPUT_FIXTURE=1
work="${H2_WORK:-$here/../../../target/h2-scratch/output-gate.$$}"
groups='groups:
  screened: {}
  relay: {}
hooks:
  screen:
    module: mcp-output-witness
    kind: gate
    phase: [output]
    prompt: ro
    groups: [screened]
    expose_message: true
    timeout_ms: 1000
    output_window_bytes: 1'
h2_boot "$work" "$groups" '  hooks: [screen]'
read -r _ screened <<<"$(h2_mint screened)"
read -r _ relay <<<"$(h2_mint relay)"
[[ -n "$screened" && -n "$relay" ]]
node "$here/output-client.mjs" "$H2_CANON" "$H2_UPSTREAM_PORT" "$MCP_FIXTURE_CA_FILE" \
  3<<<"$(h2_bind "$screened")" 4<<<"$(h2_bind "$relay")"
