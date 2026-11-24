#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Gating scenario `mcp.rig|h2-exit-terminal` -- H2 (BUSBAR-1.6.0.md THE DESIGN, §1 step "exit") for the MCP
# plane. Read this call's usage and audit settlement before sending the next call.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=h2-lib.sh
source "${here}/h2-lib.sh"

WORK="${H2_WORK:-${here}/../../../target/h2-scratch/exit-terminal.$$}"
trap 'h2_stop' EXIT

H2_GROUPS_YAML="groups:
  h2-oracle:
    limits:
      - { budget: 1000000, per: day }"

h2_boot "$WORK" "$H2_GROUPS_YAML" || { echo "FAIL	boot failed, see $WORK/busbar.log" ; exit 1; }

previous_id=""
for label in exit-1 exit-2; do
  read -r kid bound <<<"$(h2_mint h2-oracle)"
  [ -n "$kid" ] && [ -n "$bound" ] && [ "$kid" != "$previous_id" ] || h2_verdict FAIL "$label mint failed"
  previous_id="$kid"
  seq="$(h2_audit_max_seq)" || h2_verdict FAIL "$label audit baseline unavailable"
  requests="$(h2_usage_field "$kid" requests)" || h2_verdict FAIL "$label usage baseline unavailable"

  h2_served "$bound" "$label" || h2_verdict FAIL "$label did not return its ping"
  after="$(h2_usage_field "$kid" requests)" || h2_verdict FAIL "$label usage unavailable"
  [ "$after" -eq "$((requests + 1))" ] || h2_verdict FAIL "$label expected one request on its key"
  rows="$(h2_audit_rows_since "$seq" "mcp_tool.call" "mcp_tool:probe_ping" "$kid")" \
    || h2_verdict FAIL "$label audit read failed or settlement belonged to another principal"
  [ "$rows" = 1 ] || h2_verdict FAIL "$label observed $rows applied audit rows, expected one"
done
h2_verdict PASS "each served call added one request and one applied audit row for its own key"
