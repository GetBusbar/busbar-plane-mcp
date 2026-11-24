#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Gating scenario `mcp.rig|h2-verify-refusal` -- H2 (BUSBAR-1.6.0.md THE DESIGN, §1 step 2, VERIFY) for the
# MCP plane. Both keys hold the server grant that admits the route. Only the witness
# holds the published tool grant that permits dispatch of probe_ping.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=h2-lib.sh
source "${here}/h2-lib.sh"

WORK="${H2_WORK:-${here}/../../../target/h2-scratch/verify-refusal.$$}"
trap 'h2_stop' EXIT

H2_GROUPS_YAML="groups:
  h2-oracle:
    limits:
      - { budget: 1000000, per: day }"

h2_boot "$WORK" "$H2_GROUPS_YAML" || { echo "FAIL	boot failed, see $WORK/busbar.log" ; exit 1; }

read -r witness_kid witness_bound <<<"$(h2_mint h2-oracle)"
[ -n "$witness_kid" ] && [ -n "$witness_bound" ] || h2_verdict FAIL "positive-control mint failed"
calls_before="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"
requests_before="$(h2_usage_field "$witness_kid" requests)" || h2_verdict FAIL "witness usage unavailable"
h2_served "$witness_bound" usage-witness || h2_verdict FAIL "positive control did not return its ping"
calls_after="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"
requests_after="$(h2_usage_field "$witness_kid" requests)" || h2_verdict FAIL "witness usage unavailable"
[ "$calls_after" -eq "$((calls_before + 1))" ] || h2_verdict FAIL "expected one upstream control call"
[ "$requests_after" -eq "$((requests_before + 1))" ] || h2_verdict FAIL "expected one request on the witness key"

read -r kid bound <<<"$(h2_mint h2-oracle "$H2_CANON" server-only)"
[ -n "$kid" ] && [ -n "$bound" ] && [ "$kid" != "$witness_kid" ] || h2_verdict FAIL "restricted key mint failed"
calls_before="$calls_after"
requests_before="$(h2_usage_field "$kid" requests)" || h2_verdict FAIL "restricted key usage unavailable"

denied_egress_before="$(h2_egress_count)" || h2_verdict FAIL "upstream request records unavailable"
reply="$(h2_call "$bound" verify-probe)" || h2_verdict FAIL "restricted call transport failed"
read -r status body <<<"$reply"
[ "$status" = 404 ] || h2_verdict FAIL "restricted call returned HTTP $status, expected 404"
python3 -c 'import json, sys
d = json.load(sys.stdin)
error = d.get("error", {})
if not (d.get("jsonrpc") == "2.0" and type(d.get("id")) is int and d["id"] == 1
        and "result" not in d and "method" not in d and error.get("code") == -32602
        and error.get("data", {}).get("reason") == "not_granted"):
    raise SystemExit("wrong tool refusal")' <<<"$body" || h2_verdict FAIL "expected the tool grant refusal"

calls_after="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"
denied_egress_after="$(h2_egress_count)" || h2_verdict FAIL "upstream request records unavailable"
[ "$denied_egress_after" = "$denied_egress_before" ] || h2_verdict FAIL "a denied request reached the upstream"
requests_after="$(h2_usage_field "$kid" requests)" || h2_verdict FAIL "restricted key usage unavailable"
[ "$calls_after" = "$calls_before" ] || h2_verdict FAIL "the refused tool call reached the upstream"
[ "$requests_after" = "$requests_before" ] || h2_verdict FAIL "the refused tool call increased key usage"
h2_verdict PASS "server-only key received 404/not_granted for probe_ping with unchanged usage and upstream call count"
