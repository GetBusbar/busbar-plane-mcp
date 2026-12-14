#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Gating scenario `mcp.rig|h2-authenticate-refusal` -- H2 (BUSBAR-1.6.0.md THE DESIGN, §1 step 1, AUTHENTICATE)
# for the MCP plane. Proves the Teller order at step 1: a bearer that fails the RFC 8707 audience
# check (or is missing entirely) is refused with the plane's native 401 BEFORE step 2 (VERIFY) is
# ever reached. The upstream must receive no tool calls during the refusals, and both
# issued keys must retain their original request counts.
#
# docs/mcp.md's own audience-boundary proof (testing/mcp-conformance/mcp-subject/boot.sh::prove_the_boundary_is_intact)
# asserts this same contract as a boot-time check on every official-subject run; this script promotes
# it to a NAMED, LEDGERED scenario (see rigs-ledger.sh's run_mcp(), which folds this script's result
# into the `mcp.rig|*` row set) with its own egress-capture proof, independent of that boot path.
#
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=h2-lib.sh
source "${here}/h2-lib.sh"

WORK="${H2_WORK:-${here}/../../../target/h2-scratch/authenticate-refusal.$$}"
trap 'h2_stop' EXIT

H2_GROUPS_YAML="groups:
  h2-oracle:
    limits:
      - { budget: 1000000, per: day }"

h2_boot "$WORK" "$H2_GROUPS_YAML" || { echo "FAIL	boot failed, see $WORK/busbar.log" ; exit 1; }

read -r wrong_id wrong <<<"$(h2_mint h2-oracle "${H2_CANON}-other")"
read -r right_id right <<<"$(h2_mint h2-oracle)"
[ -n "$wrong_id" ] && [ -n "$wrong" ] && [ -n "$right_id" ] && [ -n "$right" ] \
  && [ "$wrong_id" != "$right_id" ] || h2_verdict FAIL "could not mint two distinct control keys"

wrong_before="$(h2_usage_field "$wrong_id" requests)" || h2_verdict FAIL "wrong-audience usage unavailable"
right_before="$(h2_usage_field "$right_id" requests)" || h2_verdict FAIL "control usage unavailable"
calls_before="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"

refused() {
  local reply
  reply="$(h2_call "$1" "$2")" || h2_verdict FAIL "$2 transport failed"
  [ "${reply%% *}" = 401 ] || h2_verdict FAIL "$2 returned HTTP ${reply%% *}, expected 401"
}
denied_egress_before="$(h2_egress_count)" || h2_verdict FAIL "upstream request records unavailable"
refused "" no-credential
refused "not-a-real-token" garbage-bearer
refused "$wrong" wrong-audience

denied_egress_after="$(h2_egress_count)" || h2_verdict FAIL "upstream request records unavailable"
[ "$denied_egress_after" = "$denied_egress_before" ] || h2_verdict FAIL "a denied request reached the upstream"
wrong_after="$(h2_usage_field "$wrong_id" requests)" || h2_verdict FAIL "wrong-audience usage unavailable"
right_after="$(h2_usage_field "$right_id" requests)" || h2_verdict FAIL "control usage unavailable"
calls_after="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"
[ "$wrong_after" = "$wrong_before" ] && [ "$right_after" = "$right_before" ] \
  || h2_verdict FAIL "a refused request changed key usage"
[ "$calls_after" = "$calls_before" ] || h2_verdict FAIL "a refused request reached upstream tools/call"

h2_served "$right" right-audience || h2_verdict FAIL "admitted control did not return its ping"
right_after="$(h2_usage_field "$right_id" requests)" || h2_verdict FAIL "control usage unavailable"
calls_after="$(h2_upstream_calls)" || h2_verdict FAIL "upstream call records unavailable"
[ "$right_after" -eq "$((right_before + 1))" ] || h2_verdict FAIL "expected one request on the admitted key"
[ "$calls_after" -eq "$((calls_before + 1))" ] || h2_verdict FAIL "expected one upstream tools/call"
h2_verdict PASS "three 401 refusals left both keys and upstream calls unchanged. The admitted echo added one request and one upstream call"
