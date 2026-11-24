#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -eu -o pipefail
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/h2-lib.sh"
trap h2_stop EXIT
export MCP_OUTPUT_FIXTURE=1
work="${H2_WORK:-$here/../../../target/h2-scratch/output-gate.$$}"
hooks='hooks:
  screen:
    module: mcp-output-witness
    kind: gate
    phase: [output]
    prompt: ro
    expose_message: true
    timeout_ms: 1000'
status=0
SUBJECT_ROUTE2_EXTRA=""
for mode in plain strict first-window permit-unread; do
  definition="$hooks
    output_window_bytes: 1"
  attachment='  hooks: [screen]'
  case "$mode" in
    plain) definition=''; attachment='' ;;
    first-window) definition=$hooks ;;
    permit-unread) SUBJECT_ROUTE2_EXTRA=", allow_unread_output: true" ;;
  esac
  h2_boot "$work/$mode" "$definition" "$attachment"
  SUBJECT_ROUTE2_EXTRA=''
  read -r _ token <<<"$(h2_mint '')"
  [[ -n "$token" ]]
  bound="$(h2_bind "$token")"
  node "$here/output-client.mjs" "$H2_CANON" "$H2_UPSTREAM_PORT" "$MCP_FIXTURE_CA_FILE" "$mode" \
    3<<<"$bound" || status=1
  h2_stop
  H2_BUSBAR_PID=''
  H2_UPSTREAM_PID=''
done
exit "$status"
