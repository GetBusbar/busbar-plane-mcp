#!/usr/bin/env bash
# mcp-client.sh: Busbar as the MCP CLIENT, judged by the pinned official suite's client mode (CM-6).
# `client --command <launcher> --suite core` and `--suite backcompat`, each run ONCE; the launcher
# (testing/conformance/mcp-client-command.sh) registers the scenario server the kit starts as one tool server on a
# Busbar of its own and drives the scenario through Busbar's /mcp, so the wire the kit judges is Busbar's upstream wire.
# The selected suite announces its size. Core includes the ordinary client and
# selected auth cases. Backcompat covers the two 2025-03-26 OAuth scenarios.
# Suite auth is written NOT RUN while Busbar's outbound OAuth connection to a tool server is not on the engine pin.
# Env: MCP_CLIENT_COMMAND (bash <candidate>/testing/conformance/mcp-client-command.sh), MCP_OFFICIAL_CLI, MCP_SUBJECT_BUSBAR_BIN, MCP_CLIENT_OUT. No exclusions, no --expected-failures: a red stays red.
# Writes $MCP_CLIENT_OUT/summary.tsv (suite, scenarios, checks passed/failed/warned, rc) and failures.tsv (suite, scenario, check id, text).
set -eu
: "${MCP_OFFICIAL_CLI:?}" "${MCP_CLIENT_COMMAND:?}" "${MCP_SUBJECT_BUSBAR_BIN:?}" "${MCP_CLIENT_OUT:?}"
# mcp_harness: the official-suite evidence reader (plane-tools-plugin/examples/mcp_harness).
source "$(dirname "${BASH_SOURCE[0]}")/scripts/harness.sh"
rm -rf "$MCP_CLIENT_OUT"
mkdir -p "$MCP_CLIENT_OUT"
MCP_CLIENT_OUT="$(cd "$MCP_CLIENT_OUT" && pwd)"
export MCP_CLIENT_OUT
R="$MCP_CLIENT_OUT"
printf 'suite\tscenarios\tchecks_passed\tchecks_failed\tchecks_warned\trc\n' > "$R/summary.tsv"; printf 'suite\tscenario\tcheck\ttext\n' > "$R/failures.tsv"
bad=""
for suite in core backcompat; do
  rc=0
  node "$MCP_OFFICIAL_CLI" client --command "${MCP_CLIENT_COMMAND:?}" --suite "$suite" --timeout 300000 \
    -o "$R/$suite" > "$R/$suite.log" 2> "$R/$suite.stderr" || rc=$?
  if ! row="$(mcp_harness evidence summarize-client "$R/$suite" "$R/$suite.log" "$suite" "$R/failures.tsv")"; then
    bad="$bad $suite/evidence"
  fi
  [ "$rc" -eq 0 ] || bad="$bad $suite/exit-$rc"
  printf '%s\t%s\t%s\n' "$suite" "${row:-$'-\t-\t-\t-'}" "$rc" >> "$R/summary.tsv"
done
printf 'auth\t-\t-\t-\t-\tNOT RUN: Busbar outbound OAuth connection to a tool server (OAUTH-CORE) is not on the engine pin\n' >> "$R/summary.tsv"
cat "$R/summary.tsv" "$R/failures.tsv"
[ -z "$bad" ] || { printf 'FAIL: client suites incomplete or red:%s (see %s)\n' "$bad" "$R" >&2; exit 1; }
exit 0
