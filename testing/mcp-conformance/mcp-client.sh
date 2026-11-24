#!/usr/bin/env bash
# mcp-client.sh: Busbar as the MCP CLIENT, judged by the pinned official suite's client mode (CM-6).
# `client --command <launcher> --suite core` and `--suite backcompat`, each run ONCE; the launcher
# (testing/conformance/mcp-client-command.sh) registers the scenario server the kit starts as one tool server on a
# Busbar of its own and drives the scenario through Busbar's /mcp, so the wire the kit judges is Busbar's upstream wire.
# The suites are the kit's own lists at the pin: core = initialize, tools_call, elicitation-sep1034-client-defaults,
# sse-retry AND every auth/* scenario; backcompat = the two 2025-03-26 OAuth scenarios (auth/2025-03-26-oauth-metadata-backcompat,
# auth/2025-03-26-oauth-endpoint-fallback), NOT the 2024-11-05 HTTP+SSE transport (that transport has no client scenario at this pin).
# Suite auth is written NOT RUN while Busbar's outbound OAuth connection to a tool server is not on the engine pin.
# Env: MCP_CLIENT_COMMAND (bash <candidate>/testing/conformance/mcp-client-command.sh), MCP_OFFICIAL_CLI, MCP_SUBJECT_BUSBAR_BIN, MCP_CLIENT_OUT. No exclusions, no --expected-failures: a red stays red.
# Writes $MCP_CLIENT_OUT/summary.tsv (suite, scenarios, checks passed/failed/warned, rc) and failures.tsv (suite, scenario, check id, text).
set -u
: "${MCP_OFFICIAL_CLI:?}" "${MCP_CLIENT_COMMAND:?}" "${MCP_SUBJECT_BUSBAR_BIN:?}" "${MCP_CLIENT_OUT:?}"
rm -rf "$MCP_CLIENT_OUT"; mkdir -p "$MCP_CLIENT_OUT"; export MCP_CLIENT_OUT="$(cd "$MCP_CLIENT_OUT" && pwd)"; R="$MCP_CLIENT_OUT"
printf 'suite\tscenarios\tchecks_passed\tchecks_failed\tchecks_warned\trc\n' > "$R/summary.tsv"; printf 'suite\tscenario\tcheck\ttext\n' > "$R/failures.tsv"
for suite in core backcompat; do
  node "$MCP_OFFICIAL_CLI" client --command "${MCP_CLIENT_COMMAND:?}" --suite "$suite" --timeout 300000 -o "$R/$suite" > "$R/$suite.log" 2>&1; rc=$?
  row="$(find "$R/$suite" -name checks.json | node -e '
    const fs = require("fs"), [d, suite, fail] = process.argv.slice(1), n = { SUCCESS: 0, FAILURE: 0, WARNING: 0 }; let s = 0;
    for (const f of fs.readFileSync(0, "utf8").split("\n").filter(Boolean)) { s++;
      const name = f.slice(d.length + 1, -"/checks.json".length).replace(/-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9-]+Z$/, "");
      for (const c of JSON.parse(fs.readFileSync(f, "utf8"))) { if (c.status in n) n[c.status]++;
        if (c.status === "FAILURE") fs.appendFileSync(fail, [suite, name, c.id, String(c.description || c.errorMessage || "").replace(/\s+/g, " ").slice(0, 200)].join("\t") + "\n"); } }
    process.stdout.write([s, n.SUCCESS, n.FAILURE, n.WARNING].join("\t"));' "$R/$suite" "$suite" "$R/failures.tsv")"
  printf '%s\t%s\t%s\n' "$suite" "$row" "$rc" >> "$R/summary.tsv"
done
printf 'auth\t-\t-\t-\t-\tNOT RUN: Busbar outbound OAuth connection to a tool server (OAUTH-CORE) is not on the engine pin; the 11 auth scenarios run inside suite core\n' >> "$R/summary.tsv"
cat "$R/summary.tsv" "$R/failures.tsv"
suite_errors="$(awk -F'\t' 'NR>1 && NR<4 && $6!=0' "$R/summary.tsv")"
[ -z "$suite_errors" ] || { echo "FAIL: a client suite exited nonzero (kit log in $R): $suite_errors" >&2; exit 1; }
ran0="$(awk -F'\t' 'NR>1 && NR<4 && $2==0' "$R/summary.tsv")"
[ -z "$ran0" ] || { echo "FAIL: a client suite ran no scenario (kit log in $R): $ran0" >&2; exit 1; }
[ "$(wc -l < "$R/failures.tsv")" -le 1 ] || { echo "FAIL: client scenarios red (summary.tsv, failures.tsv in $R; a red third-party row stays red)" >&2; exit 1; }
exit 0
