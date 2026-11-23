#!/usr/bin/env bash
# mcp-revisions.sh: ONE result per MCP revision the plane implements (CM-4), by the pinned official suite.
#
# Busbar is booted exactly as the official-subject leg boots it (boot.sh: credential injected by the
# harness shim, because the suite has no credential option), but with the suite's own third-party
# reference server (MCP_SDK_FIXTURE: modelcontextprotocol/typescript-sdk @ cc4b4161, the everything-server
# the official-control leg judges) as the ONE registered upstream: registered as an operator does it
# (a tools: registration, each tool approved as the upstream serves it, a grant for the caller key).
# For each revision the suite lists scenarios for (`list --server <selector>`), the suite runs ONCE against
# that reference server directly (control) and ONCE against Busbar (subject). A revision the pin has no
# scenarios for is written `no third-party scenarios at this pin`. No scenario is excluded and no
# --expected-failures baseline is used: a red stays red.
#
# Env: MCP_OFFICIAL_CLI, MCP_SDK_FIXTURE (testing/conformance/mcp-tools/runtime.sh), MCP_SUBJECT_BUSBAR_BIN,
#      MCP_REVISIONS_OUT (evidence directory). Run from the staged harness root (mcp.sh does).
# Writes $MCP_REVISIONS_OUT/summary.tsv (one row per revision and leg), failures.tsv (one row per red check:
# revision, scenario, check id, description), <rev>/{control,subject}/ suite output.
# Exit 0 only when every control is whole and every subject scenario of every revision is whole.
set -u
: "${MCP_OFFICIAL_CLI:?}" "${MCP_SDK_FIXTURE:?}" "${MCP_SUBJECT_BUSBAR_BIN:?}" "${MCP_REVISIONS_OUT:?}"
REVISIONS="${MCP_REVISIONS:-2026-07-28 2025-11-25 2025-06-18 2024-11-05}"
R="$MCP_REVISIONS_OUT"; rm -rf "$R"; mkdir -p "$R"; R="$(cd "$R" && pwd)"
say() { printf '%s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
SUBJECT_PIDS=""
cleanup() {
  for p in $SUBJECT_PIDS ${PEER:-}; do kill "$p" 2>/dev/null || true; done
  rm -f "$R/subject-boot/signing.key" "$R/subject-boot/seam-bearer" "$R"/subject-boot/tls/*.key
}
trap cleanup EXIT
export MCP_SUBJECT_REFERENCE_UPSTREAM="$MCP_SDK_FIXTURE" MCP_SUBJECT_WORKDIR="$R/subject-boot"

# The SDK rejects some envelopes before its scenario can report the server's
# error. Observe JSON errors before SDK validation, without changing any bytes
# or assertions. Never persist headers, arguments, or error.data.
cat > "$R/record-errors.mjs" <<'JS'
import { appendFileSync } from 'node:fs';

const originalFetch = globalThis.fetch;
globalThis.fetch = async function (input, init) {
  let request;
  try {
    const body = typeof init?.body === 'string' ? init.body
      : input instanceof Request ? await input.clone().text() : '';
    request = JSON.parse(body);
  } catch { /* Intentionally malformed suite requests still go out unchanged. */ }
  const response = await originalFetch.call(this, input, init);
  if (response.headers.get('content-type')?.includes('application/json')) {
    let reply;
    try { reply = await response.clone().json(); }
    catch { /* A non-JSON response is still returned unchanged to the suite. */ }
    if (reply?.error && typeof reply.error.message === 'string') {
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      new Headers(init?.headers).forEach((value, name) => headers.set(name, value));
      let message = reply.error.message;
      const authorization = headers.get('authorization');
      if (authorization) {
        message = message.replaceAll(authorization, '[redacted]');
        const token = authorization.replace(/^Bearer\s+/i, '');
        if (token) message = message.replaceAll(token, '[redacted]');
      }
      appendFileSync(process.env.MCP_REVISION_ERRORS, JSON.stringify({
        method: request?.method, requestId: request?.id,
        status: response.status, responseId: reply.id,
        code: reply.error.code, message,
      }) + '\n', { mode: 0o600 });
    }
  }
  return response;
};
JS

peer_port="$(node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{const p=s.address().port;s.close(()=>console.log(p))})')"
[ -n "$peer_port" ] || die "no free loopback port for the control peer"
( PORT="$peer_port" exec node "$MCP_SDK_FIXTURE" ) >"$R/peer.log" 2>&1 & PEER=$!
until curl -s -o /dev/null --max-time 5 "http://localhost:$peer_port/mcp" -X POST -H 'content-type: application/json' -d '{}'; do
  kill -0 "$PEER" 2>/dev/null || { tail -30 "$R/peer.log" >&2; die "the control peer exited during boot"; }
  sleep 2
done

# shellcheck source=/dev/null
. testing/mcp-conformance/mcp-subject/boot.sh
boot_busbar_subject
set +e +o pipefail   # boot.sh sets -e; a suite run that fails is a result, not a stop
[ -s "$R/subject-boot/reference-registration.yaml" ] || die "the reference server was not registered (no reference-registration.yaml)"

# summ <dir>: whole scenarios, checks passed/failed/warned/skipped; failures appended to failures.tsv
summ() { # summ <dir> <revision>
  node -e '
    const fs = require("fs"), p = require("path"), [d, rev, fail] = process.argv.slice(1), n = { SUCCESS: 0, FAILURE: 0, WARNING: 0, SKIPPED: 0 };
    let whole = 0;
    for (const s of fs.readdirSync(d)) { let cs; try { cs = JSON.parse(fs.readFileSync(p.join(d, s, "checks.json"), "utf8")); } catch { continue; }
      const name = s.replace(/^server-/, "").replace(/-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z$/, "");
      for (const c of cs) { if (c.status in n) n[c.status]++;
        if (c.status === "FAILURE" && fail) fs.appendFileSync(fail, [rev, name, c.id, String(c.description || c.errorMessage || "").replace(/\s+/g, " ").slice(0, 200)].join("\t") + "\n"); }
      if (cs.some((c) => c.status === "SUCCESS") && cs.every((c) => c.status === "SUCCESS" || c.status === "INFO")) whole++; }
    process.stdout.write([whole, n.SUCCESS, n.FAILURE, n.WARNING, n.SKIPPED].join("\t"));' "$1" "$2" "${3:-}"
}

printf 'revision\tleg\tselector\tscenarios_listed\tscenarios_run\tscenarios_whole\tchecks_passed\tchecks_failed\tchecks_warned\tchecks_skipped\trc\n' > "$R/summary.tsv"
printf 'revision\tscenario\tcheck\tdescription\n' > "$R/failures.tsv"
bad=""
for rev in $REVISIONS; do
  sel=(--spec-version "$rev"); [ -f "$(dirname "$MCP_OFFICIAL_CLI")/../requirements/$rev.yaml" ] && sel=(--requirements "$rev")
  node "$MCP_OFFICIAL_CLI" list --server "${sel[@]}" > "$R/list-$rev.txt" 2>&1
  n=$(grep -c '^  - ' "$R/list-$rev.txt")
  if [ "$n" = 0 ]; then
    printf '%s\t-\t%s\t0\t-\t-\t-\t-\t-\t-\tno third-party scenarios at this pin\n' "$rev" "${sel[*]}" >> "$R/summary.tsv"; continue
  fi
  for leg in control subject; do
    url="http://localhost:$peer_port/mcp"; [ "$leg" = subject ] && url="$SUBJECT_URL"
    mkdir -p "$R/$rev/$leg"
    MCP_REVISION_ERRORS="$R/$rev/$leg-errors.jsonl" node --import "$R/record-errors.mjs" "$MCP_OFFICIAL_CLI" server --url "$url" "${sel[@]}" -o "$R/$rev/$leg" > "$R/$rev/$leg.log" 2>&1; rc=$?
    ran=$(find "$R/$rev/$leg" -maxdepth 1 -type d -name 'server-*' | wc -l)
    f=""; [ "$leg" = subject ] && f="$R/failures.tsv"
    row="$(summ "$R/$rev/$leg" "$rev" "$f")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rev" "$leg" "${sel[*]}" "$n" "$ran" "$row" "$rc" >> "$R/summary.tsv"
    whole="${row%%$'\t'*}"
    if [ "$ran" -lt "$n" ]; then bad="$bad $rev/$leg:ran-$ran-of-$n"
    elif [ "$leg" = control ] && { [ "$whole" -ne "$n" ] || [ "$rc" -ne 0 ]; }; then bad="$bad $rev/control-not-whole(harness)"
    elif [ "$leg" = subject ] && { [ "$whole" -ne "$n" ] || [ "$rc" -ne 0 ]; }; then bad="$bad $rev/subject-$whole-of-${n}-scenarios-whole"; fi
  done
done
cat "$R/summary.tsv"
cat "$R/failures.tsv"
[ -z "$bad" ] || die "revisions not whole:$bad (summary.tsv and failures.tsv in $R; a red third-party row stays red)"
say "every revision whole"
