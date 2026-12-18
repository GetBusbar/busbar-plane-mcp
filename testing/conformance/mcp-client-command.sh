#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The official @modelcontextprotocol/conformance@0.2.0-alpha.12 client launcher.
# The kit appends its live server URL and sets MCP_CONFORMANCE_SCENARIO. Register that
# server on a real Busbar and drive the operation the scenario judges through Busbar.
# initialize serves no tools; the other core/backcompat scenarios name specific tools.
# Auth and SEP-1034 refusals remain failures, subject to their separate owner decisions.
set -u
url="${1:?the kit appends the scenario server URL}"; : "${MCP_CLIENT_OUT:?}"
say() { printf '%s\n' "$*" >&2; }
die() { say "mcp-client-command: $*"; exit 1; }
scenario="${MCP_CONFORMANCE_SCENARIO:?the kit names its scenario}"
operation=call; tool=""; args='{}'
case "$scenario" in
  initialize) operation=initialize ;;
  tools_call) tool=add_numbers; args='{"a":2,"b":2}' ;;
  sse-retry) tool=test_reconnection ;;
  http-standard-headers) tool=test_headers ;;
  json-schema-2020-12-preservation) operation=schema_echo; tool=json_schema_echo ;;
  elicitation-sep1034-client-defaults) tool=test_client_elicitation_defaults ;;
  auth/*) tool=test-tool ;;
  *) die "no operation defined for pinned-kit scenario $scenario" ;;
esac
slug="$(printf '%s' "$scenario" | tr -c 'A-Za-z0-9\n' '_')-$$"
export MCP_SUBJECT_UPSTREAM_URL="$url" MCP_SUBJECT_WORKDIR="$MCP_CLIENT_OUT/boot-$slug"
export MCP_DIGEST_SESSION_REVISION="${MCP_CONFORMANCE_PROTOCOL_VERSION:-2025-11-25}" MCP_SUBJECT_CLIENT_OPERATION="$operation"
SUBJECT_PIDS=""; log="$MCP_CLIENT_OUT/boot-$slug.log"
reap() { rc=$?; for p in $SUBJECT_PIDS; do kill "$p" 2>/dev/null; done; rm -f "$MCP_SUBJECT_WORKDIR/signing.key" "$MCP_SUBJECT_WORKDIR/seam-bearer" "$MCP_SUBJECT_WORKDIR"/tls/*.key; [ "$rc" -eq 0 ] || tail -30 "$log" >&2; }; trap reap EXIT
. testing/mcp-conformance/mcp-subject/boot.sh
boot_busbar_subject >"$log" 2>&1 || die "Busbar subject boot failed for $url"
set +e
set -o pipefail

post() {
  local -a named=(); [ -z "${3:-}" ] || named=(-H "mcp-name: $3")
  curl -sS --fail-with-body --max-time 60 -X POST "$SUBJECT_URL" \
    -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -H "mcp-method: $2" -H 'mcp-protocol-version: 2026-07-28' ${named[@]+"${named[@]}"} -d "$1"
}
# Read the correlated JSON-RPC result from JSON or SSE, including multiline data
# events. HTTP failures, RPC errors, missing responses and duplicate answers all fail.
result() {
  node -e '
    const fs=require("fs"), text=fs.readFileSync(0,"utf8"), id=Number(process.argv[1]);
    let messages;
    try { messages=[JSON.parse(text)]; }
    catch {
      messages=text.replace(/\r\n/g,"\n").split("\n\n").map(event=>event.split("\n")
        .filter(line=>line.startsWith("data:")).map(line=>line.slice(5).replace(/^ /,"")).join("\n"))
        .filter(Boolean).map(data=>JSON.parse(data));
    }
    const replies=messages.filter(m=>m?.id===id);
    if(replies.length!==1 || replies[0].jsonrpc!=="2.0" || replies[0].error ||
       !replies[0].result || typeof replies[0].result!=="object") throw Error("no unique successful JSON-RPC response");
    process.stdout.write(JSON.stringify(replies[0].result));
  ' "$1"
}
env_json='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'
list="$(post "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{$env_json}}" tools/list)" \
  || die "Busbar tools/list failed for $scenario: $list"
say "tools/list: $list"
listed="$(printf '%s' "$list" | result 1)" || die "invalid tools/list response for $scenario"
if [ "$operation" = initialize ]; then
  # Boot has driven a real operator connect, including Busbar's upstream handshake.
  # The kit judges that handshake; these checks prove no tools or approval were invented.
  node -e 'const r=JSON.parse(process.argv[1]); if(!Array.isArray(r.tools) || r.tools.length!==0 || r.nextCursor!=null) process.exit(1)' "$listed" \
    || die "initialize must publish an empty, complete catalogue"
  health="$(curl -sS --fail-with-body --max-time 60 "$SUBJECT_ADMIN_URL/api/v1/admin/tools/test/health" \
    -H @/dev/fd/3 3<<<"authorization: Bearer $SUBJECT_ADMIN_TOKEN")" || die "could not read initialize registration health"
  node -e 'const v=JSON.parse(process.argv[1]); if(v.name!=="test" || v.state!=="pending" || v.serving!==false || v.observed_tools!==0 || v.failure!==null) process.exit(1)' "$health" \
    || die "empty initialize registration must remain pending and non-serving: $health"
else
  node -e 'const r=JSON.parse(process.argv[1]), name=process.argv[2]; if(!Array.isArray(r.tools) || r.tools.filter(t=>t.name===name).length!==1) process.exit(1)' "$listed" "$tool" \
    || die "Busbar did not publish the required $scenario tool: $tool"
  if [ "$operation" = schema_echo ]; then
    args="$(node -e '
      const r = JSON.parse(process.argv[1]);
      const focal = Array.isArray(r.tools) ? r.tools.find(t => t.name === "json_schema_2020_12_tool") : null;
      if (!focal || !focal.inputSchema || typeof focal.inputSchema !== "object") process.exit(1);
      process.stdout.write(JSON.stringify({ schema: focal.inputSchema }));
    ' "$listed")" || die "Busbar did not publish json_schema_2020_12_tool inputSchema"
  fi
  called="$(post "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":$args,$env_json}}" tools/call "$tool")" \
    || die "Busbar tools/call failed for $scenario: $called"
  say "tools/call: $called"
  completed="$(printf '%s' "$called" | result 2)" || die "invalid tools/call response for $scenario"
  node -e 'const r=JSON.parse(process.argv[1]); if(r.isError===true || !Array.isArray(r.content) || r.content.length===0 || r.resultType==="input_required") process.exit(1)' "$completed" \
    || die "$scenario did not complete its required tool operation: $completed"
fi
say "completed $scenario through Busbar ($operation); the official kit judges the upstream wire"
