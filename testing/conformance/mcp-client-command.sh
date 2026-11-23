#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# THE CLIENT COMMAND THE OFFICIAL KIT ASKS FOR (CM-6): `client --command "bash testing/conformance/mcp-client-command.sh"`.
# The kit starts a scenario server of its own and appends its URL as the one argument (it also sets
# MCP_CONFORMANCE_SCENARIO, MCP_CONFORMANCE_PROTOCOL_VERSION and, for some scenarios, MCP_CONFORMANCE_CONTEXT).
# Busbar is the MCP client to every upstream tool server, so this registers that URL as one tool server on a
# Busbar of its own (boot.sh, MCP_SUBJECT_UPSTREAM_URL: registered as an operator registers one, connected, the
# tools it serves approved, a grant for the caller key), then does the scenario's work THROUGH Busbar's own /mcp:
# tools/list, then tools/call of the first tool with arguments built from its input schema. What the kit's
# server judges is therefore Busbar's upstream wire. Bash and curl only; the answers go to stderr (the kit keeps it).
# Needs, from testing/conformance/mcp.sh: MCP_SUBJECT_BUSBAR_BIN, MCP_CLIENT_OUT (evidence directory), cwd = harness root.
set -u
url="${1:?the kit appends the scenario server URL}"; : "${MCP_CLIENT_OUT:?}"
slug="$(printf '%s' "${MCP_CONFORMANCE_SCENARIO:-scenario}" | tr -c 'A-Za-z0-9\n' '_')-$$"
export MCP_SUBJECT_UPSTREAM_URL="$url" MCP_SUBJECT_WORKDIR="$MCP_CLIENT_OUT/boot-$slug" MCP_DIGEST_SESSION_REVISION="${MCP_CONFORMANCE_PROTOCOL_VERSION:-2025-11-25}"
SUBJECT_PIDS=""; log="$MCP_CLIENT_OUT/boot-$slug.log"
reap() { rc=$?; for p in $SUBJECT_PIDS; do kill "$p" 2>/dev/null; done; rm -f "$MCP_SUBJECT_WORKDIR/signing.key" "$MCP_SUBJECT_WORKDIR/seam-bearer" "$MCP_SUBJECT_WORKDIR"/tls/*.key; [ "$rc" -eq 0 ] || tail -30 "$log" >&2; }; trap reap EXIT
say() { printf '%s\n' "$*" >&2; }; die() { say "mcp-client-command: $*"; exit 1; }
. testing/mcp-conformance/mcp-subject/boot.sh; boot_busbar_subject >"$log" 2>&1 || die "Busbar subject boot failed for $url"
set +e +o pipefail
env_json='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'
post() { local -a n=(); [ -z "${3:-}" ] || n=(-H "mcp-name: $3"); curl -s --max-time 60 -X POST "$SUBJECT_URL" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -H "mcp-method: $2" -H 'mcp-protocol-version: 2026-07-28' ${n[@]+"${n[@]}"} -d "$1"; }
list="$(post "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{$env_json}}" tools/list)"; say "tools/list: $list"
tool="$(printf '%s' "$list" | grep -o '"name":"[^"]*"' | head -1 | cut -d'"' -f4)"
[ -n "$tool" ] || die "no tool to call: Busbar published none for $url"
args=""; for n in $(printf '%s' "$list" | grep -o -E '"[A-Za-z0-9_]+":\{[^{}]*"type":"(number|integer)"' | cut -d'"' -f2); do args="$args\"$n\":2,"; done
for n in $(printf '%s' "$list" | grep -o -E '"[A-Za-z0-9_]+":\{[^{}]*"type":"string"' | cut -d'"' -f2); do args="$args\"$n\":\"test\","; done
for n in $(printf '%s' "$list" | grep -o -E '"[A-Za-z0-9_]+":\{[^{}]*"type":"boolean"' | cut -d'"' -f2); do args="$args\"$n\":true,"; done
say "tools/call: $(post "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":{${args%,}},$env_json}}" tools/call "$tool")"
