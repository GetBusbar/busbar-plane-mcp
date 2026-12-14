#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Shared boot/mint/call helpers for the H2 MCP gating scenarios (testing/mcp-conformance/mcp-subject/h2-*.sh),
# the Teller-steps rule H2 (BUSBAR-1.6.0.md THE DESIGN, §1). Each h2-*.sh script sources this, boots its OWN
# throwaway busbar + its own instance of h2-mock-upstream.mjs on its own ports (the same isolation
# testing/shadow-oracle/scripts/teller-*.sh use for the llm plane), and asserts one Teller step.
#
# Why a fresh boot per scenario rather than one shared boot for all six: budget/audit/usage state is
# cumulative, and a scenario that shares a boot with another cannot prove a CLEAN before/after delta
# without also proving the other scenario ran first in some order. Isolation costs a few seconds of
# boot time and buys scenarios that are readable and reorderable independently.
#
# Positive controls are granted the registered server and its published tool explicitly.
set -uo pipefail
H2_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
H2_REPO="$(cd "${H2_HERE}/../../.." && pwd)"
# shellcheck source=fixture-tls.sh
source "${H2_HERE}/fixture-tls.sh"
# shellcheck source=subject-config.sh
source "${H2_HERE}/subject-config.sh"
H2_UPSTREAM_PID=""
H2_BUSBAR_PID=""

h2_wait_for_http() {
  local url="$1" limit="$2" started=$SECONDS
  while ! curl --cacert "$MCP_FIXTURE_CA_FILE" -s -o /dev/null --max-time 1 "$url"; do
    [ "$((SECONDS-started))" -lt "$limit" ] || return 1
    sleep 1
  done
}

# THE BILLING SWITCH (DECISION #42), and it is a PRESENCE, not a flag: `rate_card:` present ⇒ the
# deployment is BILLED; `rate_card:` absent ⇒ it is not billed at all. The difference is not
# cosmetic on this plane: `crates/busbar-kernel/src/plane_host/govern.rs:226` gates the whole
# metering write on `state.app.cost.pricing_enabled()`, which is `rate_card.is_some()`
# (`crates/busbar-kernel/src/cost.rs:649`), so the rigs' previous `per_request_fee: 1` with NO
# `rate_card:` key booted a node that wrote NO metering row for a served `tools/call` at all — it
# could only ever assert the flat fee (#44) off the admission counter, and a priced meter class was
# unreachable by construction.
#
# The card is the PLANE's own (`tools.rate_card`, keyed by lane): it must configure every class the plane
# declares, and an explicit 0 counts. Written inside the `tools:` section, two-space indented.
H2_RATE_CARD_DEFAULT='  rate_card:
    mcp_server:probe: { units: { tool_calls: 0, bytes: 0 } }'

H2_BIN="${MCP_SUBJECT_BUSBAR_BIN:-${H2_REPO}/target/release/busbar}"
[ -x "$H2_BIN" ] || { echo "H2: no busbar binary at $H2_BIN (build with: cargo build --release -p busbar)" >&2; exit 2; }

# Three free loopback ports: data, admin, upstream.
h2_free_ports() {
  python3 - <<'PY'
import socket
socks = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(3)]
ports = []
for s in socks:
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
for s in socks:
    s.close()
print(" ".join(str(p) for p in ports))
PY
}

# h2_boot <workdir> <group-yaml-block> [<extra tools: lines>]
# Boots busbar with one registered MCP server "probe", one tool "ping", `tools.fees.per_request: 1` (so a
# served call posts a real, non-zero priced figure -- see h2-meter-row.sh), and the group(s) named
# in <group-yaml-block> (indented under `groups:`, caller's responsibility to indent correctly).
# Sets: H2_DATA_PORT H2_ADMIN_PORT H2_UPSTREAM_PORT H2_CANON H2_ADMIN_TOKEN H2_SIGNING_KEY
#       H2_UPSTREAM_PID H2_BUSBAR_PID H2_EGRESS_DIR H2_WORKDIR
h2_boot() {
  local dir="$1" groups_yaml="$2"
  mkdir -p "$dir"
  dir="$(cd "$dir" && pwd)"
  H2_BOOT_PHASE="setup"
  H2_WORKDIR="$dir"
  mcp_fixture_prepare_tls "$dir/tls" || return 1
  H2_EGRESS_DIR="$(mktemp -d "$dir/egress.XXXXXX")" || return 1

  read -r H2_DATA_PORT H2_ADMIN_PORT H2_UPSTREAM_PORT <<<"$(h2_free_ports)"
  H2_CANON="$(subject_canonical_uri "$H2_DATA_PORT")"
  H2_SIGNING_KEY="$dir/signing.key"
  H2_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"

  MCP_MOCK_CAPTURE_DIR="$H2_EGRESS_DIR" node "${H2_HERE}/h2-mock-upstream.mjs" "$H2_UPSTREAM_PORT" \
    >"$dir/upstream.log" 2>&1 &
  H2_UPSTREAM_PID=$!
  h2_wait_for_http "https://127.0.0.1:${H2_UPSTREAM_PORT}/" 10 || return 1

  ( umask 077; "$H2_BIN" --generate-signing-key >"$H2_SIGNING_KEY" 2>"$dir/genkey.log" ) \
    || { cat "$dir/genkey.log" >&2; return 1; }

  local SUBJECT_DIGESTS="$dir/digests.txt" SUBJECT_ADMIN_SHA256
  SUBJECT_ADMIN_SHA256="$(printf '%s' "$H2_ADMIN_TOKEN" | openssl dgst -sha256 -r | cut -c1-64)" || return 1
  node "${H2_HERE}/tool-digest.mjs" "https://127.0.0.1:${H2_UPSTREAM_PORT}/mcp" \
    | sed 's/^/probe /' > "$SUBJECT_DIGESTS" || return 1
  subject_write_header "$dir" "$H2_DATA_PORT" "$H2_DATA_PORT" "$H2_ADMIN_PORT" || return 1
  printf '%s\n' "$groups_yaml" >> "$dir/config.yaml" || return 1
  cat > "$dir/servers.yaml" <<YAML
  probe:
    url: "https://127.0.0.1:${H2_UPSTREAM_PORT}/mcp"
    allow_private: true
    tls:
      pin_spki: ["sha256:$(subject_pin_hex)"]
      trust: |
$(sed 's/^/        /' "$MCP_FIXTURE_CA_FILE")
    pin:
      mechanism: cert_spki
    tools_allow:
      ping:
        description: "Returns the label it was given."
        input_schema:
          type: object
          properties: { label: { type: string } }
          additionalProperties: false
YAML
  # A third argument is extra `tools:` lines (e.g. an output-gate attachment), stated before the fees.
  subject_finish_config "$dir" "$H2_DATA_PORT" "$H2_ADMIN_PORT" "${3:+$3
}  fees: { per_request: 1 }
${H2_RATE_CARD_YAML:-$H2_RATE_CARD_DEFAULT}" || return 1

  H2_BOOT_PHASE="start"
  RUST_LOG=warn "$H2_BIN" -c "$dir/config.yaml" --providers "$dir/providers.yaml" >"$dir/busbar.log" 2>&1 &
  H2_BUSBAR_PID=$!

  local started=$SECONDS waited=0
  until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 -X POST "$H2_CANON" \
              -H 'content-type: application/json' -H 'mcp-method: tools/list' \
              -H 'mcp-protocol-version: 2026-07-28' \
              -d '{"jsonrpc":"2.0","id":0,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}')" != "000" ]; do
    kill -0 "$H2_BUSBAR_PID" 2>/dev/null || { cat "$dir/busbar.log" >&2; return 1; }
    waited=$((SECONDS-started))
    [ "$waited" -lt 60 ] || { cat "$dir/busbar.log" >&2; return 1; }
    sleep 1
  done

  H2_BOOT_PHASE="approve"
  h2_approve_server || return 1
  H2_BOOT_PHASE="ready"
}

# THE OPERATOR'S APPROVAL CEREMONY — connect re-contacts the registered server, re-pins it and
# records the approval. Factored out of `h2_boot` because it is needed TWICE by any leg that applies
# live config: `PUT /api/v1/admin/config/settings` rebuilds the App, and a rebuilt App's registry
# starts unapproved again. Re-running the ceremony is what an operator does after a config change,
# so a leg that re-approves is driving the real path rather than working around it.
h2_approve_server() {
  curl -fsS --max-time 30 -X POST "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/tools/probe/connect" \
    -H @/dev/fd/3 3<<<"authorization: Bearer $H2_ADMIN_TOKEN" \
    | python3 -c 'import json,sys
view = json.load(sys.stdin)
if view.get("name") != "probe" or view.get("state") != "approved" or view.get("observed_tools") != 1:
    raise SystemExit("H2: expected probe to approve its single observed tool")'
}

h2_stop() {
  local pid
  for pid in "${H2_BUSBAR_PID:-}" "${H2_UPSTREAM_PID:-}"; do
    [ -n "$pid" ] || continue
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
}

# Print the id and native, audience-bound token issued for this fixture.
h2_mint() {
  local group="$1" audience="${2:-$H2_CANON}" grants="${3:-probe}" body
  body="$(python3 -c 'import json,sys
group, audience, grants = sys.argv[1:]
names = {"probe": ["probe", "probe_ping"], "server-only": ["probe"]}
print(json.dumps({"name": "h2-key", "group": group, "audience": audience, "allowed_tools": names[grants]}))' "$group" "$audience" "$grants")" || return 1
  curl -fsS -m 10 -X POST "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/keys" \
    -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" -H 'Content-Type: application/json' -d "$body" \
    | python3 -c 'import json,sys
d = json.load(sys.stdin)
if not all(isinstance(d.get(k), str) and d[k] for k in ("id", "token")):
    raise SystemExit("mint response missing id or token")
print(d["id"], d["token"])'
}

# h2_call <bound-token> <label> -> prints "<status> <body>" (body on one line, JSON-compact)
h2_call() {
  local tok="$1" label="$2" out status
  local -a auth=()
  [ -z "$tok" ] || auth=(-H @/dev/fd/3)
  out="${H2_WORKDIR}/call.$$.$RANDOM"
  status="$(curl -sS -m 20 -o "$out" -w '%{http_code}' -X POST "$H2_CANON" \
    ${auth[@]+"${auth[@]}"} 3<<<"authorization: Bearer $tok" -H 'content-type: application/json' \
    -H 'mcp-method: tools/call' -H 'mcp-protocol-version: 2026-07-28' -H 'Mcp-Name: probe_ping' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"probe_ping\",\"arguments\":{\"label\":\"$label\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}")"
  local transfer=$?
  if [ "$transfer" -ne 0 ]; then rm -f "$out"; return "$transfer"; fi
  printf '%s %s\n' "$status" "$(tr -d '\n' <"$out")"
  rm -f "$out"
}

# The positive control must carry the upstream reply to this particular call.
h2_served() {
  local label="$2" reply status body
  reply="$(h2_call "$1" "$label")" || return 1
  read -r status body <<<"$reply"
  [ "$status" = 200 ] || { echo "ping $label returned HTTP $status" >&2; return 1; }
  python3 -c 'import json,sys
d = json.load(sys.stdin)
r = d.get("result", {})
if not (d.get("jsonrpc") == "2.0" and type(d.get("id")) is int and d["id"] == 1
        and "error" not in d and "method" not in d and r.get("resultType") == "complete"
        and r.get("isError", False) is False
        and r.get("content") == [{"type": "text", "text": "ping: " + sys.argv[1]}]):
    raise SystemExit("missing successful ping echo for " + sys.argv[1])' "$label" <<<"$body"
}

h2_usage() {
  local kid="$1"
  curl -fsS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/keys/${kid}/usage"
}

# ── THE MONEY READERS (added with the rate-card switch; see H2_RATE_CARD_DEFAULT above) ──────────

# One scalar off `GET /api/v1/admin/keys/<kid>/usage`: `requests`, `spend_cents` or `tokens`.
# THIS IS THE BUDGET CELL, not the metering series — `GovState::derived_bucket_usage`
# (crates/busbar-kernel/src/governance/state.rs:1581) reads the cell `try_admit` bumped, and derives
# `spend_cents` as `Σ counts × current rates + per_request_fee × billable_requests`. It survives a
# live config swap, which the write-behind metering buffer does not, so every leg that spans an
# apply reads its money HERE.
h2_read_usage_field() {
  python3 -c 'import json, math, sys
field = sys.argv[1]
d = json.load(sys.stdin)
if not isinstance(d, dict) or field not in d:
    raise SystemExit("usage response has no " + field)
if sys.argv[2] and d.get("id") != sys.argv[2]:
    raise SystemExit("usage response belongs to another key")
value = d[field]
if field == "requests" and type(value) is not int:
    raise SystemExit("request count must be an integer")
if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
    raise SystemExit("usage field is not a nonnegative number: " + field)
print(value)' "$1" "${2:-}"
}

h2_usage_field() {
  local kid="$1" field="$2"
  h2_usage "$kid" | h2_read_usage_field "$field" "$kid"
}

# One field of the `by_model` row `GET /api/v1/admin/usage` carries for (model, provider), or `-`
# when this node has metered no such row.
#
# THIS IS THE ONLY ADMIN SURFACE A NON-LLM PLANE'S METERED TRAFFIC APPEARS ON AT ALL, and it appears
# only when billing is ON: `plane_host/govern.rs:226` gates `record_metering` on
# `cost.pricing_enabled()` (`rate_card.is_some()`, cost.rs:649). With the rigs' previous no-card
# config this row did not exist — measured, `by_model: []` — which is why asserting it is a real
# assertion and not a restatement of the flat fee.
h2_meter_row_field() {
  local model="$1" provider="$2" field="$3"
  curl -sS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/usage" \
    | tee "$H2_WORKDIR/admin-usage.$$.${RANDOM}.json" \
    | python3 -c "import json,sys
d=json.load(sys.stdin)
rows=[r for r in (d.get('by_model') or []) if r.get('model')=='$model' and r.get('provider')=='$provider']
print(rows[0].get('$field') if rows else '-')"
}

# The SUM of every quantity column `GET /api/v1/admin/usage` exposes for (model, provider) — the
# whole of what this node can say a plane's traffic measured, excluding the request COUNT (a request
# is not a quantity; #44's flat fee is the dimension that prices it). Used by the class-price leg to
# ask the one question that needs no rate card to be answerable: did the plane report a number for
# what it moved, at all?
#
# A PLANE'S OWN CLASSES ARE COLUMNS TOO: the row's `classes` object (new in 1.6.0, FLIP-A2A ruling --
# 1.5.5's rows carried the token split alone and 1.5.5 served no plane with a class of its own) holds
# each plane-declared class's `{count, cost}`, and its counts are summed with the token columns.
h2_meter_row_quantity() {
  local model="$1" provider="$2"
  curl -sS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/usage" \
    | tee "$H2_WORKDIR/admin-usage.$$.${RANDOM}.json" \
    | python3 -c "import json,sys
d=json.load(sys.stdin)
rows=[r for r in (d.get('by_model') or []) if r.get('model')=='$model' and r.get('provider')=='$provider']
if not rows:
    print('-')
else:
    r=rows[0]
    print(sum(int(r.get(k) or 0) for k in ('tokens_input','tokens_output','tokens_cache_read','tokens_cache_creation'))
          + sum(int((c or {}).get('count') or 0) for c in (r.get('classes') or {}).values()))"
}

# One plane-declared class's `count` or `cost` (micro-units) off the `classes` object of the
# `GET /api/v1/admin/usage` `by_model` row for (model, provider): `-` when no such row exists, and 0
# for a class the row does not carry (an absent class is a count and a cost of 0, the field's own
# rule -- a token-only row carries no `classes` key at all, as 1.5.5's did).
h2_meter_row_class() {
  local model="$1" provider="$2" class="$3" field="$4"
  curl -sS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/usage" \
    | tee "$H2_WORKDIR/admin-usage.$$.${RANDOM}.json" \
    | python3 -c "import json,sys
d=json.load(sys.stdin)
rows=[r for r in (d.get('by_model') or []) if r.get('model')=='$model' and r.get('provider')=='$provider']
print(((rows[0].get('classes') or {}).get('$class') or {}).get('$field', 0) if rows else '-')"
}

# One scalar off `GET /api/v1/admin/usage`'s `total` block — the OTHER admin money read, and since
# `root/kernel.rs:497` it is the only one that resolves through the dated rate-card history
# (`install_usage_rate_history`). `GET /keys/<id>/usage` does NOT: `busbar-core-admin/src/keys.rs`
# names `rate_history` nowhere and still derives through `CostModel::derive_spend_cents` against the
# CURRENT card. So after a card change the two reads answer different money for the same window, and
# `h2-card-epoch.sh` prints both rather than picking one — a disagreement between two readings of one
# ledger is a defect in one of them, not a threshold to tune.
h2_admin_usage_total() {
  local field="$1"
  curl -sS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/usage" \
    | python3 -c "import json,sys
d=json.load(sys.stdin)
print((d.get('total') or {}).get('$field', '-'))"
}

# THIS BOOT'S OWN CONFIG DOCUMENT AS JSON -- the body shape `POST /api/v1/admin/config/apply`
# takes (it reads JSON only). No YAML library is assumed on the runner, so this reads exactly the
# YAML `h2_boot` writes: block mappings, `- ` sequences of scalars or flow collections, flow
# mappings/sequences, plain and quoted scalars. Anything else EXITS NON-ZERO rather than guessing --
# a mis-read document applied live would answer a different question than the one the rig asks.
h2_config_json() {
  python3 - "$1" <<'H2_YAML_READER'
import json, re, sys

def fail(msg):
    sys.stderr.write("h2_config_json: " + msg + "\n")
    sys.exit(3)

def scalar(tok):
    tok = tok.strip()
    if tok.startswith('"'):
        return json.loads(tok)
    if tok.startswith("'"):
        return tok[1:-1].replace("''", "'")
    if tok in ("", "~", "null"):
        return None
    if tok in ("true", "false"):
        return tok == "true"
    if re.fullmatch(r"-?[0-9]+", tok):
        return int(tok)
    return tok

def flow(text, i):
    # One flow value at text[i:]; returns (value, next index).
    while i < len(text) and text[i] == " ":
        i += 1
    if i >= len(text):
        fail("a flow value ended early: " + text)
    if text[i] in "{[":
        close, out, i = ("}" if text[i] == "{" else "]"), ({} if text[i] == "{" else []), i + 1
        while True:
            while i < len(text) and text[i] in " ,":
                i += 1
            if i >= len(text):
                fail("an unclosed flow collection: " + text)
            if text[i] == close:
                return out, i + 1
            if close == "]":
                v, i = flow(text, i)
                out.append(v)
                continue
            m = re.match(r'("(?:[^"\\]|\\.)*"|[^,{}\[\]]+?):\s', text[i:])
            if not m:
                fail("unreadable flow key at: " + text[i:])
            out[scalar(m.group(1))], i = flow(text, i + m.end())
    m = re.match(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^,{}\[\]]+', text[i:])
    if not m:
        fail("unreadable flow scalar at: " + text[i:])
    return scalar(m.group(0)), i + m.end()

def value(rest):
    rest = rest.strip()
    if rest[:1] in ("{", "["):
        v, end = flow(rest, 0)
        if rest[end:].strip():
            fail("trailing text after a flow value: " + rest)
        return v
    return scalar(rest)

lines = []
for raw in open(sys.argv[1]).read().split("\n"):
    if not raw.strip() or raw.lstrip().startswith("#"):
        continue
    lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))

def block(i, indent):
    if lines[i][1].startswith("- "):
        out = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            out.append(value(lines[i][1][2:]))
            i += 1
        return out, i
    out = {}
    while i < len(lines) and lines[i][0] == indent:
        m = re.match(r'("(?:[^"\\]|\\.)*"|.+?):(?:\s+(.*))?$', lines[i][1])
        if not m:
            fail("unreadable mapping line: " + lines[i][1])
        key, rest = scalar(m.group(1)), m.group(2)
        if key in out:
            fail("a key written twice: " + str(key))
        i += 1
        if rest in ('|', '|-', '|+'):
            literal = []
            while i < len(lines) and lines[i][0] > indent:
                literal.append(lines[i][1])
                i += 1
            out[key] = '\n'.join(literal) + ('' if rest == '|-' else '\n')
        elif rest:
            out[key] = value(rest)
        elif i < len(lines) and lines[i][0] > indent:
            out[key], i = block(i, lines[i][0])
        else:
            out[key] = None
    if i < len(lines) and lines[i][0] > indent:
        fail("indentation the reader does not know: " + lines[i][1])
    return out, i

doc, end = block(0, 0)
if end != len(lines):
    fail("unread line: " + lines[end][1])
json.dump(doc, sys.stdout)
H2_YAML_READER
}

# APPEND A DATED CARD (#79) THAT MOVES THIS PLANE'S OWN FEE, by applying live config.
#
# WHOSE FEE. Under #47 `rate_card` + `fees` are per-plane RESERVED keys, and the OWNER's Q129 ruling
# says it in as many words: "a plane's fees live in its own section (`fees:`; the root
# `per_request_fee:` is the `pools` plane's key)". This plane's fee is `tools.fees.per_request`, so
# that is the key moved -- moving the root fee moves the llm plane's price and leaves this one's
# where it was.
#
# HOW. `POST /api/v1/admin/config/apply` with THIS BOOT'S OWN DOCUMENT, unchanged but for that one
# key. ARCHITECT ruling (card-epoch): "A live change goes through /config/apply, which accepts
# EXACTLY the shape boot config accepts, plane sections included (no 'unknown field')." So the body
# is the boot document itself, plane sections and all, not a projection of it.
#
# `RootHistory::apply` (crates/busbar/src/root/kernel.rs) dates the new entry at the instant the
# apply lands; the FIRST card a node resolves is effective from 0 (`HistorySeq::OPENING`) and every
# later one from `now_ms`, and neither closes the one before it. Prints the apply's response body.
h2_apply_plane_fee() {
  local cents="$1" body
  body="${H2_WORKDIR}/apply-body.$$.json"
  if ! h2_config_json "${H2_WORKDIR}/config.yaml" \
      | H2_FEE="$cents" python3 -c "import json,os,sys
doc=json.load(sys.stdin)
doc.setdefault('tools', {}).setdefault('fees', {})['per_request']=int(os.environ['H2_FEE'])
json.dump({'config': doc, 'providers': {}}, sys.stdout)" >"$body"; then
    rm -f "$body"
    printf 'harness: could not render this boot'"'"'s config as an apply body\n'
    return
  fi
  curl -sS -m 30 -X POST "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/config/apply" \
    -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" -H 'content-type: application/json' \
    --data-binary "@${body}"
  rm -f "$body"
}

# `--validate` THIS boot's own config with its `rate_card:` line replaced by <card-yaml>, and print
# `ok` or the validator's first error line. Runs the exact load → resolve → validate boot runs
# (crates/busbar/src/main.rs:262), so "would this deployment boot?" is answered by the binary rather
# than by a script's opinion of the grammar.
h2_validate_card() {
  local card_yaml="$1" out
  out="${H2_WORKDIR}/validate-card.$$.yaml"
  # The substitution is CHECKED, not assumed: a boot that overrode `H2_RATE_CARD_YAML` has no
  # default card block to replace, and a silent no-op here would validate the UNCHANGED config and
  # report `ok` — a false green on the one question this helper exists to ask.
  if ! NEEDLE="$H2_RATE_CARD_DEFAULT" CARD="$card_yaml" python3 -c "import os,sys
src=open(sys.argv[1]).read()
needle=os.environ['NEEDLE']
if needle not in src:
    sys.exit(3)
sys.stdout.write(src.replace(needle, os.environ['CARD']))" "${H2_WORKDIR}/config.yaml" >"$out"; then
    rm -f "$out"
    printf 'harness: this boot wrote no default `tools.rate_card` block to substitute\n'
    return
  fi
  local res rc
  res="$("$H2_BIN" -c "$out" --providers "${H2_WORKDIR}/providers.yaml" --validate 2>&1)"
  rc=$?
  rm -f "$out"
  # THE EXIT CODE IS THE ANSWER, AND A SUBSTRING MATCH IS NOT. `--validate`'s refusal banner reads
  # "config validation failed", which CONTAINS "config valid" — so the obvious `*"config valid"*`
  # case arm reports a REFUSED config as `ok`, a false green on the one question this helper exists
  # to ask. (Found by running the helper against a stub that printed the binary's real two shapes.)
  # The text is still required to carry the success line, so a future `--validate` that exits 0 while
  # printing a refusal cannot slip through either.
  if [ "$rc" -eq 0 ] && case "$res" in "ok: config valid"*) true ;; *) false ;; esac; then
    printf 'ok\n'
    return
  fi
  # The validator prints its reasons as `  - <reason>` bullets under a BUSBAR-3015 header; take the
  # first, else the last non-empty line so a shape this does not know still says something.
  local why
  why="$(printf '%s' "$res" | sed -n 's/^ *- *//p' | head -1)"
  [ -n "$why" ] || why="$(printf '%s' "$res" | grep -v '^$' | tail -1)"
  printf 'rc=%s %s\n' "$rc" "$(printf '%s' "$why" | tr -d '\n')"
}

h2_egress_count() {
  kill -0 "${H2_UPSTREAM_PID:?upstream was not started}" 2>/dev/null || { echo 'egress observer is not alive' >&2; return 1; }
  [ -d "$H2_EGRESS_DIR" ] || { echo 'egress capture directory is missing' >&2; return 1; }
  local count
  count="$(find "$H2_EGRESS_DIR" -type f -name '*.json' | wc -l | tr -d ' ')" || return 1
  [[ "$count" =~ ^[0-9]+$ ]] || { echo 'egress observer returned no count' >&2; return 1; }
  printf '%s\n' "$count"
}

# Ignore the initial catalogue and any periodic refresh when counting tool dispatches.
h2_upstream_calls() {
  h2_egress_count >/dev/null || return 1
  python3 -c 'import json, pathlib, sys
count = 0
for file in pathlib.Path(sys.argv[1]).glob("*.json"):
    record = json.loads(file.read_text())
    if record["method"] == "POST" and json.loads(record["body"]).get("method") == "tools/call":
        count += 1
print(count)' "$H2_EGRESS_DIR"
}

# h2_audit_max_seq -> the current top seq of the admin audit chain (0 if empty)
h2_audit_max_seq() {
  curl -fsS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/audit?limit=1" \
    | python3 -c 'import json,sys
d=json.load(sys.stdin)
items=d["items"]
if not isinstance(items, list): raise SystemExit("invalid audit page")
print(items[0]["seq"] if items else 0)'
}

# h2_audit_rows_since <seq> <action> <resource> -> count of rows with seq > <seq> matching action+resource
h2_audit_rows_since() {
  local since="$1" action="$2" resource="$3" principal="${4:-}"
  curl -fsS -m 10 -H @/dev/fd/3 3<<<"Authorization: Bearer $H2_ADMIN_TOKEN" \
    --get --data-urlencode "action=$action" --data-urlencode "resource=$resource" \
    "http://127.0.0.1:${H2_ADMIN_PORT}/api/v1/admin/audit?limit=50" \
    | python3 -c 'import json,sys
since, action, resource, principal = sys.argv[1:]
page = json.load(sys.stdin)
rows = page["items"]
if not isinstance(rows, list): raise SystemExit("invalid audit page")
new = [r for r in rows if r["seq"] > int(since) and r["action"] == action and r["resource"] == resource]
if principal and any(r["principal"] != principal or r["outcome"] != "applied" for r in new):
    raise SystemExit("unexpected principal or outcome on tool-call audit row")
print(len(new))' "$since" "$action" "$resource" "$principal"
}

# h2_int_is <value> <test-op> <n> -- true ONLY when <value> is a base-10 integer AND `[ value op n ]`
# holds. A money assertion asks its question through this, negated (`if ! h2_int_is "$x" -eq 8`),
# because the bare `if [ "$x" -ne 8 ]` FAILS OPEN on a read that came back empty or non-numeric: `[`
# exits 2, the `if` takes its false arm and the leg records no failure. Here a non-integer read is
# simply "not equal", so it fails closed.
h2_int_is() {
  [[ "${1:-}" =~ ^-?[0-9]+$ ]] || return 1
  case "$2" in
    -eq) [ "$1" -eq "$3" ] ;;
    -ne) [ "$1" -ne "$3" ] ;;
    -gt) [ "$1" -gt "$3" ] ;;
    -ge) [ "$1" -ge "$3" ] ;;
    -lt) [ "$1" -lt "$3" ] ;;
    -le) [ "$1" -le "$3" ] ;;
    *) return 2 ;;
  esac
}

# Emit a PASS/FAIL verdict line and EXIT the rig: 0 on PASS, 1 on FAIL or on any other outcome word
# (a verdict nobody can read is not a pass). It exits rather than returns so a rig that writes
# `h2_verdict FAIL "..."` followed by anything else -- a cleanup line, a second check -- still ends
# red; a `return` made every call site's exit status depend on the verdict being the script's last
# command. The EXIT trap each rig sets (`h2_stop`) still runs.
h2_verdict() {
  local outcome="$1" detail="$2"
  printf '%s\t%s\n' "$outcome" "$detail"
  [ "$outcome" = PASS ] && exit 0
  exit 1
}
