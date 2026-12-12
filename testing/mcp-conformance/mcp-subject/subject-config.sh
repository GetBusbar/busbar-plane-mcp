#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors

# The one place the subject's canonical resource identifier is written. It names the address the
# SUITE posts to (the shim), not busbar's own listener, because an RFC 8707 resource indicator names
# the resource as its clients reach it -- and because busbar derives its mount path from this value,
# so the path the suite posts to and the identifier its token is bound to cannot drift apart.
subject_canonical_uri() { printf 'http://127.0.0.1:%s/mcp' "$1"; }

dg() {
  awk -v s="$1" -v t="$2" '$1==s && $2==t {print $3}' "$SUBJECT_DIGESTS"
}

# The fixture leaf's SPKI digest in the spelling the 1.6 binary's `tls.pin_spki` reads: 64 hex
# digits (written `sha256:<hex>`). The same 32 bytes fixture-tls.sh records in base64. A current
# registration states only the mechanism in `pin:`; the key is core's `tls.pin_spki`, and the
# fixture CA is core's `tls.trust` (docs/mcp.md, "A self-signed upstream").
subject_pin_hex() {
  printf '%s' "${MCP_FIXTURE_KEY_PIN#sha256/}" | openssl base64 -d -A | od -An -v -tx1 | tr -d ' \n'
}

# THE 1.6 HEAD OF THE SUBJECT CONFIG, shared by both upstream arrangements: the version stamp, both
# loopback listeners accepting plaintext with the reason said out loud (the suite speaks plain HTTP
# to loopback), the operator credential as the digest of this boot's token (never the token), the
# closed `keys` chain. No providers, no models, no pools: the MCP plane needs none, and a subject
# that also carried an LLM fleet would invite a failure that is about the fleet. The plane's section
# and core's approvals are written last, by `subject_finish_config`, around the registrations each
# arrangement appends to `$dir/servers.yaml`.
subject_write_header() {
  local dir="$1" mcp_port="$2" data_port="$3" admin_port="$4"
  cat > "$dir/providers.yaml" <<'YAML'
# No providers. The MCP plane needs none, and an empty catalog cannot fail for a reason that is
# about a provider.
{}
YAML
  local plugins_block=""
  if [ -n "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN:-}" ]; then
    local pd="$dir/plugins" pf sum
    mkdir -p "$pd"
    cp "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" "$pd/"
    for pf in "${BUSBAR_CONFORMANCE_PLUGINS_DIR:?gate names a subject plugin without companion packs}"/*.tar.gz; do
      [ -f "$pf" ] && cp "$pf" "$pd/"
    done
    plugins_block="plugins:
  enabled: true
  dir: \"$pd\"
  fetch:"
    for pf in "$pd"/*.tar.gz; do
      sum=$(sha256sum "$pf" | cut -c1-64)
      plugins_block="$plugins_block
    - { url: \"https://conformance.forge.example/plugins/${pf##*/}\", sha256: \"$sum\" }"
    done
    plugins_block="$plugins_block
secrets:
  file: { module: file }"
  fi
  cat > "$dir/config.yaml" <<YAML
config_version: 1
# The address clients reach this deployment at (the suite-facing listener): the same origin as the
# audience the plane's routes are bound to (tools.routes.<id>.audience).
public_url: "http://127.0.0.1:$mcp_port"
listen: "127.0.0.1:$data_port"
listen_insecure_transport: { accept: [plaintext], reason: "loopback conformance subject; the official MCP suite speaks plain HTTP" }
admin_listen: "127.0.0.1:$admin_port"
admin_listen_insecure_transport: { accept: [plaintext], reason: "loopback conformance subject; the harness is the operator" }
${SUBJECT_OUTBOUND_BLOCK:+$SUBJECT_OUTBOUND_BLOCK
}${plugins_block:+$plugins_block
}# A config names its store (Q-STORE = (B), THE DESIGN §4): the compiled-in RAM store.
store: { module: memory }
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "$SUBJECT_ADMIN_SHA256" } }
${SUBJECT_OAUTH_PROVIDER_BLOCK:+$SUBJECT_OAUTH_PROVIDER_BLOCK
}auth:
  chain: [keys]
  admin_auth: [admin-tokens]
  signing_key: { file: $dir/signing.key }
YAML
  # Each arrangement appends its registrations here, one mapping per server at two spaces; the
  # finisher files them under `tools.servers`.
  : > "$dir/servers.yaml"
}

# THE PLANE'S SECTION IN ITS CURRENT FORM, AND CORE'S APPROVALS. The config is stamped
# (`config_version: 1`), so the 1.6 binary reads it as written and migrates nothing: core reads the
# registrations where the plane's describe says they are (D_UPSTREAM_PATH `/servers/*`) and takes
# its own words off them (url, tls) before the plane opens. A registration written flat beside the
# section's keys is the plane's OLDER format (no `format:`): the plane converts it while opening, but
# core has already found no member at `/servers/*`, so every `/mcp` route is left unmounted ("no
# configured member routes to this plane") and each request is judged as one to no route: a plain
# key reaches a 404, an audience-bound token is refused 401. Written current, nothing is converted
# and nothing is written back, so the file the fixture operator edits stays the file busbar reads.
#
# The audience is core's (CC-53), stated only as `routes.<id>.audience` on the routes a caller's
# credential is presented on: plane-mcp describe.rs AUDIENCE_ROUTES (2 `/mcp`, 3 `/mcp/tasks/run`,
# 4 the line). `canonical_uri` in a current block would be settled onto them and written back.
subject_finish_config() {
  local dir="$1" mcp_port="$2" admin_port="$3"
  local canonical; canonical="$(subject_canonical_uri "$mcp_port")"
  {
    cat <<YAML
tools:
  format: 2
  resource:
    # The suite sends its endpoint's origin in the valid DNS-rebinding probe.
    # Admit only this boot's held suite listener; the shim preserves Origin.
    allowed_origins: ["http://127.0.0.1:$mcp_port"]
    authorization_servers:
      - "http://127.0.0.1:$admin_port"
    scopes_supported: ["mcp:tools:list", "mcp:tools:call"]
  routes:
    "2": { audience: "$canonical"${SUBJECT_ROUTE2_EXTRA:-} }
    "3": { audience: "$canonical" }
    "4": { audience: "$canonical" }
YAML
    if [ -n "${4:-}" ]; then printf '%s\n' "$4"; fi
    printf '  servers:\n'
    sed '/./s/^/  /' "$dir/servers.yaml"
  } >> "$dir/config.yaml"
  subject_write_trust "$dir"
}

# Every `tools_allow` entry of every registration in `$1`, one `<server> <tool>` per line, the tool
# named as its server spells it (the key, unquoted).
subject_allowed_tools() {
  awk '
    /^  [^ #]/ { server = substr($0, 3); sub(/:.*$/, "", server); section = ""; next }
    /^    [^ #]/ { section = substr($0, 5); sub(/:.*$/, "", section); depth = 0; next }
    section != "tools_allow" || /^ *#/ || /^ *$/ { next }
    {
      match($0, /^ */); indent = RLENGTH
      if (!depth) depth = indent
      if (indent != depth) next
      key = substr($0, indent + 1)
      if (key ~ /^"/) { key = substr(key, 2); key = substr(key, 1, index(key, "\"") - 1) }
      else { sub(/:.*$/, "", key) }
      print server, key
    }
  ' "$1"
}

# `trust.tools.<server>.items.<tool>`: the served digest of each allowed tool (dg). A tool with no
# digest is a defect in this rig, never an approval of nothing: the boot stops naming it.
subject_write_trust() {
  local dir="$1" server tool digest last="" missing=""
  local pairs; pairs="$(subject_allowed_tools "$dir/servers.yaml")"
  [ -n "$pairs" ] || return 0
  {
    printf 'trust:\n  tools:\n'
    while read -r server tool; do
      digest="$(dg "$server" "$tool")"
      [ -n "$digest" ] || { missing="$missing $server/$tool"; continue; }
      if [ "$server" != "$last" ]; then
        printf '    %s:\n' "$server"
        if [ "$server" = "test" ] && [ -n "${SUBJECT_TRUST_ROOT_YAML:-}" ]; then
          printf '      %s\n' "$SUBJECT_TRUST_ROOT_YAML"
        fi
        printf '      items:\n'
        last="$server"
      fi
      printf '        "%s": "%s"\n' "$tool" "$digest"
    done <<<"$pairs"
  } >> "$dir/config.yaml"
  [ -z "$missing" ] || { echo "a fixture tool has no digest in $SUBJECT_DIGESTS:$missing" >&2; return 1; }
}
