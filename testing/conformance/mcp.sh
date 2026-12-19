#!/usr/bin/env bash
# The `mcp` conformance suite: official, independent, and real billing scenarios.
#
#   official control   the pinned official suite against a pinned third-party peer (testing/mcp-conformance/mcp-conformance.sh)
#   battery control    the in-house battery against python `mcp` (the pinned SDK), run unless gate mode is on a
#                      host the pinned wheels do not target
#   negative control   the battery against deliberately broken peers: every one must grade red
#   official subject  the pinned official suite against busbar (this plane in busbar at the pin)
#   battery subject    the in-house battery against the same busbar
#
# Run by testing/conformance/run.sh with CONFORMANCE_OUT, BUSBAR_CHECKOUT, CARGO_TARGET_DIR set.
# The subject is busbar built from $BUSBAR_CHECKOUT with THIS checkout's plane-tools patched in by a
# patch in the staged distribution manifest, booted on loopback by
# testing/mcp-conformance/mcp-subject/boot.sh. MCP_NO_SKIPS=1 holds on every subject leg: a skip is red.
# `pass` only when every leg that ran passed; a subject that cannot be built is `fail`, armed, with the reason.
# Gate mode (BUSBAR_CONFORMANCE_SUBJECT) leaves legs out, and the verdict's reason names each one.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$here" || exit 2
: "${CONFORMANCE_OUT:?}" "${BUSBAR_CHECKOUT:?}"
out="$CONFORMANCE_OUT"; mkdir -p "$out"
out="$(cd "$out" && pwd)"
SPEC_VERSION="@modelcontextprotocol/conformance@0.2.0-alpha.12"
KIT_NAME="@modelcontextprotocol/conformance"
# sha256 of the pinned kit's npm archive (sources.lock.json conformance.sha256, product-suites mcp rows): the report's suite.commit.
KIT_ARCHIVE_SHA256="6cd489231fe6a90de07ce940b1945ffef7d11063d17558b0a4c12a00f0e6f41f"

say() { printf 'mcp: %s\n' "$*" >&2; }
failed="" omitted=""
# omit <leg> <why>: a leg this run leaves out, named in the verdict.
omit() { say "$1: NOT RUN ($2)"; omitted="$omitted $1"; }

verdict() { # <status> <reason>
  local plan="official suite + in-house battery rev 2026-07-28"
  [ -z "${BUSBAR_CONFORMANCE_SUBJECT:-}" ] \
    || plan="official suite per revision against the gate subject; the in-house battery judges its controls only, rev 2026-07-28"
  python3 -I - "$out/verdict.json" "$1" "$2" "$SPEC_VERSION" "$plan" <<'PY'
import json, sys
path, status, reason, spec, plan = sys.argv[1:6]
json.dump({"suite": "mcp", "status": status, "armed": True, "standard": "Model Context Protocol",
           "plan": plan, "spec_version": spec,
           "reason": reason}, open(path, "w"))
PY
}

# Public tools were built and hashed by the controller before candidate execution.
# Missing inputs are a required failure, never permission to install from the network.
if ! source testing/conformance/mcp-tools/runtime.sh; then
  verdict fail "the pinned offline MCP public tool bundle is unavailable or invalid"
  exit 1
fi

# The candidate checkout is read-only. Preserve the harness's relative paths while
# keeping its reports, fixture state and H2 scratch inside this invocation's output.
work="$(bash "$here/testing/conformance/mcp-workdir.sh" "$here" "$out")" || exit 1
cd "$work" || exit 1

# The harness's own Rust tool (plane-tools-plugin/examples/mcp_harness: the official-suite evidence
# reader and the H2 pricing judge), built once from this checkout for every leg below
# (testing/mcp-conformance/scripts/harness.sh). Unbuilt, the legs that need it fail.
if ( cd "$here" && cargo build --locked -q -p busbar-plane-tools-plugin --example mcp_harness ); then
  export MCP_HARNESS_BIN="${CARGO_TARGET_DIR:-$here/target}/debug/examples/mcp_harness"
else
  say "the harness tool (examples/mcp_harness) did not build"
fi

# The row's report.json (busbar.conformance.report/1) is written on exit when the required scenario list and kit results are readable, from what the kit actually
# wrote and the legs that actually ran: counts are the official kit's own (the checks.json of the 2026-07-28 subject run
# of mcp-revisions.sh, Busbar fronting the kit's own reference server, over the scenarios the kit requires;
# never the in-house official-subject leg, whose upstream is our diagnostic fixture), a leg that did not run is not-run, never a pass. No report is a not-run row.
write_report() {
  local rc=$?
  local base=testing/mcp-conformance/control/control-baseline.json
  ( cd "$here" && cargo run --locked -q -p busbar-plane-tools-plugin --example mcp_report -- \
      --out "$out" --results "$out/mcp-revisions/2026-07-28/subject" \
      --required "$out/mcp-revisions/list-2026-07-28.scenarios" \
      --legs "$out/legs.tsv" --name "$KIT_NAME" --version "${SPEC_VERSION##*@}" --commit "$KIT_ARCHIVE_SHA256" \
      --baseline "$here/$base" --baseline-path "$base" ) \
    || say "report.json was not written: the row is not-run"
  return "$rc"
}
: >"$out/legs.tsv"
trap write_report EXIT

leg() { # <name> <command...>: run, tee to $out/<name>.log, record the outcome in legs.tsv
  local name="$1"; shift
  say "== $name"
  if "$@" >"$out/$name.log" 2>&1; then say "$name: pass"; printf '%s\tpass\n' "$name" >>"$out/legs.tsv"; else
    printf '%s\tfail\n' "$name" >>"$out/legs.tsv"
    say "$name: FAIL (tail of $name.log follows)"; tail -40 "$out/$name.log" >&2; failed="$failed $name"; fi
}

leg wire-baseline-format node --test "$here/testing/mcp-conformance/wire-baseline/baseline.test.mjs"
leg harness-subject-control node --test \
  "$here"/testing/mcp-conformance/scripts/*.test.mjs \
  "$here/testing/mcp-conformance/tests/battery-oracles.mjs" \
  "$here/testing/mcp-conformance/tests/qa-regressions.mjs"

# Inputs are offline artifacts supplied by the controller. The original pin is
# reviewed source, never an environment-selected replacement or a freshly blessed
# candidate. Missing capture inputs remain a failed leg; all public legs still run.
wire_baseline() {
  local name
  for name in MCP_WIRE_ORIGINAL MCP_WIRE_ORIGINAL_EVIDENCE MCP_WIRE_CANDIDATE MCP_WIRE_CANDIDATE_EVIDENCE; do
    if [ -z "${!name:-}" ] || [[ "${!name}" != /* ]] || [ ! -f "${!name}" ]; then
      say "original CI artifact needed, or complete candidate missing: $name must name an absolute artifact file"
      return 1
    fi
  done
  node "$here/testing/mcp-conformance/wire-baseline/provenance.mjs" check \
    "$here/plane-tools-plugin/tests/vendor_spec/xdialect/cells.tsv" \
    "$here/testing/mcp-conformance/wire-baseline/original.pin.json" \
    "$MCP_WIRE_ORIGINAL" "$MCP_WIRE_ORIGINAL_EVIDENCE" \
    "$MCP_WIRE_CANDIDATE" "$MCP_WIRE_CANDIDATE_EVIDENCE" \
    "${CONF_HEAD:-}" "${BUSBAR_PIN:-}"
}
if [ -z "${BUSBAR_CONFORMANCE_SUBJECT:-}" ] \
  || [ -f "$here/testing/mcp-conformance/wire-baseline/original.pin.json" ] \
  || [ -n "${MCP_WIRE_ORIGINAL:-}${MCP_WIRE_ORIGINAL_EVIDENCE:-}${MCP_WIRE_CANDIDATE:-}${MCP_WIRE_CANDIDATE_EVIDENCE:-}" ]; then
  leg wire-baseline wire_baseline
else
  omit wire-baseline "gate mode, with no original pin and no capture input"
fi

leg official-control bash testing/mcp-conformance/mcp-conformance.sh --official-control
_bundle_platform="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("platform",""))' "$(dirname "$MCP_CONTROL_VENV")/identity.json" 2>/dev/null || true)"
_host_platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
if [ -n "${BUSBAR_CONFORMANCE_SUBJECT:-}" ] && [ -n "$_bundle_platform" ] && [ "$_host_platform" != "$_bundle_platform" ]; then
  omit battery-control "gate mode on ${_host_platform}; the pinned python wheels target ${_bundle_platform}"
else
  leg battery-control  bash testing/mcp-conformance/mcp-conformance.sh --battery-control
fi
unset _bundle_platform _host_platform
leg negative-control bash testing/mcp-conformance/scripts/negative-control.sh

# The subject: in 1.6.0 gate mode (BUSBAR_CONFORMANCE_SUBJECT), use the gate's SHA-256-verified
# engine-green test-harness core with this candidate plane and companions dropped in; otherwise
# assemble the legacy linked subject via compose.sh.
bin=""
if [ -n "${BUSBAR_CONFORMANCE_SUBJECT:-}" ]; then
  if [[ ! "${BUSBAR_CONFORMANCE_SUBJECT_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]] \
      || [[ ! "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]] \
      || [ -z "${BUSBAR_CONFORMANCE_SUBJECT_PLUGIN:-}" ] \
      || [ ! -f "$BUSBAR_CONFORMANCE_SUBJECT" ] \
      || [ ! -f "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" ] \
      || ! printf '%s  %s\n%s  %s\n' \
          "$BUSBAR_CONFORMANCE_SUBJECT_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT" \
          "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256" "$BUSBAR_CONFORMANCE_SUBJECT_PLUGIN" \
          | sha256sum -c --strict --quiet >/dev/null 2>&1; then
    verdict fail "the gate subject or candidate pack did not match its stated SHA-256"
    exit 1
  fi
  bin="$BUSBAR_CONFORMANCE_SUBJECT"
  export MCP_SUBJECT_BUSBAR_BIN="$bin" MCP_NO_SKIPS=1
  leg official-revisions env MCP_REVISIONS="2026-07-28 2025-11-25 2025-06-18" MCP_REVISIONS_OUT="$out/mcp-revisions" bash testing/mcp-conformance/mcp-revisions.sh
  for rig in testing/mcp-conformance/mcp-subject/h2-*.sh; do
    case "$rig" in */h2-lib.sh) continue ;; esac
    omit "$(basename "$rig" .sh)" "gate mode"
  done
  for name in official-subject official-client battery-subject; do omit "$name" "gate mode"; done
else
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then export CARGO_TARGET_DIR; fi
  stage="$out/subject-src"
  say "== compose subject (busbar at ${BUSBAR_PIN:-?} with this plane)"
  manifest="$(bash testing/mcp-conformance/mcp-subject/compose.sh "$BUSBAR_CHECKOUT" "$here/plane-tools" "$stage")"
  say "== build subject ($manifest)"
  bin="$(bash testing/mcp-conformance/mcp-subject/build.sh "$manifest" "$out/subject-build.log")" || bin=""
  if [ -z "$bin" ]; then
    tail -40 "$out/subject-build.log" >&2
    verdict fail "the subject (busbar at the pin with this plane) did not build; legs failed before:${failed:- none}"
    exit 1
  fi
  export MCP_SUBJECT_BUSBAR_BIN="$bin" MCP_NO_SKIPS=1
  for rig in testing/mcp-conformance/mcp-subject/h2-*.sh; do
    case "$rig" in */h2-lib.sh) continue ;; esac
    leg "$(basename "$rig" .sh)" bash "$rig"
  done
  # Bootstrap connects consume the real admin mutation window. Reserve a fresh
  # existing window so the official live mutations are admitted before their timers.
  leg official-subject env MCP_OPERATOR_FRESH_WINDOW=1 MCP_SIGNED_EXTRA_RECEIPT="$out/signed-extra-input.json" bash testing/mcp-conformance/mcp-conformance.sh --official-subject
  # One result per revision the plane implements, the suite's own third-party reference server registered as the one
  # upstream (CM-4): summary.tsv and failures.tsv in $out/mcp-revisions. A red row stays red.
  leg official-revisions env MCP_REVISIONS_OUT="$out/mcp-revisions" bash testing/mcp-conformance/mcp-revisions.sh
  # Busbar as the MCP client, judged by the official suite's client mode (CM-6): suites core and backcompat, once each;
  # summary.tsv and failures.tsv in $out/mcp-client. A red row stays red.
  leg official-client env MCP_CLIENT_OUT="$out/mcp-client" MCP_CLIENT_COMMAND="bash $here/testing/conformance/mcp-client-command.sh" bash testing/mcp-conformance/mcp-client.sh
  leg battery-subject  bash testing/mcp-conformance/mcp-conformance.sh --battery-subject
fi

if [ -z "$failed" ]; then
  if [ -n "$omitted" ]; then verdict pass "every MCP leg that ran passed; not run in gate mode:$omitted"
  else verdict pass "all MCP legs passed"; fi
  exit 0
fi
verdict fail "legs failed:$failed (logs in the check output)${omitted:+; not run in gate mode:$omitted}"; exit 1
