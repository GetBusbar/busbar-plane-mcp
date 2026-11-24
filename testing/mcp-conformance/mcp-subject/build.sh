#!/usr/bin/env bash
# Functional conformance builds the full staged distribution without release LTO.
# Release artifact qualification keeps its own release profile and evidence.
set -euo pipefail
manifest="${1:?staged distribution manifest}"
log="${2:?subject build log}"
target="${CARGO_TARGET_DIR:-$(dirname "$manifest")/target}"
# Stream compiler progress into the retained suite stderr as well as the local log:
# a suite-budget termination must not hide the last completed compilation step.
if CARGO_PROFILE_DEV_DEBUG=0 cargo build --manifest-path "$manifest" --bin busbar \
    --target-dir "$target" --message-format=json-render-diagnostics 2>&1 | tee "$log" >&2; then
  python3 - "$log" <<'PY'
import json
import os
import sys

executables = set()
with open(sys.argv[1], encoding="utf-8", errors="replace") as log:
    for line in log:
        try:
            message = json.loads(line)
        except ValueError:
            continue  # Human-readable cargo progress mixed into the log.
        if not isinstance(message, dict) or message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target")
        executable = message.get("executable")
        if not isinstance(target, dict) or target.get("name") != "busbar":
            continue
        if "bin" in target.get("kind", []) and isinstance(executable, str) and executable:
            executables.add(executable)
if len(executables) != 1:
    raise SystemExit("mcp: built binary missing or ambiguous in Cargo's artifact messages")
executable = executables.pop()
if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
    raise SystemExit(f"mcp: built binary missing or not executable at {executable}")
print(executable)
PY
else
  exit "$?"
fi
