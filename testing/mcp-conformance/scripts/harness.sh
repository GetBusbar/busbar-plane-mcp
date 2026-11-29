# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# Source only. `mcp_harness <tool> ARGS...` runs the harness's Rust tool
# (plane-tools-plugin/examples/mcp_harness): the official-suite evidence reader (`evidence ...`) and the
# H2 pricing judge (`judge-unpriced ...`). testing/conformance/mcp.sh builds it once and exports
# MCP_HARNESS_BIN; run from the plane checkout without it, cargo builds and runs it from that checkout.
_mcp_harness_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
mcp_harness() {
  if [ -n "${MCP_HARNESS_BIN:-}" ]; then
    "$MCP_HARNESS_BIN" "$@"
    return
  fi
  if [ ! -f "$_mcp_harness_root/Cargo.toml" ]; then
    echo "mcp harness: MCP_HARNESS_BIN is unset and $_mcp_harness_root is not the plane checkout" >&2
    return 2
  fi
  cargo run --locked -q --manifest-path "$_mcp_harness_root/Cargo.toml" -p busbar-plane-tools-plugin \
    --example mcp_harness -- "$@"
}
