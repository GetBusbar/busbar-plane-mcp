# MCP wire baseline

This is an in-house byte comparison, separate from third-party MCP conformance.
The required `wire-baseline-format` conformance leg tests its fail-closed artifact
contract. It does not claim that the real-binary capture has run.

Capture every row of `plane-tools-plugin/tests/vendor_spec/xdialect/cells.tsv`,
in table order, including refused rows. A capture is one JSON document:

- `format`: `busbar.mcp.wire-baseline/1`.
- `table_sha256`: SHA-256 of the exact table file.
- `source`: `commit` and `core_pin`, full lowercase Git object IDs.
- `cells`: one object per row, with `key: [caller, upstream, operation]` and
  `caller` and `upstream` legs.
- Each leg has `disposition: traffic` and ordered `events`, or explicit
  `disposition: no-traffic` and an empty event array when nothing crossed it.
- Each event has `direction: to-plane|from-plane` and `bytes`, canonical base64
  of a complete logical write/frame. Capture protocol framing and headers as
  well as bodies. Do not record socket read boundaries as event boundaries.

The producer must use deterministic fixture IDs, session tokens, ports and
clock inputs. It must use test credentials only. Never normalize, redact or
parse/re-encode bytes to make comparisons pass. Capture both incoming and
outgoing traffic, including handshake, errors and notifications. `no-traffic`
is an observed outcome, never an excuse for a cell the harness failed to drive.
A capture driver must separately assert that every stimulus was attempted and
that both observers closed before it writes the artifact.

`writeCapture(path, artifact, table)` validates completeness and writes a new
file exclusively. CI should retain original and candidate artifacts, their
provenance and the comparison log even on failure. Pin the original artifact
by its generating commit/job and SHA-256 before starting the IR rewrite.

Compare in CI:

```sh
node testing/mcp-conformance/wire-baseline/baseline.mjs cells.tsv baseline.json candidate.json
```

Both artifacts must cover the exact current table. Cell keys, event order,
direction, framing, whitespace and every payload byte are held unchanged.
Provenance can differ. No baseline is generated locally or auto-blessed by this
tool. The existing official control, subject, revisions and client legs remain
required independently.
