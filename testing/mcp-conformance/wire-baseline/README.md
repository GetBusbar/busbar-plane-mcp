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

The `wire-baseline` leg performs the actual comparison. It fails while
`original.pin.json` or any required input is absent; format tests cannot satisfy
this leg. In gate mode (`BUSBAR_CONFORMANCE_SUBJECT`) it runs only when
`original.pin.json` or at least one of the capture inputs is present; with none
of them the leg is left out, and the verdict's reason names it as not run.
No original capture has been frozen in this branch. The engine card
MCP-IR-S1-S2-S1-S1 must first publish complete real-binary artifacts.

The capture producer must publish a completion receipt beside the original raw
artifact, after all stimuli have run and both observers have closed and joined:

```json
{
  "format": "busbar.mcp.real-wire-capture/1",
  "artifact_sha256": "<SHA256 of the exact artifact file>",
  "source": { "commit": "<subject source commit>", "core_pin": "<assembled engine commit>" },
  "cells": [
    {
      "key": ["<caller>", "<upstream>", "<operation>"],
      "stimulus_attempted": true,
      "caller": { "closed": true, "joined": true },
      "upstream": { "closed": true, "joined": true }
    }
  ]
}
```

`cells` must contain every table row, in order, including refused rows, covering
all four revisions. An upstream refusal's no-traffic disposition still requires
an observer which has finished observing. The producer must derive these facts
from the real harness, never from parsing the artifact or fabricating a receipt.
Ordered direction runs are not logical frame artifacts. This validator cannot
prove that bytes came from a socket: the controller must obtain the artifact,
receipt and successful generating-job API record from the same original engine
CI job, and review that job's producer before freezing. A synthetic format-test
fixture, partial run, or unjoined observer is never eligible.

Freeze once, using offline files downloaded by the controller from that job:

```sh
node testing/mcp-conformance/wire-baseline/provenance.mjs freeze \
  plane-tools-plugin/tests/vendor_spec/xdialect/cells.tsv \
  /absolute/original.json /absolute/original.evidence.json /absolute/job.json \
  testing/mcp-conformance/wire-baseline/original.pin.json
```

The job API record must identify project 3, a successful job with artifacts,
and the same commit as the capture source. The pin stores the generating job
ID/URL, commit, core pin, exact artifact SHA256, table SHA256, and receipt digest.
Review and commit this pin as source. The freeze command refuses to overwrite an
existing file. The ordinary conformance path never invokes freeze or updates it.
Do not refresh the original to accept a changed wire result.

For every subsequent run the controller supplies absolute file paths through
`MCP_WIRE_ORIGINAL`, `MCP_WIRE_ORIGINAL_EVIDENCE`, `MCP_WIRE_CANDIDATE`, and
`MCP_WIRE_CANDIDATE_EVIDENCE`. It runs a fresh real-binary capture against the
assembled subject first. Candidate `source.commit` must equal the controller's
`CONF_HEAD` (this plugin source commit), and `source.core_pin` its `BUSBAR_PIN`.
The original is checked against the committed pin before every comparison.
Original and candidate completion evidence is mandatory; changed bytes on either
side of any cell fail. All existing third-party conformance legs still run.
