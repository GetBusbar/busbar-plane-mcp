// What the plane's MCP conformance row judges, and what judges the judge.
//
// The third-party row (report.json) counts the official kit run against Busbar fronting the kit's own
// reference server (mcp-revisions.sh, revision 2026-07-28): never the in-house official-subject boot,
// whose upstream is our diagnostic fixture and whose credential shim rewrites Busbar's configuration
// when the suite calls a test_trigger_* tool. The client mode has a control: the TypeScript SDK's own
// everythingClient at the kit's SDK pin, staged beside the kit and run exactly as the subject is.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const read = (file) => readFileSync(path.join(root, file), 'utf8');

test('the plane report counts the 2026-07-28 run that fronts the kit reference server', () => {
  const mcp = read('testing/conformance/mcp.sh');
  const start = mcp.indexOf('write_report() {');
  assert.ok(start >= 0, 'mcp.sh has no write_report');
  const report = mcp.slice(start, mcp.indexOf('\n}', start));
  assert.match(report, /--results "\$out\/mcp-revisions\/2026-07-28\/subject"/);
  assert.match(report, /--required "\$out\/mcp-revisions\/list-2026-07-28\.scenarios"/);
  assert.doesNotMatch(report, /\.mcp-conformance\/subject/);
});

test('gate subject/plugin SHA-256 verification fails closed with --strict and explicit hash validation', () => {
  const mcp = read('testing/conformance/mcp.sh');
  assert.match(mcp, /sha256sum -c --strict --quiet/);
  assert.match(mcp, /BUSBAR_CONFORMANCE_SUBJECT_SHA256:-.*\[0-9a-fA-F\]\{64\}/);
  assert.match(mcp, /BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256:-.*\[0-9a-fA-F\]\{64\}/);
});

test('gate mode arms wire-baseline when original.pin.json or any MCP_WIRE_* capture input is present', () => {
  const mcp = read('testing/conformance/mcp.sh');
  assert.match(mcp, /original\.pin\.json/);
  assert.match(mcp, /MCP_WIRE_ORIGINAL:-/);
  assert.match(mcp, /MCP_WIRE_ORIGINAL_EVIDENCE:-/);
  assert.match(mcp, /MCP_WIRE_CANDIDATE:-/);
  assert.match(mcp, /MCP_WIRE_CANDIDATE_EVIDENCE:-/);
});

test('h2-meter-row fails closed when baseline usage fails or omits spend_cents', () => {
  const realLib = read('testing/mcp-conformance/mcp-subject/h2-lib.sh');
  const extractFn = (name) => {
    const start = realLib.indexOf(`${name}() {`);
    assert.ok(start >= 0, `missing ${name}`);
    const end = realLib.indexOf('\n}\n', start);
    assert.ok(end >= 0, `unterminated ${name}`);
    return realLib.slice(start, end + 3);
  };
  const readUsageFn = extractFn('h2_read_usage_field');
  const intIsFn = extractFn('h2_int_is');

  for (const [label, firstUsage] of [
    ['http-failure', 'return 22'],
    ['missing-spend', `printf '{"id":"k1","requests":0}\\n'`],
  ]) {
    const dir = mkdtempSync(path.join(tmpdir(), `h2-meter-row-${label}-`));
    try {
      const rig = path.join(dir, 'h2-meter-row.sh');
      writeFileSync(rig, read('testing/mcp-conformance/mcp-subject/h2-meter-row.sh'));
      writeFileSync(path.join(dir, 'h2-lib.sh'), `#!/usr/bin/env bash
h2_boot() { :; }
h2_stop() { :; }
h2_mint() { printf 'k1 tok1\\n'; }
h2_call() { printf '200 {}\\n'; }
h2_meter_row_field() { printf '1\\n'; }
h2_verdict() {
  printf '%s\\t%s\\n' "$1" "$2"
  [ "$1" = PASS ] && exit 0
  exit 1
}
${readUsageFn}
${intIsFn}
h2_usage() {
  local count_file="\${H2_WORK}/usage.calls"
  mkdir -p "\${H2_WORK}"
  local n=0
  [ -f "$count_file" ] && n="$(cat "$count_file")"
  n=$((n + 1))
  printf '%s' "$n" > "$count_file"
  if [ "$n" -eq 1 ]; then
    ${firstUsage}
  else
    printf '{"id":"k1","requests":1,"spend_cents":1}\\n'
  fi
}
`);
      const run = spawnSync('bash', [rig], {
        cwd: dir,
        encoding: 'utf8',
        env: { ...process.env, H2_WORK: path.join(dir, 'work') },
      });
      assert.notEqual(run.status, 0, `${label}: expected non-zero exit, stdout=${run.stdout}`);
      assert.match(run.stdout, /^FAIL\t/m, `${label}: expected FAIL verdict, stdout=${run.stdout}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('the staged tools carry the SDK reference client', () => {
  assert.match(read('testing/conformance/mcp-tools/stage.sh'), /test\/conformance\/src\/everythingClient\.ts/);
  assert.match(read('testing/conformance/mcp-tools/runtime.sh'), /export MCP_SDK_CLIENT_FIXTURE=/);
});

test('mcp-client.sh runs the SDK reference client as the control of every client suite', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mcp-client-control-'));
  try {
    const cli = path.join(dir, 'cli.mjs');
    const seen = path.join(dir, 'commands');
    writeFileSync(seen, '');
    writeFileSync(cli, `import { appendFileSync } from 'node:fs';
const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(seen)}, args[args.indexOf('--command') + 1] + '\\n');
`);
    const run = spawnSync('bash', [path.join(root, 'testing/mcp-conformance/mcp-client.sh')], {
      cwd: root,
      encoding: 'utf8',
      env: {
        ...process.env,
        MCP_OFFICIAL_CLI: cli,
        MCP_CLIENT_COMMAND: 'subject-launcher',
        MCP_SUBJECT_BUSBAR_BIN: '/nonexistent/busbar',
        MCP_CLIENT_OUT: path.join(dir, 'out'),
        MCP_SDK_CLIENT_FIXTURE: path.join(dir, 'everythingClient.mjs'),
      },
    });
    // The fake kit judged nothing, so the run is red; what matters is which clients it was handed.
    assert.notEqual(run.status, 0);
    const control = 'node "$MCP_SDK_CLIENT_FIXTURE"';
    assert.deepEqual(readFileSync(seen, 'utf8').trim().split('\n'),
      [control, 'subject-launcher', control, 'subject-launcher']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
