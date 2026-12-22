// What the plane's MCP conformance row judges, and what judges the judge.
//
// The third-party row (report.json) counts the official kit run against Busbar fronting the kit's own
// reference server (mcp-revisions.sh, revision 2026-07-28): never the in-house official-subject boot,
// whose upstream is our diagnostic fixture and whose credential shim rewrites Busbar's configuration
// when the suite calls a test_trigger_* tool. The client mode has a control: the TypeScript SDK's own
// everythingClient at the kit's SDK pin, staged beside the kit and run exactly as the subject is.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

test('the wire-baseline leg is armed by the pin or any one capture input, and by nothing else', () => {
  const mcp = read('testing/conformance/mcp.sh');
  const start = mcp.indexOf('if [ -z "${BUSBAR_CONFORMANCE_SUBJECT:-}" ]');
  assert.ok(start >= 0, 'mcp.sh has no wire-baseline arming block');
  const block = mcp.slice(start, mcp.indexOf('\nfi\n', start) + 4);
  const inputs = ['MCP_WIRE_ORIGINAL', 'MCP_WIRE_ORIGINAL_EVIDENCE', 'MCP_WIRE_CANDIDATE', 'MCP_WIRE_CANDIDATE_EVIDENCE'];
  const armed = (names, pinned = false) => {
    const dir = mkdtempSync(path.join(tmpdir(), 'wire-arming-'));
    try {
      if (pinned) {
        const pins = path.join(dir, 'testing/mcp-conformance/wire-baseline');
        mkdirSync(pins, { recursive: true });
        writeFileSync(path.join(pins, 'original.pin.json'), '{}\n');
      }
      const env = { ...process.env, here: dir };
      for (const name of ['BUSBAR_CONFORMANCE_SUBJECT', ...inputs]) delete env[name];
      for (const name of names) env[name] = '/given';
      const run = spawnSync('bash', ['-c', `set -uo pipefail
omit() { :; }
leg() { printf 'leg %s\\n' "$1"; }
${block}`], { encoding: 'utf8', env });
      assert.equal(run.status, 0, run.stderr);
      return run.stdout.split('\n').includes('leg wire-baseline');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const subject = 'BUSBAR_CONFORMANCE_SUBJECT';
  assert.equal(armed([subject]), false);
  assert.equal(armed([subject], true), true);
  for (const name of inputs) assert.equal(armed([subject, name]), true, name);
  assert.equal(armed([]), true);
});

const h2Lib = read('testing/mcp-conformance/mcp-subject/h2-lib.sh');
const extractFn = (name) => {
  const start = h2Lib.indexOf(`${name}() {`);
  assert.ok(start >= 0, `missing ${name}`);
  const end = h2Lib.indexOf('\n}\n', start);
  assert.ok(end >= 0, `unterminated ${name}`);
  return h2Lib.slice(start, end + 3);
};
// Two answers that both arrive with HTTP 200: the ping this call asked for, and an RPC error.
const echoCall = `h2_call() {
  printf '200 {"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"ping: %s"}]}}\\n' "$2"
}`;
const errorCall = `h2_call() { printf '200 {"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"x"}}\\n'; }`;

// h2-meter-row.sh beside a stub library: the real readers, `call` for h2_call, `firstUsage` for the baseline read.
function meterRow(firstUsage, call) {
  const dir = mkdtempSync(path.join(tmpdir(), 'h2-meter-row-'));
  try {
    const rig = path.join(dir, 'h2-meter-row.sh');
    writeFileSync(rig, read('testing/mcp-conformance/mcp-subject/h2-meter-row.sh'));
    writeFileSync(path.join(dir, 'h2-lib.sh'), `#!/usr/bin/env bash
h2_boot() { :; }
h2_stop() { :; }
h2_mint() { printf 'k1 tok1\\n'; }
${call}
${extractFn('h2_served')}
h2_meter_row_field() { printf '1\\n'; }
h2_verdict() {
  printf '%s\\t%s\\n' "$1" "$2"
  [ "$1" = PASS ] && exit 0
  exit 1
}
${extractFn('h2_read_usage_field')}
${extractFn('h2_int_is')}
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
    return spawnSync('bash', [rig], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...process.env, H2_WORK: path.join(dir, 'work') },
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const zeroUsage = `printf '{"id":"k1","requests":0,"spend_cents":0}\\n'`;

test('h2-meter-row fails closed when baseline usage fails or omits spend_cents', () => {
  for (const [firstUsage, status, verdict] of [
    ['return 22', 1, /^FAIL\tbaseline usage request failed$/m],
    [`printf '{"id":"k1","requests":0}\\n'`, 1, /^FAIL\tbaseline usage missing valid spend_cents$/m],
    [zeroUsage, 0, /^PASS\t/m],
  ]) {
    const run = meterRow(firstUsage, echoCall);
    assert.match(run.stdout, verdict, `stdout=${run.stdout} stderr=${run.stderr}`);
    assert.equal(run.status, status, `stdout=${run.stdout}`);
  }
});

test('h2-meter-row does not take an RPC error over HTTP 200 for a served call', () => {
  const run = meterRow(zeroUsage, errorCall);
  assert.match(run.stdout, /^FAIL\t/m);
  assert.equal(run.status, 1);
});

test('h2-output-gate hands the minted token to the output client in every mode', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'h2-output-gate-'));
  try {
    const rig = path.join(dir, 'h2-output-gate.sh');
    const seen = path.join(dir, 'seen');
    writeFileSync(seen, '');
    writeFileSync(rig, read('testing/mcp-conformance/mcp-subject/h2-output-gate.sh'));
    // Only what h2-lib.sh defines; `node` stands in for output-client.mjs and records its mode and fd 3.
    writeFileSync(path.join(dir, 'h2-lib.sh'), `H2_CANON=http://127.0.0.1:1/mcp
H2_UPSTREAM_PORT=1
MCP_FIXTURE_CA_FILE=/nonexistent
h2_boot() { :; }
h2_stop() { :; }
h2_mint() { printf 'k1 tok1\\n'; }
node() { printf '%s %s\\n' "$5" "$(cat <&3)" >> "$SEEN"; }
`);
    const run = spawnSync('bash', [rig], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...process.env, H2_WORK: path.join(dir, 'work'), SEEN: seen },
    });
    assert.deepEqual(readFileSync(seen, 'utf8').trim().split('\n'),
      ['plain tok1', 'strict tok1', 'first-window tok1', 'permit-unread tok1'], run.stderr);
    assert.equal(run.status, 0, run.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('h2-unpriced-refuses does not take an RPC error over HTTP 200 for a served call', () => {
  for (const [label, call, status, verdict] of [
    ['served', echoCall, 0, /^PASS\t/m],
    ['rpc-error', errorCall, 1, /^FAIL\t/m],
  ]) {
    const dir = mkdtempSync(path.join(tmpdir(), `h2-unpriced-${label}-`));
    try {
      const subject = path.join(dir, 'mcp-subject');
      mkdirSync(subject);
      mkdirSync(path.join(dir, 'scripts'));
      const rig = path.join(subject, 'h2-unpriced-refuses.sh');
      writeFileSync(rig, read('testing/mcp-conformance/mcp-subject/h2-unpriced-refuses.sh'));
      writeFileSync(path.join(dir, 'scripts/harness.sh'), 'mcp_harness() { return 0; }\n');
      writeFileSync(path.join(subject, 'h2-lib.sh'), `H2_ADMIN_TOKEN=t
H2_ADMIN_PORT=1
h2_boot() { :; }
h2_stop() { :; }
h2_mint() { printf 'k1 tok1\\n'; }
h2_usage_field() { printf '1\\n'; }
curl() { printf 409; }
${call}
${extractFn('h2_served')}
`);
      const run = spawnSync('bash', [rig], {
        cwd: dir,
        encoding: 'utf8',
        env: { ...process.env, H2_WORK: path.join(dir, 'work') },
      });
      assert.match(run.stdout, verdict, `${label}: stdout=${run.stdout} stderr=${run.stderr}`);
      assert.equal(run.status, status, `${label}: stdout=${run.stdout}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('run-subject does not read the report of an earlier run when the battery refuses to run', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'run-subject-stale-'));
  try {
    for (const name of ['bin', 'scripts', 'reports']) mkdirSync(path.join(dir, name));
    const script = path.join(dir, 'scripts/run-subject.sh');
    writeFileSync(script, read('testing/mcp-conformance/scripts/run-subject.sh'));
    writeFileSync(path.join(dir, 'bin/mcp-battery.mjs'), `import { writeFileSync } from 'node:fs';
if (process.argv[2] !== 'compare') process.exit(2);
writeFileSync('reports/compared', '');
`);
    writeFileSync(path.join(dir, 'reports/subject.json'), '{"results":[{"verdict":"PASS"}]}\n');
    writeFileSync(path.join(dir, 'reports/control-push-pr.json'), '{"results":[]}\n');
    const env = { ...process.env, MCP_SUBJECT_CLIENT_CMD: 'subject-client' };
    for (const name of ['MCP_SUBJECT_SERVER_CMD', 'MCP_TIER', 'MCP_ALLOW_UNARMED_ROLES']) delete env[name];
    const run = spawnSync('bash', [script], { encoding: 'utf8', env });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /the battery refused to run/);
    assert.doesNotMatch(run.stdout, /actually executed/);
    assert.equal(existsSync(path.join(dir, 'reports/compared')), false, 'a stale report was compared');
  } finally {
    rmSync(dir, { recursive: true, force: true });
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
