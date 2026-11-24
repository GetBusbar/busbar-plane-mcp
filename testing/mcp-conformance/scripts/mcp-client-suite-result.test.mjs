import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const harness = fileURLToPath(new URL('../mcp-client.sh', import.meta.url));

for (const failedSuite of [null, 'core', 'backcompat']) {
  test(`client suite exit status: ${failedSuite || 'both successful'}`, () => {
    const directory = mkdtempSync(join(tmpdir(), 'mcp-client-suite-result-'));
    try {
      const cli = join(directory, 'official-fixture.mjs');
      const output = join(directory, 'results');
      // A suite can write successful checks before failing elsewhere. Its partial
      // artifacts must not mask its nonzero exit, regardless of suite ordering.
      writeFileSync(cli, `
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const args = process.argv.slice(2);
const suite = args[args.indexOf('--suite') + 1];
const output = args[args.indexOf('-o') + 1];
const scenario = join(output, 'initialize-2026-11-23T00-00-00Z');
mkdirSync(scenario, { recursive: true });
writeFileSync(join(scenario, 'checks.json'), JSON.stringify([
  { id: 'initialize', status: 'SUCCESS', description: 'Partial successful check' }
]));
process.exit(suite === process.env.FIXTURE_FAILED_SUITE ? 7 : 0);
`);
      const result = spawnSync('bash', [harness], {
        encoding: 'utf8',
        timeout: 10000,
        env: { ...process.env, MCP_OFFICIAL_CLI: cli, MCP_CLIENT_COMMAND: 'unused',
          MCP_SUBJECT_BUSBAR_BIN: 'unused', MCP_CLIENT_OUT: output,
          FIXTURE_FAILED_SUITE: failedSuite || '' },
      });
      assert.ifError(result.error);
      assert.equal(result.status, failedSuite ? 1 : 0, result.stdout + result.stderr);
      const summary = readFileSync(join(output, 'summary.tsv'), 'utf8');
      for (const suite of ['core', 'backcompat']) {
        assert.ok(summary.includes(`${suite}\t1\t1\t0\t0\t${suite === failedSuite ? 7 : 0}\n`), summary);
      }
      assert.equal(readFileSync(join(output, 'failures.tsv'), 'utf8'), 'suite\tscenario\tcheck\ttext\n');
      if (failedSuite) assert.match(result.stderr, /FAIL:.*suite.*exit/i);
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });
}
