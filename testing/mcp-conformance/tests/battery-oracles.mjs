import test from 'node:test';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const base = process.env.BATTERY_SOURCE ? pathToFileURL(`${process.env.BATTERY_SOURCE}/`) : new URL('../', import.meta.url);
const { sampleArgsFromSchema } = await import(new URL('src/suites/server-conformance.mjs', base));
await import(new URL('src/suites/server-adversarial.mjs', base));
const { allTests, runOne } = await import(new URL('src/core/runner.mjs', base));
async function run(id, respond, observe = () => {}) {
  return runOne(allTests().find(t => t.id === id), { spawnServer() { return {
    send: observe, async stop() {}, async waitForId(id) { return respond(id); },
  }; } });
}
test('tool-list shape rejects missing and null tools', async () => {
  for (const tools of [undefined, null, []]) {
    const result = await run('SRV.TOOLS.LIST-SHAPE', id => ({ result: id === 1
      ? { capabilities: { tools: {} } } : { resultType: 'complete', tools } }));
    assert.equal(result.verdict, Array.isArray(tools) ? 'PASS' : 'FAIL');
  }
});
test('cache TTL must be finite numeric and nonnegative', async () => {
  for (const ttlMs of [null, 'forever', -1, Infinity, 0, 5]) {
    const result = await run('SRV.CACHE.HINTS-ON-CACHEABLE-RESULTS', () => ({ result: {
      resultType: 'complete', ttlMs, cacheScope: 'public',
    } }));
    assert.equal(result.verdict, Number.isFinite(ttlMs) && ttlMs >= 0 ? 'PASS' : 'FAIL');
  }
});
test('schema samples never claim unsupported constrained arguments are legal', () => {
  for (const property of [
    { type: 'string', maxLength: 1 }, { type: 'string', pattern: '^z+$' },
    { type: 'number', maximum: 0 }, { type: 'number', exclusiveMinimum: 1 },
    { type: 'number', multipleOf: 2 }, { const: 1, maximum: 0 },
  ]) assert.equal(sampleArgsFromSchema({ type: 'object', properties: { x: property }, required: ['x'] }), null);
  assert.deepEqual(sampleArgsFromSchema({ type: 'object', properties: { x: { type: 'boolean' } }, required: ['x'] }), { x: true });
});
test('forged-cursor error code is advisory', async () => {
  const scenario = allTests().find(t => t.run.toString().includes('PAGE.INVALID-CURSOR-32602'));
  const result = await run(scenario.id, id => String(id).startsWith('cur-')
    ? { error: { code: -32000, message: 'invalid cursor' } }
    : { id, result: { resultType: 'complete', supportedVersions: ['2026-07-28'] } });
  assert.equal(result.verdict, 'PASS');
  assert.equal(result.recommendations.filter(r => r.key === 'PAGE.INVALID-CURSOR-32602' && !r.ok).length, 4);
});

test('cache observation reaches the listed resource and the template catalogue', async () => {
  const sent = new Map();
  const result = await run('SRV.CACHE.HINTS-ON-CACHEABLE-RESULTS', id => {
    const req = sent.get(id);
    return { result: {
      resultType: 'complete', cacheScope: 'private',
      ...(req.method === 'resources/read' ? {} : { ttlMs: 50 }),
      ...(req.method === 'resources/list' ? { resources: [{ uri: 'notes://entry' }] } : {}),
    } };
  }, request => sent.set(request.id, request));
  assert.equal(result.verdict, 'FAIL');
  assert.ok([...sent.values()].some(req => req.method === 'resources/templates/list'));
  assert.ok([...sent.values()].some(req => req.method === 'resources/read' && req.params.uri === 'notes://entry'));
});

test('a control clause requires an observed assertion and a skipped subject remains unmeasured', async () => {
  const { compare } = await import(new URL('src/core/differential.mjs', base));
  const row = { id: 'sample', role: 'server', verdict: 'PASS', assertions: [], variance: [] };
  assert.equal(compare([row], [{ ...row, verdict: 'SKIP' }]).counts.incomplete, 1);
  const failure = { clause: 'sample clause', ok: false };
  const failed = { ...row, verdict: 'FAIL', assertions: [failure] };
  assert.equal(compare([row], [failed]).failures[0].controlSatisfiedSameClause, null);
  const seen = { ...row, assertions: [{ ...failure, ok: true }] };
  assert.equal(compare([seen], [failed]).failures[0].controlSatisfiedSameClause, true);
});

test('a scenario the subject skipped is incomplete whatever the control did', async () => {
  const { compare, renderDifferential } = await import(new URL('src/core/differential.mjs', base));
  const row = { id: 'sample', role: 'server', verdict: 'PASS', assertions: [], variance: [] };
  const skipped = { ...row, verdict: 'SKIP' };
  const failure = { clause: 'sample clause', ok: false };
  assert.equal(compare([{ ...row, verdict: 'FAIL', assertions: [failure] }], [skipped]).counts.incomplete, 1);
  assert.equal(compare([{ ...row, verdict: 'ERROR' }], [skipped]).counts.incomplete, 1);
  const seam = compare([], [{ ...skipped, role: 'seam' }],
    { controlRoleAudit: { selected: ['server'], unarmed: ['seam'] } });
  assert.equal(seam.counts.incomplete, 1);
  assert.doesNotMatch(renderDifferential(compare([skipped], [skipped])), /every scenario ran on both sides/);
});

test('a server without server/discover fails its clause instead of erroring the scenario', async () => {
  const result = await run('SRV.DISCOVER.IMPLEMENTED', id => ({ jsonrpc: '2.0', id,
    error: { code: -32601, message: 'Method not found' } }));
  assert.equal(result.verdict, 'FAIL', String(result.error));
  assert.ok(!result.error);
  assert.ok(result.assertions.some(a => a.clause === 'VER.DISCOVER-REQUIRED' && !a.ok));
});

test('nested array minimums do not multiply into an unbounded sample', () => {
  const sample = property => sampleArgsFromSchema({ type: 'object', properties: { x: property }, required: ['x'] });
  const array = (minItems, items) => ({ type: 'array', minItems, items });
  assert.deepEqual(sample(array(2, { type: 'integer' })), { x: [1, 1] });
  assert.equal(sample(array(64, array(64, array(64, { type: 'integer' })))), null);
});

test('stdout checks accept legacy results and require the negotiated modern discriminator', async () => {
  const { isMcpEnvelope } = await import(new URL('src/core/jsonrpc.mjs', base));
  const response = result => ({ jsonrpc: '2.0', id: 1, result });
  assert.equal(isMcpEnvelope(response({})), true);
  assert.equal(isMcpEnvelope(response({}), true), false);
  assert.equal(isMcpEnvelope(response({ resultType: 5 }), true), false);
  assert.equal(isMcpEnvelope(response({ resultType: 'complete' }), true), true);
  assert.equal(isMcpEnvelope({ level: 'info' }), false);
});
