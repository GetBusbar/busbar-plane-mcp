import test from 'node:test';
import { request } from 'node:http';
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const fixture = fileURLToPath(new URL('../mcp-subject/diagnostic-upstream.mjs', import.meta.url));
test('ordinary upstream MRTR accepts known and extra answers equivalently and reasks invalid answers', async () => {
  const env = { ...process.env }; delete env.MCP_FIXTURE_TLS_CERT; delete env.MCP_FIXTURE_TLS_KEY;
  const child = spawn(process.execPath, [fixture, '0'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const closed = once(child, 'close');
  try {
    const lines = createInterface({ input: child.stdout });
    const signal = AbortSignal.timeout(3000);
    let welcome;
    try {
      [welcome] = await Promise.race([
        once(lines, 'line', { signal }),
        closed.then(() => { throw new Error('upstream exited before binding'); }),
      ]);
    } finally {
      lines.close();
    }
    const port = /^diagnostic upstream listening on 127\.0\.0\.1:(\d+)$/.exec(welcome)?.[1];
    assert.ok(port && Number(port) > 0, 'child reported its bound listener');
    let id = 0;
    async function call(responses, name = 'input_required_result_elicitation') {
      const body = { jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name, arguments: {},
        ...(responses === undefined ? {} : { inputResponses: responses }), _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: {} } },
        } } };
      const response = await fetch(`http://127.0.0.1:${port}/mcp/test`, { method: 'POST',
        headers: { 'content-type': 'application/json', 'mcp-method': 'tools/call', 'mcp-name': name,
          'mcp-protocol-version': '2026-07-28' }, body: JSON.stringify(body), signal: AbortSignal.timeout(3000) });
      return response.json();
    }
    // Two HTTP chunks split the first UTF-8 scalar in the correlation id.
    const unicodeId = '測試';
    const bytes = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: unicodeId, method: 'tools/list',
      params: { _meta: { 'io.modelcontextprotocol/protocolVersion': '2026-07-28' } } }));
    const split = bytes.indexOf(unicodeId) + 1;
    const req = request({ hostname: '127.0.0.1', port, path: '/mcp/test', method: 'POST',
      headers: { 'content-type': 'application/json', 'mcp-method': 'tools/list',
        'mcp-protocol-version': '2026-07-28', 'transfer-encoding': 'chunked' },
      signal: AbortSignal.timeout(3000) });
    const received = once(req, 'response');
    await new Promise((resolve, reject) => {
      req.write(bytes.subarray(0, split), (error) => error ? reject(error) : resolve());
    });
    // Let the loopback reader consume the prefix before sending the continuation.
    await new Promise((resolve) => setTimeout(resolve, 40));
    req.end(bytes.subarray(split));
    const [response] = await received;
    const chunks = [];
    for await (const chunk of response) chunks.push(chunk);
    assert.equal(JSON.parse(Buffer.concat(chunks).toString('utf8')).id, unicodeId);
    const known = { user_name: { action: 'accept', content: { name: 'Alice' } } };
    const baseline = await call(known);
    const extras = await call({ ...known, unknown_extra_key: { action: 'accept', content: { foo: 'bar' } },
      another_unexpected: { action: 'accept', content: { baz: 123 } } });
    assert.equal(baseline.result.resultType, 'complete');
    assert.deepEqual(extras.result, baseline.result);
    const missing = await call();
    assert.equal(missing.result.resultType, 'input_required');
    assert.equal(missing.result.inputRequests.user_name.method, 'elicitation/create');
    for (const malformed of [null, 3, []]) {
      assert.equal((await call(malformed)).error.code, -32602);
    }
    for (const invalid of [{ user_name: 12345 }, { user_name: { action: 'accept', content: { name: 123 } } }]) {
      const reasked = await call(invalid);
      assert.equal(reasked.result.resultType, 'input_required', 'invalid known answers cannot complete the tool');
      assert.deepEqual(reasked.result.inputRequests, missing.result.inputRequests);
      assert.equal(reasked.result.inputRequests.user_name.params.requestedSchema.properties.name.type, 'string');
      assert.equal(reasked.result.isError, undefined);
    }
    const signed = await call(undefined, 'signed_input_required_result_elicitation');
    assert.equal(signed.result.resultType, 'complete', 'the separate operator gate is implemented by Busbar before this alias runs');
  } finally { child.kill('SIGTERM'); await closed; }
});
