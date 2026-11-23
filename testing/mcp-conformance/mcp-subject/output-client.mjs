// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { get } from 'node:https';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';

const [url, upstream, caFile] = process.argv.slice(2);
const ca = readFileSync(caFile);
const screened = readFileSync(3, 'utf8').trim();
const relay = readFileSync(4, 'utf8').trim();
const policy = 'output witness matched restricted content';
const id = label => 'caller-' + label;

function call(label, token = screened) {
  return fetch(url, {
    method: 'POST',
    headers: {
      authorization: 'Bearer ' + token,
      accept: 'application/json, text/event-stream',
      'content-type': 'application/json',
      'mcp-method': 'tools/call',
      'mcp-protocol-version': '2026-07-28',
      'mcp-name': 'probe_ping',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: id(label), method: 'tools/call', params: {
      name: 'probe_ping', arguments: { label }, _meta: {
        'io.modelcontextprotocol/protocolVersion': '2026-07-28',
        'io.modelcontextprotocol/clientCapabilities': { sampling: {}, elicitation: {} },
      },
    } }),
    signal: AbortSignal.timeout(10000),
  });
}

function control(path) {
  return new Promise((resolve, reject) => {
    get({ hostname: '127.0.0.1', port: upstream, path, ca, signal: AbortSignal.timeout(2000) }, res => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
      res.on('error', reject);
    }).on('error', reject);
  });
}

async function assertCancelled(label) {
  const deadline = Date.now() + 2000;
  while (await control('/closed/' + label) !== 200) {
    assert.ok(Date.now() < deadline, 'upstream still open after client EOF');
    await delay(20);
  }
}

function error(body, label) {
  assert.equal(body.jsonrpc, '2.0');
  assert.equal(body.id, id(label));
  assert.equal(body.error.code, -32000);
  assert.equal(Object.hasOwn(body, 'result'), false);
}

function onlyEvent(text) {
  const events = text.split(/\r?\n\r?\n/).filter(block => block && !block.startsWith(':'));
  assert.equal(events.length, 1, text);
  const lines = events[0].split(/\r?\n/);
  assert.ok(lines.includes('event: message'));
  return JSON.parse(lines.filter(line => line.startsWith('data:')).map(line => line.slice(5)).join('\n'));
}

test('ungated MCP relay preserves the result bytes', async () => {
  const res = await call('wire', relay);
  assert.equal(res.status, 200);
  assert.deepEqual(Buffer.from(await res.arrayBuffer()), Buffer.from(
    '{"id":"caller-wire","jsonrpc":"2.0","result":{ "resultType":"complete", "content":[{"type":"text","text":"a\\u0062"}], "structuredContent":{"n":1.00} }}'));
});

test('an abstaining gate releases the tool result', async () => {
  const res = await call('allowed');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.id, id('allowed'));
  assert.deepEqual(body.result.content, [{ type: 'text', text: 'public' }]);
});

for (const label of ['text', 'structured', 'embeddedText', 'link']) {
  test('the output policy reads ' + label, async () => {
    const res = await call(label);
    assert.equal(res.status, 451);
    const body = await res.json();
    error(body, label);
    assert.equal(body.error.message, policy);
    assert.equal(body.error.data.reason, 'hook_rejected');
  });
}

for (const label of ['image', 'audio', 'embeddedBlob']) {
  test('unread ' + label + ' is held and refused', async () => {
    const res = await call(label);
    assert.equal(res.status, 503);
    const raw = await res.text();
    assert.ok(!raw.includes('Zml4dHVyZQ=='));
    error(JSON.parse(raw), label);
  });
}

for (const label of ['notification', 'sampling', 'elicitation']) {
  test('a live member ' + label + ' is refused before delivery', async () => {
    const res = await call(label);
    assert.match(res.headers.get('content-type'), /^text\/event-stream\b/);
    const raw = await res.text();
    assert.ok(!raw.includes('urn:fixture:restricted'));
    const body = onlyEvent(raw);
    error(body, label);
    assert.equal(body.error.data.reason, 'hook_rejected');
    await assertCancelled(label);
  });
}

test('core rejects a later SSE window and cancels the live exchange', async () => {
  const res = await call('stream');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /^text\/event-stream\b/);
  const decoder = new TextDecoder();
  const reader = res.body.getReader();
  let text = '';
  while (!text.includes('\n\n')) {
    const { value, done } = await reader.read();
    assert.ok(!done, 'stream ended before the member sent its result');
    text += decoder.decode(value, { stream: true });
  }
  assert.match(text, /^:[^\n]*\n\n$/);
  assert.equal(await control('/release'), 204);
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    text += decoder.decode(value, { stream: true });
  }
  text += decoder.decode();
  assert.ok(!text.includes('urn:fixture:restricted'));
  const body = onlyEvent(text);
  error(body, 'stream');
  assert.equal(body.error.data.reason, 'hook_rejected');
  assert.equal(body.error.message, policy);
  await assertCancelled('stream');
});
