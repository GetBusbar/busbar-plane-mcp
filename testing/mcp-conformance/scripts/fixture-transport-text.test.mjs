import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { StdioPeer } from '../src/core/stdio-peer.mjs';

test('stderr retains a character split across pipe writes', async () => {
  const peer = new StdioPeer(process.execPath, ['-e', `
    const bytes = Buffer.from('冬');
    process.stderr.write(bytes.subarray(0, 1), () => process.stdout.write('ready'));
    process.stdin.once('data', () => process.stderr.end(bytes.subarray(1), () => process.exit()));
  `]).start();
  try {
    await once(peer.proc.stdout, 'data');
    peer.proc.stdin.write('\n');
    await once(peer.proc, 'close');
    assert.equal(peer.stderr, '冬');
  } finally { await peer.stop(); }
});

test('event reader assembles multiline payloads across CRLF chunk boundaries', async () => {
  const { createSseReader } = await import('../src/core/sse-reader.mjs');
  const messages = [];
  const read = createSseReader(payload => { messages.push(JSON.parse(payload)); return true; });
  for (const char of 'data: {"name":\r\ndata: "冬"}\r\n\r\n') read(char);
  assert.equal(read('', true), 1);
  assert.deepEqual(messages, [{ name: '冬' }]);
});

test('blank SSE priming events leave the following JSON message readable', async () => {
  const { createSseReader } = await import('../src/core/sse-reader.mjs');
  const messages = [];
  const read = createSseReader(payload => {
    messages.push(JSON.parse(payload));
    return true;
  });
  assert.equal(read('data:\n\ndata:  \t\ndata:\n\n'), 0);
  assert.equal(read('data: {"id":1,"result":{}}\n\n', true), 1);
  assert.deepEqual(messages, [{ id: 1, result: {} }]);
});
