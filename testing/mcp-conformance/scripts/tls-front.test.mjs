import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { syncBuiltinESMExports } from 'node:module';
import { Duplex } from 'node:stream';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

// The front runs in this process with its listener and its dial replaced, so the two ends of one
// connection are plain streams whose timing the test decides.
test('bytes the upstream sent before closing all reach a client that reads slowly', { timeout: 10000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-tls-front-'));
  const saved = { createServer: tls.createServer, connect: net.connect, argv: process.argv,
    cert: process.env.MCP_FIXTURE_TLS_CERT, key: process.env.MCP_FIXTURE_TLS_KEY };
  const back = new Duplex({ allowHalfOpen: false, read() {}, write(_chunk, _encoding, done) { done(); } });
  const received = [];
  const front = new Duplex({ read() {}, write(chunk, _encoding, done) {
    setTimeout(() => { received.push(chunk); done(); }, 50);
  } });
  try {
    for (const name of ['cert', 'key']) writeFileSync(join(dir, name), name);
    process.env.MCP_FIXTURE_TLS_CERT = join(dir, 'cert');
    process.env.MCP_FIXTURE_TLS_KEY = join(dir, 'key');
    process.argv = [process.execPath, 'tls-front.mjs', '1', '2'];
    let accept;
    tls.createServer = (_options, handler) => {
      accept = handler;
      return { on() { return this; }, listen() { return this; } };
    };
    net.connect = () => back;
    syncBuiltinESMExports();
    await import(new URL('../mcp-subject/tls-front.mjs', import.meta.url));
    accept(front);
    back.push('a');
    back.push('b');
    back.push(null);
    await delay(500);
    assert.equal(Buffer.concat(received).toString('utf8'), 'ab');
  } finally {
    front.destroy();
    back.destroy();
    tls.createServer = saved.createServer;
    net.connect = saved.connect;
    syncBuiltinESMExports();
    process.argv = saved.argv;
    for (const [name, value] of [['MCP_FIXTURE_TLS_CERT', saved.cert], ['MCP_FIXTURE_TLS_KEY', saved.key]]) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
