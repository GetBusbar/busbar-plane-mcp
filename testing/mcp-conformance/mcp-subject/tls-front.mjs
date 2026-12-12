// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// A TLS FRONT FOR AN UPSTREAM THAT SPEAKS PLAIN HTTP: the official suite's own everything-server
// listens on plain HTTP, and Busbar approves a tool server only behind an authenticity root (a
// `cert_spki` pin over a verified chain). This terminates TLS with the fixture identity
// (fixture-tls.sh: MCP_FIXTURE_TLS_CERT / MCP_FIXTURE_TLS_KEY) on 127.0.0.1:<listen-port> and
// pipes each connection's bytes, unchanged in both directions, to 127.0.0.1:<target-port>. It reads
// nothing and rewrites nothing: what Busbar is judged on is what the kit's server sends.
//
// Usage: node tls-front.mjs <listen-port> <target-port>

import { createServer } from 'node:tls';
import { connect } from 'node:net';
import { readFileSync } from 'node:fs';

const [listenPort, targetPort] = process.argv.slice(2).map(Number);
const cert = process.env.MCP_FIXTURE_TLS_CERT;
const key = process.env.MCP_FIXTURE_TLS_KEY;
if (!listenPort || !targetPort || !cert || !key) {
  console.error('usage: MCP_FIXTURE_TLS_CERT=.. MCP_FIXTURE_TLS_KEY=.. tls-front.mjs <listen-port> <target-port>');
  process.exit(2);
}

const server = createServer(
  { cert: readFileSync(cert), key: readFileSync(key), minVersion: 'TLSv1.2' },
  (front) => {
    const back = connect(targetPort, '127.0.0.1');
    front.pipe(back);
    back.pipe(front);
    front.on('error', () => back.destroy());
    back.on('error', () => front.destroy());
    front.on('close', () => back.destroy());
    // An upstream that ended cleanly has already ended `front` through the pipe, and `front` closes once
    // it has written what it holds. Reading on lets the client's own end arrive; `back` takes no more.
    back.on('close', () => { if (back.readableEnded) front.resume(); else front.destroy(); });
  },
);
server.on('tlsClientError', () => {});
server.on('error', (error) => {
  console.error(`tls front listener failed: ${error.code}`);
  process.exit(1);
});
server.listen(listenPort, '127.0.0.1', () => console.log(`tls front 127.0.0.1:${listenPort} -> 127.0.0.1:${targetPort}`));
process.on('SIGTERM', () => process.exit(143));
