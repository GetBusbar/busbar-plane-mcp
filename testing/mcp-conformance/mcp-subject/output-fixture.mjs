// SPDX-License-Identifier: Apache-2.0
// Used only by the output-gate H2 scenario.
const restricted = 'urn:fixture:restricted';
const media = 'Zml4dHVyZQ==';
const content = part => ({ content: [part] });
const results = {
  allowed: content({ type: 'text', text: 'public' }),
  text: content({ type: 'text', text: restricted }),
  structured: { content: [], structuredContent: { classification: restricted } },
  image: content({ type: 'image', mimeType: 'image/png', data: media }),
  audio: content({ type: 'audio', mimeType: 'audio/wav', data: media }),
  embeddedText: content({ type: 'resource', resource: { uri: 'urn:fixture:doc', text: restricted } }),
  embeddedBlob: content({ type: 'resource', resource: { uri: 'urn:fixture:doc', blob: media } }),
  embeddedMixed: content({ type: 'resource', resource: { uri: 'urn:fixture:doc', text: 'public', blob: media } }),
  link: content({ type: 'resource_link', name: 'fixture', uri: restricted }),
};
const sideband = {
  notification: { method: 'notifications/message', params: { level: 'info', data: restricted } },
  sampling: { id: 'member-sampling', method: 'sampling/createMessage',
    params: { messages: [{ role: 'user', content: { type: 'text', text: restricted } }], maxTokens: 8 } },
  elicitation: { id: 'member-elicit', method: 'elicitation/create',
    params: { message: restricted, requestedSchema: { type: 'object', properties: {} } } },
};

results.mixed = { content: [...results.text.content, ...results.image.content] };

let held;
const closed = new Set();

export function control(path, res) {
  if (path === '/release') {
    if (!held) return res.writeHead(409).end();
    held.write();
    held = undefined;
    return res.writeHead(204).end();
  }
  const label = path.slice('/closed/'.length);
  return res.writeHead(closed.has(label) ? 200 : 409).end();
}

export function answer(body, res) {
  const label = body.params.arguments.label;
  const reply = result => ({ id: body.id, jsonrpc: '2.0', result: { resultType: 'complete', ...result } });
  if (Object.hasOwn(results, label)) {
    return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reply(results[label])));
  }
  if (label === 'wire') {
    if (body.id !== 1) return res.writeHead(400).end();
    const raw = '{"id":1,"jsonrpc":"2.0","result":{ "resultType":"complete", "content":[{"type":"text","text":"a\\u0062"}], "structuredContent":{"n":1.00} }}';
    return res.writeHead(200, { 'content-type': 'application/json' }).end(raw);
  }
  if (!Object.hasOwn(sideband, label) && label !== 'stream' && label !== 'held-result') return res.writeHead(400).end();
  res.writeHead(200, { 'content-type': 'text/event-stream' });
  res.on('close', () => {
    if (!res.writableEnded) closed.add(label);
    if (held?.label === label) held = undefined;
  });
  const event = message => res.write('event: message\ndata: ' + JSON.stringify(message) + '\n\n');
  if (label === 'stream') {
    held = { label, write: () => event(reply(results.text)) };
    res.write(': keepalive\n\n');
  } else {
    event(label === 'held-result' ? reply(results.text) : { jsonrpc: '2.0', ...sideband[label] });
  }
  // The peer deliberately never ends its response. Only Busbar can cancel it.
}
