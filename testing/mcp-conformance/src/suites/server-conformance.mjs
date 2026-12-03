// SUBJECT ACTS AS MCP SERVER. We drive it as a client.
// Area: conformance. Every assertion cites a spec clause.

import { test } from '../core/runner.mjs';
import { REVISION } from '../core/spec.mjs';
import {
  request, notification, ERR, RETIRED_ERROR_CODES, SPEC_DEFINED_CODES,
  classify, isMcpEnvelope, jsonEqual, firstResourceUri, SERVER_INFO_KEY, PROTOCOL_VERSION_KEY, CLIENT_CAPS_KEY,
} from '../core/jsonrpc.mjs';

// Helper: start a fresh server peer for one test.
async function withServer(ctx, fn) {
  const peer = ctx.target.spawnServer();
  try {
    return await fn(peer);
  } finally {
    await peer.stop();
  }
}

async function assertMalformedMetaHttpStatus(ctx, peer, id) {
  // `close` drains stdout and the bridge's separate observation pipe. A response on
  // stdout alone is not a barrier for another pipe, and native stdio has no HTTP status.
  await peer.stop();
  if (peer.httpObservationError) throw peer.httpObservationError;
  if (!peer.httpTransport) {
    ctx.note('meta.httpStatusCoverage', 'native stdio: HTTP status is not observed');
    return;
  }
  const observed = peer.httpStatusesFor(id);
  if (observed.length !== 1) {
    throw new Error('HTTP status observation is missing or duplicated for the malformed-meta request');
  }
  ctx.assert('BASE.META.REQUIRED-FIELDS', observed[0].status === 400,
    `malformed _meta requires HTTP 400; observed=${JSON.stringify(observed)}`);
}

test({
  id: 'SRV.DISCOVER.IMPLEMENTED',
  title: 'server/discover is implemented and returns supportedVersions',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that omits server/discover, breaking every client that probes before use.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'server/discover'));
    const res = await peer.waitForId(1);
    ctx.assert('VER.DISCOVER-REQUIRED', !res.error, `error=${JSON.stringify(res.error)}`);
    ctx.assert('BASE.RES.ID-MATCHES', res.id === 1);
    ctx.assert('BASE.RES.HAS-RESULT', 'result' in res);
    ctx.assert('BASE.RES.RESULTTYPE', res.result && res.result.resultType === 'complete',
      `resultType=${res.result && res.result.resultType}`);
    ctx.assert('VER.DISCOVER-REQUIRED',
      Array.isArray(res.result && res.result.supportedVersions)
      && res.result.supportedVersions.includes(REVISION),
      `supportedVersions=${JSON.stringify(res.result && res.result.supportedVersions)}`);

    // Spec-permitted variation: which capabilities, what instructions, whether
    // serverInfo/ttlMs/cacheScope are present. Recorded, never failed.
    ctx.variance('discover.capabilityKeys',
      Object.keys((res.result && res.result.capabilities) || {}).sort());
    if (!res.result || typeof res.result !== 'object') return;   // failed above; nothing left to record
    ctx.variance('discover.supportedVersions', res.result.supportedVersions);
    ctx.variance('discover.hasInstructions', 'instructions' in res.result);
    ctx.variance('discover.hasTtlMs', 'ttlMs' in res.result);
    ctx.variance('discover.cacheScope', res.result.cacheScope ?? null);
    ctx.variance('discover.hasServerInfo',
      Boolean(res.result._meta && res.result._meta[SERVER_INFO_KEY]));
    // serverInfo is SHOULD, so this is advisory only.
    ctx.recommend('discover.serverInfoPresent',
      Boolean(res.result._meta && res.result._meta[SERVER_INFO_KEY]),
      'Spec says servers SHOULD include io.modelcontextprotocol/serverInfo; absence is legal but unhelpful.');
  }),
});

test({
  id: 'SRV.VERSION.UNSUPPORTED-32022',
  title: 'unknown protocol version is rejected with -32022 and a supported list',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that accepts any version string, so clients never learn to downgrade and silently mis-parse.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/list', {}, { protocolVersion: '1900-01-01' }));
    const res = await peer.waitForId(1);
    ctx.assert('VER.UNSUPPORTED-ERROR', Boolean(res.error), `got result=${JSON.stringify(res.result)}`);
    if (res.error) {
      ctx.assert('VER.UNSUPPORTED-ERROR', res.error.code === ERR.UNSUPPORTED_PROTOCOL_VERSION,
        `code=${res.error.code} expected ${ERR.UNSUPPORTED_PROTOCOL_VERSION}`);
      ctx.assert('BASE.ERR.CODE-INTEGER', Number.isInteger(res.error.code));
      ctx.assert('BASE.ERR.SHAPE', typeof res.error.message === 'string');
      ctx.assert('VER.UNSUPPORTED-ERROR',
        Array.isArray(res.error.data?.supported) && res.error.data.supported.length > 0
          && res.error.data.supported.every(version => typeof version === 'string' && version.length > 0),
        `data=${JSON.stringify(res.error.data)}`);
      ctx.assert('VER.UNSUPPORTED-ERROR', res.error.data?.requested === '1900-01-01',
        'the returned requested version must identify the rejected offer');
      ctx.variance('unsupportedVersion.hasRequestedField',
        Boolean(res.error.data && 'requested' in res.error.data));
      ctx.variance('unsupportedVersion.supported', res.error.data && res.error.data.supported);
    }
  }),
});

test({
  id: 'SRV.META.MISSING-PROTOCOL-VERSION',
  title: 'request without io.modelcontextprotocol/protocolVersion is rejected -32602',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that infers the protocol version from connection state, violating statelessness.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/list', {}, { protocolVersion: null }));
    const res = await peer.waitForId(1);
    ctx.assert('BASE.META.REQUIRED-FIELDS', Boolean(res.error),
      `expected error, got ${JSON.stringify(res.result)}`);
    if (res.error) {
      ctx.assert('BASE.META.REQUIRED-FIELDS', res.error.code === ERR.INVALID_PARAMS,
        `code=${res.error.code} expected ${ERR.INVALID_PARAMS}`);
    }
    await assertMalformedMetaHttpStatus(ctx, peer, 1);
  }),
});

test({
  id: 'SRV.META.MISSING-CAPABILITIES',
  title: 'request without io.modelcontextprotocol/clientCapabilities is rejected -32602',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that defaults absent client capabilities instead of rejecting, so capability bugs stay hidden.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/list', {}, { capabilities: null }));
    const res = await peer.waitForId(1);
    ctx.assert('BASE.META.REQUIRED-FIELDS', Boolean(res.error),
      `expected error, got ${JSON.stringify(res.result)}`);
    if (res.error) {
      ctx.assert('BASE.META.REQUIRED-FIELDS', res.error.code === ERR.INVALID_PARAMS,
        `code=${res.error.code}`);
    }
    await assertMalformedMetaHttpStatus(ctx, peer, 1);
  }),
});

test({
  id: 'SRV.METHOD.UNKNOWN-32601',
  title: 'unknown method returns -32601 Method not found',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that returns a success result or hangs on an unknown method, so clients cannot feature-detect.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'this/method/does/not/exist'));
    const res = await peer.waitForId(1);
    ctx.assert('BASE.ERR.SHAPE', Boolean(res.error), `got ${JSON.stringify(res.result)}`);
    if (res.error) {
      ctx.assert('BASE.ERR.SHAPE', res.error.code === ERR.METHOD_NOT_FOUND,
        `code=${res.error.code} expected ${ERR.METHOD_NOT_FOUND}`);
      ctx.assert('BASE.ERR.ID-MATCHES', res.id === 1);
    }
  }),
});

test({
  id: 'SRV.TOOLS.LIST-SHAPE',
  title: 'tools/list returns a well-formed tool array',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A tool whose inputSchema is null or not an object, which crashes schema-validating clients at call time.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'server/discover'));
    const disc = await peer.waitForId(1);
    const caps = (disc.result && disc.result.capabilities) || {};
    if (!('tools' in caps)) ctx.skip('server does not declare the tools capability');

    peer.send(request(2, 'tools/list'));
    const res = await peer.waitForId(2);
    ctx.assert('TOOLS.LIST-RESPONDS', !res.error, `error=${JSON.stringify(res.error)}`);
    ctx.assert('BASE.RES.RESULTTYPE', res.result && res.result.resultType === 'complete');
    const tools = res.result?.tools;
    ctx.assert('TOOLS.LIST-RESPONDS', Array.isArray(tools), 'tools is not an array');
    if (!Array.isArray(tools)) return;

    for (const t of tools) {
      ctx.assert('TOOLS.INPUTSCHEMA-VALID',
        t.inputSchema !== null && typeof t.inputSchema === 'object' && !Array.isArray(t.inputSchema),
        `tool ${t.name} inputSchema=${JSON.stringify(t.inputSchema)}`);
      ctx.assert('TOOLS.LIST-RESPONDS', typeof t.name === 'string' && t.name.length > 0,
        `tool name=${JSON.stringify(t.name)}`);
      // Name charset is SHOULD, so advisory only.
      ctx.recommend(`tools.nameCharset.${t.name}`,
        /^[A-Za-z0-9_.-]{1,128}$/.test(t.name),
        'Tool names SHOULD use only A-Za-z0-9_.- and be 1..128 chars.');
    }
    // Spec-permitted variation: which tools, titles, descriptions, schemas.
    ctx.variance('tools.names', tools.map((t) => t.name));
    ctx.variance('tools.count', tools.length);
    ctx.variance('tools.withOutputSchema', tools.filter((t) => t.outputSchema).map((t) => t.name));
    ctx.variance('tools.hasNextCursor', 'nextCursor' in (res.result || {}));
  }),
});

test({
  id: 'SRV.TOOLS.DETERMINISTIC-ORDER',
  title: 'tools/list returns the same order on repeated calls',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'Non-deterministic tool ordering, which destroys client caching and LLM prompt-cache hit rates.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/list'));
    const a = await peer.waitForId(1);
    if (a.error) ctx.skip('tools/list not supported');
    peer.send(request(2, 'tools/list'));
    const b = await peer.waitForId(2);
    const na = (a.result.tools || []).map((t) => t.name);
    const nb = (b.result.tools || []).map((t) => t.name);
    // SHOULD, not MUST. Advisory, plus a variance point so a differential run
    // shows control-stable vs subject-unstable.
    ctx.recommend('tools.deterministicOrder', JSON.stringify(na) === JSON.stringify(nb),
      'Spec SHOULD: same ordering across requests when the tool set has not changed.');
    ctx.variance('tools.orderStable', JSON.stringify(na) === JSON.stringify(nb));
  }),
});

test({
  id: 'SRV.TOOLS.SET-NOT-CONNECTION-SCOPED',
  title: 'tools/list is identical across two independent connections',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'fake',
  catches: 'A server that builds its tool set from connection state, which breaks under load balancing and reconnect.',
  run: async (ctx) => {
    const p1 = ctx.target.spawnServer();
    const p2 = ctx.target.spawnServer();
    try {
      p1.send(request(1, 'tools/list'));
      p2.send(request(1, 'tools/list'));
      const r1 = await p1.waitForId(1);
      const r2 = await p2.waitForId(1);
      if (r1.error || r2.error) ctx.skip('tools/list not supported');
      const n1 = JSON.stringify((r1.result.tools || []).map((t) => t.name).sort());
      const n2 = JSON.stringify((r2.result.tools || []).map((t) => t.name).sort());
      ctx.assert('TOOLS.SET-NOT-CONNECTION-SCOPED', n1 === n2, `conn1=${n1} conn2=${n2}`);
    } finally {
      await p1.stop();
      await p2.stop();
    }
  },
});

test({
  id: 'SRV.TOOLS.UNKNOWN-TOOL-IS-PROTOCOL-ERROR',
  title: 'calling an unknown tool yields a JSON-RPC error, not isError',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that answers an unknown tool with neither an error nor an isError result, so the caller cannot tell the tool is missing.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/call', {
      name: '__no_such_tool_in_any_implementation__', arguments: {},
    }));
    const res = await peer.waitForId(1);

    // WHY THIS IS NOT AN ASSERTION.
    //
    // The spec's Error Handling section lists "Unknown tool" under Protocol
    // Errors, but the sentence carries NO RFC2119 keyword. It is descriptive
    // prose, not a MUST. Our control (Python SDK mcp 2.0.0) answers an unknown
    // tool with `isError: true` rather than a JSON-RPC error, and on the plain
    // text of the spec that is legal.
    //
    // This test originally asserted the protocol-error routing and FAILED
    // against the control. That failure was a bug in this test, not a defect in
    // the control. It is recorded in the battery document as spec ambiguity
    // AMB-TOOLS-UNKNOWN.
    const signalled = Boolean(res.error)
      || Boolean(res.result && res.result.isError === true);
    ctx.assert('BASE.RES.ID-MATCHES', res.id === 1);
    ctx.assert('TOOLS.VALIDATE-INPUTS', signalled,
      `unknown tool was neither a JSON-RPC error nor an isError result: ${JSON.stringify(res).slice(0, 200)}`);

    ctx.variance('unknownTool.routing', res.error ? 'protocol-error' : 'isError-result');
    ctx.variance('unknownTool.errorCode', res.error ? res.error.code : null);
    ctx.recommend('unknownTool.usesProtocolError', Boolean(res.error),
      'The spec LISTS unknown tool under Protocol Errors but without a MUST. Returning a '
      + 'JSON-RPC error is the reading most clients expect; isError is defensible. Ambiguity AMB-TOOLS-UNKNOWN.');
    if (res.error) ctx.assert('BASE.ERR.CODE-INTEGER', Number.isInteger(res.error.code));
  }),
});

test({
  id: 'SRV.TOOLS.EXECUTION-ERROR-IS-RESULT',
  title: 'a failing tool reports a failure; record protocol-error versus isError routing',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'real',
  catches: 'A server that maps tool exceptions to protocol errors, so the model never sees the message it needs to self-correct.',
  run: (ctx) => withServer(ctx, async (peer) => {
    const toolName = ctx.target.failingTool;
    if (!toolName) ctx.skip('no known always-failing tool configured for this target');
    peer.send(request(1, 'tools/call', { name: toolName, arguments: {} }));
    const res = await peer.waitForId(1);
    // Same ambiguity as AMB-TOOLS-UNKNOWN, in the other direction: the spec
    // describes tool execution errors as isError results but never says MUST.
    // What IS assertable: if the server returns a result at all, that result
    // must be well formed and must carry resultType (BASE.RES.RESULTTYPE is a
    // real MUST), and the failure must be signalled somehow.
    const signalled = Boolean(res.error) || Boolean(res.result && res.result.isError === true);
    ctx.assert('TOOLS.VALIDATE-INPUTS', signalled,
      `a failing tool reported neither an error nor isError: ${JSON.stringify(res).slice(0, 200)}`);
    if (res.result) {
      ctx.assert('BASE.RES.RESULTTYPE', res.result.resultType === 'complete',
        `resultType=${res.result.resultType}`);
      ctx.variance('toolError.contentTypes',
        (res.result.content || []).map((c) => c.type));
    }
    ctx.variance('toolExecutionError.routing', res.error ? 'protocol-error' : 'isError-result');
    ctx.recommend('toolError.usesIsError', !res.error,
      'Spec guidance (no MUST): tool execution errors SHOULD reach the model as isError results '
      + 'so it can self-correct. A JSON-RPC error hides the message from the model.');
  }),
});

test({
  id: 'SRV.TOOLS.OUTPUTSCHEMA-CONFORMS',
  title: 'structuredContent conforms to the declared outputSchema',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'real',
  catches: 'A tool that advertises an outputSchema and then returns data violating it, breaking every validating client.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'tools/list'));
    const list = await peer.waitForId(1);
    if (list.error) ctx.skip('tools/list not supported');
    const withSchema = (list.result.tools || []).filter((t) => Object.hasOwn(t, 'outputSchema'));
    ctx.variance('outputSchema.declaringTools', withSchema.map((t) => t.name).sort());
    if (withSchema.length === 0) {
      ctx.skip('no tool declares an outputSchema, so this MUST is vacuous for this server. That is '
        + 'not neutral: a server that drops the output schema blinds every validating client, which '
        + 'can then no longer tell a conforming structured result from a violating one.');
    }
    const call = ctx.target.sampleCallFor;
    let checked = 0;
    for (const t of withSchema) {
      // ARGUMENTS ARE DERIVED FROM THE TOOL'S OWN `inputSchema`, and the optional `sampleCallFor`
      // hint only OVERRIDES that derivation.
      //
      // It used to be the other way round: `sampleCallFor` was the ONLY source, so a run that did
      // not supply it checked nothing and skipped. Nothing supplies it — not `run-control.sh`, not
      // the subject leg, not the negative control — so this test had never executed anywhere against
      // anything, control included, for its whole life. A conformance test that has never run is not
      // a weaker test than one that has; it is not a test.
      //
      // The derivation is honest about what it can do: `sampleArgsFromSchema` builds the smallest
      // instance the declared schema accepts, and returns `null` when it cannot (an unsupported
      // keyword, a `$ref` it must not dereference — BASE.SCHEMA.NO-NETWORK-REF). A `null` skips THAT
      // TOOL and is recorded, so a server whose every output-schema tool is underivable still
      // reports honestly rather than silently.
      const args = (call && call[t.name]) || sampleArgsFromSchema(t.inputSchema);
      if (!args) {
        ctx.variance(`outputSchema.${t.name}.argumentsDerivable`, false);
        continue;
      }
      peer.send(request(`os-${t.name}`, 'tools/call', { name: t.name, arguments: args }));
      const res = await peer.waitForId(`os-${t.name}`);
      if (res.error || !res.result) {
        // The derived arguments were legal against the DECLARED schema, so a protocol error here is
        // a statement about the server rather than about this test — recorded, because a run where
        // every call errored must not read like a run where every result conformed.
        ctx.variance(`outputSchema.${t.name}.callAnswered`,
          res.error ? `error:${res.error.code}` : 'no-result');
        continue;
      }
      if (res.result.isError === true) {
        ctx.variance(`outputSchema.${t.name}.callAnswered`, 'tool-execution-error');
        continue;
      }
      checked += 1;
      ctx.assert('TOOLS.OUTPUTSCHEMA-CONFORMANCE', 'structuredContent' in res.result,
        `tool=${t.name} declared outputSchema but returned no structuredContent`);
      if ('structuredContent' in res.result) {
        const ok = validateAgainstSchema(res.result.structuredContent, t.outputSchema);
        if (!ok.supported) throw new Error(`Cannot evaluate outputSchema for ${t.name}: ${ok.errors.join('; ')}`);
        ctx.assert('TOOLS.OUTPUTSCHEMA-CONFORMANCE', ok.valid,
          `tool=${t.name} errors=${ok.errors.join('; ')}`);
      } else {
        ctx.variance(`outputSchema.${t.name}.structuredContentPresent`, false);
      }
    }
    if (checked === 0) {
      ctx.skip(`${withSchema.length} tool(s) declare an outputSchema and not one could be called: `
        + 'every one either had arguments this validator cannot derive from its own inputSchema, or '
        + 'refused the smallest instance its own schema declares legal.');
    }
    ctx.variance('outputSchema.toolsChecked', checked);
  }),
});

/**
 * The SMALLEST instance a declared `inputSchema` accepts, or `null` when one cannot be derived.
 *
 * This exists because a server's own `inputSchema` is the only description of a tool's arguments
 * that MCP standardises — so it is the only source a harness containing no per-subject knowledge is
 * allowed to read. Deriving from it is what turns TOOLS.OUTPUTSCHEMA-CONFORMANCE from a clause
 * nobody supplies a hint for into a clause that runs against every server.
 *
 * DELIBERATELY CONSERVATIVE. It returns `null` rather than guessing whenever the schema says
 * something this function does not model, because a guessed argument that the server rejects
 * produces a red that is about this function. In particular:
 *
 *   * `$ref` is NEVER dereferenced, local or remote. BASE.SCHEMA.NO-NETWORK-REF forbids the remote
 *     case outright, and resolving only the local case would make the behaviour depend on where the
 *     author happened to put the definition.
 *   * `const` and the first `enum` member are used verbatim, because a synthesised value of the
 *     right TYPE would still be the wrong VALUE and would be rejected.
 *   * only REQUIRED properties are populated. An optional property is optional; supplying one can
 *     only add ways for a call to be refused, and `additionalProperties: false` makes that concrete.
 *   * `if`/`then`/`else`, `allOf`, `anyOf`, `oneOf`, `not` and `dependentRequired` are NOT modelled,
 *     and a schema carrying any of them at the top level yields `null`. Those keywords can make an
 *     instance that satisfies `properties` and `required` illegal anyway, so producing one would be
 *     asserting something false about the schema.
 *   * an instance larger than MAX_SAMPLE_UNITS is not built: nested `minItems` multiply.
 */
const MAX_SAMPLE_UNITS = 65536;

/** The size of a sample: one per value, and one per character. Counting stops once past the limit. */
function sampleUnits(value) {
  if (typeof value === 'string') return 1 + value.length;
  if (value === null || typeof value !== 'object') return 1;
  let units = 1;
  for (const [key, item] of Object.entries(value)) {
    units += (Array.isArray(value) ? 0 : key.length) + sampleUnits(item);
    if (units > MAX_SAMPLE_UNITS) break;
  }
  return units;
}

export function sampleArgsFromSchema(schema, depth = 0) {
  if (depth > 6) return null;
  if (!schema || typeof schema !== 'object' || Array.isArray(schema)) return null;
  const UNMODELLED = ['allOf', 'anyOf', 'oneOf', 'not', 'if', 'then', 'else', 'dependentRequired',
    'dependentSchemas', '$ref'];
  if (UNMODELLED.some((k) => k in schema)) return null;
  if (schema.type !== undefined && schema.type !== 'object') return null;
  const props = schema.properties || {};
  const required = Array.isArray(schema.required) ? schema.required : [];
  const out = {};
  for (const name of required) {
    const v = sampleValue(props[name], depth + 1);
    if (v === undefined) return null;      // a required property this function cannot instantiate
    out[name] = v;
  }
  if (sampleUnits(out) > MAX_SAMPLE_UNITS) return null;
  return validateAgainstSchema(out, schema).valid ? out : null;
}

/** One value for one property schema, or `undefined` when it cannot be derived. */
function sampleValue(s, depth = 0) {
  if (depth > 6) return undefined;                       // a cycle, or a schema too deep to be a fixture
  if (!s || typeof s !== 'object' || Array.isArray(s)) return undefined;
  if ((s.minLength ?? 0) > 4096 || (s.minItems ?? 0) > 64) return undefined;
  if ('$ref' in s) return undefined;                     // never dereferenced: see above
  if ('const' in s) return s.const;
  if (Array.isArray(s.enum)) return s.enum.length ? s.enum[0] : undefined;
  const type = Array.isArray(s.type) ? s.type.find((t) => t !== 'null') : s.type;
  switch (type) {
    case 'string': return typeof s.minLength === 'number' && s.minLength > 0
      ? 'x'.repeat(s.minLength) : 'conformance-probe';
    case 'integer': return Number.isFinite(s.minimum) ? Math.ceil(s.minimum) : 1;
    case 'number': return Number.isFinite(s.minimum) ? s.minimum : 1;
    case 'boolean': return true;
    case 'null': return null;
    case 'array': {
      const min = Number.isInteger(s.minItems) ? s.minItems : 0;
      if (min === 0) return [];
      const item = sampleValue(s.items, depth + 1);
      if (item === undefined || sampleUnits(item) * min > MAX_SAMPLE_UNITS) return undefined;
      return Array.from({ length: min }, () => item);
    }
    case 'object': {
      const nested = sampleArgsFromSchema({ ...s, type: 'object' }, depth + 1);
      return nested === null ? undefined : nested;
    }
    // No `type` at all: any instance is legal, so the cheapest one is.
    case undefined: return 'conformance-probe';
    default: return undefined;
  }
}

// A bounded evaluator: unknown validation semantics make the schema unsupported,
// never conformant. No refs are fetched, including local refs this evaluator cannot resolve.
export function validateAgainstSchema(value, schema, path = '$') {
  const errors = [];
  const unsupported = [];
  const annotations = new Set(['$id', '$comment', 'title', 'description', 'default', 'examples', 'deprecated', 'readOnly', 'writeOnly']);
  const keywords = new Set(['$schema', 'type', 'enum', 'const', 'properties', 'required', 'additionalProperties',
    'items', 'minItems', 'maxItems', 'uniqueItems', 'minLength', 'maxLength', 'pattern',
    'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minProperties', 'maxProperties']);
  const types = new Set(['null', 'boolean', 'object', 'array', 'number', 'integer', 'string']);
  const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
  const owns = (v, key) => Object.hasOwn(v, key);
  const nonnegative = new Set(['minItems', 'maxItems', 'minLength', 'maxLength', 'minProperties', 'maxProperties']);
  const numeric = new Set(['minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf']);
  const inspect = (s, p) => {
    if (typeof s === 'boolean') return;
    if (!isObject(s)) { unsupported.push(`${p}: schema must be an object or boolean`); return; }
    for (const [k, v] of Object.entries(s)) {
      if (!annotations.has(k) && !keywords.has(k)) unsupported.push(`${p}: unsupported keyword ${k}`);
      if (nonnegative.has(k) && (!Number.isInteger(v) || v < 0)) unsupported.push(`${p}: invalid ${k}`);
      if (numeric.has(k) && (typeof v !== 'number' || !Number.isFinite(v) || (k === 'multipleOf' && v <= 0))) {
        unsupported.push(`${p}: invalid ${k}`);
      }
    }
    if (owns(s, '$schema') && ![
      'https://json-schema.org/draft/2020-12/schema', 'https://json-schema.org/draft/2019-09/schema',
      'http://json-schema.org/draft-07/schema#',
    ].includes(s.$schema)) unsupported.push(`${p}: unsupported schema dialect ${s.$schema}`);
    if (owns(s, 'type')) {
      const declared = Array.isArray(s.type) ? s.type : [s.type];
      if (!declared.length || declared.some((t) => !types.has(t)) || new Set(declared).size !== declared.length) {
        unsupported.push(`${p}: invalid type`);
      }
    }
    if (owns(s, 'enum') && (!Array.isArray(s.enum) || !s.enum.length)) unsupported.push(`${p}: invalid enum`);
    if (owns(s, 'required') && (!Array.isArray(s.required) || s.required.some((k) => typeof k !== 'string')
      || new Set(s.required).size !== s.required.length)) unsupported.push(`${p}: invalid required`);
    if (owns(s, 'properties')) {
      if (!isObject(s.properties)) unsupported.push(`${p}: invalid properties`);
      else for (const [k, child] of Object.entries(s.properties)) inspect(child, `${p}.properties.${k}`);
    }
    for (const k of ['items', 'additionalProperties']) if (owns(s, k)) inspect(s[k], `${p}.${k}`);
    if (owns(s, 'uniqueItems') && typeof s.uniqueItems !== 'boolean') unsupported.push(`${p}: invalid uniqueItems`);
    if (owns(s, 'pattern')) {
      try {
        if (typeof s.pattern !== 'string') throw new Error('pattern must be a string');
        new RegExp(s.pattern, 'u');
      } catch { unsupported.push(`${p}: unsupported or invalid pattern`); }
    }
  };
  inspect(schema, path);
  if (unsupported.length) return { valid: false, supported: false, errors: unsupported };
  const walk = (v, s, p) => {
    if (s === true) return;
    if (s === false) { errors.push(`${p}: false schema rejects every value`); return; }
    const actual = v === null ? 'null' : Array.isArray(v) ? 'array'
      : Number.isInteger(v) ? 'integer' : typeof v;
    if (owns(s, 'type')) {
      const declared = Array.isArray(s.type) ? s.type : [s.type];
      if (!declared.some((t) => t === actual || (t === 'number' && actual === 'integer'))) {
        errors.push(`${p}: expected ${declared.join('|')}, got ${actual}`); return;
      }
    }
    if (owns(s, 'const') && !jsonEqual(v, s.const)) errors.push(`${p}: value differs from const`);
    if (owns(s, 'enum') && !s.enum.some((e) => jsonEqual(e, v))) errors.push(`${p}: value not in enum`);
    if (typeof v === 'number') {
      for (const [k, violated] of [
        ['minimum', v < s.minimum], ['maximum', v > s.maximum],
        ['exclusiveMinimum', v <= s.exclusiveMinimum], ['exclusiveMaximum', v >= s.exclusiveMaximum],
      ]) if (owns(s, k) && violated) errors.push(`${p}: violates ${k}`);
      if (owns(s, 'multipleOf')) {
        // Exact integer division is reliable here. Decimal arithmetic is not silently rounded.
        if (!Number.isSafeInteger(v) || !Number.isSafeInteger(s.multipleOf)) {
          unsupported.push(`${p}: non-integer multipleOf evaluation is unsupported`);
        } else if (v % s.multipleOf !== 0) errors.push(`${p}: violates multipleOf`);
      }
    }
    if (typeof v === 'string') {
      const length = [...v].length;
      if (owns(s, 'minLength') && length < s.minLength) errors.push(`${p}: violates minLength`);
      if (owns(s, 'maxLength') && length > s.maxLength) errors.push(`${p}: violates maxLength`);
      if (owns(s, 'pattern') && !new RegExp(s.pattern, 'u').test(v)) errors.push(`${p}: violates pattern`);
    }
    if (Array.isArray(v)) {
      if (owns(s, 'minItems') && v.length < s.minItems) errors.push(`${p}: violates minItems`);
      if (owns(s, 'maxItems') && v.length > s.maxItems) errors.push(`${p}: violates maxItems`);
      if (s.uniqueItems && v.some((x, i) => v.slice(0, i).some((y) => jsonEqual(x, y)))) errors.push(`${p}: violates uniqueItems`);
      if (owns(s, 'items')) v.forEach((item, i) => walk(item, s.items, `${p}[${i}]`));
    }
    if (isObject(v)) {
      const keys = Object.keys(v);
      if (owns(s, 'minProperties') && keys.length < s.minProperties) errors.push(`${p}: violates minProperties`);
      if (owns(s, 'maxProperties') && keys.length > s.maxProperties) errors.push(`${p}: violates maxProperties`);
      for (const k of s.required || []) if (!owns(v, k)) errors.push(`${p}: missing required property ${JSON.stringify(k)}`);
      for (const k of keys) {
        if (s.properties && owns(s.properties, k)) walk(v[k], s.properties[k], `${p}.${k}`);
        else if (owns(s, 'additionalProperties')) walk(v[k], s.additionalProperties, `${p}.${k}`);
      }
    }
  };
  walk(value, schema, path);
  return { valid: !errors.length && !unsupported.length, supported: !unsupported.length, errors: [...errors, ...unsupported] };
}

test({
  id: 'SRV.NOTIF.NO-RESPONSE',
  title: 'a notification receives no response',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'fake', timing: true,
  catches: 'A server that replies to notifications, corrupting client id bookkeeping with unmatched responses.',
  run: (ctx) => withServer(ctx, async (peer) => {
    // Send a notification, then a request. When the request is answered we
    // know the notification has been fully processed: that is the
    // deterministic barrier, not a sleep.
    peer.send(notification('notifications/cancelled', { requestId: 'never-issued' }));
    peer.send(request(99, 'server/discover'));
    await peer.waitForId(99);
    await peer.quiesce();
    const responses = peer.messages.filter((m) => m && typeof m === 'object' && ('result' in m || 'error' in m));
    const stray = responses.filter((m) => m.id !== 99);
    ctx.assert('BASE.NOTIF.NO-RESPONSE', responses.filter((m) => m.id === 99).length === 1,
      'only the barrier request may have one response');
    ctx.assert('BASE.NOTIF.NO-RESPONSE', stray.length === 0,
      `stray responses=${JSON.stringify(stray)}`);
  }),
});

test({
  id: 'SRV.PATTERN.NO-SERVER-REQUESTS',
  title: 'the server never writes a JSON-RPC request to stdout',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server still using the pre-2026 server-initiated request pattern, which modern clients will never answer.',
  run: (ctx) => withServer(ctx, async (peer) => {
    for (const [i, method] of ['server/discover', 'tools/list', 'resources/list', 'prompts/list'].entries()) {
      peer.send(request(i + 1, method));
      await peer.waitForId(i + 1); // an unsupported method still owes a correlated error response
    }
    const reqs = peer.serverRequests();
    ctx.assert('PAT.SERVER-NO-REQUESTS', reqs.length === 0,
      `server sent requests: ${JSON.stringify(reqs)}`);
    ctx.assert('STDIO.SERVER-NO-REQUESTS', reqs.length === 0);
  }),
});

test({
  id: 'SRV.STDIO.STDOUT-IS-CLEAN',
  title: 'every stdout line parses as JSON and contains no embedded newline',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that prints a banner or log line to stdout, which desynchronises every line-framed client.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'server/discover'));
    await peer.waitForId(1);
    peer.send(request(2, 'tools/list'));
    try { await peer.waitForId(2); } catch { /* optional */ }
    await peer.stop();
    const invalid = peer.messages.filter(message => !isMcpEnvelope(message, true));
    ctx.assert('STDIO.STDOUT-ONLY-MCP', peer.badLines.length === 0 && invalid.length === 0,
      `invalid stdout lines=${peer.badLines.length}, invalid JSON-RPC envelopes=${invalid.length}`);
    // Every parsed message must have been carried on exactly one line, which
    // our line splitter already guarantees; the observable violation would be
    // a line that fails to parse because the JSON was split across lines.
    ctx.assert('STDIO.NO-EMBEDDED-NEWLINES', peer.badLines.length === 0);
    ctx.variance('stdio.blankLinesEmitted',
      peer.rawLines.filter((l) => l.replace(/\r$/, '').trim() === '').length);
    ctx.variance('stdio.usesCRLF', peer.rawLines.some((l) => l.endsWith('\r')));
    ctx.note('stderrBytes', peer.stderr.length);
  }),
});

test({
  id: 'SRV.ERR.NO-RETIRED-CODES',
  title: 'no retired error code (-32002, -32042) is emitted',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'fake',
  catches: 'A server carried forward from 2025-11-25 still emitting -32002 for missing resources, which modern clients mis-handle.',
  run: (ctx) => withServer(ctx, async (peer) => {
    const probes = [
      ['resources/read', { uri: 'file:///definitely/not/here/at/all.txt' }],
      ['prompts/get', { name: '__no_such_prompt__', arguments: {} }],
      ['tools/call', { name: '__no_such_tool__', arguments: {} }],
    ];
    const seen = [];
    for (const [i, [method, params]] of probes.entries()) {
      peer.send(request(i + 1, method, params));
      let res;
      res = await peer.waitForId(i + 1);
      if (res.error) seen.push({ method, code: res.error.code });
    }
    const retired = seen.filter((s) => RETIRED_ERROR_CODES.includes(s.code));
    ctx.assert('BASE.ERR.NO-RETIRED-CODES', retired.length === 0,
      `retired codes emitted: ${JSON.stringify(retired)}`);

    // Reserved-range discipline: -32020..-32099 may only carry spec-defined codes.
    const badReserved = seen.filter((s) => s.code <= -32020 && s.code >= -32099
      && !SPEC_DEFINED_CODES.includes(s.code));
    ctx.assert('BASE.ERR.RESERVED-RANGE', badReserved.length === 0,
      `undefined codes in the spec-reserved sub-range: ${JSON.stringify(badReserved)}`);
    ctx.variance('errorCodes.byMethod', seen);
  }),
});

test({
  id: 'SRV.STATELESS.NO-HANDSHAKE-NEEDED',
  title: 'the first message on a fresh connection may be any RPC',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server that still requires an initialize handshake, rejecting every modern stateless client.',
  run: (ctx) => withServer(ctx, async (peer) => {
    // Capability discovery is on a separate connection; this tested connection stays fresh.
    const probe = ctx.target.spawnServer();
    try {
      probe.send(request('capabilities', 'server/discover'));
      const discovered = await probe.waitForId('capabilities');
      if (!Object.hasOwn(discovered.result?.capabilities || {}, 'tools')) ctx.skip('server does not declare tools');
    } finally { await probe.stop(); }
    // No discover, no initialize. Straight to a real call.
    peer.send(request(1, 'tools/list'));
    const res = await peer.waitForId(1);
    const supported = !res.error && Array.isArray(res.result?.tools);
    ctx.assert('BASE.STATELESS.NO-PRIOR-REQUESTS', supported,
      `server rejected an un-handshaked request: ${JSON.stringify(res.error)}`);
  }),
});

test({
  id: 'SRV.STDIO.EXITS-ON-EOF',
  title: 'the server exits when stdin is closed',
  role: 'server', area: 'conformance', tier: 'pr', peer: 'fake',
  catches: 'A server that ignores EOF, leaving orphaned processes after every client shutdown.',
  run: (ctx) => withServer(ctx, async (peer) => {
    peer.send(request(1, 'server/discover'));
    await peer.waitForId(1);
    peer.closeStdin();
    let exited = true;
    try {
      await peer.waitForExit(8000);
    } catch {
      exited = false;
    }
    // SHOULD, not MUST: advisory plus a variance point.
    ctx.recommend('stdio.exitsOnEof', exited,
      'Spec SHOULD: servers exit promptly when stdin is closed or reads return EOF.');
    ctx.variance('stdio.exitsOnEof', exited);
    ctx.variance('stdio.exitCode', peer.exitCode);
  }),
});

test({
  id: 'SRV.CACHE.HINTS-ON-CACHEABLE-RESULTS',
  title: 'cacheable operations carry ttlMs and cacheScope',
  role: 'server', area: 'conformance', tier: 'push', peer: 'fake',
  catches: 'A server omitting required caching hints, so every client re-fetches the tool list on every turn.',
  run: (ctx) => withServer(ctx, async (peer) => {
    const queries = ['server/discover', 'tools/list', 'prompts/list', 'resources/list', 'resources/templates/list']
      .map(method => [method, {}]);
    let checked = 0;
    for (const [i, [method, params]] of queries.entries()) {
      peer.send(request(i + 1, method, params));
      const res = await peer.waitForId(i + 1, 8000);
      if (method === 'resources/list') {
        const uri = firstResourceUri(res.result);
        if (uri) queries.push(['resources/read', { uri }]);
      }
      if (res.error || !res.result) continue;            // unsupported: not our business
      if (res.result.resultType !== 'complete') continue; // hints only apply to complete
      checked += 1;
      ctx.assert('CACHE.HINTS-REQUIRED', res.result.ttlMs !== undefined,
        `${method} result has no ttlMs`);
      ctx.assert('CACHE.HINTS-REQUIRED', res.result.cacheScope !== undefined,
        `${method} result has no cacheScope`);
      ctx.assert('CACHE.TTL-NON-NEGATIVE',
        Number.isFinite(res.result.ttlMs) && res.result.ttlMs >= 0,
        `${method} ttlMs=${res.result.ttlMs}`);
      if (res.result.cacheScope !== undefined) {
        ctx.assert('CACHE.SCOPE-VALUES',
          ['public', 'private'].includes(res.result.cacheScope),
          `${method} cacheScope=${JSON.stringify(res.result.cacheScope)}`);
      }
      ctx.variance(`cache.${method}.ttlMs`, res.result.ttlMs ?? null);
      ctx.variance(`cache.${method}.cacheScope`, res.result.cacheScope ?? null);
    }
    if (checked === 0) ctx.skip('no cacheable operation returned a complete result');
  }),
});
