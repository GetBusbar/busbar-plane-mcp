// SPDX-License-Identifier: Apache-2.0
// Lossless MCP wire artifacts. Never parse/re-encode, redact, sort or normalize wire bytes here.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { pathToFileURL } from 'node:url';

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

function fields(value, names, where) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value), `${where}: expected object`);
  requireThat(isDeepStrictEqual(Object.keys(value).sort(), [...names].sort()), `${where}: unexpected or missing fields`);
}

function tableKeys(table) {
  const lines = table.split('\n');
  if (lines.at(-1) === '') lines.pop();
  requireThat(lines.shift() === 'caller\tupstream\toperation\tstatus\tevidence', 'unexpected cells.tsv header');
  const keys = lines.map(line => {
    const columns = line.split('\t');
    requireThat(columns.length === 5, 'malformed cells.tsv row');
    return columns.slice(0, 3);
  });
  requireThat(keys.length > 0 && new Set(keys.map(key => JSON.stringify(key))).size === keys.length, 'empty or duplicate table cells');
  return keys;
}

function leg(value, where) {
  fields(value, ['disposition', 'events'], where);
  requireThat(Array.isArray(value.events), `${where}: events must be an array`);
  requireThat(value.disposition === 'traffic' || value.disposition === 'no-traffic', `${where}: unknown disposition`);
  requireThat((value.disposition === 'traffic') === (value.events.length > 0), `${where}: traffic disposition contradicts events`);
  for (const [index, event] of value.events.entries()) {
    const at = `${where} event ${index}`;
    fields(event, ['direction', 'bytes'], at);
    requireThat(event.direction === 'to-plane' || event.direction === 'from-plane', `${at}: unknown direction`);
    requireThat(typeof event.bytes === 'string' && event.bytes.length > 0 &&
      Buffer.from(event.bytes, 'base64').toString('base64') === event.bytes, `${at}: noncanonical base64`);
  }
}

export function validate(value, table) {
  fields(value, ['format', 'table_sha256', 'source', 'cells'], 'baseline');
  requireThat(value.format === 'busbar.mcp.wire-baseline/1', 'unknown baseline format');
  requireThat(value.table_sha256 === createHash('sha256').update(table).digest('hex'), 'stale cells.tsv digest');
  fields(value.source, ['commit', 'core_pin'], 'source');
  for (const name of ['commit', 'core_pin']) {
    requireThat(typeof value.source[name] === 'string' && /^[0-9a-f]{40}$/.test(value.source[name]), `invalid source ${name}`);
  }
  const keys = tableKeys(table);
  requireThat(Array.isArray(value.cells) && value.cells.length === keys.length, 'missing or extra cells');
  for (const [index, cell] of value.cells.entries()) {
    const where = `cell ${index} ${keys[index].join(' / ')}`;
    fields(cell, ['key', 'caller', 'upstream'], where);
    requireThat(isDeepStrictEqual(cell.key, keys[index]), `${where}: missing, reordered or duplicate cell`);
    leg(cell.caller, `${where} caller`);
    leg(cell.upstream, `${where} upstream`);
  }
}

export function compare(baseline, candidate, table) {
  validate(baseline, table);
  validate(candidate, table);
  // Provenance changes between revisions; the observed wire must not. Events are complete
  // logical writes/frames, not arbitrary TCP reads, so transport packetization is irrelevant.
  for (const [index, cell] of baseline.cells.entries()) {
    for (const side of ['caller', 'upstream']) {
      requireThat(isDeepStrictEqual(cell[side], candidate.cells[index][side]),
        `wire differs: ${cell.key.join(' / ')} ${side}`);
    }
  }
}

// CI capture code supplies the complete artifact, then calls writeCapture. A partial run must
// retain its diagnostic output separately: it cannot be published as a valid baseline.
export function writeCapture(path, value, table) {
  validate(value, table);
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { flag: 'wx' });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [tablePath, baselinePath, candidatePath, ...extra] = process.argv.slice(2);
  requireThat(tablePath && baselinePath && candidatePath && extra.length === 0,
    'usage: node baseline.mjs <cells.tsv> <baseline.json> <candidate.json>');
  compare(JSON.parse(readFileSync(baselinePath, 'utf8')), JSON.parse(readFileSync(candidatePath, 'utf8')),
    readFileSync(tablePath, 'utf8'));
  console.log('MCP wire baseline: every cell and both sides byte-identical');
}
