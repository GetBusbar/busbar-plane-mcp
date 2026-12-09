// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { validate, compare } from './baseline.mjs';

const table = readFileSync(new URL('../../../plane-tools-plugin/tests/vendor_spec/xdialect/cells.tsv', import.meta.url), 'utf8');
const digest = createHash('sha256').update(table).digest('hex');
const keys = table.trimEnd().split('\n').slice(1).map(line => line.split('\t').slice(0, 3));
const event = (direction, bytes) => ({ direction, bytes: Buffer.from(bytes).toString('base64') });
function capture() {
  return {
    format: 'busbar.mcp.wire-baseline/1', table_sha256: digest,
    source: { commit: 'f'.repeat(40), core_pin: 'e'.repeat(40) },
    // A fresh key per capture: a test that mutates one capture's key must not rewrite the table
    // keys every later capture is built from.
    cells: keys.map(key => ({ key: [...key],
      caller: { disposition: 'traffic', events: [event('to-plane', '{ "id":1 }\r\n'), event('from-plane', '{"result":{}}\n')] },
      upstream: { disposition: 'traffic', events: [event('from-plane', '{"id":1}'), event('to-plane', '{"result":{}}')] },
    })),
  };
}

test('the entire current table and both directions compare byte for byte', () => {
  const original = capture();
  validate(original, table);
  const candidate = structuredClone(original);
  candidate.source.commit = 'a'.repeat(40);
  compare(original, candidate, table);
});

test('every cell, including refused cells, is mandatory and unique', () => {
  for (let index = 0; index < keys.length; index++) {
    const missing = capture();
    missing.cells.splice(index, 1);
    assert.throws(() => validate(missing, table), /cell/);
  }
  const duplicate = capture();
  duplicate.cells[1] = duplicate.cells[0];
  assert.throws(() => validate(duplicate, table), /cell/);
});

test('both sides must carry bytes or an explicit no-traffic observation', () => {
  for (const side of ['caller', 'upstream']) {
    const absent = capture();
    delete absent.cells[0][side];
    assert.throws(() => validate(absent, table));
    const empty = capture();
    empty.cells[0][side].events = [];
    assert.throws(() => validate(empty, table));
    empty.cells[0][side].disposition = 'no-traffic';
    validate(empty, table);
    empty.cells[0][side].events.push(event('to-plane', 'x'));
    assert.throws(() => validate(empty, table));
  }
});

test('whitespace, framing, number spellings, direction, order and missing events are wire changes', () => {
  const original = capture();
  for (const side of ['caller', 'upstream']) {
    const mutations = [
      events => { events[0].bytes = Buffer.concat([Buffer.from(events[0].bytes, 'base64'), Buffer.from(' ')]).toString('base64'); },
      events => { events[0].bytes = Buffer.from('{ "id":1 }\n').toString('base64'); },
      events => { events[0].bytes = Buffer.from('{ "id":1.0 }\r\n').toString('base64'); },
      events => { events[0].direction = events[1].direction; },
      events => { events.reverse(); },
      events => { events.pop(); },
    ];
    for (const mutate of mutations) {
      const changed = capture();
      mutate(changed.cells[0][side].events);
      assert.throws(() => compare(original, changed, table), /wire differs/);
    }
  }
});

test('stale table, invalid provenance, malformed base64 and unknown fields fail closed', () => {
  for (const mutate of [
    value => { value.table_sha256 = '0'.repeat(64); },
    value => { value.source.commit = 'unknown'; },
    value => { value.cells[0].caller.events[0].bytes = '!!!!'; },
    value => { value.cells[0].caller.events[0].bytes = 'YQ'; },
    value => { value.cells[0].caller.events[0].parsed = {}; },
    value => { value.cells[0].caller.disposition = 'skipped'; },
    value => { value.cells[0].key[0] = '2099-01-01'; },
  ]) {
    const broken = capture();
    mutate(broken);
    assert.throws(() => validate(broken, table));
  }
  // A mutated capture leaves the next one whole: it still covers the current table.
  validate(capture(), table);
});

// These synthetic values exercise rejection/plumbing only; they are never a real baseline.
const provenance = await import('./provenance.mjs');
function evidence(value, bytes) {
  return { format: 'busbar.mcp.real-wire-capture/1', artifact_sha256: createHash('sha256').update(bytes).digest('hex'),
    source: value.source, cells: value.cells.map(cell => ({ key: cell.key, stimulus_attempted: true,
      caller: { closed: true, joined: true }, upstream: { closed: true, joined: true } })) };
}
function originalInputs() {
  const value = capture();
  const bytes = Buffer.from(JSON.stringify(value));
  const receipt = evidence(value, bytes);
  const job = { id: 123, status: 'success', web_url: 'https://github.com/GetBusbar/busbar/-/jobs/123',
    commit: { id: value.source.commit }, pipeline: { project_id: 3, sha: value.source.commit },
    artifacts_file: { filename: 'artifacts.zip', size: 100 } };
  return { value, bytes, receipt, job };
}

test('freeze binds the original CI job, source, exact artifact bytes and completed observers', () => {
  const { value, bytes, receipt, job } = originalInputs();
  const pin = provenance.freeze(bytes, receipt, job, table);
  assert.equal(pin.job_id, job.id);
  assert.equal(pin.commit, value.source.commit);
  assert.equal(pin.sha256, createHash('sha256').update(bytes).digest('hex'));
  for (const mutate of [
    input => { input.job.status = 'failed'; },
    input => { input.job.pipeline.project_id = 9; },
    input => { input.job.commit.id = 'a'.repeat(40); },
    input => { input.job.pipeline.sha = 'a'.repeat(40); },
    input => { input.job.web_url += '0'; },
    input => { delete input.job.artifacts_file; },
    input => { input.receipt.cells.pop(); },
    input => { input.receipt.cells[0].stimulus_attempted = false; },
    input => { input.receipt.cells[0].caller.joined = false; },
    input => { input.receipt.cells[0].upstream.closed = false; },
    input => { input.receipt.artifact_sha256 = '0'.repeat(64); },
    input => { input.receipt.source.commit = 'b'.repeat(40); },
  ]) {
    const input = originalInputs();
    mutate(input);
    assert.throws(() => provenance.freeze(input.bytes, input.receipt, input.job, table));
  }
});

test('pinned comparison rejects substituted originals, stale candidates, incomplete capture and changed wire', () => {
  const { value, bytes, receipt, job } = originalInputs();
  const pin = provenance.freeze(bytes, receipt, job, table);
  const candidate = structuredClone(value);
  candidate.source.commit = 'a'.repeat(40);
  const encoded = Buffer.from(JSON.stringify(candidate));
  const completed = evidence(candidate, encoded);
  const check = (p = pin, original = bytes, fresh = encoded, proof = completed, commit = candidate.source.commit, engine = value.source.core_pin) =>
    provenance.check(p, original, receipt, fresh, proof, table, commit, engine);
  check();
  assert.throws(() => check(pin, Buffer.concat([bytes, Buffer.from('\n')])));
  assert.throws(() => check({ ...pin, job_id: 0 }));
  assert.throws(() => check(pin, bytes, encoded, completed, 'b'.repeat(40)));
  assert.throws(() => check(pin, bytes, encoded, completed, candidate.source.commit, 'b'.repeat(40)));
  const partial = structuredClone(completed);
  partial.cells[0].caller.closed = false;
  assert.throws(() => check(pin, bytes, encoded, partial));
  candidate.cells[0].caller.events[0].bytes = Buffer.from('changed').toString('base64');
  const changed = Buffer.from(JSON.stringify(candidate));
  assert.throws(() => check(pin, bytes, changed, evidence(candidate, changed)), /wire differs/);
});
