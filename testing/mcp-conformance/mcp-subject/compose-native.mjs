// SPDX-License-Identifier: Apache-2.0
// Link the candidate and the witness into the native conformance distribution.
import { readFileSync, writeFileSync, cpSync } from 'node:fs';
import { join } from 'node:path';

const [dist, plane] = process.argv.slice(2);
const manifest = join(dist, 'Cargo.toml');
const sections = readFileSync(manifest, 'utf8').split(/(?=^\[)/m);
function section(name) {
  const index = sections.findIndex(part => part.startsWith(`[${name}]\n`));
  if (index < 0) throw new Error(`missing [${name}] in ${manifest}`);
  return index;
}
function add(name, row) {
  const i = section(name);
  sections[i] = sections[i].replace('\n', `\n${row}\n`);
}
const deps = section('workspace.dependencies');
const candidate = /^(busbar-plane-(?:mcp|tools))\s*=\s*\{[^\n]+$/m;
const alias = sections[deps].match(candidate)?.[1];
if (!alias) throw new Error('missing native MCP dependency');
sections[deps] = sections[deps].replace(candidate,
  () => `${alias} = { package = "busbar-plane-tools", path = ${JSON.stringify(plane)} }`);
const entry = section('package.metadata.busbar.linked-entry');
if (!/^plane-mcp-door\s*=/m.test(sections[entry])) throw new Error('missing MCP entry');
sections[entry] = sections[entry].replace(/^plane-mcp-door\s*=.*$/m,
  `plane-mcp-door = "${alias.replaceAll('-', '_')}"`);

cpSync(new URL('./output-hook', import.meta.url), join(dist, 'output-hook'), { recursive: true });
add('dependencies', 'mcp-output-witness = { path = "output-hook" }');
for (const name of ['always-on', 'linked', 'linked-name']) {
  add(`package.metadata.busbar.${name}`, 'mcp-output-witness = "mcp-output-witness"');
}
add('package.metadata.busbar.linked-axes', 'mcp-output-witness = "min3-images"');
writeFileSync(manifest, sections.join(''));
