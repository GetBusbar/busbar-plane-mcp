#!/usr/bin/env node
// Independent MCP conformance battery.
//
//   run      execute the battery against one target, write a result JSON
//   compare  diff a control result against a subject result
//   list     list every test with its tier, role and the defect it catches
//
// The harness knows nothing about any particular implementation. A target is a
// launch command supplied on the command line or in the environment.

import { writeFileSync, readFileSync, mkdirSync, renameSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAll, runOne, allTests, VERDICT } from '../src/core/runner.mjs';
import { Target } from '../src/core/target.mjs';
import { StdioPeer } from '../src/core/stdio-peer.mjs';
import { compare, renderDifferential } from '../src/core/differential.mjs';
import { REVISION } from '../src/core/spec.mjs';

// Registering the suites is what populates the test registry.
import '../src/suites/server-conformance.mjs';
import '../src/suites/server-adversarial.mjs';
import '../src/suites/server-concurrency.mjs';
import '../src/suites/client-role.mjs';
import '../src/suites/seam.mjs';

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) out[a.slice(2, eq)] = a.slice(eq + 1);
      else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[a.slice(2)] = argv[++i];
      else out[a.slice(2)] = true;
    } else out._.push(a);
  }
  return out;
}

function usage() {
  console.log(`
Independent MCP conformance battery  (protocol revision ${REVISION})

  mcp-battery run --name NAME [--server-cmd CMD] [--client-cmd CMD] [options]
  mcp-battery compare --control FILE --subject FILE [--fail-on-divergence]
  mcp-battery list [--tier push|pr|prerelease]

run options
  --name NAME            label for the report                (env MCP_SUBJECT_NAME)
  --server-cmd CMD       launch the subject as an MCP server (env MCP_SUBJECT_SERVER_CMD)
  --client-cmd CMD       launch the subject as an MCP client (env MCP_SUBJECT_CLIENT_CMD)
  --failing-tool NAME    a tool that always fails            (env MCP_SUBJECT_FAILING_TOOL)
  --tier TIER            push | pr | prerelease  (default: push,pr)
  --area AREAS           comma list: conformance,adversarial,hostile,concurrency,seam
  --role ROLES           comma list: server,client,seam. A role you leave out is a DELIBERATE,
                         PRINTED narrowing: the result line then names the roles it measured.
  --allow-unarmed-role R comma list of roles that are requested but have no launch command. Without
                         it, a requested-but-unarmed role EXITS 2 rather than quietly leaving the
                         denominator. Never set this to keep a gate green.
  --only SUBSTR          run only tests whose id contains SUBSTR
  --checkpoint FILE      atomically preserve completed cases, including incomplete runs
  --out FILE             write the result JSON here
  --quiet                summary only

exit codes
  0  no failing tests
  1  at least one test FAILED or ERRORED
  2  the target was not runnable at all (nothing was tested)
`);
}

function summarise(results) {
  const by = { PASS: 0, FAIL: 0, SKIP: 0, ERROR: 0 };
  for (const r of results) by[r.verdict] = (by[r.verdict] || 0) + 1;
  return by;
}

// WHICH ROLES THIS RUN ACTUALLY MEASURED, named, next to the number it produced.
//
// A count with no role next to it is the thing that let the client-role hole hide: `50 pass, 0
// fail` was a true sentence about the SERVER role and read as a sentence about both. Every result
// line this file prints now carries the roles the run selected and the roles it did not, so the
// number cannot be quoted without the direction it measured coming along with it.
const ALL_ROLES = ['server', 'client', 'seam'];

// A misspelt role selects nothing and would report a direction as covered or declared that is neither.
function roleList(value) {
  const roles = String(value).split(',').map((role) => role.trim()).filter(Boolean);
  const unknown = roles.find((role) => !ALL_ROLES.includes(role));
  if (unknown !== undefined) {
    console.error(`FATAL: unknown role ${unknown}; expected one of ${ALL_ROLES.join(', ')}`);
    process.exit(2);
  }
  return roles;
}

function renderRun(results, target, quiet, roleAudit) {
  const L = [];
  const by = summarise(results);
  if (!quiet) {
    for (const r of results) {
      const mark = { PASS: 'PASS', FAIL: 'FAIL', SKIP: 'SKIP', ERROR: 'ERR ' }[r.verdict];
      L.push(`  ${mark}  [${r.tier.padEnd(10)}] ${r.id}`);
      if (r.verdict === 'FAIL') {
        for (const a of r.assertions.filter((x) => !x.ok)) {
          L.push(`          clause ${a.clause} (${a.level}) : ${a.detail}`);
          L.push(`          spec: ${a.url}`);
        }
      }
      if (r.verdict === 'ERROR') L.push(`          ${String(r.error).split('\n')[0]}`);
      if (r.verdict === 'SKIP') L.push(`          skipped: ${r.error}`);
    }
    L.push('');
  }
  L.push(`target      : ${target.name}`);
  L.push(`revision    : ${REVISION}`);
  L.push(`server role : ${target.hasServerRole ? target.serverLaunch : 'NOT CONFIGURED'}`);
  L.push(`client role : ${target.hasClientRole ? target.clientLaunch : 'NOT CONFIGURED'}`);
  if (roleAudit) {
    L.push(`roles run   : ${roleAudit.selected.join(',') || '<none>'}`);
    const notRun = ALL_ROLES.filter((r) => !roleAudit.selected.includes(r));
    for (const r of notRun) {
      const n = roleAudit.counts[r] || 0;
      const why = roleAudit.unarmed.includes(r)
        ? 'NOT ARMED (no launch command)'
        : 'not requested by --role';
      L.push(`roles NOT run: ${r} — ${why}; ${n} registered scenario(s) were not selected`);
    }
  }
  L.push(`results     : ${by.PASS} pass, ${by.FAIL} fail, ${by.ERROR} error, ${by.SKIP} skip`
    + (roleAudit ? `  [roles: ${roleAudit.selected.join(',') || 'none'}]` : ''));
  return L.join('\n');
}

async function cmdRun(args) {
  const target = new Target({
    name: args.name || process.env.MCP_SUBJECT_NAME || 'unnamed',
    serverLaunch: args['server-cmd'] || process.env.MCP_SUBJECT_SERVER_CMD || null,
    clientLaunch: args['client-cmd'] || process.env.MCP_SUBJECT_CLIENT_CMD || null,
    failingTool: args['failing-tool'] || process.env.MCP_SUBJECT_FAILING_TOOL || null,
    sampleCallFor: args['sample-calls']
      ? JSON.parse(args['sample-calls'])
      : (process.env.MCP_SUBJECT_SAMPLE_CALLS
        ? JSON.parse(process.env.MCP_SUBJECT_SAMPLE_CALLS) : null),
  });

  if (!target.hasServerRole && !target.hasClientRole) {
    console.error(`
FATAL: no target configured. Nothing was tested.

This gate refuses to pass vacuously. Supply at least one of:
  --server-cmd "<command that starts the subject as an MCP server on stdio>"
  --client-cmd "<command that starts the subject as an MCP client>"
or set MCP_SUBJECT_SERVER_CMD / MCP_SUBJECT_CLIENT_CMD.
`);
    process.exit(2);
  }

  const filter = {};
  const tier = args.tier || 'push,pr';
  filter.tiers = tier === 'all' ? ['push', 'pr', 'prerelease'] : String(tier).split(',');
  if (args.area) filter.areas = String(args.area).split(',');
  if (args.role !== undefined) {
    filter.roles = roleList(args.role === true ? '' : args.role);
    if (filter.roles.length === 0) {
      console.error(`FATAL: --role names no role; expected one of ${ALL_ROLES.join(', ')}`);
      process.exit(2);
    }
  }
  if (args.only) filter.only = String(args.only).split(',');

  // ── AN UNARMED ROLE IS A LOUD, NAMED CONDITION — NEVER A QUIET SMALLER DENOMINATOR ────────────
  //
  // THE DEFECT THIS REPLACES. These six lines used to silently DELETE the unarmed role from the
  // filter. Nothing was skipped, because nothing was selected: the fourteen `CLI.*` scenarios
  // simply left the denominator, and the run printed `50 pass, 0 fail` and exited 0. That is worse
  // than a skip — a skip at least prints `SKIP` and is countable, and `MCP_NO_SKIPS=1` can turn it
  // red. A deselected role leaves NO trace in the numbers at all, so `50/50 scenarios` reads as
  // total coverage of a battery that has 64 scenarios in it.
  //
  // THE RULE NOW. Every role the run does not measure must be said OUT LOUD by the caller, in the
  // command line, before the run starts:
  //
  //   * a role you did not request (`--role server`) is a deliberate, visible narrowing. It is
  //     allowed, it is printed, and it is recorded in the report.
  //   * a role you DID request (explicitly, or by not passing `--role` at all) but did not ARM is
  //     a MISCONFIGURATION. The run refuses with exit 2 — the same "nothing was tested" code the
  //     no-target-at-all case uses — unless the caller names it in `--allow-unarmed-role`.
  //
  // `--allow-unarmed-role client` is the escape hatch, and it is deliberately ugly and deliberately
  // per-role: it appears in the command line, in the log, and in the report, so "we never armed the
  // client role" can never again be indistinguishable from "the client role passed".
  const requestedRoles = filter.roles ? [...filter.roles] : [...ALL_ROLES];
  const roleIsArmed = {
    server: target.hasServerRole,
    client: target.hasClientRole,
    // The seam is observed THROUGH the server role: the suite spawns the subject as a server and
    // watches what it emits at its back door. No server launch, no seam.
    seam: target.hasServerRole,
  };
  const unarmed = requestedRoles.filter((r) => roleIsArmed[r] === false);
  const allowedUnarmed = new Set(
    roleList(args['allow-unarmed-role'] === true ? '' : (args['allow-unarmed-role']
      || process.env.MCP_ALLOW_UNARMED_ROLES || '')),
  );
  const refused = unarmed.filter((r) => !allowedUnarmed.has(r));
  filter.roles = requestedRoles.filter((r) => !unarmed.includes(r));

  const roleCounts = {};
  for (const t of allTests()) roleCounts[t.role] = (roleCounts[t.role] || 0) + 1;
  const roleAudit = {
    requested: requestedRoles,
    selected: filter.roles,
    unarmed,
    allowedUnarmed: [...allowedUnarmed],
    counts: roleCounts,
  };

  if (refused.length) {
    console.error(`
FATAL: ROLE(S) REQUESTED BUT NOT ARMED: ${refused.join(', ')}

MCP is a two-directional protocol and this battery has scenarios for both directions. A role that
is requested and not armed used to be DESELECTED SILENTLY, so its scenarios vanished from the
denominator and the run reported a clean green over a direction nobody tested. This gate refuses
that.

${refused.map((r) => `  ${r}: ${roleCounts[r] || 0} registered scenario(s) would not have run`).join('\n')}

Do ONE of these, and either way the choice is now visible in the log and in the report:

  ARM IT      ${refused.includes('client') ? '--client-cmd "<command that makes the subject act as an MCP client>"' : '--server-cmd "<command that starts the subject as an MCP server on stdio>"'}
  NARROW IT   --role ${(filter.roles.length ? filter.roles : ['<roles you can arm>']).join(',')}
              (a deliberate, printed narrowing: the number then says which roles it measured)
  DECLARE IT  --allow-unarmed-role ${refused.join(',')}
              (the escape hatch. It names the untested direction in the command line and in the
               report, so "never armed" can never again render as "passed".)
`);
    process.exit(2);
  }

  const started = new Date().toISOString();
  const checkpointPath = args.checkpoint ? resolve(args.checkpoint) : null;
  const checkpoint = checkpointPath ? (results, total, completed) => {
    mkdirSync(dirname(checkpointPath), { recursive: true });
    const temporary = `${checkpointPath}.tmp`;
    writeFileSync(temporary, JSON.stringify({
      harnessVersion: '1.0.0', revision: REVISION, target: target.toJSON(),
      startedAt: started, filter, roleAudit, results,
      execution: { completed, selectedCases: total, recordedCases: results.length },
    }, null, 2));
    renameSync(temporary, checkpointPath);
  } : null;
  const results = await runAll(target, filter, checkpoint);
  const payload = {
    harnessVersion: '1.0.0',
    revision: REVISION,
    target: target.toJSON(),
    startedAt: started,
    filter,
    // Persisted so a READER OF THE REPORT, and the differential, can see which directions this
    // number covers without re-deriving it from the target's launch commands.
    roleAudit,
    results,
  };

  const outPath = args.out ? resolve(args.out) : null;
  if (outPath) {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(payload, null, 2));
  }

  console.log(renderRun(results, target, Boolean(args.quiet), roleAudit));
  if (outPath) console.log(`written     : ${outPath}`);

  const by = summarise(results);
  if (results.length === 0) {
    console.error('\nFATAL: zero tests selected. This gate refuses to pass vacuously.');
    process.exit(2);
  }

  // Expected-failure baseline. Every entry is a KNOWN, DOCUMENTED deviation of
  // the target from the spec. It keeps a gate green without hiding the
  // deviation, and it reports an UNEXPECTED PASS when the target is fixed so
  // the entry gets deleted rather than rotting.
  let expected = new Set();
  let baseline = null;
  if (args['expected-failures']) {
    baseline = JSON.parse(readFileSync(resolve(args['expected-failures']), 'utf8'));
    expected = new Set((baseline.expectedFailures || []).map((e) => e.testId));
  }

  // A known spec deviation is the exact failed clause set, never a harness error,
  // missing stimulus, or a different failure that happens to share the scenario id.
  const knownFailures = new Map();
  const declaredClauses = (entry) => {
    const clauses = entry.clauses ?? [entry.clause];
    if (!Array.isArray(clauses) || !clauses.length || clauses.some((c) => typeof c !== 'string' || !c)
      || (entry.clause && !clauses.includes(entry.clause)) || entry.errorClass) {
      throw new Error(`Invalid expected failure for ${entry.testId}: document exact spec clauses; harness errors cannot be baselined`);
    }
    return new Set(clauses);
  };
  const entries = (baseline?.expectedFailures || []).map((entry) => ({ entry, clauses: declaredClauses(entry) }));
  const failedResults = results.filter((r) => r.verdict === 'FAIL' || r.verdict === 'ERROR');
  const unexpectedFailures = [];
  for (const r of failedResults) {
    const failed = new Set(r.assertions.filter((a) => !a.ok).map((a) => a.clause));
    const match = r.verdict === 'FAIL' && !r.error && failed.size > 0
      && entries.find(({ entry, clauses }) => entry.testId === r.id
        && clauses.size === failed.size && [...failed].every((clause) => clauses.has(clause)));
    if (match) knownFailures.set(r.id, match.entry);
    else unexpectedFailures.push(r.id);
  }
  const unexpectedPasses = [...expected].filter((id) => {
    const r = results.find((x) => x.id === id);
    return r && r.verdict === 'PASS';
  });

  // Pinned observations: spec-ambiguous behaviour the battery deliberately
  // RECORDS rather than asserts. Pinning the control's observed choice means
  // an ambiguity record cannot silently flip, silently start passing, or
  // silently grow. Any drift is a build failure that forces the documented
  // analysis to be revisited.
  const pinDrift = [];
  const stalePins = [];
  let pinsChecked = 0;
  if (baseline && Array.isArray(baseline.pinnedObservations)) {
    const registryIds = new Set(allTests().map((t) => t.id));
    for (const p of baseline.pinnedObservations) {
      // A pin naming a test that no longer exists is a STALE PIN: the test was
      // renamed or deleted and the recorded ambiguity silently stopped being
      // checked. That is exactly the rot this mechanism exists to prevent.
      if (!registryIds.has(p.testId)) { stalePins.push(p); continue; }
      const r = results.find((x) => x.id === p.testId);
      // Not selected by this run's tier/area filter: legitimately absent, not
      // drift. The full-tier run is what checks it.
      if (!r) continue;
      if (r.verdict === 'SKIP') {
        pinDrift.push({ ...p, actual: '<selected scenario skipped>' });
        continue;
      }
      pinsChecked += 1;
      const v = r.variance.find((x) => x.key === p.variancePoint);
      const actual = v ? v.value : '<variance point not recorded>';
      if (JSON.stringify(actual) !== JSON.stringify(p.expectedValue)) {
        pinDrift.push({ ...p, actual });
      }
    }
  }

  if (baseline) {
    console.log(`baseline    : ${resolve(args['expected-failures'])}`);
    console.log(`              ${expected.size} enumerated deviation(s) and `
      + `${(baseline.pinnedObservations || []).length} pinned observation(s) of ${baseline.control}`);
    for (const [id, e] of knownFailures) {
      console.log(`  KNOWN DEVIATION ${id}`);
      console.log(`    clause    : ${[...declaredClauses(e)].join(', ')}`);
      console.log(`    judgement : ${e.judgement.split('.')[0]}.`);
    }
    for (const id of unexpectedPasses) {
      console.log(`  UNEXPECTED PASS ${id}: this deviation is fixed. Delete it from the baseline.`);
    }
    if (pinDrift.length === 0 && stalePins.length === 0) {
      console.log(`  pinned observations: ${pinsChecked} checked, all match`
        + ` (${(baseline.pinnedObservations || []).length} pinned, rest not selected by this tier)`);
    }
    for (const p of stalePins) {
      console.error(`  STALE PIN ${p.testId} / ${p.variancePoint}`);
      console.error('    No test with this id exists. It was renamed or deleted, so the');
      console.error(`    recorded ambiguity ${p.ambiguity} silently stopped being checked.`);
    }
    for (const p of pinDrift) {
      console.error(`  PINNED OBSERVATION DRIFT ${p.testId} / ${p.variancePoint}`);
      console.error(`    ambiguity : ${p.ambiguity}`);
      console.error(`    expected  : ${JSON.stringify(p.expectedValue)}`);
      console.error(`    actual    : ${JSON.stringify(p.actual)}`);
      console.error('    This is spec-ambiguous behaviour whose recorded value changed.');
      console.error('    Revisit the documented analysis before updating the pin.');
    }
  }

  if (unexpectedFailures.length) {
    console.error(`\nunexpected failures: ${unexpectedFailures.join(', ')}`);
  }
  const blocking = unexpectedFailures.length + unexpectedPasses.length
    + pinDrift.length + stalePins.length;
  process.exit(blocking > 0 ? 1 : 0);
}

function cmdCompare(args) {
  if (!args.control || !args.subject) {
    console.error('FATAL: compare needs --control FILE and --subject FILE');
    process.exit(2);
  }
  const c = JSON.parse(readFileSync(resolve(args.control), 'utf8'));
  const s = JSON.parse(readFileSync(resolve(args.subject), 'utf8'));
  if (c.execution?.completed === false || s.execution?.completed === false) {
    console.error('FATAL: an interrupted checkpoint is incomplete evidence, not a completed report.');
    process.exit(1);
  }
  const report = compare(c.results, s.results, {
    controlName: c.target.name,
    subjectName: s.target.name,
    // Each side's own record of which roles it measured, so an absence can be EXPLAINED by the run
    // that has it rather than assumed away by the comparison. See differential.mjs.
    controlRoleAudit: c.roleAudit,
    subjectRoleAudit: s.roleAudit,
  });
  console.log(renderDifferential(report));
  if (args.out) {
    mkdirSync(dirname(resolve(args.out)), { recursive: true });
    writeFileSync(resolve(args.out), JSON.stringify(report, null, 2));
  }
  // `missing` IS BLOCKING. It used to be counted, printed, and then dropped from this sum, so a
  // 63-scenario control against a 15-scenario subject exited 0 with `missing tests : 48` on screen.
  const blocking = report.counts.failures + report.counts.regressions + report.counts.missing + (report.counts.incomplete || 0)
    + (args['fail-on-divergence'] ? report.counts.divergences : 0);
  process.exit(blocking > 0 ? 1 : 0);
}

function cmdList(args) {
  const tests = allTests().filter((t) => !args.tier || t.tier === args.tier);
  const rows = tests.map((t) => ({
    id: t.id, tier: t.tier, role: t.role, area: t.area, peer: t.peer,
    timing: t.timing ? 'TIMING' : '', catches: t.catches,
  }));
  for (const r of rows) {
    console.log(`${r.tier.padEnd(11)} ${r.role.padEnd(7)} ${r.area.padEnd(12)} ${r.peer.padEnd(5)} ${r.timing.padEnd(7)} ${r.id}`);
    console.log(`${' '.repeat(45)}catches: ${r.catches}`);
  }
  console.log(`\n${rows.length} tests`);
}

// ── THE BATTERY'S OWN SELF-TEST ────────────────────────────────────────────────────────────────
//
// Same discipline as scripts/negative-control.sh, one level in: the negative control proves the
// SCENARIOS catch a broken peer, and this proves the MACHINERY the scenarios are scored by cannot
// be lied to. Every fixture has a red half and a green half, because a rule that refuses everything
// proves as little as one that refuses nothing.
// The timeout driver may stop this process while a detached peer is active.
// Terminate only process groups created by this harness; preserve the checkpoint and exit red.
for (const [signal, status] of [['SIGTERM', 143], ['SIGINT', 130]]) {
  process.once(signal, () => { StdioPeer.terminateOwnedPeers(); process.exit(status); });
}
const args = parseArgs(process.argv.slice(2));
const cmd = args._[0];
if (cmd === 'run') await cmdRun(args);
else if (cmd === 'compare') cmdCompare(args);
else if (cmd === 'list') cmdList(args);
else { usage(); process.exit(args._.length ? 2 : 0); }
