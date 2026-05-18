#!/usr/bin/env node
// Route smoke harness — Module 1.
//
// Boots fixture D1/R2/KV/Analytics bindings, stubs outbound provider fetch,
// and exercises one API route, one serve route, and one CLI deploy path.
// Output is deterministic so reviewers can compare runs.
//
// Usage: node tests/route-smoke.mjs

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { createEnv, makeCtx, installFetchStub } from './harness/env.js';
import { main as cliMain } from '../cli/src/index.js';
import { runFirstDeploy } from '../cli/src/deploy.js';
import { run as runSchemaDrift } from './schema-drift.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SCHEMA_SQL = readFileSync(resolve(ROOT, 'workers/api/schema.sql'), 'utf8');

const results = [];

function record(name, expect, actual, passed, detail = '') {
  results.push({ name, expect, actual, passed, detail });
}

async function smokeApiRoute() {
  const { default: apiWorker } = await import('../workers/api/src/index.js');
  const fetchStub = installFetchStub();

  try {
    // Case 1: a brand-new subdomain is available.
    {
      const env = createEnv({ schemaSql: SCHEMA_SQL });
      const req = new Request('https://api.itsalive.co/check-subdomain', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ subdomain: 'smoke', email: 'dev@example.com' }),
      });
      const res = await apiWorker.fetch(req, env, makeCtx());
      const body = await res.json();
      const passed = res.status === 200 && body.available === true;
      record(
        'api POST /check-subdomain (available)',
        '200 {available:true}',
        `${res.status} ${JSON.stringify(body)}`,
        passed,
      );
    }

    // Case 2: a reserved subdomain is not available.
    {
      const env = createEnv({ schemaSql: SCHEMA_SQL });
      const req = new Request('https://api.itsalive.co/check-subdomain', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ subdomain: 'admin', email: 'dev@example.com' }),
      });
      const res = await apiWorker.fetch(req, env, makeCtx());
      const body = await res.json();
      const passed = res.status === 200 && body.available === false && body.reason === 'reserved';
      record(
        'api POST /check-subdomain (reserved)',
        "200 {available:false, reason:'reserved'}",
        `${res.status} ${JSON.stringify(body)}`,
        passed,
      );
    }

    // Case 3: a subdomain claimed by another owner is not available.
    {
      const env = createEnv({ schemaSql: SCHEMA_SQL });
      env.DB._raw.prepare('INSERT INTO owners (id, email) VALUES (?, ?)').run('o1', 'owner@example.com');
      env.DB._raw.prepare('INSERT INTO apps (subdomain, owner_id) VALUES (?, ?)').run('taken', 'o1');

      const req = new Request('https://api.itsalive.co/check-subdomain', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ subdomain: 'taken', email: 'other@example.com' }),
      });
      const res = await apiWorker.fetch(req, env, makeCtx());
      const body = await res.json();
      const passed = res.status === 200 && body.available === false && body.reason === 'taken';
      record(
        'api POST /check-subdomain (taken)',
        "200 {available:false, reason:'taken'}",
        `${res.status} ${JSON.stringify(body)}`,
        passed,
      );
    }
  } finally {
    fetchStub.restore();
  }
}

async function smokeServeRoute() {
  const { default: serveWorker } = await import('../workers/serve/src/index.js');
  const fetchStub = installFetchStub();

  try {
    const env = createEnv({
      schemaSql: SCHEMA_SQL,
      r2Files: {
        'smoke/index.html': {
          body: '<!doctype html><title>smoke</title><h1>hello smoke</h1>',
          httpMetadata: { contentType: 'text/html' },
        },
      },
    });

    const req = new Request('https://smoke.itsalive.co/', {
      method: 'GET',
      headers: { host: 'smoke.itsalive.co' },
    });
    const ctx = makeCtx();
    const res = await serveWorker.fetch(req, env, ctx);
    const text = await res.text();
    await ctx._drain();
    const passed = res.status === 200
      && res.headers.get('content-type')?.startsWith('text/html')
      && text.includes('hello smoke');
    record(
      'serve GET smoke.itsalive.co/',
      "200 text/html containing 'hello smoke'",
      `${res.status} ${res.headers.get('content-type')} body=${text.length}b`,
      passed,
    );

    // Verify analytics fired.
    const analyticsPassed = env.ANALYTICS._points.length === 1
      && env.ANALYTICS._points[0].blobs?.[0] === 'smoke';
    record(
      'serve analytics emitted',
      '1 datapoint for subdomain=smoke',
      `${env.ANALYTICS._points.length} datapoint(s)`,
      analyticsPassed,
    );
  } finally {
    fetchStub.restore();
  }
}

async function smokeCliDeploy() {
  // Exercise the real CLI entrypoint (cli/src/index.js main()) end-to-end
  // with mocked prompts, fetch, filesystem, glob, and sleep — covering the
  // first-deploy path: subdomain check → /deploy/init → /status polls →
  // /upload → /finalize → /docs/itsalive-md → ITSALIVE.md + CLAUDE.md writes.
  const apiUrl = 'https://api.itsalive.co';
  const calls = [];
  const writes = {};
  let pollCount = 0;
  const promptsAsked = [];
  let promptSubdomainCalls = 0;
  let openUrlCalls = 0;

  const fetchStub = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = (init.method || 'GET').toUpperCase();
    calls.push({ url, method });

    if (url.endsWith('/check-subdomain') && method === 'POST') {
      return new Response(JSON.stringify({ available: true }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    if (url.endsWith('/deploy/init') && method === 'POST') {
      return new Response(JSON.stringify({ deploy_id: 'd-test', pre_verified: false }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    if (url.includes('/deploy/d-test/status')) {
      pollCount++;
      const verified = pollCount >= 2;
      return new Response(JSON.stringify({ verified, subdomain: 'smoke' }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    if (url.includes('/deploy/d-test/upload')) {
      return new Response('', { status: 200 });
    }
    if (url.endsWith('/deploy/d-test/finalize')) {
      return new Response(JSON.stringify({
        subdomain: 'smoke',
        email: 'dev@example.com',
        deployToken: 'tok-smoke',
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url.endsWith('/docs/itsalive-md')) {
      return new Response('# stub itsalive template\n', {
        status: 200, headers: { 'content-type': 'text/markdown' },
      });
    }
    return new Response(JSON.stringify({ error: `unmocked ${method} ${url}` }), { status: 599 });
  };

  // In-memory fixture filesystem. Only paths we explicitly seed exist; reads
  // for anything else fail loudly so a regression that depends on real disk
  // state shows up immediately.
  const fakeCwd = '/fixture/project';
  const fs = new Map();
  fs.set(`${fakeCwd}/index.html`, '<!doctype html><h1>smoke</h1>');
  fs.set(`${fakeCwd}/app.js`, 'console.log("smoke");');

  const deps = {
    argv: ['node', 'cli/src/index.js'],
    cwd: () => fakeCwd,
    existsSync: (p) => fs.has(p),
    readFile: async (p, enc) => {
      if (!fs.has(p)) throw new Error(`fixture-fs: no such file: ${p}`);
      const v = fs.get(p);
      if (enc === 'utf-8' || enc === 'utf8') return typeof v === 'string' ? v : v.toString('utf8');
      return typeof v === 'string' ? Buffer.from(v) : v;
    },
    writeFile: async (p, content) => {
      writes[p] = typeof content === 'string' ? content : Buffer.from(content).toString('utf8');
      fs.set(p, content);
    },
    mkdir: async () => {},
    glob: async () => ['index.html', 'app.js'],
    prompts: async (q) => {
      promptsAsked.push(q.name);
      if (q.name === 'email') return { email: 'dev@example.com' };
      if (q.name === 'publishDir') return { publishDir: '.' };
      if (q.name === 'open') return { open: false };
      return {};
    },
    promptSubdomain: async () => { promptSubdomainCalls++; return 'smoke'; },
    fetchImpl: fetchStub,
    sleep: async () => {},
    openUrl: () => { openUrlCalls++; },
    exit: (code) => { throw new Error(`exit:${code}`); },
    log: () => {},
    errorLog: () => {},
    spinner: () => ({
      start() { return this; },
      succeed() { return this; },
      fail() { return this; },
      set text(_) {},
    }),
  };

  const result = await cliMain(deps);

  const sequence = calls.map(c => `${c.method} ${c.url.replace(apiUrl, '')}`);
  const expectedSequence = [
    'POST /check-subdomain',
    'POST /deploy/init',
    'GET /deploy/d-test/status',
    'GET /deploy/d-test/status',
    'PUT /deploy/d-test/upload?file=index.html',
    'PUT /deploy/d-test/upload?file=app.js',
    'POST /deploy/d-test/finalize',
    'GET /docs/itsalive-md',
  ];
  const wroteConfig = !!writes[`${fakeCwd}/.itsalive`]
    && writes[`${fakeCwd}/.itsalive`].includes('tok-smoke');
  const wroteItsaliveMd = !!writes[`${fakeCwd}/ITSALIVE.md`]
    && writes[`${fakeCwd}/ITSALIVE.md`].includes('smoke.itsalive.co');
  const wroteClaudeMd = !!writes[`${fakeCwd}/CLAUDE.md`];
  const passed = JSON.stringify(sequence) === JSON.stringify(expectedSequence)
    && result?.subdomain === 'smoke'
    && result?.deployToken === 'tok-smoke'
    && promptSubdomainCalls === 1
    && promptsAsked.includes('email')
    && promptsAsked.includes('open')
    && openUrlCalls === 0
    && wroteConfig
    && wroteItsaliveMd
    && wroteClaudeMd;
  record(
    'cli main() first-deploy (smoke, mocked prompts/fetch/fs)',
    expectedSequence.join(' → '),
    sequence.join(' → '),
    passed,
    `subdomain=${result?.subdomain} token=${result?.deployToken} promptSubdomain=${promptSubdomainCalls}x prompts=[${promptsAsked.join(',')}] wrote=[.itsalive,ITSALIVE.md,CLAUDE.md]=${[wroteConfig, wroteItsaliveMd, wroteClaudeMd].join(',')}`,
  );
}

async function smokeDeployPollBoundary() {
  // Regression: runFirstDeploy must succeed when verification arrives on the
  // final allowed poll, and must throw a deterministic timeout when it
  // never arrives within maxPolls. Both are exercised via the exported
  // helper with injected fetch/sleep — no real network, no real timers.
  const baseFetch = (verifiedOnPoll) => {
    let pollSeen = 0;
    return async (input, init = {}) => {
      const url = typeof input === 'string' ? input : input.url;
      const method = (init.method || 'GET').toUpperCase();
      if (url.endsWith('/deploy/init') && method === 'POST') {
        return new Response(JSON.stringify({ deploy_id: 'd-edge', pre_verified: false }), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/deploy/d-edge/status')) {
        pollSeen++;
        return new Response(JSON.stringify({ verified: pollSeen >= verifiedOnPoll }), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/deploy/d-edge/upload')) {
        return new Response('', { status: 200 });
      }
      if (url.endsWith('/deploy/d-edge/finalize') && method === 'POST') {
        return new Response(JSON.stringify({
          subdomain: 'edge', email: 'dev@example.com', deployToken: 'tok-edge',
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ error: `unmocked ${method} ${url}` }), { status: 599 });
    };
  };

  // Case A: verified on the LAST allowed poll (maxPolls=2, verified on poll 2).
  // Pre-fix this threw 'Timed out waiting for email verification'.
  {
    const pollsLog = [];
    let lastResult = null;
    let threw = null;
    try {
      lastResult = await runFirstDeploy({
        subdomain: 'edge',
        email: 'dev@example.com',
        files: ['index.html'],
        fetchImpl: baseFetch(2),
        readFile: async () => Buffer.from('<h1>edge</h1>'),
        sleep: async () => {},
        pollIntervalMs: 0,
        maxPolls: 2,
        onEvent: (e) => { if (e.kind === 'status:poll') pollsLog.push(`${e.poll}:${e.verified}`); },
      });
    } catch (e) {
      threw = e;
    }
    const passed = !threw
      && lastResult?.subdomain === 'edge'
      && lastResult?.deployToken === 'tok-edge'
      && pollsLog.length === 2
      && pollsLog[0] === '1:false'
      && pollsLog[1] === '2:true';
    record(
      'cli deploy: verification on final allowed poll succeeds',
      'no throw; subdomain=edge; polls=[1:false,2:true]',
      threw ? `threw: ${threw.message}` : `subdomain=${lastResult?.subdomain} polls=[${pollsLog.join(',')}]`,
      passed,
    );
  }

  // Case B: verification never arrives — must throw a deterministic timeout.
  {
    const pollsLog = [];
    let threw = null;
    try {
      await runFirstDeploy({
        subdomain: 'edge',
        email: 'dev@example.com',
        files: ['index.html'],
        fetchImpl: baseFetch(99),
        readFile: async () => Buffer.from('<h1>edge</h1>'),
        sleep: async () => {},
        pollIntervalMs: 0,
        maxPolls: 3,
        onEvent: (e) => { if (e.kind === 'status:poll') pollsLog.push(`${e.poll}:${e.verified}`); },
      });
    } catch (e) {
      threw = e;
    }
    const passed = !!threw
      && /Timed out waiting for email verification/.test(threw.message)
      && pollsLog.length === 3;
    record(
      'cli deploy: never-verified path throws timeout after maxPolls',
      'throws "Timed out waiting for email verification"; polls=3',
      threw ? `threw: ${threw.message}; polls=${pollsLog.length}` : `no throw; polls=${pollsLog.length}`,
      passed,
    );
  }
}

function smokeSchemaDrift() {
  const drift = runSchemaDrift();
  // The harness is allowed to *report* drift, not to fix it. Pass condition:
  // the inventory ran, found at least one defined table, the report exists on
  // disk, AND the report includes column-level inventory (gap section present
  // and column-extraction is exercising the source — i.e. the structure is
  // wired through even if every defined table currently produces no gaps).
  const reportText = readFileSync(drift.reportPath, 'utf8');
  const hasColumnSection = /## Column-level gaps/.test(reportText)
    && /## Columns defined in schema but not seen in extracted refs/.test(reportText);
  const hasColumnArrays = Array.isArray(drift.columnGaps) && Array.isArray(drift.unusedColumns);
  const passed = drift.defined >= 1
    && typeof drift.reportPath === 'string'
    && hasColumnSection
    && hasColumnArrays;
  record(
    'schema drift inventory (tables + columns)',
    'report generated; column-level gap sections present',
    `${drift.referenced} tables ref / ${drift.defined} tables defined / ${drift.missingInSchema.length} missing-from-schema / ${drift.columnGaps.length} col-gap tables / ${drift.unusedColumns.length} unused-col tables`,
    passed,
    `report: ${drift.reportPath.replace(ROOT + '/', '')}`,
  );
}

function smokeWranglerHygiene() {
  // Static checks: each worker's wrangler.toml must declare an [env.staging]
  // section and reference the deploy-hygiene runbook. This is the
  // "staging/production deploy safety checks" line in the acceptance
  // criteria — a *static* gate so a smoke run flags it before deploy.
  const files = [
    { label: 'workers/api/wrangler.toml',   path: 'workers/api/wrangler.toml' },
    { label: 'workers/serve/wrangler.toml', path: 'workers/serve/wrangler.toml' },
  ];
  for (const f of files) {
    const content = readFileSync(resolve(ROOT, f.path), 'utf8');
    // Strip TOML comments before scanning for placeholder ids so a *comment*
    // about zero-id placeholders doesn't trip the guard.
    const live = content.split('\n').map(l => l.replace(/#.*$/, '')).join('\n');
    const checks = {
      'has [env.staging]':            /\[env\.staging\]/.test(content),
      'staging name suffix':          /name\s*=\s*"itsalive-(api|serve)-staging"/.test(content),
      'production routes set':        /api\.itsalive\.co\/\*|itsalive\.co\/\*/.test(content),
      'staging routes set':           /\bapi-stg\.itsalive\.co\/\*|\*-stg\.itsalive\.co\/\*/.test(content),
      'references deploy-hygiene':    /deploy-hygiene\.md/.test(content),
      'DEPLOY_SHA documented':        /DEPLOY_SHA/.test(content),
      'rollback documented':          /\brollback\b/i.test(content),
      'size/CPU note':                /(Worker size|CPU)/.test(content),
      'no placeholder zero-id binding': !(
        /(database_id|id)\s*=\s*"0{8}-0{4}-0{4}-0{4}-0{12}"/.test(live) ||
        /(database_id|id)\s*=\s*"0{32,}"/.test(live)
      ),
    };
    for (const [check, ok] of Object.entries(checks)) {
      record(`${f.label}: ${check}`, 'present', ok ? 'present' : 'missing', ok);
    }
  }

  // d1 backup runbook must exist before any migration.
  const runbook = resolve(ROOT, 'docs/runbooks/d1-backup.md');
  let backupOk = false;
  try {
    const text = readFileSync(runbook, 'utf8');
    backupOk = /wrangler d1 export/.test(text)
            && /wrangler r2 object put/.test(text)
            && /Restore procedure/i.test(text);
  } catch {}
  record(
    'docs/runbooks/d1-backup.md',
    'covers export, R2 upload, restore',
    backupOk ? 'present' : 'missing or incomplete',
    backupOk,
  );
}

async function main() {
  const startedAt = new Date().toISOString();
  let error = null;
  try {
    await smokeApiRoute();
    await smokeServeRoute();
    await smokeCliDeploy();
    await smokeDeployPollBoundary();
    smokeSchemaDrift();
    smokeWranglerHygiene();
  } catch (e) {
    error = e;
  }

  const passedCount = results.filter(r => r.passed).length;
  const totalCount = results.length;
  const allPassed = !error && passedCount === totalCount;

  const summary = {
    started_at: startedAt,
    passed: allPassed,
    total: totalCount,
    passed_count: passedCount,
    failed_count: totalCount - passedCount,
    error: error ? error.message : null,
    cases: results,
  };

  const lines = [];
  lines.push('itsalive route smoke');
  lines.push('====================');
  lines.push(`started_at: ${startedAt}`);
  for (const r of results) {
    const mark = r.passed ? 'PASS' : 'FAIL';
    lines.push(`[${mark}] ${r.name}`);
    if (!r.passed) {
      lines.push(`       expect: ${r.expect}`);
      lines.push(`       actual: ${r.actual}`);
    }
    if (r.detail) lines.push(`       ${r.detail}`);
  }
  lines.push('--------------------');
  lines.push(`result: ${passedCount}/${totalCount} passed${error ? ` (errored: ${error.message})` : ''}`);

  const out = lines.join('\n') + '\n';
  process.stdout.write(out);

  mkdirSync(resolve(ROOT, 'reports'), { recursive: true });
  writeFileSync(resolve(ROOT, 'reports/route-smoke.txt'), out);
  writeFileSync(resolve(ROOT, 'reports/route-smoke.json'), JSON.stringify(summary, null, 2));

  process.exit(allPassed ? 0 : 1);
}

main();
