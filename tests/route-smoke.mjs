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
  // CLI talks to /deploy/init, polls /status, PUTs /upload, POSTs /finalize.
  // We back its fetch with a programmable stub and assert the call sequence.
  const apiUrl = 'https://api.itsalive.co';
  const calls = [];
  let pollCount = 0;

  const fetchStub = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = (init.method || 'GET').toUpperCase();
    calls.push({ url, method });

    if (url.endsWith('/deploy/init') && method === 'POST') {
      return new Response(JSON.stringify({ deploy_id: 'd-test', pre_verified: false }), {
        status: 200, headers: { 'content-type': 'application/json' },
      });
    }
    if (url.includes('/deploy/d-test/status')) {
      pollCount++;
      const verified = pollCount >= 2; // verify on the second poll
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
    return new Response(JSON.stringify({ error: `unmocked ${method} ${url}` }), { status: 599 });
  };

  const result = await runFirstDeploy({
    apiUrl,
    subdomain: 'smoke',
    email: 'dev@example.com',
    files: ['index.html', 'app.js'],
    fetchImpl: fetchStub,
    readFile: async (name) => Buffer.from(`// stub content for ${name}\n`),
    sleep: async () => {}, // skip wait
    pollIntervalMs: 0,
  });

  const sequence = calls.map(c => `${c.method} ${c.url.replace(apiUrl, '')}`);
  const expectedSequence = [
    'POST /deploy/init',
    'GET /deploy/d-test/status',
    'GET /deploy/d-test/status',
    'PUT /deploy/d-test/upload?file=index.html',
    'PUT /deploy/d-test/upload?file=app.js',
    'POST /deploy/d-test/finalize',
  ];
  const passed = JSON.stringify(sequence) === JSON.stringify(expectedSequence)
    && result.subdomain === 'smoke'
    && result.deployToken === 'tok-smoke'
    && result.uploadedCount === 2;
  record(
    'cli runFirstDeploy(smoke, [index.html, app.js])',
    expectedSequence.join(' → '),
    sequence.join(' → '),
    passed,
    `subdomain=${result.subdomain} deployToken=${result.deployToken} uploaded=${result.uploadedCount}`,
  );
}

function smokeSchemaDrift() {
  const drift = runSchemaDrift();
  // The harness is allowed to *report* drift, not to fix it. Pass condition:
  // the inventory ran, found at least one defined table, and the report
  // exists on disk.
  const passed = drift.defined >= 1 && typeof drift.reportPath === 'string';
  record(
    'schema drift inventory',
    'report generated; ≥1 defined table',
    `${drift.referenced} referenced / ${drift.defined} defined / ${drift.missingInSchema.length} missing-from-schema`,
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
    const checks = {
      'has [env.staging]':        /\[env\.staging\]/.test(content),
      'staging name suffix':      /name\s*=\s*"itsalive-(api|serve)-staging"/.test(content),
      'production routes set':    /api\.itsalive\.co\/\*|itsalive\.co\/\*/.test(content),
      'staging routes set':       /\bapi-stg\.itsalive\.co\/\*|\*-stg\.itsalive\.co\/\*/.test(content),
      'references deploy-hygiene':/deploy-hygiene\.md/.test(content),
      'DEPLOY_SHA documented':    /DEPLOY_SHA/.test(content),
      'rollback documented':      /\brollback\b/i.test(content),
      'size/CPU note':            /(Worker size|CPU)/.test(content),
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
