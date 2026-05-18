// Composite fixture env builder.
//
// Returns an `env` object shaped like the Cloudflare runtime env that the
// workers expect (DB, SITES, RATE_LIMITS, EMAIL_TOKENS, ANALYTICS, API), and
// installs a fetch stub on globalThis so outbound calls from inside the
// worker fetch handler are intercepted.
//
// Each call returns an isolated set of bindings; tests don't share state.

import { createD1 } from './d1.js';
import { createR2 } from './r2.js';
import { createKV } from './kv.js';
import { createAnalytics } from './analytics.js';
import { createFetchStub } from './fetch-stub.js';

function makeServiceBinding(targetWorker) {
  // env.API in serve worker is a service binding — env.API.fetch(request) → API worker.
  return {
    async fetch(request) {
      return targetWorker.fetch(request, makeBaseEnv(), { waitUntil() {}, passThroughOnException() {} });
    },
  };
}

function makeBaseEnv() {
  return {
    DB: createD1(),
    SITES: createR2(),
    RATE_LIMITS: createKV(),
    EMAIL_TOKENS: createKV(),
    ANALYTICS: createAnalytics(),
  };
}

export function createEnv({
  schemaSql,
  r2Files = {},
  kv = {},
  emailTokens = {},
  secrets = {},
  api = null, // optional API worker module for serve's service binding
} = {}) {
  const env = {
    DB: createD1({ sql: schemaSql }),
    SITES: createR2(r2Files),
    RATE_LIMITS: createKV(kv),
    EMAIL_TOKENS: createKV(emailTokens),
    ANALYTICS: createAnalytics(),
    ...secrets,
  };
  if (api) {
    env.API = {
      async fetch(request) {
        return api.fetch(request, env, makeCtx());
      },
    };
  }
  return env;
}

export function makeCtx() {
  const pending = [];
  return {
    waitUntil(promise) { pending.push(Promise.resolve(promise)); },
    passThroughOnException() {},
    // Test helper: await all queued waitUntil work.
    async _drain() { await Promise.allSettled(pending); pending.length = 0; },
  };
}

export function installFetchStub(options = {}) {
  const stub = createFetchStub(options);
  const original = globalThis.fetch;
  globalThis.fetch = stub;
  return {
    stub,
    restore() { globalThis.fetch = original; },
  };
}
