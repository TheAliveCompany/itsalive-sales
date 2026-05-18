# Module 1: Route Harness, Schema, And Deploy Hygiene

Create the shared route and CLI test harness, reconcile D1 schema drift, and establish deployment safety rails before behavior-changing work begins. User-level test: a developer runs one command and gets deterministic route smoke output for one API route, one serve route, one mocked CLI deploy path, isolated fixture bindings, schema drift report, and staging/production deploy safety checks.

## Acceptance Criteria

API and serve Worker fetch handlers run locally with fixture D1/R2/KV/Analytics bindings and stubbed provider fetch.
CLI can be invoked through a testable entrypoint with mocked prompts, fetch, and filesystem.
Harness scope is capped to one API route, one serve route, fixture binding setup, provider stub, and route smoke summary.
Runtime D1 table usage is inventoried against workers/api/schema.sql; missing tables/columns are migrated or documented as gaps.
D1 backup/export-to-R2 runbook exists before any reconciliation migration is proposed.
wrangler.toml deploy hygiene covers staging/production separation, route protection, deploy version stamping, rollback notes, and Worker size/CPU headroom checks.
Contract modules cannot increase net line count in workers/api/src/index.js or workers/serve/src/index.js unless they extract an equal or larger owned route file.
