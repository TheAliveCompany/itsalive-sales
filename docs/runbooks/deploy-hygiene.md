# Wrangler Deploy Hygiene Runbook

This is the deploy checklist for `itsalive-api` and `itsalive-serve`. Both
`workers/api/wrangler.toml` and `workers/serve/wrangler.toml` reference this
document.

## Environments

| Environment | API worker name          | Routes                            | API command flag    |
|-------------|--------------------------|-----------------------------------|---------------------|
| production  | `itsalive-api`           | `api.itsalive.co/*`               | (default)           |
| staging     | `itsalive-api-staging`   | `api-stg.itsalive.co/*`           | `--env staging`     |

| Environment | Serve worker name          | Routes                            | Serve command flag  |
|-------------|----------------------------|-----------------------------------|---------------------|
| production  | `itsalive-serve`           | `*.itsalive.co/*`, `crosslet.net/*` | (default)         |
| staging     | `itsalive-serve-staging`   | `*-stg.itsalive.co/*`             | `--env staging`     |

The `-stg` suffix is reserved by `POST /check-subdomain` (see
`workers/api/src/index.js`) so user subdomains cannot collide with staging
hostnames.

## Standard deploy

```bash
# 0. Make sure your worktree is clean and on the right branch.
git status --short
git log -1 --oneline

# 1. Run the smoke harness. Must pass before deploying.
npm run smoke

# 2. Capture the SHA so the deployed bundle knows where it came from.
DEPLOY_SHA="$(git rev-parse --short HEAD)"

# 3. Deploy to staging first.
npx wrangler deploy --config workers/api/wrangler.toml --env staging \
  --var DEPLOY_SHA:"$DEPLOY_SHA"
npx wrangler deploy --config workers/serve/wrangler.toml --env staging \
  --var DEPLOY_SHA:"$DEPLOY_SHA"

# 4. Verify staging.
curl -sS -X POST https://api-stg.itsalive.co/check-subdomain \
  -H 'content-type: application/json' \
  -d '{"subdomain":"smoke","email":"dev@example.com"}'

# 5. Production deploy. Use the same SHA you tested on staging.
npx wrangler deploy --config workers/api/wrangler.toml \
  --var DEPLOY_SHA:"$DEPLOY_SHA"
npx wrangler deploy --config workers/serve/wrangler.toml \
  --var DEPLOY_SHA:"$DEPLOY_SHA"

# 6. Record the deployment id.
npx wrangler deployments list --name itsalive-api | head -3
npx wrangler deployments list --name itsalive-serve | head -3
```

## Route protection

- The serve worker matches `*.itsalive.co/*`. Any new top-level subdomain
  Cloudflare adds to the zone is automatically routed through it. If you
  add a new top-level subdomain that should NOT be served from R2, add an
  explicit early-return guard at the top of `workers/serve/src/index.js`
  (today: `dashboard.itsalive.co` and the bare apex are guarded this way).
- The API worker matches `api.itsalive.co/*` only. New paths added to that
  worker do not need a separate Cloudflare route.
- Custom domains attached via the dashboard write into the `apps.custom_domain`
  column. The serve worker looks up the matching subdomain on each request;
  custom domain rows are the only writers to that column. Do not mass-edit
  it without coordinating with `/owner/app/:subdomain/setup-domain`.

## Version stamping

`DEPLOY_SHA` is injected via `--var` so the worker sees it on `env.DEPLOY_SHA`.
Surface it on a `/version` endpoint when debugging production issues — the
goal is "this request was served by commit abc1234 in env=production" being
trivial to confirm.

`env.DEPLOY_ENV` (`production`/`staging`) is set in `wrangler.toml` `[vars]`
and `[env.staging.vars]`. Workers can switch between staging and production
behaviour using this value (e.g., picking the test Stripe key, or skipping
real email sends in staging).

## Rollback

```bash
# Most recent 10 deployments, newest first.
npx wrangler deployments list --name itsalive-api

# Promote a previous deployment back to current.
npx wrangler rollback --name itsalive-api \
  --message "rollback: <one-line reason>"
```

Rollbacks are atomic per worker — the serve and API workers must be rolled
back independently if both shipped a bad version together. If a rollback
crosses a schema migration boundary, see the **forward-only** note in
`docs/runbooks/d1-backup.md`.

## Worker size / CPU headroom

Workers Paid plan limits:

- **Bundle size:** 10 MB after compression.
- **CPU per request:** 30 s (paid), 50 ms (free).
- **Subrequests per request:** 1,000.

Current footprint:

- `workers/api/src/index.js` is ~9.9k lines, around 350 KB minified. Watch
  the `Total Upload` line in `wrangler deploy` output; extract route files
  out of `index.js` if it crosses **5 MB** (still 50 % headroom).
- `workers/serve/src/index.js` is ~6.2k lines, dominated by inline HTML
  pages. Same guideline; prefer moving HTML into R2 over splitting the
  request hot path.

Per-request CPU is harder to predict. Any new route that issues more than
ten D1 queries or an unbounded `for ... await` loop should land behind a
feature flag and burn in on staging for at least 24 hours before promoting
to production.

## What blocks a deploy

- `npm run smoke` exited non-zero.
- `git status --short` is non-empty (commit or stash first).
- A schema migration was applied to production D1 without a fresh
  `_backups/d1/itsalive-db-*.sql` (see `d1-backup.md`).
- The deploy targets `--env staging` but the local D1/KV binding override
  has not been added yet (see below). The committed `wrangler.toml`
  deliberately omits D1/KV binding blocks for staging — `wrangler deploy
  --env staging` will fail at startup with a missing-binding error, which
  is the expected fail-loud behaviour.

## Adding the staging D1/KV bindings (one-time setup)

Placeholder ids are never committed (a placeholder is a footgun — wrangler
will accept it and fail at request time on a real-resource lookup).
Instead, provision real staging resources and append the binding blocks
to a gitignored local override before the first staging deploy:

```bash
# 1. Provision real staging resources.
npx wrangler d1 create itsalive-db-staging
npx wrangler kv namespace create RATE_LIMITS_STG
npx wrangler kv namespace create EMAIL_TOKENS_STG
npx wrangler r2 bucket create itsalive-sites-staging

# 2. Append the returned ids into wrangler.toml under [env.staging] in a
#    local-only commit (or a sibling wrangler.staging.local.toml that CI
#    concatenates before `wrangler deploy --env staging`). Required blocks
#    for the API worker:
#
#      [[env.staging.d1_databases]]
#      binding = "DB"
#      database_name = "itsalive-db-staging"
#      database_id = "<real id>"
#
#      [[env.staging.kv_namespaces]]
#      binding = "RATE_LIMITS"
#      id = "<real id>"
#
#      [[env.staging.kv_namespaces]]
#      binding = "EMAIL_TOKENS"
#      id = "<real id>"
#
#    For the serve worker: the D1 + EMAIL_TOKENS KV blocks, same shape.
```

Until step 2 lands, `wrangler deploy --env staging` will fail loudly —
which is the desired safety property.
