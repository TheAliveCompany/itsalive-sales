# Planning Context

## Task

- Task: `itsalive/1`
- Node: `research`
- Brief: auto-created project planning task for `itsalive`; the issue body is intentionally underspecified and asks for the architect plus critic planning pipeline.
- Constraint: because no feature-specific acceptance criteria were supplied, the plan must be inferred from repository state, local product notes, and the existing live API/documentation surface.

## Repository Shape

itsalive.co is an existing Cloudflare-based platform for vibe-coded apps. The product promise in `todo.txt` is: "Deploy and everything just works - auth, database, AI, email, payments, stats." The current repository contains these major surfaces:

- `cli/src/index.js`: npm CLI (`itsalive-co`) that deploys static files, prompts for subdomain and owner email, uploads `api/*.js` functions, uploads `.env.itsalive` secrets, writes `.itsalive`, and refreshes generated `ITSALIVE.md`.
- `workers/api/src/index.js`: very large API Worker, currently around 9,900 lines, with routes for owner auth, deploys, app auth, database, user data, cron/jobs, uploads, email/subscribers/domains, webhooks, AI, stats, OG routes, secrets, billing, reseller, admin, and serverless function execution.
- `workers/serve/src/index.js`: very large serve Worker, currently around 6,100 lines, that serves the root site/dashboard pages, app static assets, uploads, image transforms, dynamic OG image responses, API proxy paths (`/_auth`, `/_db`, `/_me`, `/_uploads`, `/_email`, `/_ai`, `/_itsalive`), custom domains, settings pages, and `/api/*` function proxying.
- `site/`: static marketing/docs/examples site, including getting started, auth, database, AI, credits, custom domains, and examples.
- `workers/api/schema.sql`: D1 tables for owners, apps, deploy tokens, pending deploys, app users, sessions, app data, user data, collection settings, app settings, cron jobs, and jobs. The SQL file appears older than the API worker because the worker references additional areas such as uploads, billing, stats, webhooks, AI, email domains, subscribers, secrets, and reseller records.
- No application test files were found by `find . -maxdepth 4 -type f \( -name '*test*' -o -name '*spec*' \)`.

## Current API Inventory

The API Worker exposes many production-relevant routes:

- Deploy: `/check-subdomain`, `/deploy/init`, `/deploy/:id/status`, `/deploy/:id/upload`, `/deploy/:id/finalize`, `/push`, `/push/upload`.
- App auth: `/auth/login`, `/auth/verify`, `/auth/me`, `/auth/logout`.
- Data: `/db/:collection`, `/db/:collection/_settings`, `/db/:collection/_count`, `/db/:collection/_stats`, `/db/:collection/:id`, `/db/:collection/:id/_raw/:field`, `/db/:collection/_bulk`, `/me/:key`.
- Automation: `/cron`, `/jobs`, scheduled handler for due cron/jobs.
- Media: `/uploads`, uploaded file serving in the serve Worker, `/_images/...` Cloudflare Image Resizing path.
- Email: `/email/send`, `/email/send-bulk`, `/email/templates`, `/subscribers`, `/unsubscribe`, `/email/domains`, `/email/settings`.
- AI: `/ai/chat`, `/ai/image`, `/ai/transcribe`, `/ai/tts`, `/ai/credits`, `/ai/usage`, `/ai/settings`.
- App ops: `/stats/*`, `/og/routes`, `/webhooks`, `/secrets`, `/functions/*`.
- Business/admin: owner dashboard, app management, custom domain setup/DNS, billing, coupons, reseller, admin.

## Product Notes And Roadmap Signals

`todo.txt` says the business wants a default platform for vibe-coded apps with zero external API keys, including hosting, auth, database, AI, email, payments, and stats. It identifies security review, usage metering, stats dashboard, billing, and upgrade flow as foundation priorities.

`itsalive-feedback.md` records feedback from building "Mushroom." Several originally requested features are marked done in docs or appear implemented: image uploads, location queries, batch/bulk reads, aggregation/counts, dynamic meta/OG. Still open or only partially evidenced:

- Full-text search for app data.
- Real-time subscriptions.
- Collection indexes.
- Relational/nested queries.
- Data export.
- CLI `--watch`, `logs`, `--info`, and `--reset`.

`ITSALIVE.md` is generated product documentation and currently describes a broad public API including auth, database, collection settings, cron, uploads, OG, subscribers, email, AI, and permission tables. It is useful as the user-facing contract, but must be checked against implementation before treating any route as shippable.

## Research Observations

- The implementation is feature-rich but concentrated in two large Worker entrypoints. Planning should split by protocol boundaries and route families rather than ask workers to modify these files blindly.
- The docs appear ahead of or at least wider than the schema artifact. Before implementation tasks, workers should verify D1 migrations/tables required for their route family.
- There is no visible automated test harness. Any approved backlog should include a first module for local test scaffolding and route-level smoke coverage before feature work branches out.
- There is an existing user-level story worth preserving: a creator runs `npx itsalive-co`, verifies email, deploys files, then calls relative APIs from the deployed app with no third-party keys.
- The most likely V1 plan should not try to rebuild the platform. It should harden the currently implemented platform around a small number of shippable, testable paths: deploy/update, auth/database, owner dashboard/stats/billing, service proxies, and docs/CLI experience.

## Data Source And External Dependency Notes

- Cloudflare D1/R2/KV/Analytics/Workers routes are core infrastructure, not optional. Product risk is not availability of data but consistency across bindings, migrations, and route behavior.
- Resend/email provider, Stripe, Cloudflare API, and model providers are external service dependencies. Convenient direct API calls inside the Worker increase speed but create testing and failure-mode risks; plan modules should introduce adapters or fixtures at route-family boundaries.
- Generated `ITSALIVE.md` is a product data source for Claude/user apps. It is convenient and high leverage, but product-wrong if it documents routes that cannot be verified by tests or supported by schema.
- No dictionary/corpus-style data source is relevant to this project. The dominant user move is deployment plus app API calls, so product fitness should be evaluated with deploy/auth/db/email/AI flows, not static content completeness.

## Planning Hypotheses To Validate In Discover

1. The project goal is likely not a greenfield build, but a stabilization and modularization plan for the existing itsalive platform.
2. The first approved backlog should produce testable slices without crossing into every feature at once.
3. The safest module boundary is "route family plus documentation contract plus tests," not "file split only."
4. Security and billing/usage metering need explicit risk-ledger rows because the platform proxies paid services and stores user/app data.
5. Magic should be small and brief-faithful: a verified "it works" experience for AI builders, such as a self-check or one-command health report, rather than a broad new service.
