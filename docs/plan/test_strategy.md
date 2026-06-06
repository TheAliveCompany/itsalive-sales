# Test Strategy Matrix

## Shared Test Foundation

All candidates need a repeatable local test harness before feature work is trusted:

- Unit-level: pure helper tests for validation, permission checks, schedule parsing, credit math, provider request construction, schema validation, and content-type handling.
- Worker route-level: invoke API and serve Worker `fetch()` handlers with fixture `env` bindings for D1, R2, KV, Analytics, provider fetches, and clock/randomness where practical.
- CLI-level: run `node cli/src/index.js` or a testable CLI entrypoint with mocked prompts/fetch/filesystem temp dirs.
- User-level: prove the platform promise with an end-to-end scenario: deploy a minimal app, serve it, log in, write/read data, upload a file, and see owner-visible status.
- Browser-level: use Playwright for the static docs/dashboard surfaces and deployed app API usage where a rendered page matters.

## Candidate A: Contract-First Hardening

| Module | Required Tests | User-Level Scenario |
|---|---|---|
| Route Test Harness | Fixture env can run API and serve Worker fetch handlers; fixtures isolate D1/R2/KV state per test; provider fetches can be stubbed. | Developer runs one command and sees deterministic route smoke tests pass locally. |
| Deploy And Serve Contract | CLI file discovery/filter tests; first deploy init/status/finalize route tests; push upload tests; R2 content-type tests; serve Worker static lookup and custom domain lookup tests. | In a temp project, run the CLI with mocked prompts and API, produce `.itsalive`, upload `index.html`, then fetch the served app URL and receive the expected HTML. |
| Auth And Data Contract | Magic link token lifecycle tests; session cookie tests; owner vs app user permissions; public/private collection settings; bulk/count/filter/sort/pagination tests; schema validation tests. | A deployed app logs in a user, writes a private draft, publishes a public doc, confirms anonymous users can only read public data, and confirms another user cannot edit the first user's doc. |
| Media And Function Runtime Contract | Upload validation and metadata tests; image transform fallback/cache behavior; `_uploads` proxy tests; `/api/*` function execution sandbox tests; secrets encrypt/list/delete tests. | A deployed app uploads an image, renders it through `/uploads` and `/_images`, calls an `api/hello.js` function, and reads an uploaded secret through the function runtime only. |
| Metered Services Contract | AI/email request validation; credit balance/usage recording; subscriber unsubscribe behavior; cron next-run parsing; job queue state transitions; webhook dispatch tests. | Owner configures credits/settings, app sends one stubbed AI request and one email, usage appears in stats, and insufficient credits produce a user-actionable error. |
| Owner Ops And Docs Alignment | Owner login/app list tests; stats summary fixtures; billing route provider stubs; generated `ITSALIVE.md` snapshot checked against verified route inventory; docs examples smoke checked for relative API paths. | Owner opens dashboard, sees app status/stats/credit balance, and generated docs match the features proven by tests. |

## Candidate B: Product Pillar Delivery

| Pillar | Required Tests | User-Level Scenario |
|---|---|---|
| Hosting And CLI | CLI and deploy route tests; serve static asset tests. | Creator deploys and updates a static app. |
| Built-In App Backend | Auth/db/user-data route tests; permission matrix. | App supports login, user data, shared public content, and private drafts. |
| App Media And SEO | Upload/image/OG route tests. | App uploads an image and shares a route with custom OG metadata. |
| Monetized Services | AI/email/subscribers/credit tests. | App sends an email and performs AI call while usage is tracked. |
| Creator Business Dashboard | Owner auth, stats, billing/custom-domain route tests plus Playwright dashboard smoke. | Creator manages app, billing, credits, and custom domain from dashboard. |
| Public Site And Examples | Static link checker, Playwright docs navigation, code-snippet contract checks. | New user follows docs and can deploy a working example. |

Candidate B must still start with enough harness work to avoid testing each pillar ad hoc.

## Candidate C: Extraction-First Architecture

| Extraction | Required Tests | User-Level Scenario |
|---|---|---|
| API Router Extraction | Characterization tests before and after extraction for every existing API route family. | Existing verified routes behave identically after files move. |
| Serve Router Extraction | Characterization tests for root, dashboard, app static, proxy, upload, image, and not-found paths. | Existing marketing site, dashboard, and app hosting still render after extraction. |
| Persistence And Provider Adapters | Adapter contract tests for D1/R2/KV/Analytics/Stripe/email/AI. | Route tests can run without live provider calls. |
| Product Contract Tests | Full route-family contract suite. | Same as Candidate A, but delayed until after extraction. |
| Public Contract Repair | Docs and behavior snapshots. | Generated docs match extracted and verified behavior. |

Candidate C needs the broadest regression suite before any file movement; otherwise extraction becomes the project.

## Recommendation From Test View

Candidate A has the best test posture. It installs the harness first, proves behavior in thin vertical slices, and avoids using a large refactor as a prerequisite. Candidate B is understandable but too broad without Candidate A's harness-first discipline. Candidate C is valuable later, after contract tests exist.
