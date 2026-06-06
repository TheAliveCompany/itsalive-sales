# Project Plan: itsalive Contract Hardening

## Decision

Select **Candidate A: Contract-First Hardening**, modified by the critic panel. The repo is not greenfield; the correct V1 is to make the existing Cloudflare platform executable, testable, observable, and truthful against `ITSALIVE.md` before adding broad new product surface.

Rejected:

- Candidate B, because product pillars are too wide and would send workers into the same large Worker files with uneven tests.
- Candidate C, because extraction before contract tests risks preserving unknown bugs and delays user-visible repair.

## Sequence

1. Route Harness, Schema, And Deploy Hygiene
2. Security Threat Model
3. Deploy And Serve Contract
4. Auth And Data Contract
5. Media Upload Contract
6. Function Runtime And Secrets Contract
7. Observability Contract
8. Metered Services Contract
9. Owner Ops Contract
10. Docs And CLI Alignment

No module may build on another until its dependency is done and approved. Each route-family module must update or prune its matching `ITSALIVE.md` section before review.

## Modules

### 1. Route Harness, Schema, And Deploy Hygiene

Purpose: Create the shared route/CLI test harness, reconcile D1 schema drift, and establish deployment safety rails before behavior-changing work begins.

User-level test: A developer runs one command and gets deterministic route smoke output for one API route, one serve route, one mocked CLI deploy path, isolated fixture bindings, schema drift report, and staging/production deploy safety checks.

Acceptance criteria:

- API and serve Worker `fetch()` handlers can run locally with fixture D1/R2/KV/Analytics bindings and stubbed provider fetch.
- CLI can be invoked through a testable entrypoint with mocked prompts, fetch, and filesystem.
- Harness scope is capped to one API route, one serve route, fixture binding setup, provider stub, and route smoke summary.
- Runtime D1 table usage is inventoried against `workers/api/schema.sql`; missing tables/columns are either migrated or explicitly documented as gaps.
- D1 backup/export-to-R2 runbook exists before any reconciliation migration is proposed.
- `wrangler.toml` deploy hygiene is designed for staging/production separation, route protection, deploy version stamping, rollback notes, and Worker size/CPU headroom checks.
- Contract modules cannot increase net line count in `workers/api/src/index.js` or `workers/serve/src/index.js` unless they extract an equal or larger owned route file.

Dependencies: none.

Magic note: The route smoke summary is intentionally visible so reviewers can see progress before user-facing repairs land.

Estimated size: M.

### 2. Security Threat Model

Purpose: Write the security contract that every later route-family module must satisfy.

User-level test: A reviewer can trace each high-risk platform surface to a concrete threat, mitigation, and future module owner before workers touch production behavior.

Acceptance criteria:

- `docs/security/threat-model.md` covers magic-link auth, deploy tokens, same-origin proxy paths, provider proxies, function runtime, custom domains, subdomain ownership, secrets, billing webhooks, and generated docs.
- Defines CSRF/origin stance, cookie scope rules, token rotation/revocation expectations, and what `itsalive doctor` may safely print.
- Establishes the rule: `ITSALIVE.md` may not document security semantics that lack a contract test.
- Adds known-bad or unknown behaviors to the Risk Ledger rather than letting characterization tests bless them.

Dependencies: Route Harness, Schema, And Deploy Hygiene.

Magic note: Treats the generated docs as an SDK boundary, not just prose.

Estimated size: S.

### 3. Deploy And Serve Contract

Purpose: Prove the creator's first successful path: deploy a static app, serve it, verify app ownership status, and expose an early safe health check.

User-level test: In a temp app, the CLI completes mocked init/upload/finalize, writes `.itsalive`, uploads `index.html`, fetches the served URL, and runs `itsalive doctor` v0 without leaking deploy tokens or owner email.

Acceptance criteria:

- Deploy init/status/upload/finalize and push upload routes have contract tests.
- CLI file discovery, ignore behavior, `.itsalive`, and generated `ITSALIVE.md` refresh behavior are tested.
- Serve Worker static lookup, app route fallback, custom domain lookup, content type, and not-found behavior are tested.
- Deploy-token lifecycle is specified: issue, rotate, revoke, and behavior after revocation.
- Early `itsalive doctor` v0 checks only safe endpoints: token accepted, app reachable, docs reference domain, and deploy/status reachable.
- Doctor output redacts tokens, owner email, and anything likely to be pasted into an LLM chat.
- A per-module runbook entry exists for failed deploy, revoked token, staging route misbind, and rollback.

Dependencies: Security Threat Model.

Magic note: Moves the one small delight forward as a minimal confidence check, not a broad diagnostics product.

Estimated size: M.

### 4. Auth And Data Contract

Purpose: Make app-user identity and data access safe, documented, and testable.

User-level test: A deployed app logs in user A, writes a private draft and public record, confirms anonymous users can only read public data, confirms user B cannot edit user A's record, and confirms app X cannot read app Y data.

Acceptance criteria:

- Magic-link lifecycle, single-use token behavior, TTL, session cookie creation, logout, and replay denial are tested.
- Permission matrix includes anonymous private read denial, anonymous write denial, cross-user edit denial, owner/app-user boundary, cross-app isolation, and expired/forged session cookies.
- `/db`, `_settings`, `_count`, `_stats`, `_bulk`, `_raw/:field`, and `/me` enforce the same permission model.
- Schema/migration verification covers all tables and columns this module touches.
- Matching `ITSALIVE.md` auth/data sections are pruned or updated from green contract tests.
- Bounded extraction creates owned auth/data route/helper files and avoids duplicated permission logic.
- Runbook entry covers auth email failure, D1 throttling, permission denial reports, and session replay suspicion.

Dependencies: Security Threat Model.

Magic note: Makes the platform trustworthy for end users, not just convenient for creators.

Estimated size: L.

### 5. Media Upload Contract

Purpose: Prove uploaded assets and image transforms without mixing in executable function runtime risk.

User-level test: A deployed app uploads an image, receives a safe upload result, serves it through `/uploads`, renders it through `/_images`, and rejects invalid type/size/key attempts.

Acceptance criteria:

- Presigned or direct upload flow is bound to content length, content type, key prefix, owner/app scope, and TTL.
- Finalize path re-checks declared versus actual content type where possible.
- File extension/MIME mismatch behavior is defined, with `Content-Disposition` for unsafe or non-renderable types.
- R2 prefixes are scoped per app.
- Image transform pass-through/fallback/cache behavior has route tests.
- OG/image transform SSRF risk is assessed and guarded.
- Matching docs are updated only for tested media behavior.
- Runbook entry covers bad upload, R2 failure, image transform failure, and unsafe MIME report.

Dependencies: Deploy And Serve Contract.

Magic note: Keeps creator-visible media support while isolating the risk from uploaded code.

Estimated size: M.

### 6. Function Runtime And Secrets Contract

Purpose: Prove `/api/*`, `/functions/*`, and app secrets as a scoped execution surface.

User-level test: A deployed app calls an uploaded `api/hello.js` function that can read only its own scoped secret and cannot reach another app's D1 rows, R2 prefix, or secrets.

Acceptance criteria:

- Function runtime receives scoped bindings only; raw global `env` is not exposed to user code.
- Cross-tenant escape tests cover D1, R2, KV/secrets, and owner/app boundaries.
- Secret create/list/read/delete paths are encrypted or otherwise documented, audited, and never echoed in error responses.
- Function size, CPU, outbound fetch, and timeout limits are enforced or explicitly documented with tests around the current boundary.
- Uploaded HTML cannot set cookies that the API Worker honors across tenants.
- Token revocation behavior from Deploy And Serve is asserted here for function and secret access.
- Matching docs are updated only for tested runtime behavior.
- Runbook entry covers function timeout, secret leak suspicion, and cross-tenant incident response.

Dependencies: Deploy And Serve Contract, Security Threat Model.

Magic note: Lets users keep serverless app extensions without pretending they are low-risk static assets.

Estimated size: L.

### 7. Observability Contract

Purpose: Make production behavior debuggable before paid provider and billing surfaces are hardened.

User-level test: A canary app emits structured logs, deploy-version headers, Analytics Engine usage events, and a scheduled doctor probe result that an operator can correlate by request id and app id.

Acceptance criteria:

- Structured logging helper includes request id, route, app id, owner id where available, latency, outcome, and deploy version.
- Response headers include deploy version where safe.
- Error sampling or tail-log destination is selected and documented.
- Analytics Engine usage writes exist for AI, email, credits, and key Cloudflare quota events before metered services work begins.
- Scheduled synthetic probe design runs `itsalive doctor` against a canary app.
- Owner dashboard data contract for usage events is defined, even if dashboard rendering lands later.
- Runbook entry covers missing logs, bad deploy version, quota warning, and synthetic probe failure.

Dependencies: Deploy And Serve Contract, Auth And Data Contract.

Magic note: Turns `itsalive doctor` from a local confidence check into the seed of an operator-facing heartbeat.

Estimated size: M.

### 8. Metered Services Contract

Purpose: Prove paid/provider-backed routes with credit safety, abuse guards, and user-actionable failure states.

User-level test: Owner configures credits/settings, the app sends one stubbed AI request and one email, usage appears in stats/usage events, insufficient credits fail before provider fetch, and provider errors return a clear JSON error without silent success.

Acceptance criteria:

- AI, email, subscribers, domains, cron/jobs, and webhooks are tested with provider stubs and no live billing in CI.
- Credit decrement is atomic under concurrent requests.
- Quota exhaustion is checked before provider fetch.
- Owner attribution charges only the owner of the calling app.
- Per-app per-minute caps, per-owner daily provider spend ceiling, and provider-error circuit breaker are specified and tested where possible.
- Stripe and Resend webhook signature verification and replay/idempotency behavior are tested.
- Provider 5xx refund or non-charge path is defined.
- Error UX is concrete: HTTP status, JSON schema, and owner/CLI/dashboard rendering expectation.
- Matching docs are updated only for tested provider behavior.
- Runbook entry covers provider 429/5xx, credit mismatch, webhook replay, and degraded email verification.

Dependencies: Observability Contract, Auth And Data Contract.

Magic note: Makes "no external API keys" feel reliable rather than like hidden spend risk.

Estimated size: L.

### 9. Owner Ops Contract

Purpose: Prove owner-facing dashboard, app management, stats, billing, custom-domain, and quota views against the verified backend.

User-level test: Owner logs in, sees app list, deploy status, stats, credits, billing state, domain state, and a recent doctor/synthetic status for a canary app.

Acceptance criteria:

- Owner auth and app list routes are tested.
- Stats summary fixtures match Analytics Engine or current stats source.
- Billing routes use provider stubs and enforce webhook idempotency/replay protection.
- Custom domain setup, DNS verification, abandonment/takeover risks, and TLS trust path are documented and tested where practical.
- Cloudflare quota ceilings are surfaced or documented as a dashboard follow-up with usage data already emitted by Observability.
- Module owns dashboard/stats/billing/custom-domain route prefixes explicitly.
- Runbook entry covers billing drift, custom domain verification failure, quota warning, and dashboard data mismatch.

Dependencies: Observability Contract, Metered Services Contract.

Magic note: Gives creators a single confidence surface after the underlying contracts are proven.

Estimated size: M.

### 10. Docs And CLI Alignment

Purpose: Make public docs, generated docs, examples, CLI help/status, and deferred CLI ergonomics match verified behavior.

User-level test: A new creator follows the docs, deploys a minimal app, reads generated `ITSALIVE.md`, runs CLI help/status/doctor, and sees only features backed by green contract tests.

Acceptance criteria:

- Generated `ITSALIVE.md` has a snapshot or inventory test tied to verified routes.
- Docs/examples smoke tests check relative API paths and remove aspirational claims from V1 docs.
- CLI help/status reflects current commands.
- CLI `--watch`, `logs`, `--info`, and `--reset` are either implemented as a small ergonomic slice or explicitly queued in downtime backlog with acceptance criteria.
- Public contract repair is last; docs do not lead implementation.
- Runbook entry covers docs drift, broken example, and failed generated-doc refresh.

Dependencies: all previous modules.

Magic note: Closes the loop for AI builders by making docs a tested SDK surface.

Estimated size: M.

## Test Strategy

- Unit tests: validation, permission checks, route parsing, content type, schedule parsing, credit math, webhook signatures, provider request construction.
- Worker route tests: direct `fetch()` invocation with fixture D1/R2/KV/Analytics, fixed clock/randomness, and provider stubs.
- CLI tests: mocked prompts, fetch, filesystem temp dirs, and safe `.itsalive` handling.
- Playwright: dashboard/docs flows only where rendered behavior matters.
- User-level receipts: every module has exactly one must-pass end-to-end receipt, plus a broader test inventory.
- Review rule: a module cannot be approved if it leaves matching `ITSALIVE.md` sections more aspirational than the tested behavior.

## Magic

The only V1 delight is `itsalive doctor`:

- v0 ships with Deploy And Serve as a safe local confidence report.
- Observability later schedules it against a canary app.
- It redacts tokens and owner email.
- It does not become a broad diagnostics framework in V1.

Deferred to downtime/backlog: real-time subscriptions, relational/nested query API, full-text search, dashboard redesign, payments-as-a-service for customer apps, wholesale Worker extraction, white-label/studio expansion.

## Risk Ledger

| Risk | Category | Mitigation | Raised By Critic | Status |
|---|---|---|---|---|
| Harness grows into a Cloudflare emulator and blocks all work. | Scope | Cap harness v1 to one API route, one serve route, fixture bindings, provider stub, CLI smoke. | simplicity | Mitigated in Module 1 |
| Workers keep editing giant entry files and modules stay conceptual. | Maintainability | Require bounded extraction and no net growth in monolithic Worker line counts per contract module. | maintainability | Mitigated in Module 1 and module criteria |
| `ITSALIVE.md` documents routes or security semantics that are untested. | Product/Security | Prune/update docs inside every route module; final snapshot/inventory test in Docs module. | user value, security, operations | Open until Modules 3-10 ship |
| D1 schema drift hides missing permission or credit columns. | Data/Security | Inventory runtime table usage against `schema.sql`; migration/gap artifact before route work; per-module schema gate. | operations, security, user value | Mitigated starting Module 1 |
| D1 reconciliation migration damages customer data. | Operations | D1 dump-to-R2 backup/export runbook before reconciliation migrations. | operations | Open until Module 1 |
| No threat model before changing auth/provider/function surfaces. | Security | Add STRIDE-style `docs/security/threat-model.md` before Deploy And Serve. | security | Mitigated in Module 2 |
| Billing abuse through AI/email provider proxies drains owner credits. | Security/Billing | Pre-provider quota checks, atomic decrement, per-app caps, daily spend ceilings, circuit breaker. | security, operations | Open until Module 8 |
| Provider outages break onboarding or silently succeed. | Operations | Circuit breakers, degraded mode, retry/queue behavior, concrete JSON error UX. | operations, user value | Open until Module 8 |
| Function runtime can access another tenant's data or secrets. | Security | Scoped bindings, cross-tenant tests, secret logging rules, CPU/size/outbound bounds. | security | Open until Module 6 |
| Session cookie or CSRF behavior leaks across subdomains. | Security | Cookie scope and Origin/Referer stance in threat model; replay and cross-subdomain tests in Auth/Data. | security | Open until Modules 2 and 4 |
| Bulk/count/stats endpoints bypass row permissions. | Security | Permission matrix includes bulk, count, stats, and raw-field paths. | security | Open until Module 4 |
| Staging deploy binds production routes. | Operations | Staging/production env split, route protection check, canary smoke before promotion. | operations | Mitigated in Module 1/3 |
| Bad Worker deploy takes down all customer apps. | Operations | Deploy version stamp, rollback procedure, smoke probe, Worker size/CPU headroom CI. | operations | Open until Modules 1 and 3 |
| KV-backed rate limits have global propagation windows. | Operations/Security | Combine KV with per-isolate short-window counter or Durable Objects for hot path; document limitation. | operations | Open until Module 8 |
| Stripe/Resend webhook forgery or replay grants credits or sends mail. | Security/Billing | Signature verification, idempotency keys, replay tests. | security, operations | Open until Module 8/9 |
| CLI doctor leaks deploy token or owner email. | Security | Redact output and constrain endpoints; treat output as LLM-pasteable. | security | Mitigated in Module 3 |
| Creator CLI quality-of-life items disappear. | Product | Explicitly implement or backlog `--watch`, `logs`, `--info`, `--reset` in Docs/CLI Alignment. | user value | Open until Module 10 |

## Handoff Rules

- Each implementation task must copy its module's user-level test and acceptance criteria from this plan.
- Workers are not alone in the codebase; module ownership must name touched route families and avoid reverting other work.
- Reviewer approval requires the module receipt, contract tests, docs alignment, and runbook entry.
- Feature requests outside the module boundary go to downtime backlog unless they are required to make the current public contract truthful.
