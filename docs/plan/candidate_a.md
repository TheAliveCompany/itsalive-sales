# Candidate A: Contract-First Hardening

## Thesis

Stabilize the product by making the documented public contract executable. Start with test scaffolding, then harden the core creator path and only then verify higher-risk service surfaces.

## Modules

1. Route Test Harness
   - Owns: local Worker invocation helpers, D1/R2/KV fakes or fixture adapters, repeatable route smoke tests.
   - Boundary: testing utilities only; no product behavior changes except tiny testability exports if needed.
   - Depends on: none.

2. Deploy And Serve Contract
   - Owns: CLI deploy/push behavior, deploy API routes, R2 upload contract, serve Worker static lookup, generated `.itsalive`/`ITSALIVE.md` behavior.
   - Boundary: deployment lifecycle and static asset serving.
   - Depends on: Route Test Harness.

3. Auth And Data Contract
   - Owns: app login/verify/session, `/auth/*`, `/db/*`, `/me/*`, collection settings, permissions, bulk/count/stats behavior.
   - Boundary: app user identity and data access only.
   - Depends on: Route Test Harness.

4. Media And Function Runtime Contract
   - Owns: uploads, image transform pass-through/fallback, `/api/*` function proxy, `/functions/*`, app secrets.
   - Boundary: executable app extensions and uploaded assets.
   - Depends on: Route Test Harness, Deploy And Serve Contract.

5. Metered Services Contract
   - Owns: AI, email/subscribers/domains, cron/jobs/webhooks, credits/usage metering assertions.
   - Boundary: paid/provider-backed service routes.
   - Depends on: Route Test Harness, Auth And Data Contract.

6. Owner Ops And Docs Alignment
   - Owns: owner dashboard routes, stats, billing surfaces, generated `ITSALIVE.md`, marketing docs/examples, CLI help/status additions if needed.
   - Boundary: owner-facing confidence and public docs.
   - Depends on: previous contract modules.

## Strengths

- Highest chance of turning the existing repo into something shippable without a rewrite.
- Workers can own route families independently after the harness exists.
- Puts tests before risky behavior changes.
- Directly addresses docs/implementation drift.

## Weaknesses

- Does not immediately reduce file size.
- Requires discipline to keep modules from becoming broad bug buckets.
- Early work may feel infrastructural before visible product changes.

## Best Fit

Use this if the project goal is to stabilize and ship the current platform.
