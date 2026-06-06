# Candidate C: Extraction-First Architecture

## Thesis

Begin by carving the large Worker files into small modules, then assign feature work against the extracted modules.

## Modules

1. API Router Extraction
   - Owns: split `workers/api/src/index.js` into route modules by family plus shared helpers.
   - Depends on: characterization tests or snapshot smoke tests.

2. Serve Router Extraction
   - Owns: split `workers/serve/src/index.js` into root/dashboard/app/proxy/static/media modules.
   - Depends on: characterization tests.

3. Persistence And Provider Adapters
   - Owns: D1/R2/KV/Analytics/Stripe/Email/AI wrappers and test fakes.
   - Depends on: API Router Extraction.

4. Product Contract Tests
   - Owns: route-level tests for deploy/auth/db/uploads/email/AI/stats after extraction.
   - Depends on: extracted modules and adapters.

5. Public Contract Repair
   - Owns: fix behavior and docs based on test failures.
   - Depends on: Product Contract Tests.

## Strengths

- Best long-term maintainability if executed carefully.
- Creates clear code ownership boundaries.
- Makes future feature work cheaper.

## Weaknesses

- High regression risk because behavior is already broad and under-tested.
- Delays user-visible shipping.
- Easy to create large merge conflicts and worker overlap.
- Violates the "ship literal brief first" principle if treated as prerequisite to all product fixes.

## Best Fit

Use this only if the user explicitly prioritizes architectural cleanup over near-term platform confidence.
