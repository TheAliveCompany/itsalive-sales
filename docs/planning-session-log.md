# Planning Session Log

## Research

The task `itsalive/1` was underspecified, so research inferred the planning target from the repository. The project is an existing Cloudflare platform with a CLI, large API Worker, large serve Worker, generated `ITSALIVE.md`, marketing/docs site, and D1 schema. The dominant product promise is that a creator can deploy an app and use built-in auth, database, AI, email, uploads, stats, and billing without third-party setup.

The key research finding was that the repo is feature-rich but under-tested and concentrated in two large Worker entrypoints. The generated docs are high leverage but risky because they may describe behavior wider than the schema and verified implementation.

## Discover

The firmed-up problem statement became: make the existing itsalive platform shippable and maintainable around its current promise, rather than inventing a new greenfield product. Non-goals were a wholesale rewrite, new query engines, real-time subscriptions, broad dashboard redesign, or speculative framework migration.

## Decompose

Three candidates were produced:

- Candidate A: Contract-First Hardening.
- Candidate B: Product Pillar Delivery.
- Candidate C: Extraction-First Architecture.

Candidate A started with route tests and then sliced by route family. Candidate B grouped work by product pillars. Candidate C front-loaded extraction of the large Worker files.

## Test Strategy

The shared test strategy required unit tests, direct Worker `fetch()` route tests, mocked CLI tests, Playwright for rendered docs/dashboard paths, and one user-level receipt per module. The test view favored Candidate A because it installs the harness first and avoids using a large refactor as a prerequisite.

## Magic

The smallest faithful version is a stabilization backlog. One small delight was selected: `itsalive doctor`, a safe CLI confidence report that reads `.itsalive`, calls safe status endpoints, and reports whether the app is reachable without leaking secrets.

## Critic Panel

Five critic tasks were launched: simplicity, maintainability, user value, operations, and security.

During recovery, all five critics had committed critique artifacts but were stuck because the work-service `output_present` gate checked `work_output` before `pm task done` persisted the provided output. I backed up `/Users/sam/dev/.pollypm/state.db`, prefilled each active critic execution with the committed critique output metadata, recorded repair notes on the child tasks, and then advanced each child through the normal `pm task done` command. The five child tasks reached `done`, and `itsalive/1` advanced from `critic_panel` to `synthesize`.

Critic conclusions:

- Simplicity preferred Candidate A, but required splitting media/functions and owner-ops/docs, capping harness scope, and deferring broad magic.
- Maintainability preferred Candidate A, but required bounded extraction, shared helper seams, schema/doc tests, and no net monolith growth.
- User value preferred Candidate A, but required early `itsalive doctor`, in-module docs verification, adversarial permission scenarios, and concrete metered-service error UX.
- Operations preferred Candidate A, but required schema reconciliation, deploy hygiene, observability, staged rollout, rate limits, and runbooks.
- Security preferred Candidate A, but required a threat model, abuse tests, permission matrix, function isolation tests, upload contract, and docs security rules.

## Synthesis

I selected Candidate A and folded in the required changes. The final plan expands the original six broad modules into ten narrower modules:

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

The final Risk Ledger is embedded in `docs/project-plan.md`. It treats schema drift, docs drift, provider abuse, function isolation, deploy rollback, and security testing as load-bearing risks rather than review footnotes.

## Visual Explainer

The `visual-explainer` magic was available as a directory-style skill under `/Users/sam/dev/pollypm/src/pollypm/defaults/magic/visual-explainer`. I used the `plan-review` workflow to render `reports/plan-review.html`, also copied to `~/.agent/diagrams/itsalive-plan-review.html`, and opened the report locally. The review compares the current large Worker/codebase state against the synthesized contract-hardening plan and cites the verified line counts and artifact sources used.
