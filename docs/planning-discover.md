# Planning Discover

## Firmed-Up Problem Statement

itsalive.co already exists as a Cloudflare-hosted platform for deploying vibe-coded apps and giving those apps built-in backend capabilities. The planning task is not to invent a greenfield product; it is to produce a small, worker-friendly implementation backlog that hardens and organizes the current platform into independently testable slices.

The V1 planning target is:

> Make the existing itsalive platform shippable and maintainable around its core user promise: a creator can deploy an app with `npx itsalive-co`, then use built-in auth, database, uploads, email/AI/service features, and app management without third-party setup.

## Clarifying Questions Answered From Local Context

| Question | Answer | Evidence |
|---|---|---|
| Is this greenfield? | No. The repo has CLI, API Worker, serve Worker, marketing/docs site, schema, and generated product docs. | `cli/src/index.js`, `workers/api/src/index.js`, `workers/serve/src/index.js`, `site/`, `ITSALIVE.md` |
| What is the primary user flow? | Deploy a static/site app, verify email, receive an app URL and deploy token, then call relative backend APIs from the app. | `site/index.html`, `site/guides/getting-started/index.html`, `cli/src/index.js`, `ITSALIVE.md` |
| What are the major product pillars? | Hosting/deploy, auth, database/user data, uploads/images, email/subscribers, AI proxy, app ops/stats, billing/credits, custom domains, serverless functions/secrets. | API route inventory and docs |
| What is missing before scaling? | Automated tests, schema/migration verification, security review, usage metering consistency, and smaller implementation boundaries. | `todo.txt`, absence of test/spec files, large Worker files |
| What should not be in V1? | Broad new services such as real-time subscriptions, relational query language, full platform rewrite, or dashboard redesign unless required by tests or contract accuracy. | `itsalive-feedback.md`, repo size/risk |

## Acceptance Boundary For The Plan

The approved plan should produce a backlog where each implementation task:

- Owns a narrow route family or product surface.
- Has user-level verification, not just unit tests.
- Can be implemented without requiring other unfinished feature branches.
- Checks documentation against implementation for that surface.
- Adds or uses test scaffolding before relying on behavior.
- Leaves broad new feature requests in a downtime backlog unless they are required to make the current public contract truthful.

## Non-Goals For The Initial Backlog

- No wholesale rewrite of the API Worker or serve Worker.
- No migration to a new framework or datastore.
- No large dashboard redesign as a first task.
- No simultaneous changes across billing, AI, email, uploads, and deploy in one worker assignment.
- No new user-facing API surface unless it is the smallest way to prove or repair an already documented promise.

## Key Assumptions

- Cloudflare Workers, D1, R2, KV, and Analytics remain the foundation.
- The existing `ITSALIVE.md` contract matters because downstream Claude/app builders rely on it.
- Workers may refactor within their module boundary if it creates test seams, but implementation tasks should start with behavior tests or route harnesses to avoid regression.
- Security, billing, paid provider proxying, and user data permissions are high-risk surfaces and need explicit review gates.

## Decomposition Direction

The strongest candidate direction is a staged hardening plan:

1. Establish local route test scaffolding and fixture utilities.
2. Prove the deployment and serving path.
3. Prove app auth and database permission behavior.
4. Prove paid/proxied service surfaces with metering guards.
5. Align docs/CLI/dashboard feedback with verified behavior.

This keeps the literal product promise intact while avoiding a risky rewrite.
