# itsalive Security Threat Model

**Status:** v1 — contract for Module 3 and every later route-family module.
**Owners:** Platform security (currently: sam@). Reviewers must sign off before any
route-family module ships work that touches a surface listed below.

This document is the **security contract** that every later route-family module
must satisfy before it ships behavior changes. It exists so that a reviewer can
trace each high-risk platform surface to:

1. A concrete threat,
2. A documented current mitigation (with source pointers),
3. A required set of contract tests in `tests/route-smoke.mjs` (Module 1),
4. A future module owner who is responsible for proving the contract holds,
5. Any **known-bad or unknown behavior**, which lives in
   [`docs/security/risk-ledger.md`](./risk-ledger.md) — not blessed by silent
   characterization tests.

It is **not** an audit and it is **not** exhaustive. Any new surface introduced
by a later module must be added here in the same shape before it is allowed to
land contract tests for that surface.

---

## 1. Audience and scope

| Audience | What they should read |
|----------|-----------------------|
| Reviewer of a route-family PR | §3 (cross-cutting), then the per-surface section the PR touches, then the Risk Ledger entries it claims to resolve. |
| Worker drafting a route-family PR | The per-surface section they're touching, then §3, then any "future module owner" note that names them. |
| PM scoping a new module | §9 (proposed module owner map) and §10 (how to satisfy this contract). |
| New maintainer | Read top-to-bottom once. |

**In scope:**

- `workers/api/src/index.js` (API worker — `api.itsalive.co`)
- `workers/serve/src/index.js` (serve worker — `*.itsalive.co`, custom domains, `dashboard.itsalive.co`, `itsalive.co`)
- `cli/src/index.js`, `cli/src/deploy.js` (CLI distributed as `npx itsalive`)
- The generated `ITSALIVE.md` served from `GET /docs/itsalive-md`
- D1 schema (`workers/api/schema.sql` plus drift listed in `reports/schema-drift.md`)
- R2 bucket `itsalive-sites`
- KV namespaces `EMAIL_TOKENS`, `RATE_LIMITS`

**Out of scope (called out so workers do not pretend to cover them):**

- Cloudflare account-level security (zone admin, account-level API tokens, Workers KV/R2 IAM). Tracked as an environmental risk only.
- The PollyPM tooling under `.pollypm/`.
- End-user app code that customers ship into R2 (treated as untrusted; see §3.4 and §4.7).

---

## 2. Threat actors

Workers writing route-family modules should imagine each of these actors when
they add a request handler:

| Actor | Capability assumption |
|-------|------------------------|
| **Unauthenticated internet** | Can hit any public URL on `*.itsalive.co`, `api.itsalive.co`, `dashboard.itsalive.co`, custom domains, and any worker route. |
| **App end-user (logged in)** | Holds a `sessions.token` for one `app_subdomain`. Owns nothing in another app. |
| **App owner** | Holds an `owner_session:*` in `EMAIL_TOKENS`, plus a `deploy_tokens.token` per app they deployed. |
| **Adversarial app owner ("hostile tenant")** | Has fully deployed an app on `bad.itsalive.co` (or a custom domain) and controls the HTML/JS/uploaded files/serverless functions served from their R2 prefix. May invite or trick a legitimate user into visiting their app. |
| **Adversarial app end-user** | Has a valid session on a legitimate app. May try to escalate to owner, cross-tenant data, or platform-wide capabilities. |
| **Compromised provider** | Stripe, Resend, Anthropic/OpenAI/Google, OpenStreetMap Nominatim, or Cloudflare API returns hostile or malformed data. |
| **Email recipient with intercepted link** | Has temporary read access to a magic-link URL but not to the recipient's session or cookies. |
| **Network observer of CLI traffic** | Sees `npx itsalive` HTTPS traffic (encrypted) but may observe metadata. |
| **CI / local dev** | Runs the CLI, holds `.itsalive` files on disk, may commit them by mistake. |

A surface that does not name the actors it expects must add them before
shipping. "We assume browser context" is not enough.

---

## 3. Cross-cutting contract

These rules apply to **every** route-family module. A module PR that conflicts
with them is rejected unless this document is updated in the same PR.

### 3.1 CSRF and origin stance

| Rule | Status | Source |
|------|--------|--------|
| API worker MUST refuse cross-origin requests it cannot map back to a known `subdomain` (via `Origin`/`Host`/`X-Forwarded-Host`/`X-Subdomain`) or a `deploy_token`, or treat them as unauthenticated. | partial — `getSubdomain()` does the mapping but `X-Subdomain` is trusted unconditionally on `/functions/*`. See §4.7 and Risk Ledger `RISK-FUNC-001`. | `workers/api/src/index.js:630` (getSubdomain), `workers/api/src/index.js:9688` (functions) |
| The `Access-Control-Allow-Origin` reflector MUST be derived from a checked list (`itsalive.co`, `*.itsalive.co`, verified custom domain in `apps.custom_domain`, or `localhost:3000` in dev only). It MUST NOT echo arbitrary `Origin` headers. | in place | `workers/api/src/index.js:32-94` |
| `localhost:3000` MUST only be allowed when an explicit dev/staging flag is set, not in the production worker. | **not in place** — currently always allowed. See Risk Ledger `RISK-CORS-001`. | `workers/api/src/index.js:49` |
| State-changing requests authenticated by cookie MUST also be acceptable when authenticated only by an `Origin` we trust, because `SameSite=Lax` already blocks the top-level CSRF cases. New endpoints SHOULD prefer `SameSite=Strict` or require deploy-token-in-body when the threat model permits. | conventional | `Set-Cookie` headers across `workers/api/src/index.js` |
| Endpoints called by browsers using cookies MUST NOT additionally accept the same cookie value as a non-cookie header from unauthenticated clients. The serve worker's `X-Session-Token` is the **only** sanctioned exception; see §3.2 and §4.4. | partial — only the documented set is allowed, but no test asserts the inverse. See `RISK-PROXY-001`. | `workers/serve/src/index.js:324-622` |
| Webhook receivers MUST verify signatures AND a max-age timestamp, AND MUST use a constant-time comparator. | partial — Stripe webhook checks signature + 5-min timestamp window but compares with `!==`. See §4.10 and `RISK-WEBHOOK-001`. | `workers/api/src/index.js:2733-2779` |

**Contract test obligation for every route-family module:**
- For each new state-changing route, add a `tests/route-smoke.mjs` case that
  asserts the route **rejects** at least one of: missing Origin/cookie, mismatched
  Origin vs cookie subdomain, foreign-subdomain `X-Subdomain` header,
  deploy_token issued for a different subdomain. Choose the rejection axis that
  matches the route's auth model from the section below.

### 3.2 Cookie scope rules

| Cookie | Domain | Path | Flags | Lifetime | Source |
|--------|--------|------|-------|----------|--------|
| `itsalive_session` (app user, `*.itsalive.co` apps) | `.itsalive.co` (parent) | `/` | `HttpOnly; Secure; SameSite=Lax` | 30 days | `workers/api/src/index.js:5107` |
| `itsalive_session` (app user, custom domain) | implicit host-only on custom domain | `/` | `HttpOnly; Secure; SameSite=Lax` | 30 days | `workers/serve/src/index.js:457-462` |
| `itsalive_owner` (app owner / dashboard) | `.itsalive.co` (parent) | `/` | `HttpOnly; Secure; SameSite=Lax` | 30 days | `workers/api/src/index.js:839` |
| KV `callback:*` (one-shot cross-domain session handoff) | n/a (KV) | n/a | n/a | 60 s | `workers/api/src/index.js:5096` |

**Rules every route-family module must respect:**

1. **Parent-domain cookies are tenant-shared.** `itsalive_session` set on
   `.itsalive.co` is sent by the browser on every request to every subdomain.
   Per-tenant authorization MUST therefore re-validate the cookie value against
   `(token, app_subdomain)` in `sessions`. Today this is enforced at
   `workers/api/src/index.js:662`. A new route that reads `itsalive_session` MUST
   call the shared session helper, not its own cookie parser.
2. **Custom-domain cookies are host-only.** Because we cannot set a cookie on a
   third-party domain from `api.itsalive.co`, the magic-link callback handoff
   (`workers/api/src/index.js:5092-5103`, `workers/serve/src/index.js:441-464`)
   exchanges a 60-second KV token for a host-only cookie. A new auth flow MUST
   reuse this exchange and MUST keep the KV TTL ≤ 60 s.
3. **No new cookies on the parent domain** without a written entry in this
   table and a contract test for cross-tenant isolation.
4. **Cookies MUST NEVER be forwarded to upstream providers.** The serve worker
   already strips `cookie` before calling `env.API.fetch` (see
   `workers/serve/src/index.js:333, 367, 549, 599, 630`). Provider proxies that
   reach Stripe, Anthropic, etc., MUST do the same.
5. **A logout MUST delete both the server-side session row AND emit a
   `Set-Cookie` with `Max-Age=0` on the same `Domain` and `Path`.** The current
   `/auth/logout` does this; new logout-like flows MUST follow suit.

### 3.3 Token rotation and revocation expectations

| Token kind | Generated by | Stored in | Today's rotation/revocation | Expected by this contract |
|------------|--------------|-----------|------------------------------|---------------------------|
| `deploy_tokens.token` | `/deploy/:id/finalize` at `workers/api/src/index.js:4805` | D1 `deploy_tokens` | None — never expires, never rotates. `INSERT OR REPLACE` only on re-deploy (which requires the email-verified flow). | A future module MUST add: explicit `rotate` endpoint that issues a new token and atomically invalidates the prior one, an `expires_at` column that defaults to a finite TTL, and a revoke endpoint that owners can hit from the dashboard. Until those exist, see `RISK-DEPLOY-001`. |
| `sessions.token` (app user) | `/auth/verify` at `workers/api/src/index.js:5083` | D1 `sessions` | Server-side `DELETE FROM sessions WHERE token = ?` on logout. Expires_at enforced in every read. | Already meets baseline. New routes that issue or consume `sessions.token` MUST go through the shared helper so logout is honored. |
| `EMAIL_TOKENS owner_session:*` | `/owner/verify` at `workers/api/src/index.js:827` | KV `EMAIL_TOKENS` | `EMAIL_TOKENS.delete` on logout. No TTL set on session entry — see `RISK-OWNER-001`. | A future module MUST set `expirationTtl` matching the 30-day cookie, or migrate owner sessions into D1 with a stored `expires_at`. |
| `EMAIL_TOKENS login:*`, `owner_login:*` (magic links) | `/auth/login`, `/owner/login` | KV | 10-minute TTL; deleted on first redeem. | Already meets baseline. New magic-link surfaces MUST cap TTL ≤ 15 min and MUST delete-on-redeem in the same transaction as the session insert (today the delete is sequenced before, not transactionally — acceptable on KV but document in PR). |
| `EMAIL_TOKENS callback:*` (custom-domain handoff) | `/auth/verify` | KV | 60-second TTL; deleted on first redeem. | Baseline. MUST NOT be widened to non-callback use. |
| `app_secrets.encrypted_value` (per-app secrets) | `/secrets/:key` PUT | D1 + AES-GCM | Owner-driven via PUT/DELETE. No rotation of the master `SECRETS_MASTER_KEY`. | See `RISK-SEC-001`. |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `RESEND_API_KEY`, `SECRETS_MASTER_KEY`, AI provider keys | wrangler secrets | Worker env | Manual rotation via `wrangler secret put`. No automated audit. | A future module MUST add a documented rotation runbook (`docs/runbooks/secret-rotation.md`) before any new platform secret is introduced. |

**Rules every route-family module must respect:**

- Any new long-lived bearer credential (anything that authenticates without
  user interaction more than once) MUST land with a rotate path AND a revoke
  path in the same PR. "We'll add rotation later" is a Risk Ledger entry, not
  a green light.
- Revocation MUST be checkable in a single D1 (or KV) round-trip. If it
  requires re-deriving the credential to validate, the model is wrong.
- A token deletion path MUST also invalidate any cached copy (e.g., a function
  invocation that has already loaded secrets via `loadAppSecrets`). If the
  cache cannot be invalidated synchronously, document the staleness window.

### 3.4 `itsalive doctor` safe-print contract

`itsalive doctor` does not exist yet (the CLI today only exposes the default
deploy flow and `--help` at `cli/src/index.js:203`). When it lands, it will be
the user-facing diagnostic command, and it WILL be pasted into bug reports,
Discord screenshots, and AI prompts. This contract governs what it may print
**before** the command is implemented, so the implementing module cannot
accidentally leak credentials.

`itsalive doctor` MAY print:

- The current subdomain.
- The current custom domain, if any, and its `domain_status`.
- The presence of a `.itsalive` file (yes/no) and the file's size in bytes.
- A SHA-256 prefix (first 8 hex chars) of `deployToken` for correlation only.
  Never the full token, never more than 8 hex chars, never any non-truncated
  derivative.
- API base URL, CLI version, node version, OS/arch.
- Last-N deploy timestamps from the local `.itsalive` file if recorded there.
- Whether `api.itsalive.co/_health` (or the documented health endpoint)
  responded 200, and the latency in ms.
- The list of files the next deploy would upload (paths only — no contents).

`itsalive doctor` MUST NOT print:

- The full `deployToken`, or any encoding of it longer than the 8-char prefix
  above.
- Owner email, app-user emails, subscriber emails.
- The contents of any file (the manifest is fine; the bytes are not).
- Any value from `app_secrets` (the CLI must not even fetch them).
- Stripe customer IDs, subscription IDs, payment-method IDs.
- Session cookies from the user's browser (the CLI must not read them at all).
- Decrypted output of `GET /secrets` (which today requires a deploy token —
  the CLI MUST NOT call this endpoint as part of `doctor`).
- Cloudflare API tokens, account IDs, or zone IDs.

**Contract test obligation:** the module that ships `itsalive doctor` MUST add
a `tests/doctor-redaction.mjs` (or extend the smoke harness) that:

1. Runs `doctor` with a fixture `.itsalive` containing a known token,
2. Captures stdout/stderr,
3. Asserts the full token does not appear, and asserts the 8-char prefix DOES
   appear (proving the redaction is in the right place — not silently
   removing the entire field).

If any later module wants `doctor` to print something not in the MAY list,
this section must be updated in the same PR with a one-line justification.

### 3.5 ITSALIVE.md / contract-test rule

`ITSALIVE.md` (committed to this repo, served by `GET /docs/itsalive-md` at
`workers/api/src/index.js:3189`) is the file we inject into every deployed
project to teach Claude how to use the platform. It is therefore the de facto
**security UI** for downstream LLM-written apps.

**Rule:** `ITSALIVE.md` MUST NOT document a security-relevant promise that is
not covered by a contract test in this repo.

A "security-relevant promise" is any sentence that tells the reader:

- Who is allowed to do something (e.g. "owner only", "must be logged in",
  "deploy token bypasses all restrictions").
- That data is private, public, scoped, rate-limited, or validated.
- That a flag (`public_read`, `public_write`, `deploy_token`, `mine=true`)
  changes the access decision.
- That a credential has a particular lifetime, scope, or rotation behavior.

If `ITSALIVE.md` contains such a sentence, then:

1. There MUST be a test in `tests/route-smoke.mjs` (or a sibling test module)
   whose assertion matches the documented behavior.
2. The test name MUST be greppable from the documented phrase (a comment in
   the test referencing the `ITSALIVE.md` heading is sufficient).
3. If the behavior changes, both the test and `ITSALIVE.md` change in the
   same PR.

If a route-family module wants to document a new security promise in
`ITSALIVE.md` (or change an existing one), and it cannot land the matching
contract test in the same PR, then:

- The promise is removed from `ITSALIVE.md`, OR
- The promise is qualified as "subject to change" AND a Risk Ledger entry is
  added pointing at the missing test.

**Today's gap inventory** (each becomes a `RISK-DOCS-*` entry — see Risk
Ledger): documented promises in `ITSALIVE.md` and `GET /docs/itsalive-md` that
currently lack a contract test include the `public_read`/`public_write`
matrix, the "deploy token bypasses all restrictions" claim, per-tenant `mine=true`
scoping, the 100-emails-per-hour cap, the 10-subscriptions-per-minute-per-IP
cap, and the "spam detection using heuristics and AI" claim. These are
characterization gaps that later modules MUST close, not silently inherit.

### 3.6 Characterization tests vs. Risk Ledger

A **characterization test** that simply pins current behavior — including
known-bad behavior — is not allowed to satisfy this contract. If a behavior
is wrong but expensive to fix, the right move is:

1. File an entry in [`docs/security/risk-ledger.md`](./risk-ledger.md) with a
   stable `RISK-*` ID, the surface, the threat, the user impact, and the
   accepted-until date or owner.
2. If a test is added that pins the current (wrong) output, the test name MUST
   contain the `RISK-*` ID and a comment that says "pinned per Risk Ledger;
   remove when RISK-* closes".
3. The Risk Ledger entry MUST link back to that test path.

A reviewer who sees a security-shaped assertion that has no `RISK-*` reference
and no contract in this document SHOULD reject the PR.

---

## 4. Per-surface contracts

Every section below is the contract for one route-family. The future module
owner column names the **proposed** module (the PM will confirm). The
contract-test requirements are the **minimum** a worker must add for that
module to pass review.

### 4.1 Magic-link authentication — app users

- **Routes:** `POST /auth/login`, `GET /auth/verify`, `GET /auth/me`,
  `POST /auth/logout`, `GET /_auth/callback`, `GET /_auth/me`,
  `POST /_auth/logout`, `POST /_auth/login` (serve-side proxy).
- **Source:** `workers/api/src/index.js:4983-5142`,
  `workers/serve/src/index.js:441-536`.
- **Actors:** unauthenticated internet, app end-user, hostile tenant, email
  recipient with intercepted link.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Magic link replayed after redemption | KV delete on redeem (`5063`) before session insert | OK |
| Magic link captured from email then used by attacker | 10-min KV TTL on `login:*` | OK at the link layer; downstream rests on email-provider trust |
| Cross-subdomain session reuse (alice's cookie → bob's tenant) | Session row scoped by `app_subdomain` in every read (`662`, `482`) | OK |
| Cross-app user enumeration via login response | `/auth/login` returns `{ success: true }` for unknown/known emails after `app exists` check at `4994` | OK, but the response distinguishes "App not found" vs "success" — acceptable today; tighten if the dashboard surfaces it. |
| `customDomain` reflected back from KV used to mint a Set-Cookie on the wrong host | `Set-Cookie` only emitted for `.itsalive.co` path; custom-domain path uses callback exchange (5092-5103) | OK |
| `/_auth/me` on serve worker reads cookie and queries D1 with current `subdomain` | Same row-scoping as the API path (482) | OK |
| `Set-Cookie` leakage via redirect to attacker-controlled `Location` | `Location` is hard-coded to `https://${subdomain}.itsalive.co` or the registered `customDomain`, both DB-derived | OK |

**Required contract tests (Module 3):**

1. `POST /auth/login` for `{ subdomain: alice }` mints a KV entry that, when
   redeemed, creates a `sessions` row with `app_subdomain = 'alice'` and no
   other.
2. A `sessions.token` issued for `alice` cannot fetch `/db/posts` when the
   request `Origin` is `https://bob.itsalive.co`.
3. `POST /auth/logout` deletes the row AND emits a same-`Domain`,
   `Max-Age=0` `Set-Cookie`.
4. `/_auth/callback` rejects unknown / expired tokens with a 4xx and does NOT
   set a cookie.
5. The custom-domain callback path issues a host-only cookie (no `Domain=`
   attribute).

**Future module owner:** **Module 3 — Auth Route Family (app-user side)**.

**Open risks:** `RISK-AUTH-001` (no per-IP rate limit on `/auth/login` —
unbounded email-sending vector); `RISK-AUTH-002` (login response distinguishes
"App not found" from success → enumeration of registered subdomains via the
auth surface).

### 4.2 Magic-link authentication — owners (dashboard)

- **Routes:** `POST /owner/login`, `GET /owner/verify`, `GET /owner/me`,
  `POST /owner/logout`, plus all `/owner/*` and `/admin/*` routes that gate on
  the owner session.
- **Source:** `workers/api/src/index.js:716-871`, `1203-1294` (admin).
- **Actors:** unauthenticated internet, app owner, hostile tenant.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Owner cookie reuse across the platform | `getOwnerSession` validates the KV entry; owner row carries `owner_id`, `email` (723-739) | OK |
| Owner cookie leak via subdomain JS | `HttpOnly` + parent-domain scope. JS on a hostile tenant cannot read it. | OK at JS read; cookie is still **sent** on hostile tenant requests to `api.itsalive.co` — see `RISK-OWNER-002`. |
| Owner KV session has no expirationTtl set on the entry, only the cookie | KV entry persists indefinitely; cookie expiry is the only revocation when logout is not run | **Known bad** — see `RISK-OWNER-001` |
| `/admin/*` gating | Implementation check: hardcoded email allowlist | `RISK-OWNER-003` |

**Required contract tests (Module 3):**

1. Owner cookie alone (no D1 owner row) cannot reach `/owner/apps`.
2. After `/owner/logout`, the prior `owner_session:*` KV key is deleted; a
   subsequent `/owner/me` with the same cookie returns 401.
3. A non-allowlisted email cannot reach `/admin/*` even with a valid owner
   session.

**Future module owner:** **Module 3** (same owner as 4.1 — paired).

**Open risks:** `RISK-OWNER-001` (KV TTL gap), `RISK-OWNER-002` (parent-domain
cookie sent to every subdomain's API calls), `RISK-OWNER-003` (admin allowlist
is implicit; document and test it).

### 4.3 Deploy tokens

- **Routes that mint or consume:** `POST /deploy/init`, `GET /deploy/:id/status`,
  `GET /verify`, `POST /deploy/:id/upload-urls`, `PUT /deploy/:id/upload`,
  `POST /deploy/:id/finalize`, `POST /push`, `PUT /push/upload`,
  `PUT /db/:collection/_settings` (deploy_token branch),
  `POST /uploads`, `DELETE /uploads/:id`, `POST /email/send`,
  `POST /email/send-bulk`, `PUT /og/routes`, `DELETE /og/routes`,
  `PUT /secrets/:key`, `GET /secrets`, `DELETE /secrets/:key`, `POST /ai/chat`,
  `PUT /settings/branding`, `POST /_email/*` (proxied), and many more in
  `workers/api/src/index.js`.
- **Source:** `workers/api/src/index.js:4805` (mint), `6812-6817`
  (`validateDeployToken`).
- **Actors:** app owner, hostile tenant, CI/local dev, email recipient with
  intercepted link, network observer of CLI traffic.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Compromise of a single `deploy_token` grants full app takeover (re-deploy, mutate any collection, set/list/delete secrets, send email as app, charge AI credits) | None beyond "keep the `.itsalive` file safe" | **Known bad** — see `RISK-DEPLOY-001` |
| Deploy token never expires | None | **Known bad** — `RISK-DEPLOY-001` |
| Deploy token cannot be rotated except via re-deploy that triggers email verification | None | `RISK-DEPLOY-001` |
| Deploy token accepted in two forms (`Authorization: Bearer` AND body field `deploy_token`) | Per-route inconsistency: some routes accept only body, some only header. See `9722` vs `9750`. | `RISK-DEPLOY-002` (inconsistency makes contract tests brittle) |
| Deploy token logged to function_logs, email logs, or other surfaces | Spot-checked — not logged today | OK, but new routes MUST NOT log token values |
| `.itsalive` file checked into git by user | CLI writes the file to project root; no `.gitignore` enforcement | `RISK-DEPLOY-003` |

**Required contract tests (Module 4):**

1. A deploy token issued for `alice` cannot mutate `bob`'s `/db/_settings`,
   `/secrets`, `/og/routes`, `/uploads`, `/email/send`, or `/ai/chat`.
2. Both `Authorization: Bearer <token>` and `{ "deploy_token": "<token>" }`
   in body resolve to the same `validateDeployToken` decision (no
   "header-only bypass").
3. Deleting a deploy token (when the rotate/revoke endpoint exists) returns
   401 from every consuming route within the documented invalidation window.
4. Deploy-token redemption is rejected when the token row's `subdomain` does
   not match the request's resolved subdomain.

**Future module owner:** **Module 4 — Deploy and Token Route Family.**

**Open risks:** `RISK-DEPLOY-001`, `RISK-DEPLOY-002`, `RISK-DEPLOY-003`,
`RISK-DEPLOY-004` (no audit log of token use), `RISK-DEPLOY-005` (`/push` and
`/push/upload` upload arbitrary R2 keys under the token's subdomain — including
overwriting `_functions/*` paths used by §4.7).

### 4.4 Same-origin proxy paths (serve worker)

- **Routes:** all `/_auth/*`, `/_db/*`, `/_me/*`, `/_uploads/*`, `/_email/*`,
  `/_itsalive/*`, `/_ai/*`, `/api/*` on every `*.itsalive.co` subdomain AND
  every verified custom domain. These are proxied to the API worker over the
  Service Binding `env.API`.
- **Source:** `workers/serve/src/index.js:324-650`.
- **Actors:** app end-user, hostile tenant, app owner, network observer.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Cookie smuggled from one tenant to another via the proxy | Serve worker deletes `cookie` header before `env.API.fetch`, forwards extracted session as `X-Session-Token` (333, 367, 549, 599, 630) | OK — but the API worker still trusts `X-Session-Token` from any caller; see `RISK-PROXY-001` |
| CORS reflection of attacker `Origin` | Response always sets `Access-Control-Allow-Origin: https://${host}` where `host` is the inbound request `Host` (and `subdomain` was already DB-validated for custom domains, `92-111`) | OK |
| `OPTIONS` preflight echoes credentials | Preflight handler (`576-586`) hardcodes credentials true and methods | OK |
| `/_itsalive/*` accepts anonymous bug reports as the originating subdomain | Subdomain inferred from `getSubdomain` (no auth required) — anonymous tenants can spam reports | `RISK-PROXY-002` |
| `/api/*` proxy sets `X-Subdomain` for the function runtime; if the API worker is reached directly (not via serve), the function runtime trusts whatever `X-Subdomain` the caller sets | The proxy itself is fine; the **API worker** must mistrust the header. See §4.7. | `RISK-FUNC-001` |
| Proxy forwards `X-Forwarded-Host` from the inbound request | Set explicitly by the serve worker; the API worker treats it as informational (uses `getSubdomain` from `Host`/`Origin`). New API routes MUST NOT use `X-Forwarded-Host` as an auth input. | document this contract; tested by §4.7 obligations |

**Required contract tests (Module 5/6, depending on which subroute family):**

1. A request to `*.itsalive.co/_db/...` with a forged `X-Session-Token` of an
   unrelated subdomain receives 401 (because the API worker session helper
   re-scopes by current subdomain).
2. A request to `*.itsalive.co/_db/...` with no cookie returns 401 from
   non-public collections.
3. A request from `https://itsalive.co` to `*.itsalive.co/_db/...` is rejected
   by the API worker's CORS guard if the route is one of the cookie-bearing
   endpoints.

**Future module owner:** module that owns each downstream route family
(Module 5 for `/_db/*` and `/_me/*`; Module 6 for `/_ai/*`, `/_uploads/*`,
`/_email/*`; Module 4 for `/_itsalive/*` since those are platform endpoints).

**Open risks:** `RISK-PROXY-001`, `RISK-PROXY-002`.

### 4.5 Provider proxies (server-to-server fetch)

- **Routes that proxy out:** `/billing/*` → Stripe API, `/ai/chat`, `/ai/image`,
  `/ai/transcribe`, `/ai/tts` → Anthropic/OpenAI/Google; `/email/send`,
  `/email/send-bulk` → Resend; `/owner/app/:subdomain/setup-domain` → Cloudflare
  Zone API; `/location` → Nominatim; image resizing via `caches.default` +
  `/cdn-cgi/image/...`.
- **Source:** scattered. Stripe at `1866-2479`; AI at `7870-9438`;
  Cloudflare at `1410-1856`; Nominatim at `6447-6517`.
- **Actors:** hostile tenant, app end-user (cost amplification),
  compromised provider.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| AI cost amplification by a hostile tenant or runaway script | `/ai/chat` checks `enabled`, `allowed_tiers`, `max_input_tokens`, then bills credits (7910-7949) | partial — credit check before call, not a strict pre-debit lock; race possible on parallel calls. `RISK-AI-001` |
| Provider key exfiltration via reflected error | Provider responses are wrapped — we MUST verify no `error.message` from upstream is forwarded raw. Some routes do return upstream text. | `RISK-AI-002` |
| Cross-tenant provider quota leakage (one tenant exhausts our Resend rate, causing email failures for others) | Per-app 100/hour cap (`docs/api`), but no platform-wide circuit breaker | `RISK-EMAIL-001` |
| SSRF via `/location` (user-supplied `city` string) | Sent only as a `?q=` query parameter to a fixed `nominatim.openstreetmap.org` URL; no host injection possible | OK |
| Tenant-supplied URL reaching provider (e.g., `/ai/chat` image `url:`) | The URL is passed to the AI provider, not fetched by us. The provider is the SSRF surface, not us. | acceptable; document |
| Cloudflare API token scope | Single platform-wide token used to manage every customer's zone-for-SaaS records | `RISK-DOMAIN-001` |

**Required contract tests (Module 6):**

1. `/ai/chat` with `tier: 'best'` for an app whose `allowed_tiers='good'`
   returns 403 without calling the upstream provider.
2. `/email/send` from a deploy token of `alice` cannot send a message
   `from` an address claiming `bob`'s app.
3. Upstream provider error responses do not include provider API keys (the
   error JSON returned to the client does not contain `Bearer` or known key
   prefixes). This is a redaction test, not a "is the key set" test.
4. Image-resize cache key includes the subdomain so two tenants requesting
   `/_images/foo.jpg` do not share a cache entry.

**Future module owner:** **Module 6 — Provider Proxies.**

**Open risks:** `RISK-AI-001`, `RISK-AI-002`, `RISK-EMAIL-001`,
`RISK-DOMAIN-001`.

### 4.6 Function runtime (custom serverless functions)

- **Routes:** `ALL /functions/*` on the API worker; `ALL /api/*` on the serve
  worker proxies to it.
- **Source:** `workers/api/src/index.js:9531-9719`; `workers/serve/src/index.js:625-650`.
- **Actors:** app end-user, hostile tenant, app owner.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Cross-tenant function execution by forging `X-Subdomain` directly against `api.itsalive.co/functions/*` (bypassing the serve-worker origin check) | Code at `9688` does `request.headers.get('X-Subdomain') || getSubdomain(request)` — the header **wins** when set | **Known bad** — `RISK-FUNC-001`. Cross-tenant secret read by anyone who can reach `api.itsalive.co`. |
| Function code reading other tenants' R2 data | `executeFunction` only injects a `db` scoped to the resolved `subdomain`; raw `env.SITES` / `env.DB` are not exposed. | OK as long as `RISK-FUNC-001` is closed. While the header bypass exists, "scoped to resolved subdomain" is "scoped to attacker-controlled subdomain". |
| Function escaping the AsyncFunction body to reach worker globals (e.g., `caches.default`, `crypto`, fetch to internal Cloudflare endpoints) | None — `new AsyncFunction(...)` shares globalThis | `RISK-FUNC-002` |
| Function exhausting CPU / wall-time on a shared worker | Worker CPU limit applies platform-wide (10–50 ms default, 30 s max paid); no per-tenant accounting | `RISK-FUNC-003` |
| `createScopedFetch` rate limit (`9622`) — 50 fetches per invocation | In place | OK at the per-invocation level; not enforced across invocations. |
| Function code mutated mid-flight by overwriting its R2 key via `/push/upload` | `/push/upload` allows arbitrary keys under the token's subdomain, including `_functions/*` | `RISK-FUNC-004` (chained with `RISK-DEPLOY-005`) |
| `loadAppSecrets` decrypts every secret for every invocation | Operationally OK; key derivation is per-subdomain HKDF (`9533-9551`); no leakage into logs | OK |

**Required contract tests (Module 7):**

1. A `POST api.itsalive.co/functions/anything` with `X-Subdomain: alice` and
   no valid serve-worker context returns 4xx. Cross-tenant access via this
   header is the single must-test case.
2. A function for `alice` cannot read `bob`'s `app_data` via the injected
   `db` helper. (Today the helper is scoped — this test pins it.)
3. Function execution updates `function_logs` with the resolved subdomain,
   so the audit trail matches the executed code.
4. Function code containing the literal string `env.SITES`, `env.DB`,
   `env.STRIPE_SECRET_KEY`, etc., does not see those bindings on the injected
   `ctx.env` (which only contains decrypted secrets via `loadAppSecrets`).

**Future module owner:** **Module 7 — Function Runtime and Secrets.**

**Open risks:** `RISK-FUNC-001` (high), `RISK-FUNC-002` (medium — same-tenant
escape; impact depends on what the worker holds), `RISK-FUNC-003`,
`RISK-FUNC-004`.

### 4.7 Custom domains

- **Routes:** `POST /owner/app/:subdomain/setup-domain`,
  `GET /owner/app/:subdomain/domain-status`,
  `DELETE /owner/app/:subdomain/domain`, `GET|POST|PUT|DELETE
  /owner/app/:subdomain/dns[/:recordId]`, plus `GET /app/verify-domain`.
- **Source:** `workers/api/src/index.js:1410-1856, 3058-3099`.
- **Serve-side:** `workers/serve/src/index.js:99-110` (host → subdomain
  lookup), `/_health` (122).
- **Actors:** app owner, hostile tenant, unauthenticated internet, compromised
  provider (Cloudflare).

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Tenant A claims a custom domain that resolves to tenant B's site | `apps.custom_domain` is indexed but **not UNIQUE** in `workers/api/schema.sql` (only `CREATE INDEX`, line 23). Race possible on parallel sets. | `RISK-DOMAIN-002` |
| Dangling DNS takeover (customer removes the DNS record then attacker re-points it) | None — `cf_zone_id` is persisted; `/owner/app/.../domain-status` re-runs setup, but no periodic re-verification | `RISK-DOMAIN-003` |
| Setting a custom domain to a name we control (`api.itsalive.co`, `dashboard.itsalive.co`, `itsalive.co`) | No checked denylist visible in `setup-domain` | `RISK-DOMAIN-004` |
| Cookie set on the parent `.itsalive.co` reaching a custom-domain owner's session | Custom-domain auth uses the host-only callback path (5092-5103), so this does not happen by accident. | OK |
| Cloudflare API token compromise (we drive the customer's zone) | None platform-wide; see `RISK-DOMAIN-001` | `RISK-DOMAIN-001` |
| `GET /app/verify-domain` leaks whether a domain is registered with itsalive | Returns boolean — acceptable; document. | OK |

**Required contract tests (Module 8):**

1. `setup-domain` rejects any host that ends in `.itsalive.co` or that
   matches a reserved name (`dashboard`, `api`, `admin`, `www`, root).
2. Two parallel `setup-domain` calls for the same `custom_domain` end with
   exactly one app row pointing at it (test passes when `RISK-DOMAIN-002`
   closes by adding `UNIQUE`).
3. `DELETE /owner/app/:subdomain/domain` removes `custom_domain`,
   `cf_zone_id`, and `domain_status` atomically (no orphan zone IDs).
4. The serve worker's host-to-subdomain lookup returns 404 for an unverified
   custom domain even if a row exists with `domain_status != 'verified'`.

**Future module owner:** **Module 8 — Domains and Subdomain Ownership.**

**Open risks:** `RISK-DOMAIN-001` through `RISK-DOMAIN-004`.

### 4.8 Subdomain ownership

- **Routes:** `POST /check-subdomain`, the deploy flow at
  `POST /deploy/init`, `POST /deploy/:id/finalize`.
- **Source:** `workers/api/src/index.js:4163-4929`; reserved suffixes in
  `docs/runbooks/deploy-hygiene.md` (`-stg` is reserved).
- **Actors:** unauthenticated internet, app owner, hostile tenant.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| First-come-first-served claim of look-alike or reserved subdomains (`admin`, `api`, `www`, `dashboard`, `root`, `owner`, `static`, `cdn`, `mail`, `auth`, etc.) | `-stg` suffix reserved per Module 1. No documented reserved-prefix list. | `RISK-SUB-001` |
| Subdomain takeover after deletion (we have no delete flow today, but if one ships, the prior R2 keys could be served to a new owner before purge) | Not applicable today | document for any future delete flow |
| Confusable subdomains (`paypa1`, `goog1e`) — not our problem to police, but reserved-list audit MUST happen | None | `RISK-SUB-002` (low) |
| Email verification of subdomain claim | `/deploy/init` → email magic link → `/verify` → finalize. 10-min TTL on `pending_deploys.expires_at`. Token consumed once. | OK |

**Required contract tests (Module 8):**

1. `POST /check-subdomain` rejects names in a documented reserved list.
2. Two parallel `/deploy/init` requests for the same subdomain end with
   exactly one `pending_deploys` row consumed.
3. The verify flow refuses a stale token (expires_at < now) and a token
   bound to a different subdomain.

**Future module owner:** **Module 8** (paired with custom domains since the
reserved-name policy spans both).

**Open risks:** `RISK-SUB-001`, `RISK-SUB-002`.

### 4.9 Secrets (per-app, encrypted)

- **Routes:** `PUT /secrets/:key`, `GET /secrets`, `DELETE /secrets/:key`.
- **Storage:** D1 `app_secrets` table (drift-tracked, not in
  `workers/api/schema.sql`).
- **Source:** `workers/api/src/index.js:9533-9779`.
- **Actors:** app owner (via deploy token), hostile tenant, function runtime
  (consumer).

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Master-key rotation | None — `SECRETS_MASTER_KEY` is a single wrangler secret; rotation re-encrypts nothing | `RISK-SEC-001` |
| Per-subdomain key derivation | HKDF-SHA256, salt = subdomain, info = `"secrets"`. AES-GCM-256, 12-byte random IV per value. | OK at the primitive layer. |
| Deploy-token-only auth on `/secrets/*` | Yes — owner session not accepted. Operationally restrictive but means a leaked deploy token grants full secret read. See §4.3. | tied to `RISK-DEPLOY-001` |
| Key format `^[A-Z][A-Z0-9_]*$` enforced | Yes, at `9735` | OK |
| Secret value size cap | Not enforced — body can be arbitrarily large | `RISK-SEC-002` |
| Secret values logged into `function_logs` | Not logged today | OK; new logging routes MUST NOT log `secrets[*]` |
| Secrets schema not in `workers/api/schema.sql` | Yes — `app_secrets` is on the drift list | `RISK-SEC-003` (covered by Module 1 drift report; pin until migration lands) |

**Required contract tests (Module 7):**

1. `GET /secrets` with deploy-token of `alice` returns 0 rows for `bob`'s
   keys regardless of which key the request asks for.
2. `PUT /secrets/foo` with `key='lowercase'` returns 400.
3. Round-trip encrypt/decrypt is stable across worker restarts (i.e., the
   IV is stored prefixed in the ciphertext, not derived).

**Future module owner:** **Module 7** (paired with function runtime).

**Open risks:** `RISK-SEC-001`, `RISK-SEC-002`, `RISK-SEC-003`.

### 4.10 Billing webhooks (Stripe)

- **Routes:** `POST /billing/webhook` (Stripe → us), plus the broader
  `/billing/*` family that calls Stripe outbound.
- **Source:** `workers/api/src/index.js:2732-2956`.
- **Actors:** Stripe, attacker forging webhook calls, compromised provider.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Forged webhook from an attacker | HMAC-SHA256 over `${timestamp}.${body}` with `STRIPE_WEBHOOK_SECRET`, compared to the `v1` part of the signature header | OK at the algorithm layer |
| Replay attack | 5-minute timestamp window (`2756-2760`) | OK |
| Timing side channel in signature comparison | Currently a non-constant-time `!==` at `2777` | `RISK-WEBHOOK-001` |
| Webhook idempotency (duplicate events causing double credit grants) | `INSERT INTO subscriptions` uses `id = generateId()`; not gated by `event.id`. Stripe may retry. | `RISK-WEBHOOK-002` |
| Webhook handler crashes mid-event (partial DB write) | No transaction wrapping; multiple `prepare().run()` calls per event | `RISK-WEBHOOK-003` |
| Webhook log retention | `console.log('Stripe webhook:', event.type)` only — body is not logged (good for PII; bad for forensics) | document the trade-off |

**Required contract tests (Module 9):**

1. A request with a missing `stripe-signature` header is rejected with 400.
2. A request whose `t=` timestamp is more than 300 s old is rejected with 400.
3. A request whose `v1=` signature is one character off is rejected. (When
   `RISK-WEBHOOK-001` closes, additionally test that the rejection time does
   not depend on which character is wrong — i.e., timing-equality test.)
4. The same valid event delivered twice does not double-credit (when
   `RISK-WEBHOOK-002` closes).

**Future module owner:** **Module 9 — Billing and Webhooks.**

**Open risks:** `RISK-WEBHOOK-001`, `RISK-WEBHOOK-002`, `RISK-WEBHOOK-003`.

### 4.11 Generated docs (ITSALIVE.md + `GET /docs/itsalive-md`)

- **Routes:** `GET /docs/itsalive-md`.
- **Files:** `ITSALIVE.md` in repo root (1033 lines); the served template
  in `workers/api/src/index.js:3189` (currently a separate string —
  divergence is itself a risk).
- **Actors:** every Claude Code instance that runs `npx itsalive` and reads
  this file to learn the API.

| Threat | Current mitigation | Status |
|--------|---------------------|--------|
| Documented security behavior drifts from implemented behavior | None — `ITSALIVE.md` and the served template are independent strings; no comparison test | `RISK-DOCS-001` |
| Documented endpoint exists but is gated differently than documented (e.g., "owner only" is actually "deploy_token also OK") | Several documented endpoints accept deploy_token without saying so | `RISK-DOCS-002` |
| Claude follows the documented `deploy_token` pattern and commits the token into client-side JS | Today the docs say "Read deploy token from .itsalive file"; client-side JS in a deployed app does not have access to `.itsalive` and would have to embed the literal value | `RISK-DOCS-003` |
| Promises about rate limits or spam filtering that don't match server behavior | "100 emails per hour per app", "10 subscriptions per minute per IP", "spam detection using heuristics and AI" — none have a contract test today | `RISK-DOCS-004` (rolled-up) |

**Required contract tests (Module 10):**

1. The string served by `GET /docs/itsalive-md` is byte-identical to a single
   committed source-of-truth file (either `ITSALIVE.md` itself or a generator
   over it). The divergence between the repo file and the served template is
   the first thing to close.
2. Every documented endpoint in the Quick Reference table resolves to a real
   route in `workers/api/src/index.js` AND its documented "Auth Required"
   column matches the auth check the route actually performs. This is a
   characterization-style test only allowed once `RISK-DOCS-001` is closed; if
   the test pins divergence, name `RISK-DOCS-002` in the test.
3. For each security promise in §3.5's "today's gap inventory", there is a
   linked test that asserts it.

**Future module owner:** **Module 10 — Generated Docs and `itsalive doctor`.**

**Open risks:** `RISK-DOCS-001` through `RISK-DOCS-004`.

---

## 5. Cross-surface dependencies

| Surface | Depends on | Why |
|---------|------------|-----|
| Function runtime (§4.7) | Deploy tokens (§4.3) and Subdomain ownership (§4.8) | Function code is uploaded to R2 with a deploy token; a deploy-token leak is also a function-code-injection. |
| Custom domains (§4.7) | Provider proxies (§4.5, Cloudflare) and Cookie scope rules (§3.2) | Domain setup uses our platform Cloudflare token; auth handoff uses the callback exchange. |
| Generated docs (§4.11) | Every other section | Every documented promise must be testable; the contract-test rule binds the docs to every other surface. |
| Owner auth (§4.2) | Subdomain ownership (§4.8) | `isAppOwner` joins `apps.owner_id` → `owners.email`. |

Module PRs MUST list which sections they depend on, so reviewers know which
contract-test sets to check.

---

## 6. Required tooling (Module 1 plumbing this contract uses)

This contract is enforced through the harness Module 1 already shipped:

- `npm run smoke` (`tests/route-smoke.mjs`) is the home for every "required
  contract test" listed above. Sections 4.x MUST add their tests here unless
  there is a documented reason to split (e.g., a separate harness for the
  Stripe webhook timestamp window).
- `npm run drift` (`tests/schema-drift.mjs`) ensures that the schema gaps
  cited by §4.9 (`app_secrets`) and §4.10 (`subscriptions`) are tracked.
- `docs/runbooks/d1-backup.md` is the prerequisite for any reconciliation
  migration that touches a table named in this document. A future module
  that adds, renames, or reshapes a column in `sessions`, `app_users`,
  `owners`, `apps`, `app_secrets`, `subscriptions`, `deploy_tokens` MUST run
  the backup procedure first.
- `docs/runbooks/deploy-hygiene.md` is the prerequisite for any worker
  deploy that touches a route in this document.

---

## 7. How to satisfy this contract (workflow for a future module)

For a worker picking up, say, **Module 6 — Provider Proxies**:

1. Open this document. Read §3 in full, then §4.5 in full.
2. Open the Risk Ledger. For each `RISK-AI-*`, `RISK-EMAIL-*`,
   `RISK-DOMAIN-001` entry that this module plans to close, note the ID. For
   each one that this module plans to leave open, note the ID.
3. Land the route extraction following the Module 1 line-count cap (no net
   growth of `workers/api/src/index.js` unless an equal extraction lands).
4. Add the "required contract tests" for §4.5 to `tests/route-smoke.mjs`.
   Each test name MUST be greppable from a phrase in §4.5 or in the
   `ITSALIVE.md` promise it pins.
5. Update `ITSALIVE.md` to remove or qualify any promise that this module
   does not yet back with a contract test (§3.5).
6. Update this document if any surface boundary changed (e.g., a new
   endpoint was added). Move closed `RISK-*` entries to the resolved
   section of the ledger.
7. PR description MUST link each acceptance criterion of the module's
   issue to the threat-model section(s) and Risk Ledger entries it
   touches.

A PR that does not pass step 5 ("update ITSALIVE.md or qualify the
promise") is rejected at review.

---

## 8. What this document does NOT establish

- A migration plan to fix the known-bad behaviors. That belongs in each
  route-family module's scope. The Risk Ledger tracks acceptance.
- A formal classification (severity / CVSS). The Risk Ledger uses an
  internal severity field — see its README.
- A bug-bounty surface or external disclosure process. Defer to the
  itsalive plan approval (see `issues/01-ready/0047-confirm-itsalive-plan-approval.md`).
- Anything about end-user app code's own security (XSS, supply chain inside
  R2-served HTML/JS). Treated as the customer's responsibility; we provide
  the deploy pipeline, not the SCA.

---

## 9. Proposed module owner map

| Module | Surfaces from this document |
|--------|-----------------------------|
| Module 3 — Auth Route Family | §4.1, §4.2 |
| Module 4 — Deploy and Token Route Family | §4.3, plus the `/_itsalive/*` platform endpoints in §4.4 |
| Module 5 — Database Route Family (`/_db`, `/_me`) | §4.4 for the DB subset |
| Module 6 — Provider Proxies | §4.4 for `/_ai`, `/_uploads`, `/_email`; §4.5 |
| Module 7 — Function Runtime and Secrets | §4.6, §4.9 |
| Module 8 — Domains and Subdomain Ownership | §4.7, §4.8 |
| Module 9 — Billing and Webhooks | §4.10 |
| Module 10 — Generated Docs and `itsalive doctor` | §3.4, §3.5, §4.11 |

These are proposals. The PM may renumber, merge, or split. Whatever the
final shape, every surface in §4 MUST have an owner before that surface's
contract tests are required at review.

---

## 10. Change log

- v1 — initial threat model. Captures the surfaces in scope as of
  task `itsalive/49`. The Risk Ledger is seeded from this draft.
