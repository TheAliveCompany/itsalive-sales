# itsalive Security Risk Ledger

**Status:** v1 — seeded from [`threat-model.md`](./threat-model.md). Maintained
by every route-family module that touches a listed surface.

This file is the home for **known-bad and unknown** security behaviors. It
exists so that route-family modules cannot silently bless wrong behavior with
characterization tests. Every entry here is something the threat model has
identified and that we are *consciously deferring*, not something we have
forgotten.

## How to use this file

- **Adding an entry:** when a worker or reviewer identifies a behavior that
  conflicts with the threat model and cannot be fixed in the current PR, add
  it here with a new ID. Do not pin the behavior with a characterization test
  unless the test references the entry's ID (per `threat-model.md` §3.6).
- **Closing an entry:** when the underlying behavior is fixed, move the entry
  to the *Resolved* section at the bottom with the closing commit SHA and the
  PR number. Do not delete; we want the audit trail.
- **Referencing from a test:** test names MUST include the `RISK-*` ID so
  `grep RISK-FOO-001 tests/` finds the pinning test.
- **Referencing from `ITSALIVE.md`:** an `ITSALIVE.md` section that documents a
  promise contradicted by an open ledger entry MUST link the entry (`see
  RISK-DOCS-002`) and qualify the promise as "subject to change".

## Severity rubric

| Severity | Meaning |
|----------|---------|
| **high** | Cross-tenant impact, credential exfiltration, or platform-wide outage path. Fix before adding any new surface that depends on it. |
| **medium** | Same-tenant escalation, denial of service, or fragile assumption that becomes high if another surface changes. Fix within the owning module. |
| **low** | Operational nit or hardening opportunity. Track; fix opportunistically. |

## Entry template

```
### RISK-AREA-NNN — <one-line title>

- **Surface:** <threat-model section>
- **Severity:** high | medium | low
- **Discovered:** <YYYY-MM-DD>
- **Status:** open | accepted | mitigated-not-fixed | resolved
- **Owner:** <module>
- **Threat:** <what an attacker / failure mode does>
- **Impact:** <who and what is harmed>
- **Current state:** <what the code does today, with file:line>
- **Acceptance:** <what would close this entry>
- **Pinned by tests:** <paths or "none">
- **Related:** <other RISK-* IDs>
```

---

## Open entries

### RISK-AUTH-001 — `/auth/login` has no per-IP or per-email rate limit

- **Surface:** §4.1
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth)
- **Threat:** an attacker hits `/auth/login` with arbitrary `(email, subdomain)`
  pairs and triggers magic-link emails. Floods victim inboxes and burns
  through the Resend per-app/per-hour cap, blocking legitimate logins.
- **Impact:** email-bomb of users; cost amplification; soft-DoS of the magic
  link channel for the targeted subdomain.
- **Current state:** no rate-limit middleware on `/auth/login` (see
  `workers/api/src/index.js:4983`). KV namespace `RATE_LIMITS` exists but is
  not consulted on this path.
- **Acceptance:** per-(IP, subdomain) and per-(email, subdomain) caps in
  `RATE_LIMITS` with documented thresholds and a contract test that exceeds
  them and asserts 429.
- **Pinned by tests:** none yet.
- **Related:** RISK-EMAIL-001.

### RISK-AUTH-002 — Login response distinguishes "App not found" from success

- **Surface:** §4.1
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth)
- **Threat:** the response shape at `workers/api/src/index.js:4997` lets an
  attacker enumerate which subdomains have been registered.
- **Impact:** subdomain enumeration; combined with `RISK-SUB-001`, allows
  targeted squatting attempts on similar names.
- **Current state:** `{ error: 'App not found' }` returned for unregistered
  subdomains; `{ success: true }` for registered ones.
- **Acceptance:** uniform `{ success: true }` response for any well-formed
  request; internal logging keeps the "not found" signal for debugging.
- **Pinned by tests:** none.
- **Related:** RISK-SUB-001.

### RISK-OWNER-001 — `owner_session:*` KV entries have no expirationTtl

- **Surface:** §4.2, §3.3
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth)
- **Threat:** the `EMAIL_TOKENS.put('owner_session:...', ...)` call at
  `workers/api/src/index.js:827` does not pass `expirationTtl`. The cookie has
  a 30-day Max-Age, but if the cookie is somehow re-presented after that
  (replayed, restored, copied), the KV entry still validates indefinitely.
- **Impact:** unbounded validity of leaked owner sessions; complicates
  forensics ("when did this credential become invalid?").
- **Current state:** KV value persists until explicit `EMAIL_TOKENS.delete`
  on logout. No background sweep.
- **Acceptance:** add `expirationTtl: 30 * 24 * 60 * 60` to the put, AND store
  the issued-at so the API can re-check freshness on each request.
- **Pinned by tests:** none.
- **Related:** —

### RISK-OWNER-002 — Owner cookie is sent on every subdomain's API call path

- **Surface:** §4.2, §3.2
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth)
- **Threat:** because `itsalive_owner` is scoped to `Domain=.itsalive.co`,
  every request a logged-in owner makes to *any* `*.itsalive.co` subdomain
  carries the cookie. A hostile tenant's site cannot read it (HttpOnly) but
  CAN cause the browser to issue requests that include it. The serve worker
  drops `cookie` before calling `env.API.fetch`, but any future code path
  that *forwards* cookies would leak the owner session.
- **Impact:** today, none — but the trap is set. The next module that adds a
  cookie-forwarding proxy will create the leak.
- **Current state:** `workers/serve/src/index.js` strips `cookie` everywhere
  it proxies; the API worker only uses owner cookies on `/owner/*` paths it
  is fielding directly. The footgun is in the cookie scope, not in current
  consumers.
- **Acceptance:** either narrow the owner cookie to `dashboard.itsalive.co`
  (host-only) and migrate dashboard JS, OR keep parent-domain scope and add a
  serve-worker test that fails if `cookie` is ever forwarded.
- **Pinned by tests:** none.
- **Related:** RISK-PROXY-001.

### RISK-OWNER-003 — Admin allowlist is implicit, not documented

- **Surface:** §4.2
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth)
- **Threat:** `/admin/*` routes gate on an email allowlist embedded in
  `workers/api/src/index.js` (around 1203-1294). The list is not documented;
  changes are invisible to reviewers.
- **Impact:** drift between code and intent; risk of accidentally privileging
  a removed teammate.
- **Current state:** hardcoded check inline in each `/admin/*` handler.
- **Acceptance:** extract to a single `ADMIN_EMAILS` constant near the top of
  the file (or a worker secret), document the list in
  `docs/security/threat-model.md` §4.2, and add a contract test that asserts
  a non-allowlisted owner is rejected.
- **Pinned by tests:** none.
- **Related:** —

### RISK-DEPLOY-001 — Deploy tokens never expire and cannot be rotated

- **Surface:** §4.3, §3.3
- **Severity:** high
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token)
- **Threat:** the `deploy_tokens` row has no `expires_at` and no rotation
  endpoint. A token leaked into git, a CI log, a screenshot, or a
  customer's local `.itsalive` file backup is valid forever until the next
  deploy (which mints a new one but does not invalidate prior ones —
  `INSERT OR REPLACE` is keyed on the token, not the subdomain).
- **Impact:** full app takeover from a single leaked token: redeploy any
  content, mutate any collection's settings, read/write/delete every secret,
  send email as the app, charge AI credits to the owner.
- **Current state:** `workers/api/src/index.js:4805, 4818, 6812-6817`,
  `workers/api/schema.sql:26-31`. No rotation path. The `INSERT OR REPLACE`
  on `(token)` PK means a new deploy creates a new row; the old row may or
  may not be removed depending on the SQL — see Acceptance.
- **Acceptance:** (a) add `expires_at` column with finite default; (b) add
  `POST /deploy/rotate-token`; (c) ensure re-deploy invalidates prior tokens
  for the same subdomain (UNIQUE on `subdomain` or explicit DELETE in the
  finalize flow); (d) ledger entry of token use written to a new
  `deploy_token_audit` table.
- **Pinned by tests:** none. Until closed, no contract test may pin
  "deploy token survives indefinitely" as desirable.
- **Related:** RISK-DEPLOY-002, RISK-DEPLOY-003, RISK-DEPLOY-004,
  RISK-DEPLOY-005, RISK-FUNC-004.

### RISK-DEPLOY-002 — Deploy token auth shape is inconsistent across routes

- **Surface:** §4.3
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token)
- **Threat:** some routes accept `deploy_token` as a body field, others as
  `Authorization: Bearer`, and a few accept both. Contract tests cannot
  enforce "deploy token rejection" uniformly without enumerating per-route
  shape.
- **Impact:** review burden + chance of a new route forgetting one shape and
  silently accepting unauthenticated requests on the other path.
- **Current state:** body-only on `/secrets/:key` PUT (`9722`),
  header-only on `GET /secrets`, `DELETE /secrets/:key` (`9750, 9767`),
  body on `_settings` (`5268`), body on `/ai/chat` (`7877`), body on
  `/og/routes`, body on `/email/send`, etc.
- **Acceptance:** a single `extractDeployToken(request)` helper that checks
  header then body, used everywhere; document the precedence and add the
  contract test in §4.3.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001.

### RISK-DEPLOY-003 — CLI does not auto-add `.itsalive` to `.gitignore`

- **Surface:** §4.3
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token)
- **Threat:** the `.itsalive` file (containing the deploy token) is written
  to project root. Customers committing the file to a public git repo
  publish the token.
- **Impact:** see RISK-DEPLOY-001.
- **Current state:** no `.gitignore` write or warning in `cli/src/index.js`
  / `cli/src/deploy.js`.
- **Acceptance:** CLI appends `.itsalive` to `.gitignore` if not present;
  warns loudly if `.gitignore` is missing or if `.itsalive` is already
  tracked by git.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001.

### RISK-DEPLOY-004 — No audit log of deploy-token use

- **Surface:** §4.3
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token)
- **Threat:** there is no record of when a deploy token was used, from where,
  for what action. Compromise is invisible until the customer notices
  unexpected behavior.
- **Impact:** undetectable token misuse.
- **Current state:** no `deploy_token_audit` table; function_logs do not
  carry deploy-token attribution.
- **Acceptance:** an append-only audit table updated by `validateDeployToken`
  or its caller, with at least `(token_prefix, subdomain, route, status,
  ip_country, ts)`.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001.

### RISK-DEPLOY-005 — `/push/upload` accepts arbitrary R2 keys

- **Surface:** §4.3, chains into §4.7
- **Severity:** high
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token) and Module 7 (Functions)
- **Threat:** `PUT /push/upload?token=<deploy-token>&file=<path>` writes
  `${tokenData.subdomain}/${file}` into R2 (`workers/api/src/index.js:4957-4978`).
  `file` is not normalized — `..` path traversal, leading `/`, and writes
  into `_functions/api/*` are not blocked. A token compromise can replace
  the tenant's serverless function code AND, with traversal, attempt to
  write into another R2 prefix.
- **Impact:** function-code injection for the same tenant (high — that code
  runs in the worker context and sees decrypted secrets), and possible
  cross-tenant writes if R2 path traversal succeeds (needs verification).
- **Current state:** no path normalization, no key prefix allowlist, no
  rejection of `_functions/*` writes via the deploy-token path.
- **Acceptance:** reject keys containing `..`, leading `/`, or that target a
  reserved prefix; route all function uploads through a separate
  `/deploy/functions` endpoint with its own validation.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001, RISK-FUNC-004.

### RISK-PROXY-001 — API worker trusts `X-Session-Token` from any caller

- **Surface:** §4.4
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 5 (DB) and Module 6 (Provider Proxies)
- **Threat:** the serve worker forwards cookie sessions as `X-Session-Token`
  to the API worker over a Service Binding. The API worker accepts this
  header from anyone who can reach it directly (the binding does not
  authenticate the caller as the serve worker). A leaked session token
  presented as `X-Session-Token` works the same as a cookie.
- **Impact:** the user-token threat model is unchanged by this header (a
  leaked token is bad either way), but it weakens the assumption that "only
  the serve worker can convert cookies to headers". A future change that
  treats `X-Session-Token` as "trusted because it came from the binding"
  would be wrong.
- **Current state:** `getSession` at `workers/api/src/index.js:646-715` reads
  the header unconditionally.
- **Acceptance:** add a shared secret header (`X-Internal-Auth:
  ${env.INTERNAL_ROUTING_KEY}`) emitted by the serve worker and required by
  the API worker for any header-based session, OR document explicitly that
  `X-Session-Token` is equivalent to cookie presentation.
- **Pinned by tests:** none.
- **Related:** RISK-FUNC-001.

### RISK-PROXY-002 — `/_itsalive/*` accepts anonymous submissions with subdomain attribution

- **Surface:** §4.4
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 4 (Deploy/Token)
- **Threat:** anyone on a deployed app can submit `_itsalive/bugs`,
  `_itsalive/feedback`, `_itsalive/case-study` rows that are attributed to
  the host subdomain. A hostile tenant can pollute our internal feedback
  tables. The bug-report path also fires a notification email to
  `sam@itsalive.co` — i.e., the platform owner.
- **Impact:** internal noise; email-spam vector at the platform owner.
- **Current state:** no auth on these routes (`workers/api/src/index.js:6523,
  6560, 6597`). No rate limit.
- **Acceptance:** rate-limit per subdomain in `RATE_LIMITS`; require the
  caller to be a logged-in app user OR rate-cap to a few per day per
  subdomain.
- **Pinned by tests:** none.
- **Related:** RISK-AUTH-001, RISK-EMAIL-001.

### RISK-CORS-001 — `localhost:3000` is unconditionally allowed in production

- **Surface:** §3.1
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 3 (Auth) — close as part of the CORS hardening pass.
- **Threat:** `workers/api/src/index.js:49` allows `Origin:
  http://localhost:3000` in production. A user running a local web server on
  that port (common in dev workflows) is a CORS-callable target for
  `api.itsalive.co` with their cookies.
- **Impact:** narrow but real — any malicious local-running app can call
  `api.itsalive.co/*` with the user's cookies, modulo `SameSite=Lax` for
  state-changing requests.
- **Current state:** unconditional.
- **Acceptance:** gate behind `env.ENVIRONMENT === 'development'` (or
  similar). Production CORS list excludes `localhost`.
- **Pinned by tests:** none.
- **Related:** —

### RISK-FUNC-001 — `/functions/*` trusts the `X-Subdomain` header

- **Surface:** §4.6
- **Severity:** high
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** at `workers/api/src/index.js:9688`, the function dispatcher
  reads `request.headers.get('X-Subdomain') || getSubdomain(request)`.
  Because `api.itsalive.co` is publicly addressable, any caller can send
  `X-Subdomain: target-tenant` and load that tenant's function code from
  R2, executed with that tenant's decrypted secrets injected into
  `ctx.env`.
- **Impact:** cross-tenant code execution and secret read. High.
- **Current state:** as above. The serve worker sets `X-Subdomain` correctly
  for `/api/*` proxies, but the API worker has no provenance check.
- **Acceptance:** require the shared-secret header from RISK-PROXY-001 for
  any `X-Subdomain` override, OR derive subdomain only from the request
  Origin/Host (drop the header override entirely).
- **Pinned by tests:** none. Contract test in §4.6 must be added BEFORE
  shipping anything that depends on function isolation.
- **Related:** RISK-PROXY-001, RISK-FUNC-002.

### RISK-FUNC-002 — `new AsyncFunction(code)` shares globalThis with the worker

- **Surface:** §4.6
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** customer function code runs in the same JS realm as the API
  worker. It can call `caches.default`, `crypto`, top-level `fetch`,
  `Date`, etc. — and, more importantly, anything we forget to remove from
  globalThis in the future. Today's `ctx` injection is by destructuring, not
  isolation.
- **Impact:** today, function code can call `fetch` to any URL (within the
  50-per-invocation cap from `createScopedFetch`), can poison `caches.default`,
  and could read any future globals we expose. It cannot, today, reach the
  D1/R2/KV bindings (those are on `env`, not `globalThis`).
- **Current state:** `workers/api/src/index.js:9661-9670`. No isolated-vm,
  no V8 isolate per tenant.
- **Acceptance:** either move function execution to a separate Worker with a
  minimal binding set, or document the exact globalThis surface that is
  considered safe to expose and contract-test the inverse (e.g., reading
  `globalThis.env` from function code must fail).
- **Pinned by tests:** none.
- **Related:** RISK-FUNC-001, RISK-FUNC-003.

### RISK-FUNC-003 — No per-tenant CPU / wall-time accounting for functions

- **Surface:** §4.6
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** a tenant whose function loops infinitely consumes the
  platform's CPU budget. Workers' built-in CPU limit kills the request but
  does not bill or throttle the tenant.
- **Impact:** noisy-neighbor cost amplification; no signal to the owner.
- **Current state:** `function_logs` stores duration_ms but is not used to
  throttle.
- **Acceptance:** rolling per-tenant CPU budget enforced before invoking
  (rate-limit check). Tie to billing per the platform plan.
- **Pinned by tests:** none.
- **Related:** RISK-FUNC-001.

### RISK-FUNC-004 — Function code is mutable in-place via `/push/upload`

- **Surface:** §4.6, §4.3
- **Severity:** medium (becomes high under RISK-DEPLOY-001)
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** a deploy token can overwrite `${subdomain}/_functions/api/*.js`
  with new code at any time, with no version pinning. Function code that has
  been audited is not guaranteed to be the code that runs next minute.
- **Impact:** review-vs-runtime drift; combined with RISK-DEPLOY-001, a
  leaked deploy token is a persistent backdoor.
- **Current state:** see RISK-DEPLOY-005.
- **Acceptance:** function uploads land in a content-addressed R2 prefix; a
  pointer record gates which version is live; rollback is a pointer update.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001, RISK-DEPLOY-005.

### RISK-DOMAIN-001 — Platform Cloudflare API token has zone-management scope

- **Surface:** §4.5, §4.7
- **Severity:** high
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 8 (Domains)
- **Threat:** a single Cloudflare API token authenticates every per-customer
  zone operation (`/owner/app/:subdomain/setup-domain`, DNS CRUD). Token
  leak grants attacker the ability to mutate any customer's DNS.
- **Impact:** mass domain takeover.
- **Current state:** token is a worker secret; no scoping per customer.
- **Acceptance:** documented rotation runbook (`docs/runbooks/secret-rotation.md`),
  per-zone credentials where Cloudflare-for-SaaS allows, and a forensics
  audit log of every API call we make with the platform token.
- **Pinned by tests:** none.
- **Related:** RISK-SEC-001.

### RISK-DOMAIN-002 — `apps.custom_domain` is indexed but not UNIQUE

- **Surface:** §4.7
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 8 (Domains)
- **Threat:** `workers/api/schema.sql:23` creates an index, not a UNIQUE
  constraint. Two apps can claim the same `custom_domain` racing on
  `/owner/app/:subdomain/setup-domain`. The serve worker's lookup at
  `workers/serve/src/index.js:100-110` returns the first row.
- **Impact:** tenant routing collision; potentially attacker-controlled
  routing if the race is winnable.
- **Current state:** no UNIQUE; no transactional check.
- **Acceptance:** migration to add `UNIQUE(custom_domain)` (handled per
  `docs/runbooks/d1-backup.md`); pre-write check inside a transaction.
- **Pinned by tests:** none.
- **Related:** RISK-SUB-001.

### RISK-DOMAIN-003 — No re-verification of custom-domain DNS

- **Surface:** §4.7
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 8 (Domains)
- **Threat:** once `domain_status` is verified, we stop checking. If the
  customer drops the DNS record and a third party points the domain at us,
  we continue serving their site under the third party's domain.
- **Impact:** dangling-domain takeover surface.
- **Current state:** verification only on owner-triggered status checks.
- **Acceptance:** periodic re-verification (cron) and an auto-unbind path
  for failures persisting beyond a documented window.
- **Pinned by tests:** none.
- **Related:** RISK-DOMAIN-002.

### RISK-DOMAIN-004 — No denylist of reserved hostnames in `setup-domain`

- **Surface:** §4.7
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 8 (Domains)
- **Threat:** an owner can set `custom_domain` to `api.itsalive.co`,
  `dashboard.itsalive.co`, `*.itsalive.co`, or a name that matches our own
  hosts. The serve worker dispatch is `Host`-based; a row matching one of
  our own hosts could be picked up before the dashboard / API checks.
- **Impact:** dashboard/API hijack if the row lookup runs before the
  hardcoded host branches.
- **Current state:** no denylist in `/owner/app/:subdomain/setup-domain`.
  Serve worker order at `workers/serve/src/index.js:8, 45, 95` puts our own
  hosts first — so today the impact is bounded, but the deny missing is the
  trap.
- **Acceptance:** explicit denylist with at least
  `itsalive.co, www.itsalive.co, api.itsalive.co, dashboard.itsalive.co,
  *.itsalive.co, crosslet.net`; reject during `setup-domain`.
- **Pinned by tests:** none.
- **Related:** RISK-SUB-001.

### RISK-SUB-001 — No documented reserved-subdomain list

- **Surface:** §4.8
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 8 (Domains)
- **Threat:** `POST /check-subdomain` reserves only the `-stg` suffix per
  `docs/runbooks/deploy-hygiene.md`. Names like `admin`, `api`, `www`,
  `dashboard`, `root`, `owner`, `mail`, `auth`, `static`, `cdn`, `assets`,
  `help`, `support`, `status`, `blog` are first-come-first-served.
- **Impact:** confused-deputy attacks against future platform features that
  add new hostnames; brand impersonation.
- **Current state:** no reserved-list constant. `apps.subdomain` PK does
  not contain a "reserved" flag.
- **Acceptance:** central list, enforced in `check-subdomain`,
  `/deploy/init`, and `/owner/app/:subdomain/setup-domain` (so the
  custom-domain reserved list shares one source).
- **Pinned by tests:** none.
- **Related:** RISK-DOMAIN-004.

### RISK-SUB-002 — No confusable-name policy

- **Surface:** §4.8
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** accepted (deferred; not in the platform's threat budget today)
- **Owner:** Module 8 (Domains)
- **Threat:** an attacker can register subdomains that visually resemble
  legitimate apps (`paypa1`, `goog1e`).
- **Impact:** phishing surface.
- **Current state:** no policy; explicitly out of scope today.
- **Acceptance:** documented decision in `docs/decisions.md` either way.
- **Pinned by tests:** none.
- **Related:** RISK-SUB-001.

### RISK-AI-001 — AI credit deduction is not pre-debited

- **Surface:** §4.5
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 6 (Provider Proxies)
- **Threat:** `/ai/chat` checks credit balance before the upstream call but
  debits after. A burst of concurrent calls can run the balance negative.
- **Impact:** cost overshoot; tenant pays more than the documented quota
  implies, or platform absorbs the difference.
- **Current state:** check-then-call-then-debit in
  `workers/api/src/index.js:7870-...`.
- **Acceptance:** atomic pre-debit (estimate-then-reserve, refund delta
  after the call returns).
- **Pinned by tests:** none.
- **Related:** RISK-EMAIL-001.

### RISK-AI-002 — Upstream AI provider errors may leak into client responses

- **Surface:** §4.5
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 6 (Provider Proxies)
- **Threat:** several `/ai/*` routes forward provider error text into the
  HTTP response. If a provider error ever contains a key, header, or stack
  trace mentioning our credential, we leak it.
- **Impact:** credential leak risk via provider behavior we do not control.
- **Current state:** error pass-through patterns scattered across
  `workers/api/src/index.js:7870-9438` (AI), `6820-7115` (email).
- **Acceptance:** central `redactUpstreamError(err)` helper used by every
  provider proxy; whitelist of safe fields to forward.
- **Pinned by tests:** none.
- **Related:** RISK-EMAIL-001.

### RISK-EMAIL-001 — No platform-wide circuit breaker on email send

- **Surface:** §4.5
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 6 (Provider Proxies)
- **Threat:** per-app cap of 100/hour is enforced, but a hundred apps can
  collectively saturate the Resend quota and disrupt magic-link delivery for
  every app on the platform.
- **Impact:** correlated outage; auth disruption.
- **Current state:** no platform-wide rate counter.
- **Acceptance:** platform-wide token bucket; alerting threshold below the
  Resend hard cap.
- **Pinned by tests:** none.
- **Related:** RISK-AUTH-001, RISK-PROXY-002.

### RISK-SEC-001 — `SECRETS_MASTER_KEY` has no documented rotation procedure

- **Surface:** §4.9, §3.3
- **Severity:** high
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** every per-app secret is HKDF-derived from a single master key.
  Compromise of the master key compromises every app's secrets. No runbook
  exists to rotate the master and re-encrypt the ciphertexts.
- **Impact:** entire secrets store compromised on master-key leak; recovery
  is unplanned.
- **Current state:** master is a wrangler secret; ciphertexts in
  `app_secrets`. No `key_version` column.
- **Acceptance:** add `key_version` to `app_secrets`; runbook documenting
  rotate-with-rewrap (decrypt with v1, encrypt with v2, update row, repeat);
  worker reads both versions during rotation.
- **Pinned by tests:** none.
- **Related:** RISK-DOMAIN-001.

### RISK-SEC-002 — No size cap on secret values

- **Surface:** §4.9
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 7 (Functions)
- **Threat:** `PUT /secrets/:key` does not limit the body size. A deploy
  token can push large blobs into D1 via this path.
- **Impact:** D1 storage cost; degraded function startup (`loadAppSecrets`
  reads everything).
- **Current state:** `workers/api/src/index.js:9722-9745`. No length check.
- **Acceptance:** documented cap (e.g., 8 KB per value, 64 KB per tenant)
  enforced in the route.
- **Pinned by tests:** none.
- **Related:** —

### RISK-SEC-003 — `app_secrets` table missing from `workers/api/schema.sql`

- **Surface:** §4.9
- **Severity:** low (drift; Module 1 has already inventoried it)
- **Discovered:** 2026-05-18
- **Status:** accepted (pinned by `reports/schema-drift.md`)
- **Owner:** Module 7 (Functions)
- **Threat:** the production table is created ad-hoc. A new D1 instance
  cannot be brought up from `schema.sql` alone.
- **Impact:** disaster-recovery footgun.
- **Current state:** schema-drift report has it in the "Tables referenced in
  code but missing from schema" list.
- **Acceptance:** include `app_secrets` (with `key_version` from
  RISK-SEC-001) in the reconciliation migration when Module 7 ships.
- **Pinned by tests:** drift test in `tests/schema-drift.mjs`.
- **Related:** RISK-SEC-001.

### RISK-WEBHOOK-001 — Stripe webhook signature compared with non-constant-time equality

- **Surface:** §4.10
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 9 (Billing)
- **Threat:** `expectedSignature !== v1Signature` at
  `workers/api/src/index.js:2777` may expose a timing side channel for
  signature recovery. The 5-minute timestamp window narrows the attack
  surface but does not eliminate it.
- **Impact:** in the worst case, signature forgery → forged events →
  arbitrary subscription/credit mutations.
- **Current state:** plain string equality.
- **Acceptance:** constant-time comparison (length-checked XOR over the hex
  digits, or byte arrays via `crypto.subtle.verify`).
- **Pinned by tests:** none.
- **Related:** RISK-WEBHOOK-002.

### RISK-WEBHOOK-002 — Stripe webhook handler is not idempotent on `event.id`

- **Surface:** §4.10
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 9 (Billing)
- **Threat:** Stripe may retry webhook delivery. The handler inserts new
  rows without checking `event.id`. Duplicate delivery → duplicate
  subscriptions and credit transactions.
- **Impact:** over-crediting; duplicate billing records.
- **Current state:** no `processed_event_ids` table; no `INSERT OR IGNORE`
  on event id.
- **Acceptance:** record processed `event.id` and short-circuit on
  duplicate before any mutation.
- **Pinned by tests:** none.
- **Related:** RISK-WEBHOOK-001, RISK-WEBHOOK-003.

### RISK-WEBHOOK-003 — Multi-statement webhook handling has no transaction wrapper

- **Surface:** §4.10
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 9 (Billing)
- **Threat:** the handler does N independent `prepare().run()` calls per
  event. A crash between them leaves D1 partially mutated; combined with
  RISK-WEBHOOK-002, a retry may double-apply the first half.
- **Impact:** inconsistent billing state.
- **Current state:** no `BATCH` use; no transactional grouping.
- **Acceptance:** `env.DB.batch([...statements])` for each event branch.
- **Pinned by tests:** none.
- **Related:** RISK-WEBHOOK-002.

### RISK-DOCS-001 — `ITSALIVE.md` and `GET /docs/itsalive-md` are independent strings

- **Surface:** §4.11
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 10 (Generated Docs)
- **Threat:** the file in the repo and the string served by the API are
  not the same source. Drift between them means deployed Claude instances
  receive a different security contract than what reviewers see at PR time.
- **Impact:** silently divergent security claims at the LLM-facing edge.
- **Current state:** `ITSALIVE.md` is a 1033-line file in the repo root;
  `workers/api/src/index.js:3189` returns a separately-edited template.
- **Acceptance:** serve `ITSALIVE.md` directly from the file via a
  build-time include or an R2 object; contract test asserts byte equality.
- **Pinned by tests:** none.
- **Related:** RISK-DOCS-002.

### RISK-DOCS-002 — Documented endpoints have undocumented deploy-token branches

- **Surface:** §4.11
- **Severity:** medium
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 10 (Generated Docs)
- **Threat:** multiple endpoints documented as "owner only" (or "Yes" in
  the Quick Reference's Auth column) also accept `deploy_token` in the
  request body. A user reading `ITSALIVE.md` cannot know that a leaked
  deploy token bypasses the documented gate.
- **Impact:** mis-modeled threat by downstream developers and Claude.
- **Current state:** divergence between `ITSALIVE.md` Quick Reference and
  `workers/api/src/index.js` auth checks at e.g. `/db/_settings` (5257),
  `/og/routes` (9441), `/email/send` (6820), `/settings/branding` (3112).
- **Acceptance:** Quick Reference column reads "Owner OR deploy_token" for
  every such route; matching contract tests assert both paths.
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001, RISK-DOCS-001.

### RISK-DOCS-003 — Documented deploy-token examples encourage embedding tokens in app code

- **Surface:** §4.11, §4.3
- **Severity:** low
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 10 (Generated Docs)
- **Threat:** the docs say "Read deploy token from .itsalive file" — fine for
  Node scripts. But Claude could (and has, in customer-shared logs)
  occasionally inline the token into client-side JS, exposing it to every
  visitor.
- **Impact:** mass deploy-token leak as soon as one user follows the wrong
  pattern.
- **Current state:** docs do not have a "NEVER put the deploy token in
  browser-side JS" warning.
- **Acceptance:** add the explicit warning to every deploy-token example in
  `ITSALIVE.md`, and have `itsalive doctor` (Module 10) refuse to print the
  token (per §3.4).
- **Pinned by tests:** none.
- **Related:** RISK-DEPLOY-001, RISK-DEPLOY-003.

### RISK-DOCS-004 — Documented rate/spam claims lack contract tests

- **Surface:** §4.11
- **Severity:** low (rolled-up; per-claim entries can split out as
  Module 10 lands them)
- **Discovered:** 2026-05-18
- **Status:** open
- **Owner:** Module 10 (Generated Docs)
- **Threat:** "100 emails per hour per app", "10 subscriptions per minute
  per IP", "spam detection using heuristics and AI" — currently no test
  proves the actual server enforces these.
- **Impact:** documented promises that may quietly stop matching
  implementation.
- **Current state:** caps live as inline constants in the API worker; no
  test exercises the boundary.
- **Acceptance:** one contract test per documented cap that demonstrates the
  cap fires.
- **Pinned by tests:** none.
- **Related:** RISK-EMAIL-001.

---

## Resolved entries

_(none yet)_
