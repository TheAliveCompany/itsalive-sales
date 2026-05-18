# Module 8: Metered Services Contract

Prove paid/provider-backed routes with credit safety, abuse guards, and user-actionable failure states. User-level test: owner configures credits/settings, the app sends one stubbed AI request and one email, usage appears in stats/usage events, insufficient credits fail before provider fetch, and provider errors return a clear JSON error without silent success.

## Acceptance Criteria

AI, email, subscribers, domains, cron/jobs, and webhooks are tested with provider stubs and no live billing in CI.
Credit decrement is atomic under concurrent requests and quota exhaustion is checked before provider fetch.
Owner attribution charges only the owner of the calling app.
Per-app per-minute caps, per-owner daily provider spend ceiling, and provider-error circuit breaker are specified and tested where possible.
Stripe and Resend webhook signature verification and replay/idempotency behavior are tested.
Provider 5xx refund or non-charge path is defined.
Error UX is concrete: HTTP status, JSON schema, and owner/CLI/dashboard rendering expectation.
Matching docs are updated only for tested provider behavior.
Runbook entry covers provider 429/5xx, credit mismatch, webhook replay, and degraded email verification.
