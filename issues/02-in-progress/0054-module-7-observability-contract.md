# Module 7: Observability Contract

Make production behavior debuggable before paid provider and billing surfaces are hardened. User-level test: a canary app emits structured logs, deploy-version headers, Analytics Engine usage events, and a scheduled doctor probe result that an operator can correlate by request id and app id.

## Acceptance Criteria

Structured logging helper includes request id, route, app id, owner id where available, latency, outcome, and deploy version.
Response headers include deploy version where safe.
Error sampling or tail-log destination is selected and documented.
Analytics Engine usage writes exist for AI, email, credits, and key Cloudflare quota events before metered services work begins.
Scheduled synthetic probe design runs itsalive doctor against a canary app.
Owner dashboard data contract for usage events is defined, even if dashboard rendering lands later.
Runbook entry covers missing logs, bad deploy version, quota warning, and synthetic probe failure.
