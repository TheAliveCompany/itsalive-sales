# Module 9: Owner Ops Contract

Prove owner-facing dashboard, app management, stats, billing, custom-domain, and quota views against the verified backend. User-level test: owner logs in, sees app list, deploy status, stats, credits, billing state, domain state, and a recent doctor/synthetic status for a canary app.

## Acceptance Criteria

Owner auth and app list routes are tested.
Stats summary fixtures match Analytics Engine or current stats source.
Billing routes use provider stubs and enforce webhook idempotency/replay protection.
Custom domain setup, DNS verification, abandonment/takeover risks, and TLS trust path are documented and tested where practical.
Cloudflare quota ceilings are surfaced or documented as a dashboard follow-up with usage data already emitted by Observability.
Module owns dashboard/stats/billing/custom-domain route prefixes explicitly.
Runbook entry covers billing drift, custom domain verification failure, quota warning, and dashboard data mismatch.
