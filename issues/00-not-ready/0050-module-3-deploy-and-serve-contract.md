# Module 3: Deploy And Serve Contract

Prove the creator first successful path: deploy a static app, serve it, verify app ownership status, and expose an early safe health check. User-level test: in a temp app, the CLI completes mocked init/upload/finalize, writes .itsalive, uploads index.html, fetches the served URL, and runs itsalive doctor v0 without leaking deploy tokens or owner email.

## Acceptance Criteria

Deploy init/status/upload/finalize and push upload routes have contract tests.
CLI file discovery, ignore behavior, .itsalive, and generated ITSALIVE.md refresh behavior are tested.
Serve Worker static lookup, app route fallback, custom domain lookup, content type, and not-found behavior are tested.
Deploy-token lifecycle is specified: issue, rotate, revoke, and behavior after revocation.
Early itsalive doctor v0 checks only safe endpoints and redacts tokens, owner email, and paste-sensitive data.
Per-module runbook entry covers failed deploy, revoked token, staging route misbind, and rollback.
