# Module 2: Security Threat Model

Write the security contract that every later route-family module must satisfy. User-level test: a reviewer can trace each high-risk platform surface to a concrete threat, mitigation, and future module owner before workers touch production behavior.

## Acceptance Criteria

docs/security/threat-model.md covers magic-link auth, deploy tokens, same-origin proxy paths, provider proxies, function runtime, custom domains, subdomain ownership, secrets, billing webhooks, and generated docs.
Defines CSRF/origin stance, cookie scope rules, token rotation/revocation expectations, and what itsalive doctor may safely print.
Establishes the rule that ITSALIVE.md may not document security semantics that lack a contract test.
Adds known-bad or unknown behaviors to the Risk Ledger rather than letting characterization tests bless them.
