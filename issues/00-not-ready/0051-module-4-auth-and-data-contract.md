# Module 4: Auth And Data Contract

Make app-user identity and data access safe, documented, and testable. User-level test: a deployed app logs in user A, writes a private draft and public record, confirms anonymous users can only read public data, confirms user B cannot edit user A records, and confirms app X cannot read app Y data.

## Acceptance Criteria

Magic-link lifecycle, single-use token behavior, TTL, session cookie creation, logout, and replay denial are tested.
Permission matrix includes anonymous private read denial, anonymous write denial, cross-user edit denial, owner/app-user boundary, cross-app isolation, and expired/forged session cookies.
/db, _settings, _count, _stats, _bulk, _raw/:field, and /me enforce the same permission model.
Schema/migration verification covers all tables and columns this module touches.
Matching ITSALIVE.md auth/data sections are pruned or updated from green contract tests.
Bounded extraction creates owned auth/data route/helper files and avoids duplicated permission logic.
Runbook entry covers auth email failure, D1 throttling, permission denial reports, and session replay suspicion.
