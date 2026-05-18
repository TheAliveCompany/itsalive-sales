# Module 10: Docs And CLI Alignment

Make public docs, generated docs, examples, CLI help/status, and deferred CLI ergonomics match verified behavior. User-level test: a new creator follows the docs, deploys a minimal app, reads generated ITSALIVE.md, runs CLI help/status/doctor, and sees only features backed by green contract tests.

## Acceptance Criteria

Generated ITSALIVE.md has a snapshot or inventory test tied to verified routes.
Docs/examples smoke tests check relative API paths and remove aspirational claims from V1 docs.
CLI help/status reflects current commands.
CLI --watch, logs, --info, and --reset are either implemented as a small ergonomic slice or explicitly queued in downtime backlog with acceptance criteria.
Public contract repair is last; docs do not lead implementation.
Runbook entry covers docs drift, broken example, and failed generated-doc refresh.
