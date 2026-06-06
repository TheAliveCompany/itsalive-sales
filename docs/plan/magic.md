# Magic Pass

## Smallest Vanilla Version

The smallest faithful plan is a stabilization backlog for the existing platform:

- Add a local route test harness.
- Prove deploy/serve.
- Prove app auth/database permissions.
- Prove uploads/functions/secrets.
- Prove paid/proxied services with metering guards.
- Align owner ops, generated docs, and public docs to verified behavior.

This already satisfies the planning brief because it turns the current broad product into independently testable implementation modules.

## One Small Delight

Add an `itsalive doctor`-style verification path to the CLI after the core deploy path is proven.

The command should read `.itsalive`, call safe status endpoints, and produce a concise pass/fail report:

- deploy token present and accepted
- app is reachable
- generated `ITSALIVE.md` exists and references the app domain
- auth/database proxy paths are reachable
- recent deploy/upload count visible if stats are available

This is magical because it gives AI builders and human creators immediate confidence that the platform is alive, without adding a new backend product pillar.

## Candidate Notes

- Candidate A: the CLI doctor fits naturally in the final docs/CLI alignment module after route contracts exist.
- Candidate B: the doctor risks becoming a cross-pillar feature too early unless the test harness is already in place.
- Candidate C: the doctor should wait until after extraction and characterization tests; it cannot justify the extraction-first path.

## Explicitly Deferred

The following ideas are useful but too broad for the first approved plan:

- Real-time subscriptions.
- Relational/nested query API.
- Full-text search as a new query engine.
- Full Worker file extraction before contract tests exist.
- Full dashboard redesign.
- Payments-as-a-service for end-user apps.
- White-label/studio tier expansion.
