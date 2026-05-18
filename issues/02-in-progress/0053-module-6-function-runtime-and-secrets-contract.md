# Module 6: Function Runtime And Secrets Contract

Prove /api/*, /functions/*, and app secrets as a scoped execution surface. User-level test: a deployed app calls an uploaded api/hello.js function that can read only its own scoped secret and cannot reach another app D1 rows, R2 prefix, or secrets.

## Acceptance Criteria

Function runtime receives scoped bindings only; raw global env is not exposed to user code.
Cross-tenant escape tests cover D1, R2, KV/secrets, and owner/app boundaries.
Secret create/list/read/delete paths are encrypted or otherwise documented, audited, and never echoed in error responses.
Function size, CPU, outbound fetch, and timeout limits are enforced or explicitly documented with tests around the current boundary.
Uploaded HTML cannot set cookies that the API Worker honors across tenants.
Token revocation behavior from Deploy And Serve is asserted for function and secret access.
Matching docs are updated only for tested runtime behavior.
Runbook entry covers function timeout, secret leak suspicion, and cross-tenant incident response.
