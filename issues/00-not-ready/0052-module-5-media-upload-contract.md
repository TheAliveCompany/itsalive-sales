# Module 5: Media Upload Contract

Prove uploaded assets and image transforms without mixing in executable function runtime risk. User-level test: a deployed app uploads an image, receives a safe upload result, serves it through /uploads, renders it through /_images, and rejects invalid type/size/key attempts.

## Acceptance Criteria

Upload flow is bound to content length, content type, key prefix, owner/app scope, and TTL.
Finalize path re-checks declared versus actual content type where possible.
File extension/MIME mismatch behavior is defined, with Content-Disposition for unsafe or non-renderable types.
R2 prefixes are scoped per app.
Image transform pass-through/fallback/cache behavior has route tests.
OG/image transform SSRF risk is assessed and guarded.
Matching docs are updated only for tested media behavior.
Runbook entry covers bad upload, R2 failure, image transform failure, and unsafe MIME report.
