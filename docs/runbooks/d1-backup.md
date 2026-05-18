# D1 Backup and Export-to-R2 Runbook

**Status:** required reading **before** running any reconciliation migration against `itsalive-db` (production D1 database).

## Why this exists

`reports/schema-drift.md` shows ~28 tables referenced in worker code that
have no `CREATE TABLE` in `workers/api/schema.sql`. They exist in production
because they were created via ad-hoc `wrangler d1 execute --command`. Any
reconciliation migration risks dropping rows, renaming columns, or breaking
foreign keys. Every migration step must be reversible from a backup taken
within the last hour.

## Pre-flight (every time)

1. Confirm you are targeting the right database.
   ```bash
   npx wrangler d1 list
   # production: itsalive-db = 08e902ec-f754-47a1-8f1d-63c916aefef4
   ```
2. Confirm R2 credentials are in your env (`CLOUDFLARE_ACCOUNT_ID`,
   `CLOUDFLARE_API_TOKEN` with `Workers R2 Storage:Edit`).
3. Note the deployed worker version (used as the backup tag):
   ```bash
   npx wrangler deployments list --name itsalive-api | head -3
   ```

## Backup procedure

### Option A — Native D1 export (preferred)

`wrangler d1 export` produces a single `.sql` file with `CREATE TABLE` +
`INSERT` statements for every table. This is the canonical full-fidelity
backup.

```bash
TS=$(date -u +%Y%m%dT%H%M%SZ)
TAG="prebackup-${TS}"

mkdir -p .backups
npx wrangler d1 export itsalive-db \
  --remote \
  --output ".backups/itsalive-db-${TAG}.sql"

# Verify it isn't empty.
test -s ".backups/itsalive-db-${TAG}.sql" \
  && echo "ok: $(wc -c < .backups/itsalive-db-${TAG}.sql) bytes" \
  || { echo "FAILED: empty export"; exit 1; }
```

### Option B — Per-table JSON dump (faster on huge tables)

Use when a single `export` times out (rare; budget is ~10 minutes per
table).

```bash
for t in apps owners app_users sessions app_data user_data app_settings \
         collection_settings cron_jobs jobs pending_deploys deploy_tokens; do
  npx wrangler d1 execute itsalive-db --remote \
    --command "SELECT * FROM ${t}" \
    --json > ".backups/${t}-${TAG}.json"
done
```

Repeat for every undefined-but-used table listed in
`reports/schema-drift.md`.

## Upload to R2

We store backups under `_backups/d1/` in the `itsalive-sites` bucket so they
share the lifecycle of the deployed sites and don't depend on a separate
storage account.

```bash
# Single-file upload (Option A).
npx wrangler r2 object put \
  "itsalive-sites/_backups/d1/itsalive-db-${TAG}.sql" \
  --file ".backups/itsalive-db-${TAG}.sql" \
  --remote

# Or sync the whole .backups/ directory (Option B).
for f in .backups/*-${TAG}.{sql,json}; do
  [ -f "$f" ] || continue
  npx wrangler r2 object put \
    "itsalive-sites/_backups/d1/$(basename "$f")" \
    --file "$f" \
    --remote
done
```

Verify the upload:
```bash
npx wrangler r2 object get \
  "itsalive-sites/_backups/d1/itsalive-db-${TAG}.sql" \
  --file /tmp/check.sql --remote
diff -q "/tmp/check.sql" ".backups/itsalive-db-${TAG}.sql"
```

## Restore procedure

> Test the restore on a **non-production** D1 database **before** trusting
> a backup. A backup that has never been restored is theoretical.

1. Create a staging DB (one-time): `npx wrangler d1 create itsalive-db-staging`.
2. Pull the backup from R2:
   ```bash
   npx wrangler r2 object get \
     "itsalive-sites/_backups/d1/itsalive-db-${TAG}.sql" \
     --file /tmp/restore.sql --remote
   ```
3. Apply it:
   ```bash
   npx wrangler d1 execute itsalive-db-staging --remote --file /tmp/restore.sql
   ```
4. Spot-check row counts against the source DB.

## Retention

- Keep the most recent **7** daily backups in R2.
- Keep one backup per month indefinitely under `_backups/d1/monthly/`.
- Old backups are removed manually; do not configure lifecycle rules on
  `itsalive-sites` (they would also affect deployed sites).

## Gate

**No reconciliation migration runs without a fresh backup taken within the
last 60 minutes.** Cite the backup tag in the migration PR description.
