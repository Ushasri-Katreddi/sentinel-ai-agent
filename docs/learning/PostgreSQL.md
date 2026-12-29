# PostgreSQL in Sentinel AI

## Topic 1 — Identify the database before migrating

The Windows PostgreSQL service and the Compose service can each have their own databases. pgAdmin shows databases on the server you registered. In [Compose](../../compose.yaml), the API connects to the service named `db` on port 5432. That port has no Windows host mapping. Use the client inside the container for this exercise.

### 1. Inspect the existing service

Run from the project root in PowerShell. Outputs below are examples.

```powershell
docker compose ps -a db
```

```text
NAME                SERVICE   STATUS
sentinel-dev-db-1   db        Up 1 minute (healthy)
```

If the row says Exited or Created, start only the existing database container and check again.

```powershell
docker compose start db
docker compose ps -a db
```

If there is no row, check the project and volume before creating any containers.

```powershell
docker compose ls -a
docker volume ls --filter name=sentinel-dev_pgdata
```

The default volume name is `sentinel-dev_pgdata`. A custom project name changes the prefix. Starting the API from the new code can trigger a migration, so leave the rebuild until after backup.

### 2. Read the database identity and table names

Once healthy, run this single command. The `-X` flag skips local psql startup scripts. The query reads metadata only.

```powershell
docker compose exec -T db psql -X -U sentinel_app -d sentinel_dev -c "SELECT current_database(), current_user, to_regclass('public.threat_analyses') AS history, to_regclass('public.sentinel_alembic_version') AS ledger;"
```

Possible result from PBI-004:

```text
 current_database | current_user |     history     | ledger
 sentinel_dev     | sentinel_app | threat_analyses |
```

A blank ledger means the version table was absent or unresolved. If history is also blank, stop and check the volume. A visible ledger warrants checking its contents before drawing conclusions.

### 3. Inspect the schema

When history exists, list its columns, types, defaults, indexes and checks.

```powershell
docker compose exec -T db psql -X -U sentinel_app -d sentinel_dev -c "\d public.threat_analyses"
```

Only if the ledger exists, read its revision.

```powershell
docker compose exec -T db psql -X -U sentinel_app -d sentinel_dev -c "SELECT version_num FROM public.sentinel_alembic_version;"
```

PBI-005 expects `0001_history`. A version row alone cannot prove that every constraint still exists. Compare the schema with the [revision](../../backend/migrations/versions/0001_history.py). Look for `ck_threat_score`, `ck_threat_attempts` and `ix_threat_detected_id`.

**Interview question — Why inspect before rebuilding?** The development API upgrades the schema on startup. Capturing the old schema and verifying a restored backup first gives us a recovery point and lets us compare the actual changes.

### Manual inspection before PBI-005

From PowerShell, open an interactive client inside the running database container.

```powershell
docker compose exec db psql -U sentinel_app -d sentinel_dev
```

At the `sentinel_dev=>` prompt run these one at a time. If a long result pauses, press `q` to leave the pager.

```sql
\pset pager off
\conninfo
\l
\dn
\dt
\d public.threat_analyses
SELECT COUNT(*) FROM public.threat_analyses;
```

| Command | Observed result on 28 December 2026 |
|---|---|
| \pset pager off | Full results display directly for this session |
| \conninfo | sentinel_app used a local socket in /run/postgresql without a password. Superuser was off. This session tells us nothing about TCP password requirements |
| \l | postgres, sentinel_dev and two templates. The postgres role owns sentinel_dev |
| \dn | The visible application schema was public |
| \dt | sentinel_app owns the one visible table, threat_analyses |
| \d | 26 columns. The primary key indexes id, a second index also covers id and a third covers source_ip |
| COUNT(*) | Four rows. A matching count alone cannot verify the contents |

The PBI-005 checks and detection-time index were absent. The extra ID index duplicates primary key coverage. Leave it intact for this migration.

Check the proposed constraints against current values without displaying event details. Both counts should be zero.

```sql
SELECT COUNT(*) FILTER (WHERE score NOT BETWEEN 0 AND 100) AS invalid_scores,
       COUNT(*) FILTER (WHERE failed_attempts < 0) AS negative_attempts
FROM public.threat_analyses;
```

If either count is positive, investigate on a restored copy. Do not edit the evidence. Use `\q` to return to PowerShell for [backup and restore verification](../PBI-005.md#before-reusing-a-pbi-004-volume).

### Compare the pgAdmin results with the demo rules

In pgAdmin, open Query Tool for sentinel_dev. SQL works here directly. Commands beginning with a backslash belong in psql.

```sql
SELECT current_database() AS database_name, current_user AS role_name,
       to_regclass('public.sentinel_alembic_version') AS migration_table,
       COUNT(*) AS rows_seen, array_agg(score ORDER BY id) AS scores
FROM public.threat_analyses;
```

The four observed demo scores in ID order were `{0,40,60,80}`. A NULL migration_table means the version table did not resolve in this database. The same four rows can survive a migration, so the scores alone cannot identify the schema version.

The [classification rule](../../backend/app/engines/threat_engine.py) matches the words “failed login” even on the first attempt. The score adds 40 only at ten or more failures, 20 for admin and 20 for unknown country in these fixtures. The first row illustrates a potential false positive. The [demo initializer](../../backend/dev_api.py) deliberately offsets the event times and skips intelligence checks and ML inference.

### Compare two databases on the same server

Both Windows pgAdmin and the [rehearsal command](../PBI-005.md#rehearse-on-the-restored-pbi-004-copy) connect through the [Compose port mapping](../../compose.pgadmin.yaml). PostgreSQL runs in Docker and persists data on the pgdata volume. Each client selects a database independently. Changing a pgAdmin tab has no effect on Python.

```text
pgAdmin or Python on Windows → 127.0.0.1:5433 → db:5432 → selected database
FastAPI inside Docker                         → db:5432 → sentinel_dev
```

Open separate Query Tool tabs for sentinel_restore_check and sentinel_dev. Run this in each before and after the rehearsal.

```sql
SELECT current_database() AS database_name, current_user AS role_name,
       to_regclass('public.sentinel_alembic_version') AS version_table,
       to_regclass('public.ix_threat_detected_id') AS time_index,
       array_agg(score ORDER BY id) AS scores
FROM public.threat_analyses;
```

Both should show the same four scores. Only the restored copy should gain the version table and time index. On that copy, check the revision.

```sql
SELECT version_num FROM public.sentinel_alembic_version;
```

Expected revision is `0001_history`. The original database keeps its previous state until separately migrated.
