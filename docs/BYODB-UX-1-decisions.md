# BYODB-UX-1: your own PostgreSQL, to an enterprise standard

Status: decided (founder: "do recommended", "enterprise level standard for BYODB like other enterprise
products", 2026-12-15). Scope: one platform PR and one tunnex-web PR. Purpose: a customer can run the
control plane on a managed PostgreSQL (Amazon RDS/Aurora, Google Cloud SQL, Azure Database for
PostgreSQL) or their own server, install it, see its health, rotate its credentials, restore it, and move
an existing installation onto it, without reading source code. Tutorial video 33 follows.

## Baseline (origin/main `8749b920e`)

BYODB has shipped since v0.1.21. The installer's external mode, the database preflight
(`internal/dbcheck`: `sslmode=verify-full`, PostgreSQL 16-18 primary, CREATE on `public`, `citext`,
redacted errors), dumps through the API image's matching `pg_dump`, and the scheduler's refusal of
transaction pooling are sound and stay.

What an enterprise customer meets today (review B1-B8 and nits):
- B1 the guide calls the feature an unmerged, non-production candidate.
- B2 the installer never asks for the database CA; only `TUNNEX_DATABASE_TLS_SOURCE` can supply it, and
  the `sslrootcert` path inside the container is not stated.
- B3 restore refuses an external database and the guide's manual recipe puts the password on a command
  line and needs host client tools.
- B4 transaction pooling (PgBouncer transaction mode, RDS Proxy, Azure's built-in PgBouncer) silently
  stops scheduled work; only a log line says so.
- B5 moving an existing bundled installation to an external database is refused, with no procedure.
- B6 a failed startup connection is logged with host, user and database name.
- B7 nothing shows the database mode or health; `/healthz` does not look at the database.
- B8 provider specifics are missing, and the connection pool floor of 16 cannot be lowered for small
  tiers (`pool_max_conns` is not an accepted URL parameter).
- Nits: unused bundled variables stay in `.env`; the AI egress protected-host list drops `postgres` in
  external mode and does not add the external database host.

## What enterprise products give, and what we give

Comparable self-hosted products (GitLab, Keycloak, Mattermost, Sentry) offer: a documented external
database with provider recipes, verified TLS, a pre-install connection check, visible database status,
pooler guidance, credential rotation without reinstalling, restore to the external server, and a
documented move from the bundled database. D1-D12 deliver each of these. IAM database authentication,
secrets-manager integration and split migration/runtime roles are listed as next steps (D13).

## Decisions

**D1 — The guide is the truth (B1, B8).** `byodb.md` is rewritten from the real walk: supported
versions, required privileges, TLS, sizing, pooling, backups and point-in-time recovery, HA and failover,
rotation, restore, move. Recipes for Amazon RDS/Aurora, Google Cloud SQL and Azure Database for
PostgreSQL Flexible Server, each with its known pitfalls (Azure `citext` allow-list, Cloud SQL server
certificate names for `verify-full`, small-tier connection limits).

**D2 — The installer asks for the CA (B2).** In external mode the installer asks for the CA certificate
file (`TUNNEX_DATABASE_CA_FILE` when non-interactive). It copies it into `database-tls/ca.crt` under the
installation directory, readable only by the API user, and mounts it. If the URL has no `sslrootcert`, it
adds `sslrootcert=/etc/tunnex/database-tls/ca.crt`; if it names another path, the installer stops and
says which path to use. `TUNNEX_DATABASE_TLS_SOURCE` keeps working.

**D3 — Check before installing (B2, B4).** `install.sh --check-database` (with the same inputs) runs the
full preflight against the target server and changes nothing: TLS verification, version, primary,
privileges, `citext`, pooling mode, and connection headroom. The normal install runs the same check
first.

**D4 — Pooling is detected and shown (B4).** The preflight tells session pooling from transaction pooling
and refuses transaction pooling with the reason and the fix (session mode or a direct connection). At
runtime, if leadership is refused for transaction pooling, an Alert ("Scheduled work is paused: the
database connection uses transaction pooling") opens and resolves by itself when it stops.

**D5 — Database status is visible to server administrators (B7).** A new server-administrator-only
Settings section, "Database" (beside Backups), shows: bundled or external, host and database name (never
credentials), PostgreSQL version, TLS verified, connection pooling (direct or session, or transaction with
the D4 warning), scheduler leadership, pool size and connections in use. The endpoint
(`/api/v1/admin/database-status`) is gated like the other server-wide settings, so an organization owner
on a shared control plane never sees the database host. `/health` stays process liveness (the container
healthcheck uses it), so containers do not restart in a loop during a database outage.

**D6 — A database outage is recorded (B7).** When the API loses the database and gets it back, it opens
and resolves an Alert stating how long the database was unreachable. Nothing is written while it is
down; the record is made on recovery. D4 and D6 alerts use the same deployment-level path as the backup
alerts (BKP-UX-3), so they reach the same organization's Alerts.

**D7 — Logs never name the database's credentials or identity (B6).** Every database connection error
logged by the API, migrate and preflight goes through `dbcheck.SafeError`.

**D8 — Credentials rotate without reinstalling.** `upgrade.sh --database-url-file NEW [--database-ca-file
CA] [--apply]` checks the new URL with the D3 preflight, replaces it atomically, restarts the API, waits
for health, and puts the previous URL back if the API does not come up. The dry run shows what would
change. The previous URL is deleted as soon as the new one is healthy; no second credential stays on
disk. The API is the only service that holds the URL; backups and restores read it from `.env`.

**D9 — Restore works on an external database (B3).** `upgrade.sh --restore … --apply` restores into the
external database with the API image's matching `pg_restore`, the password passed in the environment,
never on a command line. As for the bundled database, it verifies the dump, takes a safety backup first,
stops the control plane, restores and checks health. The dry run names the target host and database.
An external role usually cannot create or drop databases, and `citext` is often owned by the provider's
administrator role, so the restore clears only objects owned by the Tunnex role (extensions stay) and
restores in one transaction; if the restore fails, the safety backup is restored the same way.

**D10 — Move a bundled installation onto an external database (B5).**
`upgrade.sh --move-database --database-url-file F [--database-ca-file CA] [--apply]`. The target must
pass the D3 preflight and be empty (no relations owned by the role; an installed `citext` is fine). Apply takes a verified backup, stops the control plane, restores into
the target, switches the installation to external mode, starts it, waits for health, and keeps the
bundled database volume untouched, so `--move-database --back --apply` returns to it. The dry run lists
every step.

**D11 — The pool fits small tiers (B8).** `pool_max_conns` becomes an accepted URL parameter (minimum 8).
The D3 check compares it, plus migration and backup connections, with the server's `max_connections`
and warns when the headroom is too small.

**D12 — Leftovers go (nits).** External mode leaves no unused bundled database variables in `.env`. The
AI egress protected-host list contains the external database host, so AI traffic can never be pointed
at the control plane's database.

**D13 — Next steps, not in this PR.** IAM database authentication (RDS IAM, Cloud SQL IAM), secrets
manager integration (AWS Secrets Manager, Google Secret Manager, Vault), separate migration and runtime
roles in Compose, read replicas, and an online (logical replication) move. They go to the backlog.

## Build order

Lowest risk first: D7, D11, D12, D2, D3; then D4, D5, D6 (API, web, codegen); then the `upgrade.sh`
modes D8, D9, D10 with contract tests. If time runs short, D10 is the one that waits.

## Not changed

- `sslmode=verify-full` stays mandatory. Supported versions stay 16-18.
- The scheduled restore test stays off for external databases (it would create a database on the
  customer's server); the guide points to the provider's point-in-time recovery.
- No migration of existing data formats.

## Tests (before code)

- Installer: CA prompt and copy (mode, owner), `sslrootcert` added or mismatch refused, non-interactive
  `TUNNEX_DATABASE_CA_FILE`, `--check-database` changes nothing, external `.env` has no bundled
  leftovers.
- dbcheck: pooling detection (direct, session, transaction), `pool_max_conns` accepted and bounded,
  headroom warning.
- API: database status endpoint (server administrators only, no credentials in any field); pooling
  detection shared by the scheduler and the preflight (one detector);
  transaction-pooling alert opens and resolves; outage alert on recovery; SafeError in startup logs.
- upgrade.sh: rotation success and rollback, external restore (password never in argv), move dry run,
  move apply and `--back`, refusal when the target is not empty or fails preflight.
- Web: Database card for bundled, external, transaction pooling; alert labels.

## Walk

A fresh control plane on a GCP VM with Cloud SQL for PostgreSQL 17 on a private IP (`verify-full`
against the server certificate's DNS name; if the instance's CA mode cannot provide one, a PostgreSQL 17
VM with its own CA). Install with the CA prompt, check status, back up, restore, rotate the password,
and move a second bundled installation onto the same server. The founder creates the cloud resources,
database, role and password, and the DNS record.

## Walk results (2026-12-15)

GCP VM `byodb-cp` (public v0.1.63 bundled install, then the test release built from this branch) and
Cloud SQL for PostgreSQL 17.12 on a private IP, server CA mode `GOOGLE_MANAGED_CAS_CA`, `verify-full`.

Worked as decided: D3 `--check-database` (pass; wrong password -> `database_auth_failed`; no CA ->
`database_tls_failed`; nothing installed), D10 move bundled -> Cloud SQL (empty-target check, backup,
restore, switch, healthy; a second move refused), D5 Database card for external and bundled, D9 restore
on the external database (password never in a process list, safety backup, citext kept), D6 outage alert
after a 60 s block ("reachable again after 1m 0s"), D8 rotation (wrong password refused), D10 `--back
--discard-changes-since-move`.

Provider note for the guide: the Cloud SQL certificate names the instance DNS name with a trailing dot,
so the URL host must end with "." (`...sql-psa.goog.`); pgx, pg_dump and the egress policy accept it.

Found and fixed on the walk:
- D7: a connection that broke after it was established logged the database address
  (`read tcp ...->10.188.80.3:5432`). Network errors on the database port are now redacted.
- D8: changing the password at the provider first left the URL in use unable to sign in, so the identity
  check refused every real rotation. With the same host, port and database, the new URL is accepted when
  it reaches a non-empty installation.
- D10: `--back` from PostgreSQL 17 into the bundled PostgreSQL 16 failed at pg_restore after the API had
  stopped (it rolled back correctly). The dry run and apply now refuse before anything stops and name
  `--discard-changes-since-move`. Later: offer a bundled PostgreSQL 17/18 image so data can come back.
- Installer state: the database CA permissions followed `TUNNEX_PORTABLE_CONTROL_PLANE`, which the
  installer also sets on Linux with a separate gateway, so the CA was world-readable; they follow the
  host kernel now.

Not walked on real infrastructure: the transaction-pooling alert (needs a PgBouncer holding the database
password); covered by the unit and contract tests.
