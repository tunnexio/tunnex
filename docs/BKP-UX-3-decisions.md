# BKP-UX-3: prove that backups restore, alert when they stop, and a backup metric

Status: on `story/bkp-ux-3`, from `story/bkp-ux-1` d394a4bf3. Not pushed, not committed.

Builds on `docs/BKP-UX-1-decisions.md` (D1-D14, the index of D11, the request bridge, the
new-database-and-swap restore of H1). BKP-UX-2 (copies of backups to object storage) is built in
parallel on another branch; nothing here depends on it, and every change to a file both stories edit
is a new function or a few added lines.

## Why

BKP-UX-1 left three gaps in its "Found and not changed" list:

- "A backup is checked as a valid archive bound to the key; it is not restored into a scratch
  database to prove it restores."
- "No alert rule for a stale or failed backup; the Settings section says it." Nobody reads Settings
  every day. The person who should know is the person on call.
- Nothing a monitoring system can scrape says whether backups work.

## What was found

- **Alerts are per organization, and nothing in them is deployment-wide.** `alerts.Event.Validate`
  requires an organization, `alert_occurrences.org_id` is `NOT NULL`, and destinations,
  subscriptions and the `alerting_enabled` switch belong to an organization. The brief says
  "visible to the roles that see deployment alerts today". No such alerts exist, so no role sees
  them today. D9 decides who sees them.
- **The event key is a closed list in four tables.** `alert_subscriptions`, `alert_deliveries`,
  `alert_delivery_cooldowns` and `alert_occurrences` each have an `event_key` CHECK (pattern of
  0259). `alert_occurrences.resource_type` has its own CHECK (0260). New alert keys therefore need a
  migration. It is 0262 (renumbered from 0263 after review R5: BKP-UX-2 adds no migration, so the
  sequence has no gap).
- **"Default on" is how alerts already work.** Every condition is recorded in Alerts, Active,
  without any setup. Delivery to Slack, e-mail, PagerDuty and the rest is opt-in for each routing
  policy and each signal ("Signals"), behind the organization's alerting switch, which starts off.
  A signal is turned off by taking it out of a routing policy. No other on/off control exists for
  any signal.
- **A persistent condition is published again on every scan.** The outbox's per-destination
  cooldown (60 s to 24 h, 15 min by default) decides when it is sent again. This is the product's
  dedupe behaviour, and the backup conditions follow it.
- **The scanners already avoid duplicates across replicas.** Every scanner runs in the minute tick
  of `cmd/server/main.go`, behind `mayTick()` (elected leader, confirmed against PostgreSQL). One
  more scanner in that tick fires once, whatever the number of replicas.
- **The product has a metrics endpoint.** `internal/metrics` serves `/metrics` on a separate
  listener bound to `127.0.0.1:9090` by default (S11 D3.2). It has its own registry and collectors
  that are read at scrape time. No unauthenticated public endpoint is needed or added.
- **The upgrade waits 15 minutes for the backups lock and then fails** (`until backup_lock_acquire
  upgrade` in `upgrade.sh`, 180 × 5 s). On a large database a restore test longer than that would
  make an upgrade fail. D4 prevents it.
- **`backup_read_setting` accepts exactly two lines** from `backupctl schedule`. A third line from
  a newer image would read, on an older host script, as "the setting cannot be read": that host
  would back up every day and prune nothing. The restore-test setting therefore has its own
  subcommand (D6).
- **The console calls a backup "late" at 2 days for Daily; the brief's alert fires at 36 hours.**
  Between the two, the alert would say "overdue" while Settings said all was well. D12 aligns the
  console with the alert.
- **The restore audit row (`backup.restored`) is written only when someone opens Settings,
  Backups** (BKP-UX-1 D14: `recordHostRestore` runs inside the GET). D10 also writes it from the
  alert tick.
- **The restore runs inside the postgres container**, in one server backend for pg_restore's one
  connection. `nice` and `ionice` on the host lower only the `docker compose exec` client process.
  D3 says what actually bounds the cost.

## Decisions

### D1. `./upgrade.sh --restore-test [DUMP]`: a restore into a scratch database

The test restores a dump into a new database `<POSTGRES_DB>_drill_<stamp>` in the bundled
PostgreSQL, checks it and drops it. The live database is never renamed, locked, written or dropped.
The steps, in order:

1. **Refuse when it cannot run.** The installation directory must hold `.env` and `tunnex.yml`
   (exit 1 otherwise).
2. **Take the backups lock** as kind `restore_test`, the same lock as backups, upgrades and
   restores. If an upgrade, restore or backup holds it, the test says so and exits 13. It writes
   nothing, because the index belongs to the lock's holder (review R10). A scheduled run is silent.
3. **With the lock, in this order** (review R12):
   - An external database (`TUNNEX_DATABASE_MODE=external`) is skipped with `external_database`
     ("not available with an external database") before the control plane is asked anything.
   - A scheduled run then checks whether a test is due (D5).
   - `POSTGRES_DB` and `POSTGRES_USER` must match `[A-Za-z0-9_]` and be at most 30 characters, the
     restore's rule; otherwise the test is skipped with `identifiers_refused`, which Settings can
     show. These two names and a stamp (`date -u +%Y%m%dt%H%M%Sz`) are the only identifiers ever
     written into SQL.
4. **Sweep leftovers.** Drill databases left by a killed run are found with an anchored regex,
   `^<db>_drill_[0-9]{8}t[0-9]{6}z$` (not `LIKE`, where `_` matches any character). Each name is
   checked again in the shell and dropped (D2).
5. **Choose the dump.** Without DUMP: the newest verified dump of any kind in the backups
   directory, meaning a helper-named `tunnex-…dump` with a non-empty manifest beside it, ignoring
   a dump whose name is stamped later than now (review R12a). With DUMP:
   a regular file (not a symbolic link) with `<name>.manifest.json` beside it. No dump is a skip,
   `no_backup`.
6. **Check the files.** The dump's SHA256 must equal the manifest's `dump_sha256`; if not, the
   test fails with `backup_damaged`. Then `backupctl verify --dump-sha256` runs in the API
   container. Exit 2 fails the test with `wrong_master_key`, because a backup the server's key
   cannot open is not a working backup. Any other exit fails it with `manifest_refused` when
   backupctl ran, or skips it with `api_unavailable` when the API container did not answer. The
   fingerprint that `verify` prints is discarded, as in BKP-UX-1.
7. **Check free space where the database lives**: `df` of `/var/lib/postgresql/data` inside the
   postgres container, not of the backups directory. Needed: the larger of twice the dump's size
   and the live database's `pg_database_size` (the restored copy), plus `max_wal_size` (the one
   transaction writes its WAL into `pg_wal` on the same volume; read with `SHOW max_wal_size`,
   units parsed, 1 GB when it cannot be read), plus 1 GB for index builds that spill to
   `base/pgsql_tmp` (review R1). A compressed custom dump can be much smaller than the database it
   holds, and a full volume would stop the live database. A free space or live size that cannot be
   read is a skip (`disk_space_low`). The test never risks the live database's disk on a guess.
8. **Create** the scratch database with the live database's owner, encoding and locale. This is
   the restore's own `SELECT format('CREATE DATABASE %I …') … \gexec`.
9. **Restore** with `pg_restore --no-owner --single-transaction --exit-on-error`, one connection.
   A failure fails the test with `restore_failed`.
10. **Check** the scratch database (a failure is `schema_mismatch` or `sanity_check_failed`):
   - `schema_migrations` has one row, `dirty` is false, and its version equals the manifest's
     `schema_version`.
   - The core tables `organizations`, `users`, `memberships` and `system_settings` exist and
     `count(*)` reads each of them.

   That is all. It costs four index-backed counts, and a large table such as `audit_logs` is never
   scanned.
11. **Drop** the scratch database. This always happens: on success, on failure and on interrupt
    (D2).
12. **Record** the result in the index (D5) and print one sentence. Exit 0 when the test passed;
    13 when it failed or was refused, with the reason.

### D2. Only a drill database is ever dropped, and it is always dropped

- One function drops a drill database. Immediately before each `DROP` it checks that the name
  differs from `POSTGRES_DB` and matches `<POSTGRES_DB>_drill_` followed by the stamp pattern. A
  name that fails either check is never dropped, and the test reports `cleanup_failed`.
- The drop first terminates that database's own connections (`pg_terminate_backend … WHERE datname
  = '<drill>'`), then runs `DROP DATABASE IF EXISTS "<drill>"`, each statement on its own. It works
  on every PostgreSQL version and handles a pg_restore client that was killed while its server
  backend still runs.
- A trap on EXIT, INT and TERM drops the scratch database whatever stopped the test. The sweep of
  D1.3 covers a `kill -9` or a power cut.
- If the drop fails after the checks passed, the result is a failure, `cleanup_failed`: a database
  left on the server's disk is a problem someone has to fix. The next test sweeps it.

### D3. The test cannot take the server down

- **Disk:** D1.6.
- **Connections:** one, for pg_restore without `-j`, plus short psql calls. The connection limit of
  the bundled database is unchanged.
- **Priority:** the test's own host process is set to `renice -n 19` and `ionice -c 3` where those
  tools exist, and the `docker compose exec` clients it starts inherit that. The restore itself runs
  in a PostgreSQL server backend, which the host cannot lower. The real bound is one backend and one
  transaction, and the paper says so instead of promising low priority.
- **Locks:** the scratch database is new, so no lock on the live database is taken, apart from the
  catalog reads of `CREATE DATABASE … TEMPLATE template0`.

### D4. A restore test gives way to upgrades, backups and restores

An upgrade, a backup or a restore that finds the lock held by `restore_test` writes a yield file,
`$BACKUP_DIR/.restore-test-yield` (root-owned private directory). The test checks for the file every
two seconds while pg_restore runs and between steps. When it finds the file it stops, drops the
scratch database and records a skip with the waiter's kind (`upgrade_running`, `backup_running` or
`restore_running`). An upgrade is never failed by a restore test that gives way.

- **A backup or a restore** waits up to three minutes and writes the file again every five seconds
  (review R7b), so a request removed in between is not lost.
- **The upgrade** writes the file on every pass of its own existing loop and does not wait inside the
  yield step (review R7c). Its worst case is therefore unchanged: 180 × 5 s, 15 minutes, after
  which it fails with its usual "another upgrade, backup or restore is running".
- **The test removes the file only once it holds the lock** (review R7a), so a second test that
  cannot get the lock never deletes a waiter's request.
- **The pg_restore client runs in a child that closes the lock's descriptor first** (review R6). A
  client still running after a yield cannot keep the flock; the drop ends its server session.
- **The checksum step does not look for the file.** On a very large dump an upgrade may wait for
  that read, within its 15 minutes.

The call sites change by one condition each, `backup_lock_acquire X || restore_test_yield_acquire X`
(the upgrade adds `nowait`), plus a `restore_test` entry in the two refusal messages.

### D5. When it runs: weekly, after the daily scheduled run, and only then

- **The setting.** `off`, `weekly` or `monthly` is stored in `system_settings` under
  `backup_restore_test`. No migration is needed for it. With no row the setting is `weekly` when
  the backup schedule is not `off`, and `off` when it is: "on by default when the schedule is not
  off". It is changed in Settings, Backups, next to the schedule (D11). A change is audited
  (`control_plane.backup_restore_test_updated`) in the same statement, and saving the value already
  in effect writes no audit row.
- **When.** The daily timer still runs only `upgrade.sh --backup --scheduled`; the units do not
  change. When that scheduled run ends with exit 0 (backup taken, not due, schedule off, or
  skipped because the lock was busy), the same process runs the restore test if it is due. Due
  means the setting is not `off`, and either no test is recorded, the last one is at least 7 days
  old (`weekly`) or 30 days old (`monthly`) by UTC date, or the last one failed. A failure is
  retried at the next daily run, so a fixed problem clears its alert within a day.
- **Separation.** The scheduled backup runs in a subshell and releases the lock before the test
  starts. The test takes the lock itself, and nothing it does changes the backup's exit code, its
  index lines or its files. A backup that failed is not followed by a test, because the server is
  already in trouble and a second alert would add noise, not facts.
- **Reading the setting.** `backupctl restore-test-setting` prints exactly one line,
  `restore_test=off|weekly|monthly`. Anything else (the API is down, an older image) means no test
  that day, and nothing is recorded. A test needs the API anyway, for the master-key check of D1.5,
  and an older image means an older release. The control plane is not even asked when the last test
  passed less than 7 days ago, because no setting makes such a test due.
- **A busy lock.** A scheduled run that finds the lock held says nothing and records nothing; the
  next daily run tries again. Only a test run by hand records the skip.
- **By hand.** `./upgrade.sh --restore-test [DUMP]` runs one test whatever the setting.

### D6. The status index gains seven keys; an old reader ignores them

Written by every index write and carried forward unchanged when no test ran, the way
`last_restore_*` is (BKP-UX-1 D14). All values are in the index alphabet:

```
restore_test_at=2026-12-13T03:10:00Z           # when the last completed test finished
restore_test_result=passed                     # passed | failed
restore_test_reason=                           # set when failed (D1 codes)
restore_test_dump=tunnex-20261213T030000Z-scheduled.dump   # file name only, at most 128 bytes
restore_test_seconds=42
restore_test_skipped_at=                       # the last skip, when newer than the last test
restore_test_skip_reason=                      # no_backup | external_database | disk_space_low | upgrade_running | backup_running | restore_running | api_unavailable | identifiers_refused
```

- A skip does not replace the last result. A failure followed by a skip (for example during an
  upgrade) is still a failure, and its alert stays.
- Failure reasons: `backup_damaged`, `wrong_master_key`, `manifest_refused`, `restore_failed`,
  `schema_mismatch`, `sanity_check_failed`, `cleanup_failed`, `database_unreachable`.
- The BKP-UX-1 parser drops unknown keys (`default: accepted = false`), so an API that predates
  this story ignores them. A host script that predates it rewrites the index without them, and the
  last test is forgotten until the next one. That only happens when an old root copy runs, and an
  upgrade refreshes the copy.
- The API accepts the keys as untrusted input: a closed set of results and reasons (an unknown
  reason reads as `restore_failed`; a skip with an unknown reason is dropped, review R12d), RFC 3339 times, a plain
  dump file name, and a duration from 0 to 86400.

### D7. The API returns the setting and the last test

`GET /api/v1/admin/backups` (and every operation that returns its body) gains:

- `restore_test`: `off`, `weekly` or `monthly`, the effective setting from the database. Always
  present.
- `last_restore_test`: `{at, result: passed|failed, reason_code?, dump?, duration_seconds?}`,
  absent when the server has recorded none.
- `last_restore_test_skip`: `{at, reason_code}`, absent unless a skip is newer than the last test.
- `alert_organization`: `{id, name}`, the one organization that receives backup alerts (D9);
  absent when there is none.

`PUT /api/v1/admin/backups/alert-organization` with `{organization_id}` changes it (D9). It answers
400 `invalid_request` for an unknown organization, 403 `alert_organization_not_allowed` when the
caller is not its owner or administrator, and 503 `host_backup_unavailable` without a bridge.

`PUT /api/v1/admin/backups/restore-test` with `{restore_test}` saves the setting and returns the
body. Its rules and errors are those of the schedule PUT: deployment administrator, 400
`invalid_request`, 503 `host_backup_unavailable` without a bridge. It is audited and gets a row in
the mutation ledger. The schedule PUT is unchanged.

### D8. "Test the latest backup" stays on the command line

The brief allows a console button only "if it fits cleanly without widening what the root runner
accepts beyond one more fixed verb". It does not fit cleanly:

- The runner is started by `tunnex-backup-request.path`, which watches only `backup-request`. A
  second request file needs a second `PathExists=` or a new unit, which changes
  `install_backup_units` and the unit adoption that every privileged upgrade runs.
- `refresh_root_helpers` treats a runner as current when it contains `backup-request`. A runner
  that knows a new verb would never be copied onto a host that already has the BKP-UX-1 runner.
- A test runs for minutes and needs about twice the database on disk. A button invites repeats,
  and a rate limit plus a third request type is more surface than the problem needs.

The automatic weekly test and `./upgrade.sh --restore-test` cover the need. Settings shows the
command.

### D9. Who sees backup alerts: one organization (revised after review R2)

The first version recorded backup alerts in every organization where a deployment administrator
was owner or admin. The review pointed out that after first setup only a deployment administrator
creates organizations and becomes their owner, so that rule reaches every customer organization.

The product has no stored notion of "the operator's own organization" (`CountOrganizationsEver` only
gates the first setup). So:

- **One setting, `backup_alert_org`** in `system_settings`, names the one organization that receives
  backup alerts.
- **With no saved choice, or a saved organization that was deleted,** it is the oldest live
  organization that an active deployment administrator owns. On every ordinary install that is the
  organization created at first setup. Customer organizations created later are never the default,
  even though their creator owns them.
- **Settings, Backups, "Where backup alerts go"** shows it and changes it. Only a deployment
  administrator can change it, and only to an organization in which they are an owner or
  administrator. `PUT /api/v1/admin/backups/alert-organization` writes the setting and the audit
  row `control_plane.backup_alert_org_updated` in one statement, with the previous and new names.
- **When the choice changes**, the previous organization's backup alerts are closed with "No longer
  reported here: backup alerts now go to another organization."
- **When no deployment administrator owns any organization**, nothing is recorded, and the metric is
  the only signal.

### D10. Five alert signals

| Signal (`event_key`) | Fires when | Severity | Resolves when |
| --- | --- | --- | --- |
| `backup.failed` | the index says `state=failed` (an interrupted or dead run included), with any reason except `upgrade_running`, which is a refusal, not a failure | warning | the next backup succeeds (state is no longer `failed`) |
| `backup.overdue` | the schedule is not `off` and no successful backup for longer than the interval plus grace: daily 36 h, weekly 9 days, monthly 33 days | critical | a backup succeeds, or the schedule is turned off |
| `backup.schedule_not_running` | the schedule is not `off` and the index says the timer is `off` or `unavailable` | warning | the timer is on again, or the schedule is turned off |
| `backup.restore_test_failed` | the restore-test setting is not `off` and the last test failed | critical | a later test passes, or the setting is turned off |
| `backup.restored` | the index records a restore in the last 24 hours | info | ends silently 24 hours after the restore (a one-off signal, OBS-ALERT-1 D2) |

- **Wording.** Every subject says what happened and what to do, because chat channels show only
  the subject:
  - "The last backup failed: the database could not be reached. Check the backup log on the
    server (journalctl -u tunnex-backup -u tunnex-upgrade-runner -n 200), then take a backup in
    Settings, Backups."
  - The fields repeat the parts (`what_happened`, `what_to_do`) for webhooks, and Alerts shows
    "What to do" in the detail.
  - Resolution sentences come from the condition source (review R3). The snapshot carries
    `ResolvedSubjects` by dedup key, a small, backward-compatible addition to the shared scanner.
    - A recovery is claimed only when the index proves it: a success newer than the failure; a
      success within the limit; the timer on; a passed test.
    - Otherwise the sentence says "No longer reported", with the reason when it is known: "scheduled
      backups are off", "the backup schedule changed", "the restore test is turned off", or "backup
      alerts now go to another organization".
    - A backup that is running after a failure keeps the failure open: it neither fires nor
      resolves, and the same holds for a refusal during an upgrade.
- **Overdue clock.** It starts at the later of the last successful backup and the time this
  evaluator first saw the current schedule with a readable index. That time is kept in
  `system_settings` under `backup_alert_baseline` as `<schedule>|<RFC 3339>`. A schedule turned on
  today, a new install and an install upgraded to this release are therefore not "overdue" before
  they have had one full interval plus grace.
- **The schedule comes from the database, never from the index** (BKP-UX-1 D11).
- **No evidence, no alert.** Nothing fires and nothing resolves:
  - on a server with no bridge at all (Kubernetes, a status directory that is not mounted);
  - when the index was never written (no `updated_at`);
  - when the index cannot be read; the scan reports an error, the same as any other source failure.

  Missing evidence is never reported as recovery (the rule of `ProductConditionScanner`).
- **One instance per condition.** Dedup keys are `deployment:backup:failed`,
  `deployment:backup:overdue`, `deployment:backup:schedule_not_running`,
  `deployment:backup:restore_test_failed` and `deployment:backup:restored:<RFC 3339 time>`, all
  with the resource `control_plane` / `backups` / "Backups".
- **The four persistent conditions use `ProductConditionScanner` unchanged.** Recorded,
  re-published every minute, sent again per the destination's cooldown, resolved when no longer
  observed. They run in the leader's minute tick.
- **The restore signal is published once per restore and organization.** It is published only
  when no firing occurrence with its dedup key exists, with `ActiveUntil` set 24 hours after the
  restore. The expiry pass closes it without a notification. The same tick calls
  `RecordBackupRestore`, the statement BKP-UX-1 D14 uses. Its audit row is now written within a
  minute of the API starting, and still exactly once across replicas, whether or not anyone opens
  Settings.
- **Migration 0262** adds the five keys to the four CHECKs and `control_plane` to the
  resource-type CHECK. The down migration cannot fail (review R4):
  - It deletes subscriptions, cooldowns and occurrences for the new keys, and any delivery never
    attempted.
  - It keeps every delivery that has an attempt row. `alert_delivery_attempts` is append-only and
    RESTRICTs its delivery.
  - A kept delivery still pending is ended as failed ("signal removed by a downgrade").
  - The delivery CHECK is restored `NOT VALID`: it applies to new rows only, and the kept rows stay
    as the record.
- **Closed lists updated:**
  - Go: `alerts.Keys()` and `knownResourceType`.
  - OpenAPI: the `AlertEventKey` and `AlertResourceType` enums.
  - Console: the signal labels and a "Backups" group in the signal picker; the resource list,
    product label ("Backups") and link (`/settings?section=backups`) in Alerts.

### D11. Settings, Backups shows the last test and its setting

- **One line, in a "Restore test" section placed right after the schedule.**
  - "Last restore test: passed on 13 December 2026 (backup tunnex-…-scheduled.dump)."
  - Or "The last restore test failed: <sentence for the reason>." followed by what to do, with
    the command `./upgrade.sh --restore-test` to copy.
  - Or "No restore test is recorded yet." when the setting is on.
  - A newer skip adds "The latest restore test was skipped on <date>: <sentence>."
  - Dates are in UTC and said so, as the restore line does.
- **"Restore test", next to the schedule.**
  - A select: Off, Weekly, Monthly. Save is enabled only after a change.
  - Under the select: "A restore test restores the newest verified backup into a temporary
    database on this server, checks it and removes it. It needs free disk space about the size of
    the database."
  - Off shows "Nothing will prove that backups can be restored. Run ./upgrade.sh --restore-test on
    the server before you rely on one."
- **Where it lives.** It is a separate component (`BackupRestoreTest.tsx`) with its own words
  file (`restoretestview.ts`). `BackupsSettings.tsx` gains an import and one line. The section is
  not shown on a server that reports no backups (Kubernetes).

### D12. The console's "late" threshold equals the alert's

`backupview.ts` changes Daily's warning from 2 days to 36 hours. Weekly (9 days) and monthly (33
days) already match.

### D13. A backup metric on the existing metrics listener

Added to the registry served on `/metrics` (loopback by default), read at scrape time, no labels
except a bounded `state`. The same "no evidence" rule as the alerts (review R9):

```
tunnex_backup_status_available 1                       # 1: index read; 0: the bridge exists and the index was never written or cannot be read
tunnex_backup_last_success_timestamp_seconds 1.79e9    # absent when no successful backup is recorded
tunnex_backup_last_restore_test_timestamp_seconds ...  # absent when no test is recorded
tunnex_backup_last_restore_test_success 1              # 1 passed, 0 failed; absent when no test is recorded
tunnex_backup_state{state="idle|running|failed"} 0|1   # exactly one is 1; an upgrade_running refusal is not failed
tunnex_backup_schedule_enabled 1                       # from the database setting; absent when it cannot be read
tunnex_backup_restore_test_enabled 1                   # likewise
```

- With no bridge (Kubernetes), no backup series is emitted at all. "No backups here" is not a zero.
- With the bridge and an index never written or unreadable, only `tunnex_backup_status_available 0`
  is emitted.
- The documented Prometheus rules check `available`, the matching `_enabled` series and a
  timestamp. They stay quiet on a new install and when the schedule or the test is off.
- The read has no side effects, unlike the API's `Backups()`: it does not touch the request file or
  staging files. The two settings are read from the database under a 5-second timeout.
- No path, file name, host name, organization or secret is a label or a value.

### D14. Docs

`docs/backup-restore.md` gains "Proving that backups restore" (the test, the setting, the command,
what each result means, what it costs, why it gives way to upgrades) and "Alerts and monitoring"
(the five signals, who sees them, how to route or turn one off, the metric series and a Prometheus
rule example). `docs/ux-console/06-mutation-operation-ledger.md` gets a row for
`updateHostBackupRestoreTest`. The audit title "Restore test setting changed · Weekly → Off" goes
in `auditview.ts`.

## Found and not changed here

- **Pre-existing:** a scheduled backup that finds the lock busy refreshes the index without holding
  the lock (BKP-UX-1 H5). The restore test does not copy that pattern (review R10):
  - When it cannot take the lock, it writes nothing.
  - When it holds the lock, it writes only its own keys and leaves `state` and `reason_code`
    exactly as found (`write_backup_index asis`, review R11).

- **No deployment-wide alert centre.** D9 routes backup alerts to the deployment administrators'
  organizations. A real deployment scope (`org_id NULL`, its own routing) would be the right home
  for upgrade, certificate and backup alerts together, and is an epic.
- **Persistent conditions are sent again on every cooldown period** (15 minutes by default) while
  they hold. That is product-wide behaviour (gateway offline does the same). A destination's
  cooldown can be raised to 24 hours.
- **Organization alert delivery starts off** (`alerting_enabled` false). A backup alert is recorded
  in Alerts at once, and reaches Slack or e-mail only after an administrator turns delivery on and
  subscribes a policy to it. The routing-policy creator does not preselect the new signals.
- **No alert for "no restore test for a long time"** (for example disk too small every week). The
  skip is shown in Settings and in the metric's timestamp. A rule on
  `time() - tunnex_backup_last_restore_test_timestamp_seconds` covers it in Prometheus.
- **The restore test cannot run against an external database** (BYODB): it would have to create a
  database on the customer's server. It is recorded as skipped, `external_database`.
- **The restore test proves the dump restores and has the expected schema. It does not start an
  API on the scratch database**; migrations forward from an older dump are still only proved by a
  real restore.
- **`pg_restore` has no timeout.** It runs in one transaction, gives way to upgrades and backups
  (D4), and the service is a oneshot that systemd stops at shutdown.
- **`backup_state` in `/meta` stays a constant** (BKP-UX-1).
- **Kubernetes has no bridge, so it gets no restore test, no backup alert and no backup metric.**
  The guide's commands are unchanged.

## Verification

All on this machine, against stubs and a throwaway PostgreSQL 16 database (`bkp3` in the shared test
container). No Docker Compose, systemd, real host or real API image was used.

### Host half (D1-D6)

`deploy/upgrade_restore_test_contract_test.sh` (new) uses its own fake docker, which fails any call it
does not know. It runs under the system `sh` and, by hand, under `dash` too. It covers:

- **A pass.** The newest verified dump of any kind is chosen and a dump without a manifest is passed
  over. The scratch database is `tunnex_drill_<stamp>` and is created by the restore's `\gexec`
  statement from the live database. It is dropped, and it is the only thing dropped. The live database
  is never dropped or renamed. The master key is checked through `backupctl verify`, and the
  fingerprint never reaches output or the index. The seven index keys are written in order and within
  the alphabet. The lock and the yield file are gone afterwards, and the process lowers its priority.
- **An explicit DUMP.** A dump with its manifest beside it is tested. A symbolic link and a dump
  without a manifest are refused before any docker call.
- **Every failure reason**, each with the scratch database dropped and exit 13:
  - `restore_failed`: pg_restore fails, or the database cannot be created while PostgreSQL is up.
  - `schema_mismatch`: an older version, a dirty schema, two rows, no `schema_migrations`.
  - `sanity_check_failed`: a core table is missing, or the check returns false.
  - `wrong_master_key`: exit 2 from verify, with no database created.
  - `manifest_refused`.
  - `database_unreachable`.
  - `backup_damaged`: the dump was changed, and no database is created.
  - `cleanup_failed`: the drop fails after the checks passed. The name is said, and the next run sweeps
    it.
- **The sweep.** It drops `tunnex_drill_<stamp>`. It keeps `tunnex_drill_evil`,
  `other_drill_<stamp>` and `tunnex_drill_<stamp>_x`, even though the fake database server returns
  them.
- **Skips**, which never replace the last result and create no database:
  - disk: too little free space, a live database larger than the free space, free space unknown, live
    size unknown;
  - the API is down;
  - an upgrade holds the lock (that lock is not touched);
  - there is no verified backup;
  - an external database, with no docker call at all;
  - `POSTGRES_DB` holds a quote, which is refused before any docker call.
- **An interrupt during pg_restore.** The scratch database is dropped, no result is recorded, and the
  lock is released.
- **The yield (D4).** A waiter's request during pg_restore stops the test, which drops the database
  and records `upgrade_running`. On the waiter's side, a backup that finds a restore test holding the
  lock asks it to stop. It runs once the test lets go, and is refused with its sentence when the test
  never lets go.
- **The scheduled run (D5).**
  - The first run tests.
  - Within the week the control plane is not even asked. Weekly is due after 7 days; monthly is not
    due after 7 days and is due after 30.
  - A setting that is `off`, unreadable (the API is down) or `garbage` (two lines) means no test and
    no record.
  - A failed test does not change the scheduled run's exit code or its backup, and is retried the
    next day.
  - A failed backup is not followed by a test.
  - With the schedule off and the test on, the test runs.
  - A busy lock is silent.
- **Carrying the keys forward.** The restore-test keys survive a later backup's index write.

Changes to existing host tests:

- `deploy/upgrade_backup_contract_test.sh`: the exact list of index keys gains the seven new keys,
  and the "nothing but the schedule was read" check ignores the restore test's own setting request.
- `deploy/upgrade_apply_contract_test.sh` gains two cases for the upgrade path of D4:
  - A restore test that lets go once asked: the upgrade asks, the yield file names `upgrade`, and the
    upgrade takes its backup and goes on.
  - A test that never lets go: the upgrade asks exactly once and fails within its own limit with its
    usual refusal. It takes no backup and leaves the lock alone.
- Unchanged and still passing: `upgrade_handoff_contract_test.sh`, `upgrade_runner_contract_test.sh`,
  `upgrade_contract_test.sh`, `install-version-provenance_test.sh`,
  `install-host-bootstrap_test.sh`, `host-files-image-contract_test.sh`,
  `edge-tls-contract_test.sh`, `signed-main-release-contract_test.sh` and
  `install-local-bundle_test.py`.
- Not run: `byodb-install-contract_test.sh`, which needs `docker compose config` (not allowed here).
  Its one assertion on `upgrade.sh` (`compose_up -d --wait --wait-timeout 900`) was checked by
  grep and still holds.
- The helper's exact SQL was run against the real PostgreSQL 16 test database (`bkp3`, read-only
  queries):
  - the schema check prints `1|263|false`, the form the helper expects;
  - the core-table check prints `t`;
  - the anchored sweep regex is valid;
  - `pg_database_size` and `df -Pk /var/lib/postgresql/data` in the container give plain numbers;
  - the terminate statement runs.

  No `_drill_` database was created there.
- `upgrade_backup_contract_test.sh` and the new test were also run with the helper under `dash`.

### API (D5, D6, D7, D9, D10, D13)

- `internal/backupschedule/restoretest_test.go`: the values; the default follows the schedule; a
  saved value wins; garbage counts as no row; a database error is an error.
- `cmd/backupctl/restore_test_setting_test.go`: exactly one line, against the real schema, with no
  row, with the schedule off, saved monthly, and garbage. An unreachable database is exit 1 with
  nothing on stdout and no address in the error. The schedule's output is unchanged.
- `internal/hostupgrade/restore_test_index_test.go`:
  - The keys are read, and an index without them has no record.
  - A failure is read together with a later skip.
  - Fourteen malformed or hostile inputs are dropped: no time, an unknown result, an unknown reason,
    a reason on a pass, paths and hidden names, a bad time, a duration out of range, an unknown skip,
    a skip older than the test, a repeated key.
  - `BackupIndex` reads without removing the request or staging files, still reports a dead run as
    failed, and is unavailable without a bridge and invalid for an oversized index.
- `db/backup_alerts_migration_integration_test.go`: 0262 up, with all five keys accepted in all four
  tables and `control_plane` in occurrences; down, where only the new rows are removed; and up again.
- `internal/alerts/backup_conditions_test.go`:
  - The keys are in the catalogue, and the one-off signal is outside the scanner's scope.
  - No bridge, an index never written and an unreadable index produce no snapshot, and the scanner
    resolves nothing.
  - Every failure reason has its instruction, and `upgrade_running` is not a failure.
  - Overdue at 36 hours, 9 days and 33 days on each side of the limit, never with the schedule off,
    and "never succeeded".
  - The baseline: a new install, a schedule turned on, an unchanged schedule that writes nothing more,
    and a garbage baseline that is replaced.
  - The timer off or unavailable, each with its command; never with the schedule off, never when the
    index does not say.
  - A failed restore test fires, stays through a later skip, and clears on a pass or with the setting
    off.
  - Only the deployment administrators' organizations receive alerts, a former one is resolved with
    its sentence, there are none without an administrator, and unreadable organizations are an error.
  - The four resolved sentences; no path in any alert; subjects of 500 characters or fewer.
  - The restore is announced once with its 24-hour end time and audited once; it is not announced
    late, and not without evidence.
- `internal/alerts/backup_conditions_postgres_test.go`, on the real schema:
  - Organization targeting excludes a customer's organization, a `helpdesk` membership, a deleted
    administrator and a deleted organization.
  - Two passes record one failed alert and one restore announcement.
  - The `backup.restored` audit row is written once, and the baseline row is written.
  - When the administrator moves to another organization, the old one's alert resolves with "Resolved:
    Backups are succeeding again." and the new organization gets it.
  - The announcement closes silently after 24 hours.
- `internal/http/host_backup_restore_test_handlers_test.go`:
  - The exact GET fields (setting, last test, skip), a pass without a reason, an index without the
    keys.
  - The PUT: validation, 503 without a bridge, refused for an anonymous caller, an organization owner
    and an unverified user.
  - Stored and audited once per change with the previous value, with no audit row for the value in
    effect.
  - It answers 200 with an unreadable index, and the default follows the schedule.
- `internal/http/host_backup_handlers_test.go`: the BKP-UX-1 exact bodies gain `restore_test`.
  `authwalk_test.go` gains a body for the new operation.
- `internal/metrics/backup_test.go`: the series and values; nothing with a path or a file name; a
  failed test is 0; no test means no success series and a timestamp of 0; no bridge emits nothing; an
  unreadable index emits only availability 0.

### Console (D10, D11, D12)

- `apps/web/test/bkpux3.test.tsx`:
  - The words: every reason and skip; the UTC date; failed with a later skip; none; off.
  - Settings, Backups:
    - A passed test after the schedule.
    - A failure as an alert, with what to do, the command and the newer skip.
    - Saving Off with its warning before it is saved; Save disabled until something changes; the
      line removed after a save.
    - A refusal said in place, with the choice kept.
    - Nothing shown on Kubernetes.
  - Alerts:
    - The five keys.
    - A backup row labelled Backups, linking to `/settings?section=backups`, with "What to do" in the
      detail.
    - The Backups group in the routing-policy signal picker.
  - The audit title "Restore test setting changed · Weekly → Off".
- `apps/web/test/bkpux1.test.tsx`: the fixture gains `restore_test`, and Daily's warning moves from 2
  days to 36 hours (D12).

### Review fixes (R1-R12), each with the test that holds it

- **R1, disk.** The space needed is now max(2 × dump, live size) + `max_wal_size` + 1 GB. Held by
  `deploy/upgrade_restore_test_contract_test.sh`:
  - skipped at 2,100,000 kB free, which leaves no room for the WAL and the margin;
  - skipped with `4GB` and with `2048MB`;
  - passes at 2,200,000 kB free;
  - an unreadable `max_wal_size` counts as 1 GB.

  Docs give the formula in plain words.
- **R2, one receiving organization (D9).** The default is the oldest organization a deployment
  administrator owns, the setting `backup_alert_org`, and a PUT that is audited and limited to
  organizations the caller administers.
  - `internal/alerts/backup_conditions_postgres_test.go` covers the creator-owner path: a tenant
    the operator created and owns later is not the default. An older organization owned by a
    non-administrator is not the default either. A change moves the alerts and closes the old
    organization's alerts with "Resolved: No longer reported here: …". The audit row carries both
    names. A deleted saved organization falls back to the default.
  - `internal/http/host_backup_restore_test_handlers_test.go` (`TestHostBackupAlertOrganization`)
    covers the default and a refusal for each of: an organization admin who is not a deployment
    administrator, an organization the caller does not belong to, a plain membership, and an unknown
    organization. It also checks one audit row per change, the GET after a change, and 503 without
    a bridge.
  - `apps/web/test/bkpux3.test.tsx` covers the section, a change, a refusal and the audit title.
- **R3, neutral resolution sentences.** `TestBackupResolutionSubject` has eleven cases:
  - proven recoveries: a success after a failure, a recent success, the timer on, a test passed;
  - neutral: the state reset without a success, the schedule off, the schedule changed, the test
    off;
  - neither resolved nor fired: a backup running after a failure, and an upgrade refusal.
- **R4, the down migration.** `db/backup_alerts_migration_integration_test.go` goes down with an
  attempted backup delivery (an attempt row) and one never attempted.
  - The attempted delivery is kept and ended as failed; the unattempted one is removed.
  - The constraint is `NOT VALID`, and a new backup delivery is still refused.
  - Up again works.
- **R5, renumbering.** The migration is renamed `0262_backup_alerts`. Every reference and the test
  are updated, and the test database was moved to version 262.
- **R6, the lock after a yield.** The pg_restore client's child closes fd 9. The contract test runs
  a yield in flock mode and checks that the lock can be taken while the fake client is still
  running. With the `exec 9>&-` removed, that check fails.
- **R7, yield edges.**
  - (a) A busy second test leaves a waiter's request in place.
  - (b) A waiting backup writes its request again after it was removed, and says so once.
  - (c) The upgrade's "test never lets go" case in `deploy/upgrade_apply_contract_test.sh` asks
    once and fails within its own loop (about 15 minutes in real time). D4 states the worst case.
- **R8, the timer advice.**
  - Timer off: "Turn it on … This alert clears after the next scheduled run."
  - No timer: install it, or have your own scheduler run `./upgrade.sh --backup` (not
    `--scheduled`) and set the schedule to Off.
  - `--install-backup-units` already writes the index (BKP-UX-1). Enabling the timer with systemctl
    alone is seen at the next scheduled run, as the docs say.
  - Held by `TestBackupScheduleNotRunningAlert` (the commands appear in the subject).
- **R9, metrics.** `internal/metrics/backup_test.go` covers:
  - an index never written emits only `available 0`;
  - no success or no test means no timestamp series;
  - an `upgrade_running` refusal is reported as idle;
  - `tunnex_backup_schedule_enabled` and `tunnex_backup_restore_test_enabled` are 1 or 0 from the
    settings, and absent when the settings cannot be read.

  The docs' rules use them.
- **R10, no index write without the lock.** A busy test leaves the index byte-for-byte unchanged
  (contract test). The pre-existing scheduled-backup pattern is noted above.
- **R11, the backup state.** A test leaves a stale `state=running` as it is (contract test).
- **R12, small items.**
  - (a) A dump stamped in the future is not tested.
  - (b) An external database is skipped in a scheduled run without asking the API.
  - (c) Bad identifiers are recorded as `identifiers_refused`, added to the Go, OpenAPI and console
    enums.
  - (d) D6 now says an unknown skip reason is dropped.
  - (e) Exit codes 0/13/1/2 are in the docs.
  - (f) The docs and D4 say the checksum step does not yield.
  - (g) The Alerts "Backups" link and "Open backups" are shown only to deployment administrators
    (`bkpux3.test.tsx`).

### Gates run

- `gofmt -l` on every changed Go file: clean.
- `GOOS=linux go vet ./...`, with and without `-tags enterprise`: clean.
- `go test -count=1 -p 1`, open and enterprise, all passing: `internal/hostupgrade`,
  `internal/backupschedule`, `internal/alerts`, `internal/metrics`, `cmd/backupctl`, `cmd/server`,
  `internal/api`, `db/sqlc`, `internal/session`, `internal/http`, `db`.
- Local Go is 1.27.5; the Makefile pins 1.26.12 in its container. Outside the embedded spec, the
  `api.gen.go` diff is additions only.
- Codegen, without Docker:
  - `oapi-codegen` v2.4.1 for `apps/api` and `apps/cli`;
  - `openapi-typescript` 7.4.4 for `packages/shared`;
  - `sqlc` v1.31.1 (adds only `SetBackupRestoreTest`).
- Web: the full vitest suite (299 files) and `tsc --noEmit` under `en_US.UTF-8`, clean.

### Not verified, owed before release

- **A real PostgreSQL restore.** The `CREATE DATABASE … \gexec` into `_drill_` and the
  terminate-then-drop on a busy drill database need a real database. So do `pg_database_size` and
  `df` inside the postgres container on the real image, and the timing of killing a `docker compose
  exec` client while its server backend runs.
- **A real systemd host.** One timer run where the test follows the backup, and an upgrade from the
  console started during a long test, which must stop the test and then run.
- **`backupctl restore-test-setting` in the built API image.**
- **The alerts and the metric against a running API with a host index.** That includes a webhook and
  e-mail delivery of a backup alert, and a Prometheus scrape of `127.0.0.1:9090`.
- **The console in a browser.**
