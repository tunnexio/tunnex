# BKP-UX-1: one command to back up, one to restore, and docs that match the code

Status: on `story/bkp-ux-1`, from `main` 648dba56. Not pushed.

## Why

Before filming tutorial 29 (Backup and restore), the operator flow was walked
through the code. On a single-host Compose install today:

- The only automatic backup is a side effect of an upgrade (`deploy/upgrade.sh`
  ~862-923). A manual backup is three commands plus a hash, and the documented
  commands do not work as written: `pg_dump "$DATABASE_URL"` cannot reach the
  `postgres` service from the host, the host may have no PostgreSQL tools, and
  `docker compose exec` needs `--env-file .env -f tunnex.yml`.
- The documented manual manifest omits `TUNNEX_BACKUP_DUMP_SHA256`, which the
  App Access restore requires.
- `backupctl manifest` records schema version 0 when it cannot read the
  database (`apps/api/cmd/backupctl/main.go` ~133-146). The manifest is written
  and accepted; it is refused only at restore time.
- There is no restore command for an install without App Access: the docs give
  a raw `pg_restore` and say nothing about stopping the API or starting it again.
- The docs say the control plane "will never mint" a master key. That is true
  for the Helm chart only. Compose creates `/var/lib/tunnex/secrets/master.key`
  in the `tunnex_secrets` volume on first boot (`apps/api/internal/secrets`), so
  a restore onto a fresh host fails `verify` with exit 2 unless the backup's
  key is put in place first, and no doc says how.
- `install.sh` never mentions the master key. Its closing summary lists `.env`,
  the dashboard and gateways only.
- The App Access restore runner prints one generic sentence for every refusal
  (`deploy/app-access/restore.py` ~267).
- The Helm example in the docs reads `{.data.key}` from `tunnex-master` and
  `deploy/tunnex-api`; the chart uses the key `master.key` in a Secret the
  operator names, and the Deployment is `api`.
- The console shows a finished upgrade's backup as bare file names, without the
  directory.

## Decisions

### D1. `./upgrade.sh --backup` takes a verified backup on demand

The backup block of the upgrade becomes a shell function in `upgrade.sh`. It is
used by the upgrade, with unchanged file names, status values and exit code 13,
and by a new mode:

```
./upgrade.sh --backup [--note TEXT]
```

The mode does what the upgrade does before it changes anything, and nothing
else: dump through `compose exec postgres` (or `preflight --database-dump` for
an external database), refuse an empty dump, check it with `pg_restore --list`
in the same container, compute the SHA256, write the manifest with
`TUNNEX_BACKUP_DUMP_SHA256`, and verify it with `backupctl verify
--dump-sha256`. Files go to `$DIR/backups` (or `TUNNEX_UPGRADE_BACKUP_DIR`),
mode 0700, named `tunnex-<UTC stamp>-manual.dump` and `.manifest.json`. It
prints both paths, the dump's size and the master key reminder of D2.

It does not verify or download a release, does not take the upgrade lock's
release steps, and does not change `.env`, images or containers. It refuses
while an upgrade is running.

Why `upgrade.sh`: it is the one host script every install already has, kept
current by every upgrade and signed with the release. A new script would need
new packaging in the image, the installer and the website's installer sync.

### D2. The master key is named where an operator looks

- `install.sh`'s closing summary gains one line: the key is in the
  `tunnex_secrets` volume, a backup is useless without it, and the command that
  copies it out (D3).
- `--backup` ends with the same reminder.
- The key never goes into the dump, the manifest or `$DIR/backups`.

### D3. `./upgrade.sh --export-key FILE` and the fresh-host restore

`--export-key FILE` copies `master.key` out of the API container to `FILE`,
mode 0600. It refuses a path inside the backups directory and an existing file.

Restore onto a fresh host is a documented order, not a new mechanism: install
the same release, put the backup's key into the secrets volume before the API
starts for the first time (or replace the auto-created one while the API is
stopped), then restore (D4). The docs give the exact commands.

### D4. `./upgrade.sh --restore DUMP --manifest-file MANIFEST`

For an install without App Access:

1. Refuse unless `--directory` (or the current directory) holds this install's
   `.env` and `tunnex.yml`, and the Compose project matches the running one.
2. Dry run by default: `backupctl verify --dump-sha256` against the running
   API. Key mismatch exits 2 and nothing is written. `--apply` is required to
   continue.
3. Stop `api` (and every service that writes the database).
4. `pg_restore --clean --if-exists --no-owner --single-transaction` through
   `compose exec postgres`.
5. Start the stack, run migrations forward as the API does at start, and wait
   for health.
6. Print what to check next (sign in, gateways).

With App Access present it refuses and prints the `app-access-restore.py`
command for this install, as the upgrade already does on failure. There is one
App Access restore runner, not two.

### D5. `backupctl manifest` refuses an unreadable schema

When the database cannot be read or the schema is dirty, `manifest` exits 1
with a sentence that says so, instead of writing schema 0.

### D6. The App Access restore names its refusal

`restore.py` prints the specific refusal reason (`RestoreError` text, never a
secret or a path inside a secret), followed by the existing guidance.

### D7. Docs match the code

`docs/backup-restore.md`, `docs/upgrade.md` and `deploy/app-access/README.md`:
the Compose key is created on first boot (Helm refuses); `--backup`,
`--export-key` and `--restore` replace the hand-written commands; the remaining
manual commands use `--env-file .env -f tunnex.yml` and `compose exec
postgres`; the manual manifest sets the SHA256; the Helm Secret key and
Deployment names are the chart's; `tunnex.yml` replaces `docker-compose.yml`.

### D8. The console shows where the backup is

The finished upgrade's Details show the backup directory with the file names.

### D9. Scheduled backups: on by default, chosen in Settings

The founder's instruction for this story: do what an enterprise product does,
and make it easy for the customer. A product that holds a company's access
policy takes its own backups, and the administrator chooses how often without
opening a terminal.

- The schedule is a deployment setting, changed in Settings, Backups, by a
  deployment administrator: **Off, Daily, Weekly or Monthly**, and how many
  scheduled backups to keep. A new install and an upgraded one start at
  **Daily, keep 7**. Changing it is in the audit log.
- Turning it off is allowed and said plainly: "No backup will be taken
  automatically. Take one before every change you could not undo."
- Mechanism: `install.sh` installs `tunnex-backup.service` and
  `tunnex-backup.timer` beside the upgrade runner units; an upgrade to this
  release adopts them through the privileged copy step that updates the helper.
  The timer fires once a day at a randomised time and runs
  `upgrade.sh --backup --scheduled`. That run asks the control plane for the
  setting (`backupctl schedule`, which prints `schedule=` and `keep=`) and
  decides: Off does nothing; Daily backs up; Weekly backs up when the newest
  scheduled backup is 7 days old or more; Monthly when it is 30 days old or
  more. The console never runs `systemctl`, and the API never writes host
  configuration.
- If the setting cannot be read (the API is down), the run takes the backup:
  the failure that matters is having none.
- A scheduled run is skipped while an upgrade or a restore is running.
- Where the timer is missing or disabled on the server (no systemd, private
  local bundle, an operator disabled it), the index says so and the console
  says that the schedule is set but nothing on the server runs it, with the
  command `systemctl enable --now tunnex-backup.timer`.

### D10. Scheduled backups are pruned to the number kept; nothing else is deleted

- After a successful scheduled backup, scheduled backups beyond the newest
  `keep` (the setting; 1 to 90; default 7) are deleted, dump and manifest
  together. `TUNNEX_BACKUP_KEEP` in `.env` is only the fallback when the
  setting cannot be read.
- Manual and pre-upgrade backups are never deleted by the product.
- Before dumping, a backup refuses with `disk_space_low` when the backups
  filesystem has less free space than twice the size of the newest dump (or
  256 MB when there is none). A full disk must not be how an operator learns
  that backups exist.

### D11. The host tells the control plane what backups exist

The API container cannot see the backups directory, and must not: it would be a
way to read the database from the network. The host writes an index instead,
into the status directory the API already mounts read-only.

`upgrade-state/status/backups`, written atomically (`.next` then `mv`), mode
0644, after every backup attempt (manual, scheduled, pre-upgrade), every prune
and every restore. Lines are `key=value`; values match
`[A-Za-z0-9:_.+Z/-]*`:

```
dir=/opt/tunnex/backups
timer=on                  # on | off | unavailable (the systemd timer on this server)
schedule=daily            # what the last scheduled run read: off | daily | weekly | monthly
keep=7
state=idle                # idle | running | failed
reason_code=              # set when state=failed
updated_at=2026-12-13T10:00:00Z
last_success_at=2026-12-13T10:00:00Z
last_failure_at=
last_failure_reason=
item=tunnex-20261213T100000Z-scheduled.dump|scheduled|2026-12-13T10:00:00Z|18234511|verified
```

- `item` repeats, newest first, at most 20. The third field of the file name
  gives the kind: `manual`, `scheduled`, or a request id (kind `pre_upgrade`).
- Failure reason codes: `backup_failed`, `backup_empty`,
  `backup_verification_failed`, `disk_space_low`, `database_unreachable`,
  `upgrade_running`.
- No path other than `dir`, no host name, no secret, no key fingerprint.

"Back up now" from the console uses the same bridge as the upgrade: the API
writes `upgrade-state/requests/backup-request` with `request_id`,
`requested_by` and `created_at` (the upgrade request's character set, at most
4096 bytes), a second systemd path unit starts the runner, and the runner runs
`upgrade.sh --backup` and removes the request. The request carries no
parameter: it cannot name a file, a directory or a command.

API, for a deployment administrator (the authorisation of `GET
/api/v1/admin/upgrade`):

- `GET /api/v1/admin/backups` returns `available`, `directory`, `schedule`
  and `keep` (the setting, from the database), `timer` (`on`, `off`,
  `unavailable`, from the index), `state`, `reason_code`, `last_success_at`,
  `last_failure` (`at`, `reason_code`), and `items` (`name`, `kind`,
  `taken_at`, `size_bytes`, `verified`).
- `PUT /api/v1/admin/backups/schedule` with `schedule` (`off`, `daily`,
  `weekly`, `monthly`) and `keep` (1 to 90) saves the setting and returns the
  same body as the GET. It is recorded in the audit log.
- `POST /api/v1/admin/backups` asks for a backup now: 202 with the same body;
  409 `backup_running` or `upgrade_running`; 429 `rate_limited` (one request in
  ten minutes for the deployment); 503 `host_backup_unavailable`. It is
  recorded in the audit log.
- There is no download, no restore and no delete in the API.

### D12. Settings has a Backups section

Under Settings, Installation: "Backups".

- The schedule: Off, Daily, Weekly, Monthly, and how many to keep, with Save.
  Off shows its warning before it is saved.
- One line of state: "Last verified backup: 3 hours ago", or a warning when
  the newest verified backup is older than the schedule allows (2 days for
  Daily, 9 for Weekly, 33 for Monthly), or "The last backup failed: <sentence
  for the reason>", or "Scheduled backups are off.", or that the schedule is
  set and the server's timer is not running.
- Where they are (`directory`), how many scheduled ones are kept, and the list:
  time, kind (Scheduled, Manual, Before upgrade), size.
- "Back up now", with progress and the result in place.
- The master key, said once and plainly: a backup cannot be restored without
  it, it is not in the backup, and the command that exports it, to copy.
- "Restore" is not a button. The section shows the command and links to the
  guide: a restore replaces the database and belongs on the server, in front
  of the person doing it.
- Without the host bridge the section explains what is unavailable and shows
  the command line.

## Found and not changed here

- No API or console button to take, list or download backups: downloading the
  dump from the browser is a way to take the database off the server.
- Manual and pre-upgrade backups are never pruned; the docs say how.
- Redis is not backed up; sessions are recreated by signing in again.
- Kubernetes: no CronJob in the chart; the guide gives the commands.
- No alert rule for a stale or failed backup; the Settings section says it.
- `backup_state` in `/meta` stays a constant.
- Copying backups off the host is the operator's.

## Verification

To be filled in: tests next to the existing ones
(`deploy/upgrade_contract_test.sh`, `deploy/upgrade_apply_contract_test.sh`,
`deploy/app-access/tests/test_restore.py`, `apps/api/cmd/backupctl`), and a walk
on an isolated Compose stack: install, enroll a gateway, back up, restore on a
second host with the key, gateway reconnects.

Console (D8, D12): `apps/web/test/bkpux1.test.tsx` and two wiring tests in
`apps/web/test/settingswiring.test.tsx`. They cover each state of the status
line (fresh, older than 48 hours, never taken, failed with each reason,
timer off, no runner, nothing written yet, unreadable with Retry), the list
(kind labels, size, age, newest first, not verified), "Back up now" (accepted
and followed to the new item, runner that starts late, runner that never
starts, failure said once in the status line, 409 `backup_running`, 409
`upgrade_running`, 429 without a Retry button, 503, API unreachable, disabled
during a backup and during an upgrade), the section without the host bridge,
the master key note and its command, no restore button and no download link,
the section hidden from and never read for anyone who is not a deployment
administrator, and the finished upgrade's Details with the directory, without
it when the backups call fails, and no backups read while Details is closed.
Run under `en_US.UTF-8` with `tsc --noEmit` clean. Not yet seen in a browser
against a real host: that is part of the walk above.
