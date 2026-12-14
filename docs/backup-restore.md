# Backup and restore

A Tunnex control-plane backup is **two artifacts, and you must keep both**:

1. **A PostgreSQL dump** — every organization, policy, device, node, audit row, and the *sealed* secret
   material (the agent CA private key, the OpenVPN CA and profile keys, MFA secrets, SSO client secrets, and
   every Vault password and API key with all of its saved versions).
2. **The master key** — a 32-byte secret, held *outside* the backup, which is the only thing that can decrypt
   the sealed material in that dump.

**The master key is deliberately NOT inside the backup.** A backup carrying its own key is equivalent to no
encryption at rest for anyone who obtains the file — and backups are the most-copied, least-guarded artifact
in a deployment: offsite storage, object buckets, a laptop. The whole reason the material is sealed is that
possessing the database is not enough.

## What happens if you lose one

Stated plainly, because this is the sentence that decides whether people actually store the key separately:

| lost | consequence |
|---|---|
| **The dump** | Restore from an older one. You lose whatever changed in between — nothing is unrecoverable. |
| **The master key** | **The sealed material is unrecoverable.** The agent CA cannot be read, so no certificate can ever again be issued that your enrolled gateways will trust: **the whole fleet must re-enroll.** Devices must be re-issued. MFA enrolments, SSO client secrets and OpenVPN profiles are all lost. **Every Vault secret, personal and shared, in every version, is lost**: the titles and usernames survive, the passwords and API keys do not, and each must be re-entered from its source. |

Back the key up separately, and to somewhere the database backup does not also live.

The master key has **no rotation today**: there is one key, and every sealed value (Vault included) is sealed
under it. Rotating it would mean re-sealing every sealed column; that is tracked as separate future work
(VAULT-UX-1 V14, `DEFERRAL-REGISTER.md`). Until then, protect the key as a long-lived secret.

## What a backup does *not* contain — and why that is a good property

**Gateway and device private keys are never in the control plane at all.** A gateway generates its own
WireGuard key and keeps it; the CP stores only public keys. Devices are the same — there is deliberately no
private-key column in the schema.

So a CP backup restores the *control plane's* state, not the *fleet's* secrets — and it does not need to,
because the fleet's secrets never left the fleet. The adjacent recovery stories are separate and simple:

- **A lost gateway**: re-enroll it (one pasted command). It generates a fresh key; the CP re-issues its
  certificate. Nothing needs restoring.
- **A lost device**: the user re-enrolls it the same way.

This is why an earlier plan item calling for "node-agent state (WG private keys on each gateway)" in the
backup was struck: a backup cannot carry what the control plane structurally never holds, and promising it
would be a recovery claim the artifact could not honour.

## Where the master key is

**Docker Compose (the installer).** The control plane creates the key the first time it starts. It is the
file `/var/lib/tunnex/secrets/master.key` inside the API container, stored in the `tunnex_secrets` Docker
volume. Nobody chose it and nobody has a copy until you export it:

```bash
cd /opt/tunnex            # your installation directory: it holds .env and tunnex.yml
./upgrade.sh --export-key /root/tunnex-master.key
```

You see:

```
master key written to /root/tunnex-master.key (mode 0600)
  Move it off this server and keep it somewhere the backups are not.
```

The command refuses a file that already exists and any path inside the backups directory. Export the key
once. It does not change between backups.

**Kubernetes (the Helm chart).** The chart never creates a key. You create the Secret before installing and
name it in `masterKey.existingSecret`. The key inside that Secret is `master.key`. To copy it out:

```bash
kubectl -n NAMESPACE get secret SECRET_NAME -o jsonpath='{.data.master\.key}' | base64 -d > tunnex-master.key
```

## Taking a backup

### Docker Compose

One verified backup is taken automatically. How often is a setting: **Settings, Backups** in the console
offers Off, Daily, Weekly and Monthly, and how many scheduled backups to keep. A new installation starts at
Daily, keep 7. The same page lists the backups and has **Back up now**.

To take one from the server:

```bash
cd /opt/tunnex
./upgrade.sh --backup
./upgrade.sh --backup --note "before the firewall change"    # the note is stored in the manifest
```

You see:

```
backing up the database to /opt/tunnex/backups
backup complete and verified
  dump:     /opt/tunnex/backups/tunnex-20261213T100000Z-manual.dump (17.4 MB)
  manifest: /opt/tunnex/backups/tunnex-20261213T100000Z-manual.manifest.json
The master key is not in this backup, and the backup cannot be restored without it.
```

What the command does, in order:

1. Refuses if the backups filesystem has less free space than twice the newest dump (256 MB when there is
   none yet).
2. Dumps the database from inside the `postgres` container. The server needs no PostgreSQL tools. With an
   external database the dump goes through the API's own connection.
3. Refuses an empty dump and checks the archive with `pg_restore --list`.
4. Computes the SHA256 of the dump and writes the manifest bound to it.
5. Verifies the manifest with `backupctl verify --dump-sha256`.

If any step fails, no backup is kept and the command exits 13 with the reason. It changes nothing else: no
release is checked, no image is pulled, `.env` and the containers are untouched. It refuses while an upgrade
or a restore is running.

Files are in `backups/` under the installation directory, mode 0700, owned by the user that ran the command
(root for scheduled and console backups, so run the command with `sudo` on such a server):

| file name ends in | taken by | deleted by Tunnex |
|---|---|---|
| `-scheduled.dump` | the daily timer | yes, beyond the number kept in Settings |
| `-manual.dump` | `./upgrade.sh --backup` or **Back up now** | never |
| `-<id>.dump` | an upgrade, before it changes anything; the id is the console's request id, or a new one for an upgrade run from the command line. The console shows it as **Before upgrade** | never |
| `-prerestore.dump` | a restore, before it changes anything (the database as it was) | never |

Each dump has a `.manifest.json` with the same name. Keep the pair together. Delete old manual and
pre-upgrade backups yourself, both files at once.

Copy backups off the server. A backup on the disk it protects does not survive that disk. Tunnex can do
this for you: see "Copying backups to the cloud".

### How the schedule works

`install.sh` installs a systemd timer, `tunnex-backup.timer`. An upgrade to this release adds it to an
existing server. It fires once a day at a random time between 02:00 and 05:00 and runs
`upgrade.sh --backup --scheduled`. That run asks the control plane for the setting and then:

- **Off**: takes no backup.
- **Daily**: takes one.
- **Weekly**: takes one when the newest scheduled backup is 7 days old or more.
- **Monthly**: takes one when it is 30 days old or more.

If the setting cannot be read, for example because the API is down, the backup is taken and no older backup
is deleted in that run. A scheduled run is skipped while an upgrade or a restore is running.

While a backup runs, the server refreshes its status about once a minute, so the console can tell a long
backup from one that died.

Change the schedule in Settings, Backups. Do not edit the timer.

If the console says that nothing on the server runs the schedule, look at which case it is:

- **The timer was disabled.** Turn it back on:

  ```bash
  sudo systemctl enable --now tunnex-backup.timer
  systemctl list-timers tunnex-backup.timer      # shows the next run
  ```

- **The server has no backup timer.** This is a server that was upgraded from the command line by a user
  other than root, or installed before this release. Install the timer and the **Back up now** watcher:

  ```bash
  cd /opt/tunnex
  sudo ./upgrade.sh --install-backup-units
  ```

  It must run as root. It first brings the root-owned copies of the helper and the runner in
  `/usr/local/lib/tunnex` up to date (the runner is copied out of the running API container, so the control
  plane must be up), then writes the units. It never re-enables a timer you disabled. It refuses on a server
  that has no dashboard upgrade runner. An upgrade run as root, from the console or with
  `sudo ./upgrade.sh --apply`, does the same on its own.

A server without systemd and a private local bundle have no timer. `./upgrade.sh --backup` works there; run
it from your own scheduler.

### Kubernetes

The chart has no backup job. Run these from a machine with `kubectl`. `NAMESPACE` is where you installed the
chart; the Deployment is `api`.

```bash
# 1. The dump, through the API's own database connection.
kubectl -n NAMESPACE exec deploy/api -- preflight --database-dump > tunnex.dump
SHA=$(sha256sum tunnex.dump | cut -d' ' -f1)
# 2. The manifest, bound to that dump.
kubectl -n NAMESPACE exec deploy/api -- env TUNNEX_BACKUP_DUMP_SHA256="$SHA" backupctl manifest manual > tunnex.manifest.json
# 3. Verify it. This must print "ok".
kubectl -n NAMESPACE exec -i deploy/api -- backupctl verify --dump-sha256 "$SHA" < tunnex.manifest.json
```

`backupctl manifest` exits 1 and writes no manifest when it cannot read the schema version of the database.

### By hand on Compose

`./upgrade.sh --backup` is these commands. Use them only if you cannot use the helper. Run them in the
installation directory.

```bash
C="docker compose --env-file .env -f tunnex.yml"
$C exec -T postgres sh -c 'pg_dump --format=custom --no-owner --username "$POSTGRES_USER" "$POSTGRES_DB"' > tunnex.dump
$C exec -T postgres pg_restore --list < tunnex.dump > /dev/null
SHA=$(sha256sum tunnex.dump | cut -d' ' -f1)
$C exec -T -e TUNNEX_BACKUP_DUMP_SHA256="$SHA" api backupctl manifest manual > tunnex.manifest.json
$C exec -T api backupctl verify --dump-sha256 "$SHA" < tunnex.manifest.json
```

A manifest written without `TUNNEX_BACKUP_DUMP_SHA256` is not bound to its dump, and the restore commands
below refuse it.

The manifest is small and contains **no secret material**. It carries a *keyed fingerprint* of the master
key: an HMAC, never the key and not reversible to it. Its job is to answer one question at restore time: is
the key this control plane holds the key this backup was made with?

## Copying backups to the cloud

A backup on the disk it protects does not survive that disk. Tunnex can copy every verified backup to
storage you already run: **Amazon S3** (or an S3-compatible service such as MinIO, Ceph or Wasabi), **Google
Cloud Storage**, or **Azure Blob Storage**. It is off until you set a destination, and nothing else depends on
it: with no destination, or with the storage down, backups work exactly as described above.

### What is copied, and what is encrypted

After a backup is taken and verified (manual, scheduled, or **Back up now**), the server copies its dump and
its manifest. Up to three backups not yet copied go in one run, newest first, so pre-upgrade and pre-restore
backups, and backups taken while the storage was down, follow with the next backup. A copy never fails the
backup and never holds up an upgrade, a restore or the next backup.

Every file is **encrypted on the server before it is sent**, with AES-256-GCM and a key derived from the
master key (HKDF-SHA256 with a random salt per file, bound to the file's name). The storage provider cannot
read the copies, cannot change them without that being detected, and cannot swap one for another.

**Without the master key the cloud copies are unreadable.** The master key is never uploaded, and nothing in
the cloud identifies it. Keep the exported key (see "Where the master key is") somewhere other than the
bucket.

| | in the cloud |
|---|---|
| the database dump | encrypted |
| the manifest (with its keyed fingerprint of the master key) | encrypted |
| the master key | never sent |
| file names (when the backup was taken and its kind), sizes, upload times | visible to the provider |
| the destination's credentials | never sent anywhere; stored in the database sealed with the master key, never shown again in the console |

Objects are named `<prefix>/tunnex-<time>-<kind>.dump.enc` and `….manifest.json.enc`. Files larger than
16 MiB are sent in parts (multipart upload on S3 and Google Cloud Storage, blocks on Azure); a copy can be
up to 156 GiB.

### Set it up

In **Settings, Backups, Cloud copy**, choose **Set up cloud copies**, choose the provider, fill in the
destination and **Test connection**. Give the copies a prefix of their own (the form starts with
`tunnex-backups`; an empty prefix is refused), so nothing else in the bucket is listed or touched. The test:

- writes a small object under `<prefix>/.tunnex-probe/`, reads it back and deletes it. If Tunnex may not delete
  (the least-privilege setup below), the test still passes and says so; the small test object then stays;
- with lock days set, also writes an object locked for **one day**, named
  `<prefix>/.tunnex-probe-locked-YYYYMMDD-…`. It cannot be deleted before the next day; a lifecycle rule (or
  you) can remove it then. If the bucket refuses it, the test says what is missing: Object Lock on the S3 bucket,
  version-level immutability on the Azure container, or the `s3:PutObjectRetention` permission;
- creates a multipart upload and aborts it at once (on Azure, stages one block and never commits it), because
  copies larger than 16 MiB need that. If it is refused, the test names the missing permission.

Only when all of that worked does it say the destination works. Then **Save**. The next verified backup is
copied. Six tests a minute are allowed for the whole server.

The secret is write-only: the console never shows it again. It is kept when you change keep in the cloud or
lower lock days. If you change the provider, endpoint, bucket, region, prefix, access key or account name, or
**raise** lock days, type the secret again: stored credentials are never sent to a destination they were not
typed for, and a longer lock is confirmed by the person who holds the secret.

The endpoint must be `https://`. Addresses in the link-local range (169.254.0.0/16 and fe80::/10, where cloud
metadata services live), unspecified and multicast addresses are refused, both as typed and wherever a name
resolves to when the connection is made. Redirects are never followed.

If the bucket encrypts with a customer-managed KMS key (SSE-KMS), the access key also needs `kms:GenerateDataKey`
and `kms:Decrypt` on that key. The copies are encrypted by Tunnex before they are sent either way.

Each change and each test is in the audit log (**Cloud copy destination changed**, **Cloud copy destination
tested**), without the secret, the endpoint or the bucket.

#### Amazon S3 and S3-compatible services

- Endpoint: `https://s3.REGION.amazonaws.com` (filled in), or your service's address.
- Bucket, region, a prefix of their own, an access key id and its secret.

The least-privilege policy for the access key (replace `acme-backups` and `tunnex-backups`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "ListTheCopies", "Effect": "Allow", "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::acme-backups", "Condition": { "StringLike": { "s3:prefix": ["tunnex-backups/*"] } } },
    { "Sid": "WriteAndReadTheCopies", "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::acme-backups/tunnex-backups/*" }
  ]
}
```

- With **lock days**, add `s3:PutObjectRetention` to the second statement.
- With **keep in the cloud**, add `s3:DeleteObject`. Without it Tunnex never deletes anything.
- Add a lifecycle rule to the bucket that aborts incomplete multipart uploads after 7 days, so an upload
  interrupted by a restart leaves no parts behind.

#### Google Cloud Storage

Tunnex uses the bucket through its S3-compatible XML API with an HMAC key.

- Endpoint: `https://storage.googleapis.com` (filled in). Region: leave it empty.
- Create a service account for the backups, give it on the bucket only the permissions
  `storage.objects.create`, `storage.objects.get`, `storage.objects.list`, `storage.multipartUploads.create`
  and `storage.multipartUploads.abort` (a custom role), and create an HMAC key for it (Cloud Storage,
  Settings, Interoperability). With **keep in the cloud**, add `storage.objects.delete`.
- Google Cloud Storage cannot lock each object through this connection, so **lock days** is not offered.
  Give the bucket a retention policy instead: every object then cannot be deleted or replaced until it is
  that old. A locked retention policy (Bucket Lock) cannot be shortened by anyone.

#### Azure Blob Storage

- Endpoint: `https://ACCOUNT.blob.core.windows.net` (filled in), the container, the storage account name and
  one of its access keys.
- An account key gives full access to the storage account, so use a **storage account for the backups
  only**. Shared access signatures and Microsoft Entra ID are not supported for cloud copies.
- For **lock days**, turn on versioning and version-level immutability support on the container. Each copy is
  then written with a **locked** immutability policy until the date. An account key can remove an unlocked
  policy, so a locked one is the only lock that protects the copies from someone holding Tunnex's key; nobody,
  including you, can delete or shorten it before the date. Choose lock days accordingly.

### Lock days

With lock days set (at most 365), each copy is written so that it cannot be deleted or replaced until that many
days have passed, by anyone holding the credentials Tunnex uses. This protects the copies from an attacker who
takes over the server. Raising lock days asks for the secret again and, in the console, for a confirmation that
shows the date the newest copy would unlock. Lowering needs neither; copies already written keep their lock.

- **S3**: Object Lock retention in governance mode. The bucket must have Object Lock turned on; without it
  the copy fails and the console says so. Governance mode protects against Tunnex's credentials, which have
  no bypass permission, and still lets the bucket's owner remove a lock set by mistake. For a regulatory
  write-once requirement, give the bucket a default retention in compliance mode.
- **Azure**: a version-level immutability policy per copy (see above).
- **Google Cloud Storage**: use the bucket retention policy.

### Keep in the cloud

Off (0) by default: Tunnex never deletes from the cloud. Set a number to keep only the newest scheduled copies
this server made; older scheduled copies it made are deleted after each successful copy, dump and manifest
together. Manual, pre-upgrade and pre-restore copies, and anything else in the bucket, are never deleted. A
copy the storage refuses to delete (a locked copy) is left alone, and that is not an error. Lock days longer
than the time a copy is kept means copies stay until their lock ends; the storage's lifecycle rules can then
remove them.

The server remembers which copies it made, for one destination. When the destination changes (another
provider, endpoint, bucket or prefix), it starts again: the backups on the server are copied to the new
destination, and none reads "In the cloud" until it is. A backup fetched from the cloud (below) is never
counted as this server's copy: it is not copied back and keep in the cloud never deletes it. So a new server
restored from the cloud deletes only the copies it makes itself, never the old server's.

A copy can be cut short: an upgrade stops a running copy before it recreates the API container, and a restore
or a restart of the API ends it too. The copy is then recorded as failed (`cloud_failed`) and the next backup
tries again. The parts an interrupted multipart upload left are removed by the lifecycle rule that aborts
incomplete multipart uploads (see the S3 policy above); Azure discards uncommitted blocks after seven days. A
request from the console (an upgrade, or **Back up now**) while a copy runs in the console's runner makes the
copy stop at once without counting as a failure.

### When a copy fails

The backup on the server is kept, the console says why in **Settings, Backups, Cloud copy**, and the next
backup tries again. The list of backups says which ones are in the cloud. The reasons:

| reason | what to do |
|---|---|
| `cloud_denied` | The storage refused the credentials. Check the key and its permissions, then **Test connection**. |
| `cloud_not_found` | No such bucket or container. Check its name and the endpoint. |
| `cloud_unreachable` | The storage could not be reached. Check the endpoint and the server's outbound network. |
| `cloud_too_large` | The backup is larger than 156 GiB. |
| `cloud_integrity_failed` | The copy did not arrive whole. The next backup tries again. |
| `cloud_failed` | Any other refusal, or a copy that was stopped; with lock days on S3, check that the bucket has Object Lock turned on. |
| `cloud_destination_invalid` | The saved destination is no longer valid. Open **Change destination** and save it again. |
| `cloud_too_many_objects` | More than 10 000 objects under the prefix. Give the copies a prefix of their own. |

### Restore from the cloud, on the same server

```bash
cd /opt/tunnex
./upgrade.sh --list-cloud                      # the complete backups in the cloud, newest first
./upgrade.sh --fetch tunnex-20261213T020000Z-scheduled.dump
```

`--fetch` downloads the manifest and the dump into the backups directory, decrypts them, checks that the dump
is the one its manifest names, and only then puts them in place. It changes nothing else, refuses a backup
that is already in the directory, and prints the restore command. The restore is the one above ("Docker
Compose, same server"), with its dry run, its key check and its safety backup. A fetched scheduled backup is
an old one: restore it before the next scheduled backup, which prunes scheduled backups beyond the number
kept.

### Restore on a new server from the cloud

A new server has the backup's master key only if you put it there, and has no destination in its empty
database. Give the destination in a file.

```bash
# 1. Install the same release the backup came from, or a newer one, and put the backup's master key in
#    place ("Restore on a new server", steps 1 and 2).
cd /opt/tunnex
# 2. The destination, in a file only root can read. The console's Cloud copy part shows this file for your
#    destination; put the secret in.
umask 077
cat > /root/tunnex-backup-destination.json <<'JSON'
{
  "provider": "s3",
  "endpoint": "https://s3.eu-west-1.amazonaws.com",
  "bucket": "acme-backups",
  "region": "eu-west-1",
  "prefix": "tunnex-backups",
  "access_key_id": "AKIA…",
  "secret_access_key": "…"
}
JSON
# 3. List, fetch, then restore. --no-safety-backup: the empty database of the new installation is not
#    worth keeping.
./upgrade.sh --list-cloud --destination-file /root/tunnex-backup-destination.json
./upgrade.sh --fetch tunnex-20261213T020000Z-scheduled.dump --destination-file /root/tunnex-backup-destination.json
./upgrade.sh --restore backups/tunnex-20261213T020000Z-scheduled.dump \
  --manifest-file backups/tunnex-20261213T020000Z-scheduled.manifest.json
./upgrade.sh --restore backups/tunnex-20261213T020000Z-scheduled.dump \
  --manifest-file backups/tunnex-20261213T020000Z-scheduled.manifest.json --apply --no-safety-backup
# 4. Remove the file. The restored database has the destination again, so copies go on.
rm /root/tunnex-backup-destination.json
```

For Google Cloud Storage the file has `"provider": "gcs"` and no region; for Azure, `"provider": "azure"`,
`"account_name"` and `"account_key"` instead of the access keys. The file must belong to the user running the
command and be readable by nobody else (`chmod 600`), and it is at most 16 KiB. It is passed to `backupctl`
on standard input only: never on a command line, in the environment or in a log.

If `--fetch` exits 2, the master key on this server is not the one the copy was made with. Nothing was
written; put the right key in place and run it again. Exit 64 means the name is not a backup name (copy it
from `--list-cloud`); exit 1 is any other refusal, with the reason. A fetch that stops receiving data for two
minutes ends as `cloud_unreachable`. The fetch works with the API stopped: it then runs `backupctl` in a one-off
container of the API image.

Kubernetes has no cloud copy in the chart; copy the dump and manifest with your own tools.

## Proving that backups restore

A backup that has never been restored is a hope. The server proves its newest verified backup restores by
restoring it into a temporary database, checking it and removing it (BKP-UX-3).

### What the restore test does

1. Takes the same lock as backups, upgrades and restores. It is skipped while one of them runs.
2. Removes temporary test databases a killed test left behind (`<POSTGRES_DB>_drill_<time>`, nothing else).
3. Picks the newest verified backup in the backups directory, of any kind (scheduled, manual, before
   upgrade, before restore), checks that the file still has the checksum recorded when it was taken, and that
   this server's master key is the one the backup was taken with.
4. Checks free space in the database's own volume. It needs room for a full copy of the database (the
   larger of twice the dump and the size of the live database), plus the write-ahead log PostgreSQL keeps
   for that one transaction (the database's `max_wal_size`, 1 GB by default, read from the database), plus
   1 GB for index builds that spill to disk. If there is not that much, or the free space or the live size
   cannot be told, the test is skipped: a full volume would stop the live database.
5. Creates a new database `<POSTGRES_DB>_drill_<time>` with the live database's owner, encoding and locale,
   and restores the dump into it in one transaction, over one connection.
6. Checks that the restored schema is the version the backup recorded and is clean, and that the core tables
   (organizations, users, memberships, settings) are there and readable.
7. Drops the temporary database, always: after a pass, after a failure and after an interrupt. Only a database
   named like a test database is ever dropped, and the name is checked again just before the drop.

The live database is never renamed, written, locked for long or dropped. It is not stopped either: the API
keeps serving while the test runs.

### When it runs

**Settings, Backups, Restore test**: Off, Weekly (the default while scheduled backups are on) or Monthly. It
runs after the daily scheduled backup, when that run ended well and a test is due: no test yet, the last one
is a week (Weekly) or 30 days (Monthly) old, or the last one failed (a failure is tried again the next day).
A backup that failed is not followed by a test. If the setting cannot be read (the API is down), there is no
test that day. With a cloud copy destination set, the copy of the new backup goes first and the test starts
when the copy has ended, so the two never compete for the disk; a copy that an upgrade stopped is not
followed by a test that day.

To run one now, on the server, in the installation directory:

```bash
./upgrade.sh --restore-test                   # the newest verified backup
./upgrade.sh --restore-test /path/to/tunnex-…dump   # that dump; its .manifest.json must be beside it
```

It exits 0 when the test passed, 13 when it failed or could not run (it says why), 1 when the directory is
not a Tunnex installation, and 2 for a wrong option.

### What it costs

Disk: a full copy of the database, plus up to `max_wal_size` of write-ahead log, plus whatever index builds
spill, for the minutes the test runs; all of it is released when the temporary database is dropped. Load: one
database connection and one transaction. The test lowers the priority of its own host processes; the work
itself runs in the database server, which the host cannot lower.

Before the restore starts, the test reads the whole dump once to check its checksum. That step does not
stop for an upgrade, so on a very large dump an upgrade may wait for it.

**An upgrade, a backup or a restore always goes first.** When one of them finds a test running, it asks the
test to stop. The test stops within seconds, removes its temporary database and records "skipped". An upgrade
is never failed by a restore test. A `--fetch` from the cloud is treated the same way, and the test records
it as a backup running.

### What the results mean

Settings, Backups shows "Last restore test: passed on 13 December 2026 (UTC) (backup tunnex-…dump)." or the
failure and what to do:

| Result | What it means | What to do |
| --- | --- | --- |
| `backup_damaged` | The file changed since it was taken. | Take a new backup; find out what changed the file. |
| `wrong_master_key` | This server's master key is not the one the backup was taken with. | Put back the key the server had when the backup was taken, or take a new backup now. |
| `manifest_refused` | The manifest does not match the dump or is damaged. | Take a new backup. |
| `restore_failed` | PostgreSQL could not restore the dump. | Take a new backup; run `./upgrade.sh --restore-test` to see the detail. |
| `schema_mismatch` | The restored schema is not the version the backup recorded. | Take a new backup. |
| `sanity_check_failed` | Core tables are missing from the restored database. | Take a new backup. |
| `cleanup_failed` | The temporary database could not be removed. | Run `./upgrade.sh --restore-test` again: it removes leftovers first. |
| `database_unreachable` | The database could not be reached. | Check the postgres service. |

A test that could not run is "skipped": no verified backup, an external database, not enough disk space, an
upgrade, backup or restore running, or the API not running. A skip never replaces the last result.

**External database**: not available. The test would have to create a database on your database server.
Restore a backup into a scratch database there with your own tools from time to time.

**Kubernetes**: not available; the chart has no host bridge.

## Alerts and monitoring

### Backup alerts

Five signals appear in **Alerts** with no setup:

| Signal | When | Severity | Ends when |
| --- | --- | --- | --- |
| Backup failed (`backup.failed`) | The last backup failed. | warning | A backup succeeds. |
| Backups overdue (`backup.overdue`) | No backup has succeeded for longer than the schedule allows: Daily 36 hours, Weekly 9 days, Monthly 33 days. | critical | A backup succeeds, or the schedule is turned off. |
| Backup schedule not running on the server (`backup.schedule_not_running`) | Backups are scheduled and the server's timer is off or missing. | warning | The timer is on again (seen at the next scheduled run, or at once after `sudo ./upgrade.sh --install-backup-units`), or the schedule is turned off. |
| Restore test failed (`backup.restore_test_failed`) | The last restore test failed. | critical | A later test passes, or the restore test is turned off. |
| Database restored from a backup (`backup.restored`) | The database was restored. | info | 24 hours later, without a notification. |

Each alert says what happened and what to do. The clock for "overdue" starts no earlier than when the
control plane first saw the current schedule, so turning a schedule on, a new install and an upgrade are not
"overdue" at once. Nothing is raised on a server that has never written its backup status, or on Kubernetes.

**Who sees them.** Backups belong to the server, and alerts to an organization: backup alerts are recorded in
**one** organization, shown under Settings, Backups, "Where backup alerts go". Until you choose, it is the
oldest organization a deployment administrator owns: the one created when the server was first set up.
Organizations you create later for customers, even though you own them, do not receive backup alerts unless
you choose one of them there. You can choose only an organization in which you are an owner or administrator;
the change is in the audit log, and the alerts the previous organization had are closed there with "No longer
reported here". When an alert ends because the condition no longer applies (for example the schedule was
turned off) rather than because it recovered, it says "No longer reported" instead of claiming a recovery.

**Sending them somewhere.** Like every signal, a backup alert is sent to Slack, e-mail, PagerDuty and the
others only when the organization's automatic delivery is on and a routing policy subscribes to it (Alerts,
Management, a routing policy, Signals, Backups). To stop receiving one, take it out of the routing policy.
While a condition holds, it is sent again after each cooldown of the routing policy (15 minutes unless you
change it, up to 24 hours).

### Metrics

The control plane's metrics listener (`/metrics`, loopback `127.0.0.1:9090` by default, set with
`TUNNEX_METRICS_ADDR`) carries:

| Series | Meaning |
| --- | --- |
| `tunnex_backup_status_available` | 1 when the server's backup status can be read; 0 when the server has never written it or it cannot be read. |
| `tunnex_backup_last_success_timestamp_seconds` | Unix time of the newest verified backup; absent when none is recorded. |
| `tunnex_backup_last_restore_test_timestamp_seconds` | Unix time the last restore test finished; absent when none is recorded. |
| `tunnex_backup_last_restore_test_success` | 1 passed, 0 failed; absent when no test is recorded. |
| `tunnex_backup_state{state="idle\|running\|failed"}` | Exactly one is 1. A backup refused because an upgrade was running is not `failed`. |
| `tunnex_backup_schedule_enabled` | 1 when scheduled backups are on, 0 when Off. |
| `tunnex_backup_restore_test_enabled` | 1 when the restore test is on, 0 when Off. |

None of them carries a path, a file name, a host name or a secret. On Kubernetes no backup series is
emitted. Prometheus rules for a daily schedule:

```yaml
- alert: TunnexBackupOverdue
  expr: tunnex_backup_status_available == 1 and on() tunnex_backup_schedule_enabled == 1
        and on() (time() - tunnex_backup_last_success_timestamp_seconds) > 36 * 3600
- alert: TunnexRestoreTestStale
  expr: tunnex_backup_status_available == 1 and on() tunnex_backup_restore_test_enabled == 1
        and on() (time() - tunnex_backup_last_restore_test_timestamp_seconds) > 9 * 86400
```

A server that has never taken a backup or run a test has no timestamp series, so these rules stay quiet on a
new install; the product's own "Backups overdue" alert covers a server that never succeeds.

## Restoring

A restore replaces the whole database. Everything changed after the backup was taken is lost. It is run on
the server, by a person. There is no restore button in the console.

### With App Access installed

Use the [App Access restore runner](../deploy/app-access/README.md). `./upgrade.sh --restore` refuses on such
an installation and prints the runner's command for it. The runner also renews browser authority: previous
sessions, launch records, proxy credentials and publications are invalid after a restore, so you provision
the proxy credential again, sign in again, and check and republish each application. When it refuses, it
names the reason on the first line.

### With Local Sharing installed (and no App Access)

`./upgrade.sh --restore` refuses. Follow "Returning to the previous release" in
[the Local Sharing guide](../deploy/beam/README.md): the proxy credential must be revoked and issued again
around the restore.

### Docker Compose, same server

```bash
cd /opt/tunnex
./upgrade.sh --restore backups/tunnex-20261213T100000Z-manual.dump \
  --manifest-file backups/tunnex-20261213T100000Z-manual.manifest.json
```

`POSTGRES_DB` and `POSTGRES_USER` in `.env` must contain only letters, digits and underscores for this
command. The installer's values do.

Without `--apply` this is a dry run. It checks that the directory is this installation and that the control
plane on this server belongs to it, then verifies the manifest against the dump and against the master key
this control plane holds. If the API is stopped or restarting, the check runs in a one-off container of the
same image. You see:

```
backup verified: the manifest matches this dump and this control plane holds its master key
dry run: nothing was changed.
```

Then run the same command with `--apply`. It:

1. Verifies again.
2. Takes a verified backup of the database as it is now, `backups/tunnex-<time>-prerestore.dump` and its
   manifest. If that backup fails, the restore refuses and nothing is changed.
3. Stops the API, the only service that writes the database.
4. Creates a new, empty database beside the live one, with the same owner, encoding and locale, and restores
   the dump into it (`pg_restore --no-owner --single-transaction --exit-on-error`). The live database is not
   touched. If this fails or is interrupted, the new database is removed, nothing has changed, and the API is
   started again.
5. Swaps the two: the live database is renamed to `<name>_before_restore_<time>` and the restored one takes
   its name, in one transaction. This is the point of no return. The restore is recorded here.
6. Starts the stack. The API migrates the schema forward as it does at every start.
7. Waits for the control plane to be healthy, removes the `_before_restore_` database, and prints what to
   check: sign in, then Gateways.

Because the dump goes into an empty database, a backup from an older release restores cleanly: tables that
later releases added are simply not there, and the API creates them again when it starts. This is how you go
back to a pre-upgrade backup. You get the earlier data on the installed release, not the earlier release.

If the control plane does not become healthy (exit 14), the `_before_restore_` database is kept and the
command prints the two `ALTER DATABASE ... RENAME` commands that swap it back.

**A restore can be undone.** Step 2 prints where the safety backup is and the command that puts that state
back, and the command is printed again at the end:

```
backing up the current database first, so this restore can be undone
  safety backup: /opt/tunnex/backups/tunnex-20261213T101500Z-prerestore.dump
  To put the current state back after this restore:
    '/opt/tunnex/upgrade.sh' --restore '/opt/tunnex/backups/tunnex-20261213T101500Z-prerestore.dump' --manifest-file '/opt/tunnex/backups/tunnex-20261213T101500Z-prerestore.manifest.json' --apply
```

Safety backups are never deleted by Tunnex. Delete them yourself when you no longer need the way back.

`--no-safety-backup` skips step 2. It is for a database that cannot be dumped at all, or one that is not
worth keeping (a new server). You must type it, and the output says that no way back is kept. The safety
backup needs the running API, which writes the manifest. If the API is stopped or keeps restarting, the
command says so and names this flag as the way.

The console shows the last restore in Settings, Backups: when it ran and which dump was restored.

| exit | meaning |
|---|---|
| 0 | dry run passed, or the restore finished and the control plane is healthy |
| 2 | this control plane does not hold the backup's master key, or the command line was wrong (the usage is printed). Nothing was written |
| 13 | refused or failed before the database changed (this includes a failed safety backup). The line says why |
| 14 | the database was restored but the control plane did not become healthy. The previous database is kept; the output says how to put it back |
| 130 | interrupted. Before the swap nothing changed; at the swap the output says which side the database is on |

**Verification runs first and refuses on a mismatch, before anything is written.** The dangerous outcome is
not a failed restore. It is a restore that succeeds with the wrong key: a control plane that starts, serves,
and cannot read its own agent CA, so every enrolled gateway is orphaned.

### Restore on a new server

The backup's key must be in place before the restore. A new installation has already created a key of its
own, so you replace it.

```bash
# 1. Install the same release the backup came from, or a newer one. Then, in the installation directory:
cd /opt/tunnex
C="docker compose --env-file .env -f tunnex.yml"
# 2. Stop the API and put the backup's master key in the secrets volume.
$C stop api
$C run --rm --no-deps -T --entrypoint sh api -c 'umask 077; cat > /var/lib/tunnex/secrets/master.key' < /root/tunnex-master.key
# 3. Dry run, then apply. The restore starts the stack again.
#    --no-safety-backup: the empty database of the new installation is not worth keeping, and with the
#    API stopped it cannot be backed up.
./upgrade.sh --restore /root/tunnex.dump --manifest-file /root/tunnex.manifest.json
./upgrade.sh --restore /root/tunnex.dump --manifest-file /root/tunnex.manifest.json --apply --no-safety-backup
```

If step 3 exits 2, the key in the volume is not the backup's key. Nothing was written; put the right key in
place and run it again. Afterwards delete `/root/tunnex-master.key` from the server if your copy lives
elsewhere.

The new server needs the same public address as the old one (`APP_BASE_URL` and DNS) for gateways and
devices to find it.

### External database

`./upgrade.sh --restore` verifies the backup, then refuses with `--apply`: it does not write to a database it
does not run. After the dry run passes, stop the API, restore with your own tools, and start the stack.

Restore into an **empty** database when the dump is older than the running release. `pg_restore --clean`
drops only what is in the dump, so tables added by later releases would stay and the API's migrations would
fail on them. Create a new database, restore into it without `--clean`, and point `TUNNEX_DATABASE_URL` at
it (or rename it into place). The command below is only right for a dump of the same release:

```bash
C="docker compose --env-file .env -f tunnex.yml"
$C stop api
pg_restore --clean --if-exists --no-owner --single-transaction -d "$YOUR_DATABASE_URL" tunnex.dump
$C up -d
```

### Kubernetes

```bash
SHA=$(sha256sum tunnex.dump | cut -d' ' -f1)
# 1. The Secret named in masterKey.existingSecret must hold the backup's key (key name: master.key).
# 2. Verify before writing anything. Exit 2 is a key mismatch.
kubectl -n NAMESPACE exec -i deploy/api -- backupctl verify --dump-sha256 "$SHA" < tunnex.manifest.json
# 3. Only if step 2 passed: stop the API, restore, start it.
#    For a dump older than the running release, restore into a new empty database without --clean
#    instead (see "External database" above).
kubectl -n NAMESPACE scale deploy/api --replicas=0
pg_restore --clean --if-exists --no-owner --single-transaction -d "$YOUR_DATABASE_URL" tunnex.dump
kubectl -n NAMESPACE scale deploy/api --replicas=1     # use your usual replica count
```

## After a restore

Everyone signs in again.

With App Access, browser sessions need the fresh authority workflow of its runner. The paragraph below is
about gateway enrollment and VPN connectivity.

Your gateways reconnect on their own. They hold their own keys and pin the agent CA, which is in the
restored database, sealed under the key you just verified. No re-enrolment, no new certificates, no manual
step. That is the property the design protects. Until a restore on real hardware with an enrolled gateway is
recorded in `walk-artifacts/`, treat this paragraph as the design's intent rather than a demonstrated result.

Running tunnels are not interrupted by a control-plane outage in the first place: agents keep forwarding on
their last-known state. A restore recovers management, not connectivity.

Redis is not part of a backup. It holds sessions, which signing in recreates.
