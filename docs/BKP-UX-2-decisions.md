# BKP-UX-2: a copy of every backup in cloud object storage, encrypted, optionally locked

Status: on `story/bkp-ux-2`, from `story/bkp-ux-1` d394a4bf3. Not committed, not pushed.

## Why

BKP-UX-1 gave every Compose install a verified backup on a schedule, kept in
`backups/` on the same disk it protects. Its paper says so ("Copying backups off
the host is the operator's until BKP-UX-2"). A lost server, a lost disk or a
ransomware attack on the host takes the backups with it. An enterprise product
copies its backups off the host by itself, to storage the customer already
runs, encrypted so the storage provider cannot read them, and, where the
customer wants it, locked so nobody holding Tunnex's credentials can delete
them.

What was found before writing code:

- `internal/serveraccess/recording_storage.go` already has an S3 / S3-compatible
  / GCS (S3 interoperability, HMAC keys) / Azure Blob client with SigV4 and
  Azure SharedKey signing, an endpoint guard and a probe. It reads and writes
  whole objects in memory (64 KiB chunks, 32 MiB packages), through an HTTP
  client with a 2 second total timeout. A multi-GB dump cannot go through it as
  it is.
- Its credentials are sealed with the master-key sealer, merged by a fixed rule
  (a secret is kept only when the destination is unchanged), never returned
  (the GET says `credentials_configured`), and its settings are reachable only
  from a human browser session.
- `signS3` signs only `host`, `x-amz-content-sha256`, `x-amz-date` (and
  `range`). S3 refuses a request that carries an unsigned `x-amz-*` header, so
  Object Lock headers need the signer to sign every `x-amz-*` header present.
- The host's backup index (`upgrade-state/status/backups`) is parsed with
  `item=` lines of exactly five fields. A sixth field would make every item
  disappear in an API that does not know it.
- `backupctl` runs in the API container and already loads the master key the
  way the server does. The host already streams files into it on stdin
  (`backupctl verify < manifest`).
- On a new server the documented restore stops the API before the key is put in
  place, so anything the host asks of `backupctl` there must also work in a
  one-off container, as `restore_verify` already does.
- An upgrade waits at most 15 minutes for the backup lock, then fails.

## Decisions

### D1. One object store, extracted, not copied

`apps/api/internal/objectstore` is the store: configuration and validation, the
endpoint guard, SigV4 and SharedKey signing, and the requests. `serveraccess`
becomes a caller. Its unexported names (`signS3`, `signAzure`,
`validateStorage`, `newRecordingStore`, `objectRecordingStore{c, endpoint,
client}`, `recordingHTTPClient`, `storageEndpoint`) stay as thin wrappers, so
its behaviour, its error codes and its tests are unchanged. There is one signer.

The signer now signs every `x-amz-*` header and `content-md5` when present.
Requests that carry neither (every recording request) produce byte-identical
signatures; the existing signature vectors in `recording_storage_test.go` hold
that.

New operations, for objects of any size with bounded memory:

- **Streaming put.** Up to one part (16 MiB) is a single PUT. Larger is an S3
  multipart upload (create, parts, complete; abort on any failure) or an Azure
  block blob (Put Block, Put Block List). Exactly one part is in memory at a
  time. At most 10 000 parts, so at most 156 GiB per object; a larger dump is
  refused with `cloud_too_large` before anything is written. Every part carries
  `Content-MD5` (S3 requires it with Object Lock).
- **Get** as a stream, bounded by a size limit given by the caller.
- **Head** (exists, size), **list by prefix** (at most 1000 per page, 10
  pages), **delete** (404 is success).
- **Probe**: write, read back and compare, delete a small random object under
  `<prefix>/.tunnex-probe/`. A delete refused with 403 is not a failure: least
  privilege (D11) means Tunnex cannot delete. The result says so.

Backups use their own HTTP client: the same transport rules (no proxy, TLS 1.2
minimum, no redirects followed, bounded dial and header timeouts), no total
timeout, and a deadline per request instead (10 minutes per part, 2 minutes per
small request). The recording client keeps its 2 second timeout.

### D2. The endpoint guard is the recording archive's, unchanged

The custom endpoint is checked by the same function: `https` only; `http` only
for a loopback host and only when the operator sets an environment variable
(`TUNNEX_BACKUP_STORAGE_ALLOW_INSECURE=true`, the backup copy of
`TUNNEX_SERVER_ACCESS_STORAGE_ALLOW_INSECURE`); no user info, query, fragment
or odd path; unspecified, link-local (cloud metadata) and multicast addresses
refused. Redirects are never followed. It is not weaker anywhere; see "Found and
not changed" for what it does not do.

### D3. The destination is one sealed deployment setting

One row in `system_settings`, key `backup_destination`, value the master-key
sealer's sealed JSON. No migration. Fields: `provider` (`s3`, `gcs`, `azure`),
`endpoint`, `bucket` (the container for Azure), `prefix`, `region` (S3; GCS
optional), `access_key_id` and `secret_access_key` (S3, GCS HMAC),
`account_name` and `account_key` (Azure), `lock_days` (0 to 365, F1), and
`keep_in_cloud` (0 = off, or 1 to 365). The values are validated by the
objectstore rules of D1 plus the two numbers.

- Secrets are write-only. The GET returns every other field and
  `credentials_configured`. A secret left out of a PUT is kept only when
  provider, endpoint, bucket, region, prefix, access key id and account name
  are all unchanged (the recording rule): stored credentials are never sent to
  a destination the administrator did not type them for.
- `provider: none` removes the setting. Cloud copies are then off, and nothing
  else changes.
- No setting means no cloud copy: off by default, and local backups behave
  exactly as in BKP-UX-1.

### D4. Who can change it: deployment administrators, from a browser

`GET`, `PUT /api/v1/admin/backups/destination` and `POST
/api/v1/admin/backups/destination/test` require `cp_admin` and a human browser
session, as the recording archive settings require a human browser session (no
token, machine or agent principal). The recording archive has no password
re-entry, so neither does this.

Audit rows, deployment scope, no secret, endpoint or bucket in them:

- `control_plane.backup_destination_updated`: `provider`, `previous_provider`,
  `lock_days`, `keep_in_cloud`, `credentials_replaced` (bool). The setting and
  its row are written in one statement.
- `control_plane.backup_destination_tested`: `provider`, `result` (`passed` or
  `failed`), `reason_code`, `can_delete`.

Errors say what to do: 400 `invalid_backup_destination` names the field and the
rule; the test answers 200 with `ok` and `can_delete`, or 503 with
`backup_destination_denied` (the provider refused the credentials),
`backup_destination_not_found` (no such bucket or container),
`backup_destination_unreachable` (no answer, TLS, timeout, or a read back that
did not match). No provider response text reaches a message.

### D5. `backupctl upload`, `fetch`, `list`, `destination-check`, `prune`

Run by the host with `compose exec -T api backupctl …`. The destination comes
from the database, or, with `--destination-stdin`, from a JSON document on
standard input (D9). Every refusal is one line `reason=<code>` on standard
error after a sentence, and exit codes are fixed:

| exit | meaning |
|---|---|
| 0 | done |
| 2 | the master key here is not the one the copy was encrypted with (fetch) |
| 3 | no destination is set: nothing to do |
| 4 | the operation failed; `reason=` says why |
| 64 | usage (an older image without the subcommand also exits 64) |

- `upload --name NAME --size BYTES` reads the file on standard input, encrypts
  it (D6) and streams it to `<prefix>/NAME.enc`. Before writing it asks the
  store for that object: one of exactly the expected encrypted size is already
  uploaded, and is not written again (retention and immutability refuse
  overwrites). A 403 to that question is read as "not there yet": S3 answers
  403 for a missing object when the credentials may not list it, and the write
  that follows says whether the credentials are really refused. After writing
  it checks the size again. A stream that is not `BYTES` long, shorter or
  longer, is aborted and leaves no object.
- `fetch --name NAME` writes the decrypted object to standard output. For a
  dump it first fetches and decrypts the manifest, and checks the dump's SHA256
  against the manifest's `dump_sha256` while streaming; a mismatch exits 4
  `cloud_integrity_failed` (the host then deletes what it wrote).
- `list` prints the names of complete backups (dump and manifest both present),
  newest first, at most 200.
- `destination-check` runs the probe of D1.
- `prune` reads names on standard input (D10) and deletes what `keep_in_cloud`
  says to delete.

Reason codes: `cloud_denied`, `cloud_not_found`, `cloud_unreachable`,
`cloud_too_large`, `cloud_integrity_failed`, `cloud_key_mismatch`,
`cloud_failed`. Upload and fetch are bounded at 12 hours per command, every
other command at 5 minutes; inside them each part has 10 minutes and each
small request 2 minutes.

### D6. Every object is encrypted before it leaves the server

A restore already needs the master key, so the cloud copy is encrypted with a
key derived from it. Format `TNXBKP` version 1, streamed:

```
cloud key  = HKDF-SHA256(master key, no salt, "tunnex backup cloud v1")            (F12)
key|commit = HKDF-SHA256(cloud key, salt, "tunnex backup object v1" | 0x00 | object name), 32 + 32 bytes
header     = "TNXBKP\x00\x01" | salt (32 random bytes) | chunk size (uint32, 1 MiB) | commit (32)
chunk i    = AES-256-GCM(key, nonce = 0x00000000 | uint64 i (big endian),
                         plaintext ≤ 1 MiB, aad = header | final flag byte)
```

- The object name (`tunnex-…-manual.dump` or `….manifest.json`) is bound into
  the key: an object renamed or swapped for another does not decrypt.
- The last chunk carries the final flag; it may be empty. A stream that ends
  before a final chunk, or has bytes after it, is refused: no truncation, no
  appended data, no reordered chunks.
- The header carries a per-object key commitment (F6): an HKDF output of that
  object's salt and name. Because the salt is random per object, it identifies
  no key across objects and is not a fingerprint of the master key; it lets a
  wrong key (or a renamed object) be told apart from damage. A commitment that
  does not match is exit 2, "put this backup's master key in place first"; a
  commitment that matches with a chunk that does not decrypt (a replaced or
  damaged first chunk included) is `cloud_integrity_failed`. A read error of
  the source (a dropped connection, an idle read, the size limit) is passed
  through as `cloud_unreachable` or `cloud_too_large`, never called damage.
- The cloud key is a subkey of the master key (domain "tunnex backup cloud
  v1"), never the master key the sealer uses.
- The master key is never uploaded. The manifest, which carries a keyed
  fingerprint of the key (BKP-UX-1), is uploaded only inside this encryption.
- Go's standard `crypto/hkdf` and `crypto/cipher`: no new dependency.

Without the master key the cloud copies are unreadable. The docs say it in
those words.

### D7. Object names come only from validated backup names

`NAME` must match `tunnex-YYYYMMDDTHHMMSSZ-<kind>[-N].dump` or the same with
`.manifest.json`, where kind is `manual`, `scheduled`, `prerestore` or an
upgrade request id, at most 128 bytes, the index alphabet only. The key is
`<prefix>/NAME.enc`; the prefix is validated by D1's segment rule. Nothing
else, from the API or the host, becomes part of an object key.

### D8. The host copies backups after they are verified, and never fails for it

After a successful `./upgrade.sh --backup` (manual, scheduled, or **Back up
now**), and only after the index says `idle` and success:

1. The backup lock is released first. A copy must not hold up an upgrade, a
   restore or the next backup: the upgrade waits only 15 minutes for the lock.
   An upgrade or a restore that restarts the API while a copy runs interrupts
   it, and the next run tries again.
2. A copy run by **Back up now** runs inside the upgrade runner's unit, and
   systemd does not start that unit again while it is active, so a request
   from the console (an upgrade, or another backup) would wait for the copy.
   The copy gives way: before each file it looks for a pending request, and
   while a file is being sent it looks every 5 seconds. The file reaches
   `backupctl` through a FIFO fed by `cat`; on a request `cat` is stopped,
   `backupctl` sees the stream end early, aborts the upload and exits. The copy
   then stops without recording a failure, says so in one line, and the next
   backup continues it. A request therefore waits at most about 5 seconds plus
   the time `backupctl` takes to abort, not for a whole multi-GB upload.
3. A separate copy lock (`backups/.cloud.lock.d`, with pid and boot id) keeps
   two copies from running at once. A run that finds it held does not copy.
4. Up to three verified backups not yet copied are uploaded, newest first (the
   new one first), dump then manifest. The first failure stops the run: the
   storage is most likely down, and it is not asked again until the next run.
5. With no destination (exit 3) or an older image (exit 64) nothing is written
   and the index is unchanged: a cloud-off server writes exactly the BKP-UX-1
   index.
6. The local backup and the command's exit code are never affected. The
   command prints one line with the result and, on failure, what to do. An
   interrupt (Ctrl-C, a service stop) during a copy ends the command with 130
   after the backup was kept; the copy lock it leaves is stale (its pid is
   gone) and the next run takes it over.
7. A scheduled run that is not due (weekly, monthly) still retries what is not
   copied yet, so a weekly schedule does not wait a week to retry. A scheduled
   run with the schedule Off does nothing at all, as BKP-UX-1 says.

Pre-upgrade and pre-restore backups are not copied inside the upgrade or the
restore (both must stay as fast and as unchanged as they are); the next
backup's run copies them, as it retries everything not yet copied.

The host remembers what it copied in `backups/.cloud-state`, mode 0600,
written whole (`.next` then `mv`), at most 200 names:

```
uploaded|tunnex-20261213T020000Z-scheduled.dump|2026-12-13T02:04:10Z
removed|tunnex-20261201T020000Z-scheduled.dump|2026-12-13T02:04:12Z    # deleted by keep-in-cloud
retained|tunnex-20261130T020000Z-scheduled.dump|2026-12-13T02:04:12Z   # the store refused the delete
skipped|tunnex-20261129T020000Z-manual.dump|2026-12-13T02:04:12Z       # cloud_too_large: never tried again
last_success|2026-12-13T02:04:10Z
last_failure|2026-12-12T02:03:00Z|cloud_unreachable
```

A dump is "uploaded" only when its dump and its manifest were both confirmed
by size. `removed`, `retained` and `skipped` names are never offered again
(not copied again, not offered for deletion again). Only `cloud_too_large` is
treated as permanent; every other failure is retried by the next run.

### D9. Restoring from the cloud: `./upgrade.sh --fetch NAME`, then the existing restore

```
./upgrade.sh --list-cloud  [--destination-file FILE]
./upgrade.sh --fetch NAME  [--destination-file FILE]
```

`--fetch` and not `--restore-from-cloud`: fetching changes nothing, and the
restore that follows is the BKP-UX-1 restore, unchanged, with its dry run, its
key check, its safety backup and its `--apply`. One restore path, not two.

- `--fetch` takes the backup lock (a prune cannot run meanwhile), refuses a
  name that is not a backup name (D7) and a backup that is already in the
  directory, fetches the manifest and the dump to `.next` files, and moves them
  into place only after both decrypted, authenticated and matched. It then
  prints the exact dry-run restore command. A fetched scheduled backup is an old
  one: the docs say to restore it before the next scheduled run prunes it.
- It uses `compose exec api`, and a one-off container of the API image when the
  API is stopped (the new-server case), as `restore_verify` does.
- A new server has no destination in its database. `--destination-file FILE`
  names a JSON file with the destination (the same fields as the console). The
  file must be a regular file, not a symbolic link, owned by the user running
  the command, with no permission for group or others (0600 or 0400), at most
  16 KiB. It reaches `backupctl` only on standard input: never in argv, the
  environment, the index, a log or an error message.
- The restore then verifies the fetched files with `backupctl verify
  --dump-sha256` as for any other backup.

### D10. Lock days and keep-in-cloud

- **Lock days** (0 = off). S3: each object is written with Object Lock
  retention, mode `GOVERNANCE`, until now + lock days
  (`x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`, on the PUT
  or on create-multipart). Governance protects against anyone holding Tunnex's
  credentials (which have no bypass permission) and still lets the bucket's
  owner correct a mistaken lock; for regulatory WORM the docs give the bucket
  default retention in compliance mode. The bucket must have Object Lock
  enabled; if not, the write fails with `cloud_failed` and the console says to
  enable it or set lock days to 0. Azure: a version-level immutability policy
  per blob, mode `Locked`, on Put Blob / Put Block List
  (`x-ms-immutability-policy-until-date`, `x-ms-immutability-policy-mode`); the
  container must have version-level immutability. Locked and not Unlocked: the
  only Azure credential supported is the account key, and an account key can
  remove an Unlocked policy, so Unlocked would not protect the copies from
  anyone holding Tunnex's key. Nobody can shorten a Locked policy; the docs and
  the console say so before lock days are set. GCS: per-object retention
  through the XML API with HMAC keys is not available, so lock days is refused
  for GCS (400) and the docs give the bucket retention policy (Bucket Lock).
- **Keep in the cloud** (0 = off, the default). Tunnex needs no delete
  permission by default. When it is set, after a successful copy the host
  passes `backupctl prune` the names of the *scheduled* backups it copied
  itself (from `.cloud-state`); the newest N are kept and older ones are
  deleted, dump and manifest. Manual, pre-upgrade and pre-restore copies, and
  anything another server or a person put there, are never deleted. A delete
  the store refuses (403, 409: a locked object, or no delete permission) is not
  an error; the copy stays and is no longer counted.

### D11. Least privilege, per provider, in the docs

- S3: `s3:PutObject`, `s3:GetObject`, `s3:ListBucket` on the bucket and prefix;
  `s3:PutObjectRetention` only with lock days; `s3:DeleteObject` only with
  keep-in-cloud; `s3:AbortMultipartUpload` for a failed upload. A lifecycle
  rule that aborts incomplete multipart uploads after 7 days.
- GCS: an HMAC key of a service account with `storage.objects.create`,
  `storage.objects.get`, `storage.objects.list` (and `storage.objects.delete`
  only with keep-in-cloud); a bucket retention policy for immutability.
- Azure: a storage account key is what the recording store supports (SharedKey);
  the docs say to use a dedicated storage account for backups, with
  version-level immutability on the container for lock days. SAS and Entra ID
  are not supported here (as for recordings).

### D12. Status: a cloud state file beside the index, the API an optional `cloud`

The BKP-UX-1 index is not changed at all. The copy writes its own file,
`upgrade-state/status/backups-cloud` (mode 0644, `.next` then `mv`), in the
status directory the API already mounts, only once `.cloud-state` exists, and
only while holding the copy lock (its heartbeat is the lock holder's child).
That is the race-free choice of F4: no writer of the index can lose a cloud
key and the copy can never lose an index key, because nobody but the copy
writes this file. Keys:

```
cloud_state=idle                     # idle | uploading
cloud_updated_at=2026-12-13T10:01:00Z
cloud_last_success_at=2026-12-13T10:01:00Z
cloud_last_failure_at=
cloud_last_failure_reason=
cloud_item=tunnex-20261213T100000Z-scheduled.dump|2026-12-13T10:01:00Z
```

`cloud_item` repeats, at most 20, one per dump still on the server whose dump and
manifest are both in the cloud for the current destination. While a copy runs
the host refreshes this file about once a minute; an `uploading` that stopped
for 15 minutes is read as idle. The destination id (F2) is never in it.

`GET /api/v1/admin/backups` (and the other two bodies) gains, only when the
host reported it:

- `cloud`: `state` (`idle`, `uploading`), `last_success_at`, `last_failure`
  (`at`, `reason_code`); and
- per item, `cloud`: `uploaded_at`.

The destination itself (`configured`, `provider`) is read from
`GET /api/v1/admin/backups/destination`, from the database, never from the
index.

### D13. Console: Settings, Backups, "Cloud copy"

A new part of the Backups section, in its own component:

- The destination form: provider (Amazon S3 or S3-compatible, Google Cloud
  Storage, Azure Blob Storage), with the fields of that provider only, the
  endpoint filled in for the provider's public service, write-only secret
  fields ("Saved. Type a new one to replace it."), lock days (disabled with a
  sentence for GCS, a sentence for Azure that its lock binds everyone), keep in
  the cloud (off by default), Save, Test connection, Cancel, and "Turn off
  cloud copies" behind a confirmation that says the copies already in the
  cloud stay.
- What each result means in one sentence, with what to do.
- Per backup in the list: "In the cloud" when both files were copied.
- The last copy failure, in words, with what to do; a copy in progress.
- "Without this server's master key the cloud copies cannot be read."
- The exact commands to restore on a new server from the cloud.
- Audit titles for the two new actions. Two rows in the mutation ledger.

### D14. Docs

`docs/backup-restore.md` gains "Copying backups to the cloud": setup per
provider, the least-privilege policy, lock days, keep in the cloud, what is and
is not encrypted, and restoring on a new server from the cloud.

### D15. Scope kept out

Kubernetes (no host runner, no index) is out of scope; the docs say the
Kubernetes operator copies dumps with their own tools. The restore drill,
alerts and the backup metric are BKP-UX-3. Session recordings keep their own
archive.

## Found and not changed

- Private and loopback addresses stay allowed for both the recording archive
  and backups (an on-premises MinIO is a real setup, and the recording archive
  has always allowed them). Only metadata, link-local, unspecified and
  multicast addresses are refused, as typed and at dial time (F8).
- GCS is reached through its S3 interoperability API with HMAC keys, as
  recordings are. Service-account JSON keys and workload identity are not
  supported.
- Azure uses the account key (SharedKey), as recordings do. A SAS token or
  Entra ID would allow narrower rights.
- Object names (backup time and kind), sizes and upload times are visible to
  the storage provider. Contents are not.
- A new server deletes, through keep-in-cloud, only the copies it made itself:
  fetched backups are recorded as `fetched` and never offered for deletion
  (F12), and the old server's copies are not in its record.
- The copy is not read back and restored to prove it restores: that is the
  restore drill (BKP-UX-3).
- The console stops following a "Back up now" when the backup is verified; the
  copy that follows is shown on the next read of the page (the "In the cloud"
  marker and the cloud line do not update live).
- A failure that is not permanent (for example a revoked key) keeps the cloud
  line red until a copy succeeds again, even when it concerns an older backup.
- On S3 with Object Lock (a versioned bucket), keep-in-the-cloud deletes
  create delete markers; the locked versions stay until their retention ends
  and a lifecycle rule removes them. This is S3's behaviour, documented.
- The test databases: the `bkp2` database in the shared test PostgreSQL is
  migrated to schema 261 (several `internal/http` tests read
  `TUNNEX_TEST_DATABASE_URL` as an already-migrated database).

## Review fixes (F1 to F12)

An independent review found the crypto, secret handling, refactor, prune scope,
fetch verification and S3 policy sound, and asked for these. Each is held by the
test named.

- **F1 Lock days guard.** `MaxLockDays` is 365 for every provider. Raising lock
  days on the saved destination is an identity change: the stored secret is not
  carried (`Merge`), and a PUT or test that raises it without the secret is
  refused with a field sentence. Lowering needs nothing. The console confirms a
  raise in place with the date the newest copy unlocks; for Azure that nobody,
  including the account owner, can delete or shorten it before then; for S3 that
  the bucket owner can remove a governance lock. Tests:
  `TestRaisingLockDaysNeedsTheSecret`, `TestMergeKeepsASecretOnlyForTheSameDestination`,
  `TestValidateNamesTheField` (366 refused), bkpux2 "asks for the secret and a
  confirmation…", "refuses more than 365…", and the setup test's confirm step.
- **F2 Record tied to the destination.** `backupctl destination-id` prints a
  32-hex hash of provider, endpoint, bucket and prefix (no credential, no
  option). The host stores it only in `.cloud-state` (0600, root) as
  `destination|ID`, never in the API response or the status files. Another id
  starts a fresh record: the backups on the server become candidates again
  (still newest first, three a run) and none reads "In the cloud" until copied.
  The copy now asks `destination-id` first, so a cloud-off server makes one call
  and writes nothing. Tests: `TestDestinationID`, `TestCloudDestinationID`, cloud
  contract "F2".
- **F3 State cap.** The record keeps one line per backup still on disk; lines
  for backups gone are dropped, except `uploaded` scheduled copies, which
  keep-in-cloud may still have to delete. `removed` lines stay while the file
  is on disk, so a copy deleted by keep-in-cloud is never sent again. Hard
  bound 2000 lines. Test: cloud contract "F3".
- **F4 Status without races.** Chosen: a separate file `backups-cloud` written
  only by the copy-lock holder, read by the API (`hostupgrade.BackupCloud`) and
  merged into the body. The BKP-UX-1 index and `backups.go` are back to exactly
  BKP-UX-1. Tests: `TestBackupCloudReadsItsOwnFile` and the other
  `backups_cloud_test.go` cases, `TestHostBackupsBodyCarriesTheCloudCopy`, cloud
  contract (`index_is_bkpux1` after every kind of run, the status file's keys,
  alphabet and mode).
- **F5 Honest connection test.** With lock days > 0 the probe also writes a
  one-day locked object `<prefix>/.tunnex-probe-locked-YYYYMMDD-…` (governance
  on S3, Locked on Azure; GCS has no lock days); every test creates and aborts a
  multipart upload (stages an uncommitted block on Azure). Failures name what is
  missing: `backup_destination_lock_unavailable`,
  `backup_destination_multipart_denied`. Tests: `TestProbeWithLockAndMultipart`,
  `TestCheckAsksForLockAndMultipart`, `TestHostBackupDestinationSavesTestsAndAudits`.
- **F6 Fetch errors.** See D6. Tests: `TestWrongKeyAndRenamedObjectAreNamed`
  (replaced and damaged first chunk read as integrity), `TestSourceErrorsPassThrough`,
  `TestFetchPassesNetworkAndLimitErrorsThrough`.
- **F7 A saved destination that no longer validates.** backupctl exits 4 with
  `cloud_destination_invalid` and the sentence to open the form and save it
  again; 64 stays for real usage errors (a bad destination file included). The
  host records it, the API reports it, the console says it. Tests:
  `TestCloudSavedDestinationNoLongerValid`, cloud contract "F7",
  `TestBackupCloudDropsMalformedLines`, bkpux2 words.
- **F8 SSRF at dial time and a test budget.** `objectstore.DialControl` on the
  backup client and on the recording store's client refuses unspecified,
  link-local (169.254.0.0/16, fe80::/10), multicast and `fd00:ec2::254`, also as
  IPv4-mapped. Loopback and private ranges stay allowed, as the recording
  archive allows them today, so no recording setup breaks. The static endpoint
  check uses the same rule. The test endpoint allows six tests a minute for the
  deployment (Redis), 429 with `Retry-After`. Tests:
  `TestDialControlRefusesMetadataLinkLocalAndMulticast`,
  `TestRecordingClientRefusesMetadataAtDialTime`, `TestBackupDestinationTestBudget`,
  `TestHostBackupDestinationTestIsRateLimited`.
- **F9 Yielding, said plainly.** D8.2 holds for a console request. In addition an
  upgrade now signals a running copy (the copy lock's pid) before it recreates
  the API container, and a copy that is stopped that way, by Ctrl-C, or by the
  API going away is recorded as `cloud_failed` and retried by the next backup;
  the abort-incomplete-multipart lifecycle rule cleans its parts. Test: cloud
  contract "F9" (TERM during a slow upload: exit 130, `cloud_failed` recorded, no
  lock left, retried). The upgrade-path call is held only by the existing
  `upgrade_apply_contract_test.sh` still passing; no test drives an upgrade
  while a copy runs.
- **F10 Idle read timeout.** A fetch that receives nothing for two minutes ends
  as `cloud_unreachable`. Test: `TestGetStreamIdleTimeout`.
- **F11 backupctl's sentence.** The host prints backupctl's last meaningful
  stderr line (control characters removed, Compose progress lines dropped,
  400 characters), and its own sentence only when there is none. Test: cloud
  contract (failure, too-large, damaged-copy and invalid-destination sentences).
- **F12 Small items.** Leftover `.cloud-out.*` files and FIFOs (`-type p`) are
  removed after a day by strict name only (cloud contract "F12"). Listing sends
  `delimiter=/` and running out of pages is `cloud_too_many_objects`
  (`TestListDelimiterAndTooManyPages`). The console starts at prefix
  `tunnex-backups` and refuses an empty one. The cloud key is a domain-separated
  subkey (`TestCloudKeyIsDomainSeparated`). A filled-in endpoint follows a
  changed S3 region or Azure account name (bkpux2). The docs give the KMS
  permissions for SSE-KMS buckets. A fetched backup is recorded `fetched`:
  never copied back, never offered to keep-in-cloud (cloud contract "F12").
  `--fetch` exits 64 for a bad name, 2 for a wrong key, 1 for other refusals.

## Verification

Nothing here ran against a real cloud, a real Docker daemon or a real host.
Every provider is a fake (`httptest` servers or an in-memory store), every host
command a stub.

### Object store and serveraccess (D1, D2)

- `internal/objectstore/objectstore_test.go`: the AWS published SigV4 vector
  and the Azure SharedKey vector unchanged; every `x-amz-*` header and
  `Content-MD5` signed; the endpoint guard (13 refused forms, loopback http
  only with the flag); validation per provider; a small object as one PUT
  with Object Lock headers; a multipart upload whose parts arrive in order,
  each with a correct `Content-MD5`, lock set on create; a failed part and a
  broken source both abort the multipart upload and leave no object; more than
  parts × size refused with `ErrTooLarge`; HEAD, GET with a size limit, list
  with pagination, delete (404 is success); error status kept, provider text
  dropped; a redirect never followed; the probe (passes, passes with delete
  refused and says so, fails on a refused write); Azure blocks plus block list
  with a Locked immutability policy; the recording `Request` contract.
- `internal/serveraccess` tests unchanged and passing in both editions.

### Encryption, names, destination, operations (D3, D5, D6, D7, D10)

- `internal/backupcloud/crypt_test.go`: round trip at every chunk boundary
  (0, 1, 63, 64, 65, 128, 129, 1000 bytes) and with the default 1 MiB chunk;
  `EncryptedSize` exact; no plaintext in the object; a fresh salt per object;
  the header identical across keys outside the salt (no key id or check
  value); refused: truncation at a chunk boundary and inside a chunk, header
  only, appended bytes, an appended chunk, flipped ciphertext, salt, chunk size,
  magic and version, reordered chunks; a wrong key and a renamed object read as
  `ErrKeyMismatch`, later damage never does. Names: the four kinds, `-N`
  suffixes, and twelve refused forms.
- `destination_test.go`: each field refused with its own sentence, never
  echoing a value; GCS lock days refused with what to do; a stored secret
  kept only for the same destination (six identity fields each tested); the
  destination file parser (empty, not JSON, unknown field, two documents, over
  16 KiB, invalid endpoint) never echoes the document; the setting sealed, the
  audit metadata free of secret, endpoint, bucket, key id and prefix; removal
  audited with the previous provider; an unreadable setting replaced and never
  reused; a test audited when it passes and when it fails, invalid input never
  probed.
- `ops_test.go`: upload and fetch round trip (3 MB, lock until now + 30 days);
  dump and manifest encrypted at rest; the same backup not written twice; a
  HEAD refusal read as "not there"; short and long streams refused with no
  object; oversized manifest; denied; fetch with a wrong key, a swapped dump, a
  dump that does not match its manifest, a missing copy; list pairs dump and
  manifest, newest first, ignoring foreign, nested and probe objects; prune
  keeps the newest N scheduled copies this server made, never manual or
  foreign ones, treats a refused delete as kept, does nothing when off, and
  reports another delete failure; reason codes.

### backupctl (D5, D9)

`cmd/backupctl/cloud_test.go` against an `httptest` S3: upload, second upload
`already`, fetch of dump and manifest with the destination on standard input,
wrong key exit 2 `cloud_key_mismatch`, list, destination-check, prune; exit 3
without a destination; exit 64 for bad names, missing or negative sizes,
`--destination-stdin` with upload, unknown flags, extra arguments and a bad
destination file; denied exit 4 `reason=cloud_denied`; short stream
`cloud_integrity_failed`; missing `cloud_not_found`; no secret or key on any
stream; and the destination read from a real migrated database
(`testpostgres`).

### API (D3, D4, D12)

- `internal/hostupgrade/backups_cloud_test.go`: the cloud keys read; the
  BKP-UX-1 view unchanged beside them; no cloud view without them; malformed
  lines dropped (unknown state, bad times, unknown reason read as
  `cloud_failed`, path names, missing or extra fields, manifest names, unknown
  keys); at most 20 items; an upload that stopped refreshing for 15 minutes
  read as idle.
- `internal/http/host_backup_destination_handlers_test.go`: refused for
  anonymous, organization owner, unverified, sessionless and bearer
  principals (bearer: `human_session_required`), 503 without the service; on
  a migrated database: the empty GET body exactly, a field refusal naming the
  field and storing nothing, a save that is sealed in `system_settings` and
  never returned, the secret kept for the same destination and refused for a
  new endpoint, three tests (pass, pass without delete, denied without
  provider text) and three updates audited with the exact metadata, removal,
  and no row for removing nothing; the backups body carrying `cloud` and the
  per-item `cloud.uploaded_at`.
- `authwalk_test.go` gained bodies for the two new operations, so the
  sessionless walk and the RBAC-1 route matrix cover them.

### Host (D8, D9, D10)

`deploy/upgrade_cloud_contract_test.sh` (new; also run once with the helper
under dash): cloud off writes exactly the BKP-UX-1 index, asks once and prints
nothing on stderr; an old image (exit 64) the same; with a destination the dump
then the manifest are sent, identical to the files, the state file is 0600, the
index stays exactly BKP-UX-1's and the cloud state file has its keys in order, its alphabet and mode 0644,
no lock is left; nothing is sent twice; a failed copy keeps the backup and exit
0, says why and what happens next, and is retried newest first; a dump whose
manifest failed is not "in the cloud"; a too-large backup is skipped and not
retried; at most three per run, pre-upgrade backups included, unverified ones
never; a scheduled run that is not due still retries; a request from the
console stops the copy before a file and in the middle of one (a 1 MiB file
cut through the FIFO) without a failure, and the next run continues; a live
copy lock skips, a stale one is taken over; keep-in-cloud offers only this
server's scheduled copies, records what was deleted and never sends it again,
and deletes nothing on the server; `--list-cloud`; `--fetch` (files identical,
0600, the exact restore command; refused when already there; wrong key exit 2
with nothing kept; damaged copy with nothing kept; missing copy; five bad
names exit 64 without reaching Docker; the API stopped uses a one-off container;
refused during a backup; no destination says to pass `--destination-file`);
the destination file only on standard input, never in a log, output, the index
or the backups directory, refused when readable by others, a symbolic link,
missing or over 16 KiB; options that do not mix.

`deploy/upgrade_backup_contract_test.sh` (its fake answers "no destination" to
`backupctl upload`, and a not-due run may also ask for a copy),
`upgrade_runner`, `upgrade_apply`, `upgrade`, `upgrade_handoff`,
`host-files-image`, `install-version-provenance`, `install-host-bootstrap`
contract tests and `install-local-bundle_test.py` all pass unchanged otherwise.

### Console (D13)

`apps/web/test/bkpux2.test.tsx`: every failure sentence, the cloud line in
each state, every refusal, the passed-test sentences, endpoints, day parsing,
the destination file template without any secret, the audit titles; the part
with a saved destination (facts, key note, the four exact commands, the file
template, "In the cloud" and "Not copied" per backup), off (no Cloud column,
"Set up cloud copies"), a failure line with what to do, setting up S3 with the
exact body and the secret never shown, the saved secret kept and asked again
when the bucket changes, provider-specific fields, GCS lock disabled, Azure's
lock sentence, invalid keep refused before sending, test connection pass and
denied, a field refusal shown in place, turning off behind a confirmation, and
an unreadable setting with Retry. `bkpux1.test.tsx` gained one mock line for
the new GET.

### Commands run

`gofmt` clean on every touched Go file; `GOOS=linux go vet ./...` with and
without `-tags enterprise` in `apps/api`, and build, vet (both tags) and tests
in `apps/cli`; `go test -count=1 -p 1` in both editions for
`internal/objectstore`, `internal/backupcloud`, `internal/serveraccess`,
`internal/hostupgrade`, `internal/http`, `cmd/backupctl`, `cmd/server`,
`internal/api`, `db/sqlc` against the test PostgreSQL (database `bkp2`,
migrated); the whole web suite (299 files, 4246 tests) and `tsc --noEmit`
under `en_US.UTF-8`; generators: oapi-codegen v2.4.1 (api and cli),
openapi-typescript 7.4.4, sqlc v1.31.1, all without Docker; the regenerated
`api.gen.go` changes only the embedded spec and the new operations.

### Owed before release (not verifiable here)

A real S3 bucket (with and without Object Lock, multipart above 16 MiB, the
least-privilege policy, HEAD 403 without list), a real GCS bucket through HMAC
(XML multipart), a real Azure container (blocks, Locked immutability policy
accepted on Put Block List), MinIO; one multi-GB dump end to end; a copy
interrupted by a console request on a real host (that `docker compose exec`
with its stdin cut makes `backupctl` abort, and the runner picks up the
request); `--fetch` with the API stopped on a new server, then the restore,
then copies continuing; the console against a real host.
