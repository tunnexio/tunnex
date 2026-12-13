#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/tunnex/upgrade-state/requests" "$TMP/tunnex/upgrade-state/status" "$TMP/tunnex/upgrade-state/work"
cp "$ROOT/deploy/upgrade-runner.sh" "$TMP/tunnex/upgrade-runner.sh"
cat >"$TMP/tunnex/upgrade.sh" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >"$MOCK_ARGS"
if [ "${1:-}" = --backup ]; then
  # BKP-UX-1: a backup run gets the installation and the index path, nothing else.
  printf '%s|%s|%s\n' "$TUNNEX_DIR" "$TUNNEX_BACKUP_INDEX_FILE" "${TUNNEX_UPGRADE_REQUEST_ID:-none}" >"$MOCK_REQUEST_ID"
  exit "${MOCK_BACKUP_EXIT:-0}"
fi
printf '%s\n' "$TUNNEX_UPGRADE_REQUEST_ID" >"$MOCK_REQUEST_ID"
cat >"$TUNNEX_UPGRADE_STATUS_FILE" <<EOF
request_id=$TUNNEX_UPGRADE_REQUEST_ID
state=healthy
target_source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
backup_dump=backup.dump
backup_manifest=backup.manifest.json
reason_code=
updated_at=2026-08-20T00:00:00Z
EOF
SH
chmod 0755 "$TMP/tunnex/upgrade-runner.sh" "$TMP/tunnex/upgrade.sh"

cat >"$TMP/tunnex/upgrade-state/requests/request" <<'REQ'
request_id=12345678-1234-1234-1234-123456789abc
source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
sequence=99
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-08-20T00:00:00Z
REQ
MOCK_ARGS="$TMP/args" MOCK_REQUEST_ID="$TMP/request-id" "$TMP/tunnex/upgrade-runner.sh"
[ "$(cat "$TMP/args")" = '--apply --expected-source-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --expected-sequence 99' ]
# UPG-2 U5: the installed-descriptor override is command line only; the runner
# never passes it (and upgrade.sh refuses it when privileged).
! grep -Fq -- '--accept-installed-unknown' "$ROOT/deploy/upgrade-runner.sh"
[ "$(cat "$TMP/request-id")" = 12345678-1234-1234-1234-123456789abc ]
[ ! -e "$TMP/tunnex/upgrade-state/requests/request" ]
find "$TMP/tunnex/upgrade-state/work" -maxdepth 1 -type f | grep -q . && { echo 'runner retained request snapshot' >&2; exit 1; }
grep -Fq 'state=healthy' "$TMP/tunnex/upgrade-state/status/status"

cat >"$TMP/tunnex/upgrade-state/requests/request" <<'REQ'
request_id=not-a-uuid;touch-pwned
source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
sequence=99
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-08-20T00:00:00Z
REQ
if MOCK_ARGS="$TMP/args-invalid" MOCK_REQUEST_ID="$TMP/request-id-invalid" "$TMP/tunnex/upgrade-runner.sh"; then
  echo 'invalid request unexpectedly ran' >&2
  exit 1
fi
[ ! -e "$TMP/args-invalid" ]
grep -Fq 'reason_code=invalid_request' "$TMP/tunnex/upgrade-state/status/status"

# The upgrade request is read only when it is a regular file: a link to a
# valid request elsewhere, a dangling link and a directory are refused and removed.
upgrade_request_refused() {
  rm -f "$TMP/args-link" "$TMP/tunnex/upgrade-state/status/status"
  if MOCK_ARGS="$TMP/args-link" MOCK_REQUEST_ID="$TMP/request-id-link" "$TMP/tunnex/upgrade-runner.sh"; then
    echo "upgrade request that is not a regular file ran: $1" >&2; exit 1
  fi
  [ ! -e "$TMP/args-link" ] || { echo "upgrade request reached the helper: $1" >&2; exit 1; }
  grep -Fq 'reason_code=invalid_request' "$TMP/tunnex/upgrade-state/status/status" || { echo "no invalid_request: $1" >&2; exit 1; }
  [ ! -e "$TMP/tunnex/upgrade-state/requests/request" ] && [ ! -L "$TMP/tunnex/upgrade-state/requests/request" ] || { echo "refused upgrade request was kept: $1" >&2; exit 1; }
  if find "$TMP/tunnex/upgrade-state/work" -mindepth 1 | grep -q .; then echo "runner retained a refused upgrade request: $1" >&2; exit 1; fi
}
cat >"$TMP/valid-upgrade-request" <<'REQ'
request_id=12345678-1234-1234-1234-123456789abc
source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
sequence=99
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-08-20T00:00:00Z
REQ
ln -s "$TMP/valid-upgrade-request" "$TMP/tunnex/upgrade-state/requests/request"
upgrade_request_refused 'symbolic link'
[ -s "$TMP/valid-upgrade-request" ]
ln -s "$TMP/no-such-request" "$TMP/tunnex/upgrade-state/requests/request"
upgrade_request_refused 'dangling link'
mkdir "$TMP/tunnex/upgrade-state/requests/request"
upgrade_request_refused 'directory'
rm -f "$TMP/tunnex/upgrade-state/status/status"

# ---------------------------------------------------------------------------
# BKP-UX-1 D11: "Back up now". The request has three keys and no parameter; the
# helper is started with a fixed argument list and nothing from the request.
REQUESTS="$TMP/tunnex/upgrade-state/requests"
valid_backup_request() {
  cat <<'REQ'
request_id=12345678-1234-1234-1234-123456789abc
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-12-13T10:00:00Z
REQ
}
valid_backup_request >"$REQUESTS/backup-request"
rm -f "$TMP/tunnex/upgrade-state/status/status"
MOCK_ARGS="$TMP/backup-args" MOCK_REQUEST_ID="$TMP/backup-env" "$TMP/tunnex/upgrade-runner.sh"
[ "$(cat "$TMP/backup-args")" = '--backup' ]
[ "$(cat "$TMP/backup-env")" = "$TMP/tunnex|$TMP/tunnex/upgrade-state/status/backups|none" ]
[ ! -e "$REQUESTS/backup-request" ]
[ ! -e "$TMP/tunnex/upgrade-state/status/status" ] # the upgrade status is not a backup's to write
if find "$TMP/tunnex/upgrade-state/work" -mindepth 1 | grep -q .; then echo 'runner retained backup request snapshot' >&2; exit 1; fi

# A failed backup fails the runner; the helper has recorded why in the index.
valid_backup_request >"$REQUESTS/backup-request"
if MOCK_BACKUP_EXIT=13 MOCK_ARGS="$TMP/backup-args" MOCK_REQUEST_ID="$TMP/backup-env" "$TMP/tunnex/upgrade-runner.sh"; then
  echo 'failed backup did not fail the runner' >&2; exit 1
fi
[ ! -e "$REQUESTS/backup-request" ]

refused_backup_request() {
  rm -f "$TMP/backup-args-refused"
  if MOCK_ARGS="$TMP/backup-args-refused" MOCK_REQUEST_ID="$TMP/backup-env-refused" "$TMP/tunnex/upgrade-runner.sh" 2>"$TMP/backup-refusal"; then
    echo "invalid backup request unexpectedly ran: $1" >&2; exit 1
  fi
  [ ! -e "$TMP/backup-args-refused" ] || { echo "invalid backup request reached the helper: $1" >&2; exit 1; }
  grep -Fq 'backup request refused: ' "$TMP/backup-refusal" || { echo "no refusal message: $1" >&2; exit 1; }
  # A refused request is removed, or the path unit would start the runner for ever.
  [ ! -e "$REQUESTS/backup-request" ] && [ ! -L "$REQUESTS/backup-request" ] || { echo "refused backup request was kept: $1" >&2; exit 1; }
  if find "$TMP/tunnex/upgrade-state/work" -mindepth 1 | grep -q .; then echo "runner retained a refused request: $1" >&2; exit 1; fi
  [ ! -e "$TMP/tunnex/upgrade-state/status/status" ] || { echo "a refused backup request wrote the upgrade status: $1" >&2; exit 1; }
}
# It can name no file, directory or command.
for extra in 'dir=/etc' 'file=backup.dump' 'note=hello' 'command=reboot' 'source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'scheduled=true'; do
  { valid_backup_request; printf '%s\n' "$extra"; } >"$REQUESTS/backup-request"
  refused_backup_request "$extra"
done
for bad_value in 'requested_by=../../etc/passwd' 'requested_by=a b' 'requested_by=$(reboot)' 'created_at=2026;reboot' 'requested_by=a|b'; do
  { printf '%s\n' 'request_id=12345678-1234-1234-1234-123456789abc' 'created_at=2026-12-13T10:00:00Z' | grep -v "^${bad_value%%=*}="
    printf '%s\n' "$bad_value"
    [ "${bad_value%%=*}" = requested_by ] || printf '%s\n' 'requested_by=87654321-4321-4321-4321-cba987654321'; } >"$REQUESTS/backup-request"
  refused_backup_request "$bad_value"
done
printf '%s\n' 'request_id=not-a-uuid' 'requested_by=87654321-4321-4321-4321-cba987654321' 'created_at=2026-12-13T10:00:00Z' >"$REQUESTS/backup-request"
refused_backup_request 'request id'
printf '%s\n' 'request_id=12345678-1234-1234-1234-123456789abc' 'created_at=2026-12-13T10:00:00Z' >"$REQUESTS/backup-request"
refused_backup_request 'missing key'
{ valid_backup_request; printf '%s\n' 'request_id=12345678-1234-1234-1234-123456789abc'; } >"$REQUESTS/backup-request"
refused_backup_request 'repeated key'
: >"$REQUESTS/backup-request"
refused_backup_request 'empty'
{ valid_backup_request; i=0; while [ "$i" -lt 200 ]; do printf '%s\n' 'created_at=2026-12-13T10:00:00Z'; i=$((i + 1)); done; } >"$REQUESTS/backup-request"
[ "$(wc -c <"$REQUESTS/backup-request" | tr -d ' ')" -gt 4096 ]
refused_backup_request 'larger than 4096 bytes'
# Not a regular file: a link to a valid request elsewhere, a dangling link, a directory.
valid_backup_request >"$TMP/elsewhere"
ln -s "$TMP/elsewhere" "$REQUESTS/backup-request"
refused_backup_request 'symbolic link'
[ -s "$TMP/elsewhere" ]
ln -s "$TMP/nowhere" "$REQUESTS/backup-request"
refused_backup_request 'dangling link'
mkdir "$REQUESTS/backup-request"
refused_backup_request 'directory'

# An upgrade request goes first and the backup request waits for the next start.
valid_backup_request >"$REQUESTS/backup-request"
cat >"$REQUESTS/request" <<'REQ'
request_id=12345678-1234-1234-1234-123456789abc
source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
sequence=99
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-08-20T00:00:00Z
REQ
MOCK_ARGS="$TMP/both-args" MOCK_REQUEST_ID="$TMP/both-id" "$TMP/tunnex/upgrade-runner.sh"
[ "$(cat "$TMP/both-args")" = '--apply --expected-source-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --expected-sequence 99' ]
[ ! -e "$REQUESTS/request" ]
[ -f "$REQUESTS/backup-request" ]
MOCK_ARGS="$TMP/both-args" MOCK_REQUEST_ID="$TMP/both-id" "$TMP/tunnex/upgrade-runner.sh"
[ "$(cat "$TMP/both-args")" = '--backup' ]
[ ! -e "$REQUESTS/backup-request" ]
# Nothing to do is not an error (systemd starts the runner for either path).
"$TMP/tunnex/upgrade-runner.sh"
# The runner never passes a file, a directory or a note to the helper.
if grep -Eq -- '--(note|restore|export-key|manifest-file|directory|scheduled)' "$ROOT/deploy/upgrade-runner.sh"; then
  echo 'the runner passes more than --backup to the helper' >&2; exit 1
fi

echo 'upgrade runner contract passed'
