#!/bin/sh
# Fixed-purpose bridge from one bounded API request file to upgrade.sh.
# It accepts no command text and exposes no listener. Two requests exist: an
# approved upgrade ("request") and a backup ("backup-request", BKP-UX-1 D11).
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DIR=${TUNNEX_DIR:-$SCRIPT_DIR}
STATE_DIR=${TUNNEX_UPGRADE_STATE_DIR:-$DIR/upgrade-state}
REQUEST_FILE=${TUNNEX_UPGRADE_REQUEST_FILE:-$STATE_DIR/requests/request}
STATUS_FILE=${TUNNEX_UPGRADE_STATUS_FILE:-$STATE_DIR/status/status}
WORK_DIR=${TUNNEX_UPGRADE_WORK_DIR:-$STATE_DIR/work}
UPGRADE_HELPER=${TUNNEX_UPGRADE_HELPER:-$SCRIPT_DIR/upgrade.sh}
BACKUP_REQUEST_FILE=${TUNNEX_BACKUP_REQUEST_FILE:-$STATE_DIR/requests/backup-request}
BACKUP_INDEX_FILE=${TUNNEX_BACKUP_INDEX_FILE:-$STATE_DIR/status/backups}

write_failure() {
  _request_id=$1 _source=$2 _reason=$3 _next="${STATUS_FILE}.next"
  umask 077
  {
    printf 'request_id=%s\n' "$_request_id"
    printf 'state=failed\n'
    printf 'target_source_sha=%s\n' "$_source"
    printf 'target_version=\n'
    printf 'backup_dump=\n'
    printf 'backup_manifest=\n'
    printf 'reason_code=%s\n' "$_reason"
    printf 'updated_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  } >"$_next"
  chmod 0644 "$_next"
  mv "$_next" "$STATUS_FILE"
}

value() {
  sed -n "s/^$1=//p" "$SNAPSHOT" | head -1
}

# A backup request carries no parameter. It is validated as strictly as an
# upgrade request and then discarded: it can name no file, directory or
# command, and the helper is started with a fixed argument list.
run_backup_request() {
  mkdir -p "$WORK_DIR"
  umask 077
  SNAPSHOT=$(mktemp "$WORK_DIR/backup-request.XXXXXX")
  rm -f "$SNAPSHOT"
  # Move first: the API may write only the request file, and nothing it does
  # afterwards can change what is read below.
  mv "$BACKUP_REQUEST_FILE" "$SNAPSHOT"
  trap 'rm -rf "${SNAPSHOT:?}"' EXIT HUP INT TERM
  [ -f "$SNAPSHOT" ] && [ ! -L "$SNAPSHOT" ] || { echo 'backup request refused: not a regular file' >&2; exit 1; }
  size=$(wc -c <"$SNAPSHOT" | tr -d ' ')
  case "$size" in ''|*[!0-9]*|0) echo 'backup request refused: empty' >&2; exit 1 ;; esac
  [ "$size" -le 4096 ] || { echo 'backup request refused: too large' >&2; exit 1; }
  if grep -Ev '^(request_id|requested_by|created_at)=[A-Za-z0-9:_.+Z-]*$' "$SNAPSHOT" | grep -q .; then
    echo 'backup request refused: unexpected content' >&2
    exit 1
  fi
  for key in request_id requested_by created_at; do
    [ "$(grep -c "^${key}=" "$SNAPSHOT")" -eq 1 ] || { echo 'backup request refused: unexpected content' >&2; exit 1; }
  done
  case "$(value request_id)" in
    ????????-????-????-????-????????????) ;;
    *) echo 'backup request refused: unexpected content' >&2; exit 1 ;;
  esac
  # Nothing from the request reaches the helper.
  TUNNEX_DIR="$DIR" TUNNEX_BACKUP_INDEX_FILE="$BACKUP_INDEX_FILE" "$UPGRADE_HELPER" --backup
}

if [ ! -e "$REQUEST_FILE" ] && [ ! -L "$REQUEST_FILE" ]; then
  # An upgrade request goes first: the upgrade takes its own backup, and the
  # path unit starts this runner again for a backup request that is still there.
  if [ -e "$BACKUP_REQUEST_FILE" ] || [ -L "$BACKUP_REQUEST_FILE" ]; then
    run_backup_request
  fi
  exit 0
fi
mkdir -p "$WORK_DIR"
umask 077
SNAPSHOT=$(mktemp "$WORK_DIR/request.XXXXXX")
rm -f "$SNAPSHOT"
# The API may write only REQUEST_FILE. Move it into this root-owned directory
# before validation so every read below observes the one immutable snapshot.
mv "$REQUEST_FILE" "$SNAPSHOT"
trap 'rm -rf "${SNAPSHOT:?}"' EXIT HUP INT TERM
# Only a regular file is read: not a link to another file, a pipe or a directory.
[ -f "$SNAPSHOT" ] && [ ! -L "$SNAPSHOT" ] || { write_failure unknown '' invalid_request; exit 1; }

size=$(wc -c <"$SNAPSHOT" | tr -d ' ')
case "$size" in ''|*[!0-9]*|0) write_failure unknown '' invalid_request; exit 1 ;; esac
[ "$size" -le 4096 ] || { write_failure unknown '' invalid_request; exit 1; }

if grep -Ev '^(request_id|source_sha|target_version|sequence|requested_by|created_at)=[A-Za-z0-9:_.+Z-]*$' "$SNAPSHOT" | grep -q .; then
  write_failure unknown '' invalid_request
  exit 1
fi
for key in request_id source_sha target_version sequence requested_by created_at; do
  [ "$(grep -c "^${key}=" "$SNAPSHOT")" -eq 1 ] || {
    write_failure unknown '' invalid_request
    exit 1
  }
done

request_id=$(value request_id)
source_sha=$(value source_sha)
sequence=$(value sequence)
case "$request_id" in ????????-????-????-????-????????????) ;; *) write_failure unknown "$source_sha" invalid_request; exit 1 ;; esac
case "$source_sha" in *[!0-9a-f]*) write_failure "$request_id" '' invalid_request; exit 1 ;; esac
[ "${#source_sha}" -eq 40 ] || { write_failure "$request_id" '' invalid_request; exit 1; }
case "$sequence" in ''|*[!0-9]*) write_failure "$request_id" "$source_sha" invalid_request; exit 1 ;; esac

if ! TUNNEX_UPGRADE_REQUEST_ID="$request_id" \
  TUNNEX_UPGRADE_PRIVILEGED=1 \
  TUNNEX_DIR="$DIR" \
  TUNNEX_UPGRADE_STATUS_FILE="$STATUS_FILE" \
  "$UPGRADE_HELPER" --apply \
    --expected-source-sha "$source_sha" \
    --expected-sequence "$sequence"; then
  # upgrade.sh writes specific failures once execution begins. Preserve those;
  # only synthesize a generic result for failures before its status seam.
  if [ "$(sed -n 's/^request_id=//p' "$STATUS_FILE" 2>/dev/null | head -1)" != "$request_id" ]; then
    write_failure "$request_id" "$source_sha" upgrade_failed
  fi
  exit 1
fi
