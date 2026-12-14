#!/bin/sh
# BKP-UX-2 contract for the host half of cloud copies: the copy after a
# verified backup, its retries and bounds, the cloud keys of the index,
# keep-in-cloud, ./upgrade.sh --list-cloud and --fetch, and the destination
# file. Everything external is faked: no Docker daemon, database, cloud or
# root is needed, and none is touched.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(CDPATH= cd -- "$(mktemp -d)" && pwd -P)
trap 'rm -rf "${TMP:?}"' EXIT HUP INT TERM
fail() { echo "cloud contract: $*" >&2; exit 1; }

DEST_SECRET='DEST-SECRET-must-never-be-printed-42'
export DEST_SECRET

mkdir -p "$TMP/bin"
# The fake daemon. backupctl's cloud subcommands keep their objects in
# $MOCK_CLOUD_DIR. Anything a mode may not ask fails the test.
cat >"$TMP/bin/docker" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$MOCK_DOCKER_LOG"
argument() { # the value after $1 in "$@"
  want=$1; shift
  while [ "$#" -gt 1 ]; do [ "$1" = "$want" ] && { printf '%s' "$2"; return 0; }; shift; done
  return 1
}
cloud() { # the backupctl cloud subcommand, its arguments after it
  case "$*" in *--destination-stdin*) cat >"$MOCK_CLOUD_DIR.stdin" ;; esac
  case "${MOCK_CLOUD:-off}" in
    off) [ "$1" = upload ] && cat >/dev/null; echo 'No cloud copy destination is set; nothing was copied.' >&2; exit 3 ;;
    old) cat >/dev/null; exit 64 ;;
  esac
  case "$1" in
    destination-id)
      if [ "${MOCK_DEST_INVALID:-}" = 1 ]; then
        printf '%s\n' 'The saved cloud copy destination is no longer valid: Enter the bucket name. Open Settings, Backups, Cloud copy and save it again.' 'reason=cloud_destination_invalid' >&2
        exit 4
      fi
      echo "id=${MOCK_DEST_ID:-0123456789abcdef0123456789abcdef}" ;;
    upload)
      name=$(argument --name "$@"); size=$(argument --size "$@")
      [ -z "${MOCK_STARTED:-}" ] || : >"$MOCK_STARTED"
      # shellcheck disable=SC2254
      case "$name" in ${MOCK_SLOW_ON:-/}) /bin/sleep 5 ;; esac
      if [ "${MOCK_CLOUD}" = toolarge ]; then cat >/dev/null; printf '%s\n' 'The backup is larger than a cloud copy can be (156 GiB).' 'reason=cloud_too_large' >&2; exit 4; fi
      if [ "${MOCK_CLOUD}" = fail ] || { [ "${MOCK_CLOUD}" = fail-manifest ] && case "$name" in *.manifest.json) true ;; *) false ;; esac; }; then
        cat >/dev/null
        printf '%s\n' 'The storage service could not be reached from this server.' 'reason=cloud_unreachable' >&2; exit 4
      fi
      # A request from the console arrives while this file is being sent.
      if [ "${MOCK_REQUEST_ON:-}" = "$name" ]; then : >"$MOCK_REQUEST_FILE"; /bin/sleep 1; fi
      cat >"$MOCK_CLOUD_DIR/$name"
      [ "$(wc -c <"$MOCK_CLOUD_DIR/$name" | tr -d ' ')" = "$size" ] || { echo 'size mismatch' >&2; echo 'reason=cloud_integrity_failed' >&2; exit 4; }
      echo "uploaded $name" ;;
    fetch)
      name=$(argument --name "$@")
      case "${MOCK_FETCH:-}" in
        key) echo 'This server'"'"'s master key does not open the cloud copy.' >&2; echo 'reason=cloud_key_mismatch' >&2; exit 2 ;;
        corrupt) printf 'PARTIAL'; echo 'The cloud copy is damaged or incomplete, or does not match its manifest. Nothing it held may be used.' >&2; echo 'reason=cloud_integrity_failed' >&2; exit 4 ;;
      esac
      [ -f "$MOCK_CLOUD_DIR/$name" ] || { echo 'not there' >&2; echo 'reason=cloud_not_found' >&2; exit 4; }
      cat "$MOCK_CLOUD_DIR/$name" ;;
    list)
      ls "$MOCK_CLOUD_DIR" | grep '\.dump$' | while read -r d; do
        [ -f "$MOCK_CLOUD_DIR/${d%.dump}.manifest.json" ] && echo "$d"
      done | LC_ALL=C sort -r ;;
    prune)
      names=$(cat); printf '%s\n' "$names" >"$MOCK_CLOUD_DIR.pruned-input"
      [ -n "${MOCK_KEEP:-}" ] || exit 0
      printf '%s\n' "$names" | grep . | LC_ALL=C sort -r | tail -n +"$((MOCK_KEEP + 1))" | while read -r n; do
        if [ "${MOCK_PRUNE_LOCKED:-}" = "$n" ]; then echo "kept=$n"; continue; fi
        rm -f "$MOCK_CLOUD_DIR/$n" "$MOCK_CLOUD_DIR/${n%.dump}.manifest.json"; echo "deleted=$n"
      done ;;
    *) echo "unexpected cloud call: $*" >&2; exit 97 ;;
  esac
}
case "$*" in
  *' ps -a -q api') echo api-container ;;
  *'exec -T postgres sh -c '*pg_isready*) ;;
  *'exec -T postgres sh -c '*pg_dump*) printf 'PGDMP-cloud-%s' "${MOCK_DUMP_TAG:-x}" ;;
  *'exec -T postgres pg_restore --list'*) head -c 5 | grep -Fxq PGDMP ;;
  *'api backupctl manifest '*) printf '{"dump_sha256":"recorded"}\n' ;;
  *'exec -T api backupctl verify --dump-sha256 '*) cat >/dev/null ;;
  *'exec -T api backupctl schedule') printf 'schedule=%s\nkeep=%s\n' "${MOCK_SCHEDULE:-daily}" "${MOCK_LOCAL_KEEP:-7}" ;;
  *'exec -T api backupctl '*)
    [ "${MOCK_API_EXEC:-}" != down ] || { cat >/dev/null; echo 'service "api" is not running' >&2; exit 1; }
    shift_to=$(printf '%s' "$*" | sed 's/.*exec -T api backupctl //')
    # shellcheck disable=SC2086
    set -- $shift_to
    cloud "$@" ;;
  *'run --rm --no-deps --pull never -T --entrypoint backupctl api '*)
    shift_to=$(printf '%s' "$*" | sed 's/.*--entrypoint backupctl api //')
    # shellcheck disable=SC2086
    set -- $shift_to
    cloud "$@" ;;
  *) echo "unexpected docker call: $*" >&2; exit 97 ;;
esac
SH
cat >"$TMP/bin/df" <<'SH'
#!/bin/sh
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' '/dev/fake 100000000 1 90000000 1% /'
SH
printf '%s\n' '#!/bin/sh' 'case "$1" in 60) exec /bin/sleep 1 ;; esac' 'exit 0' >"$TMP/bin/sleep"
# A clock that moves one second per call, so backups taken in a row get distinct names.
cat >"$TMP/bin/date" <<'SH'
#!/bin/sh
n=$(cat "$MOCK_CLOCK" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$MOCK_CLOCK"
s=$((n % 60)); m=$((n / 60 % 60)); d=$((10 + n / 3600))
case "$2" in
  +%Y%m%dT%H%M%SZ) printf '202612%02dT10%02d%02dZ\n' "$d" "$m" "$s" ;;
  +%Y%m%d) printf '202612%02d\n' "$d" ;;
  +%Y-%m-%dT%H:%M:%SZ) printf '2026-12-%02dT10:%02d:%02dZ\n' "$d" "$m" "$s" ;;
  +%Y%m%dt%H%M%Sz) printf '202612%02dt10%02d%02dz\n' "$d" "$m" "$s" ;;
  *) echo "unexpected date call: $*" >&2; exit 97 ;;
esac
SH
chmod 0755 "$TMP/bin/docker" "$TMP/bin/df" "$TMP/bin/sleep" "$TMP/bin/date"
TUNNEX_BACKUP_LOCK=dir
export TUNNEX_BACKUP_LOCK

make_install() {
  inst="$TMP/$1"
  mkdir -p "$inst/upgrade-state/requests" "$inst/upgrade-state/status" "$TMP/cloud-$1"
  cp "$ROOT/deploy/upgrade.sh" "$inst/upgrade.sh"
  chmod 0755 "$inst/upgrade.sh"
  printf '%s\n' '# installed compose' >"$inst/tunnex.yml"
  printf '%s\n' 'POSTGRES_USER=tunnex' 'POSTGRES_DB=tunnex' 'COMPOSE_PROJECT_NAME=tunnex' >"$inst/.env"
  log="$inst/docker.log"; : >"$log"
  idx="$inst/upgrade-state/status/backups"
  state="$inst/backups/.cloud-state"
  cst="$inst/upgrade-state/status/backups-cloud"
  MOCK_DOCKER_LOG=$log MOCK_CLOUD_DIR="$TMP/cloud-$1" MOCK_CLOCK="$TMP/clock-$1" TUNNEX_SYSTEMD_DIR="$TMP/no-systemd"
  export MOCK_DOCKER_LOG MOCK_CLOUD_DIR MOCK_CLOCK TUNNEX_SYSTEMD_DIR
}
run() { (cd "$inst" && PATH="$TMP/bin:$PATH" "$@"); }
index() { sed -n "s/^$1=//p" "$idx"; }
# The cloud copy's own state file beside the index (F4).
cstat() { sed -n "s/^$1=//p" "$cst"; }
# The index keys of BKP-UX-1 and the restore test keys of BKP-UX-3: no cloud key ever.
BKPUX1_KEYS='dir timer bridge schedule keep state reason_code updated_at last_success_at last_failure_at last_failure_reason last_restore_at last_restore_dump restore_test_at restore_test_result restore_test_reason restore_test_dump restore_test_seconds restore_test_skipped_at restore_test_skip_reason item '
index_is_bkpux1() { [ "$(sed -n 's/=.*//p' "$idx" | uniq | tr '\n' ' ')" = "$BKPUX1_KEYS" ] || fail "${1:-}: the index changed: $(cat "$idx")"; }
dumps() { ls "$inst/backups" | grep '\.dump$' | LC_ALL=C sort -r; }
no_secret_in() {
  for leak in "$@"; do
    [ ! -e "$leak" ] || ! grep -R -Fq -e "$DEST_SECRET" "$leak" || fail "the destination secret reached $leak"
  done
}

# ---------------------------------------------------------------------------
# D8: with no destination the backup is exactly BKP-UX-1's: one question to
# backupctl, no state file, no cloud keys, nothing on stderr.
make_install off
run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail "backup with cloud off failed: $(cat "$inst/err")"
[ ! -s "$inst/err" ] || fail "cloud off printed on stderr: $(cat "$inst/err")"
dump=$(dumps | head -1)
[ "$(grep -c 'backupctl destination-id' "$log")" = 1 ] && ! grep -q 'backupctl upload' "$log" || fail "cloud off: $(grep backupctl "$log")"
[ ! -e "$state" ] && [ ! -e "$cst" ] || fail 'cloud off wrote cloud state'
index_is_bkpux1 'cloud off'
# An older image without the subcommand (exit 64): the same.
run env MOCK_CLOUD=old ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail 'backup with an old image failed'
[ ! -e "$state" ] && [ ! -e "$cst" ] || fail 'an old image wrote cloud state'

# D8: a destination is set. The new backup is copied, dump then manifest, and
# the index says so. The backup lock is released before the copy.
make_install on
run env MOCK_CLOUD=ok ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail "backup with cloud on failed: $(cat "$inst/err")"
dump=$(dumps | head -1); man="${dump%.dump}.manifest.json"
cmp -s "$inst/backups/$dump" "$MOCK_CLOUD_DIR/$dump" && cmp -s "$inst/backups/$man" "$MOCK_CLOUD_DIR/$man" || fail 'uploaded files differ from the backup'
[ "$(grep 'backupctl upload' "$log" | sed 's/.*--name \([^ ]*\).*/\1/' | tr '\n' ' ')" = "$dump $man " ] || fail "upload order: $(grep upload "$log")"
grep -Fq "cloud copy: $dump and its manifest are in the cloud, encrypted" "$inst/out" || fail "no copy line: $(cat "$inst/out")"
[ ! -e "$inst/backups/.lock.d" ] || fail 'backup lock left behind'
[ ! -e "$inst/backups/.cloud.lock.d" ] || fail 'copy lock left behind'
case "$(ls -l "$state")" in -rw-------*) ;; *) fail 'state file is not mode 0600' ;; esac
grep -Fxq "uploaded|$dump|$(cstat cloud_last_success_at)" "$state" || fail "state: $(cat "$state")"
[ "$(cstat cloud_state)" = idle ] && [ -n "$(cstat cloud_updated_at)" ] && [ -z "$(cstat cloud_last_failure_at)" ] || fail "cloud keys: $(cat "$cst" 2>/dev/null)"
[ "$(cstat cloud_item)" = "$dump|$(cstat cloud_last_success_at)" ] || fail "cloud_item: $(cstat cloud_item)"
# F4: the index is BKP-UX-1's, untouched; the cloud keys are their own file.
index_is_bkpux1 'cloud on'
[ "$(sed -n 's/=.*//p' "$cst" | uniq | tr '\n' ' ')" = 'cloud_state cloud_updated_at cloud_last_success_at cloud_last_failure_at cloud_last_failure_reason cloud_item ' ] ||
  fail "cloud state keys: $(cat "$cst")"
! grep -Evq '^[a-z_]+=[A-Za-z0-9:_.+/|-]*$' "$cst" || fail 'cloud state has a value outside its alphabet'
case "$(ls -l "$cst")" in -rw-r--r--*) ;; *) fail 'cloud state file is not mode 0644' ;; esac
grep -Fxq 'destination|0123456789abcdef0123456789abcdef' "$state" || fail "no destination in the record: $(cat "$state")"
! grep -Fq '0123456789abcdef' "$cst" "$idx" || fail 'the destination id reached a file the control plane reads'
# Copied backups are not copied again.
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'second backup failed'
! grep -Fq -- "--name $dump " "$log" || fail 'a copied backup was uploaded again'

# D8: the copy fails. The backup is kept, the exit code is 0, the index and the
# output say why and what happens next; the next run retries.
make_install retry
run env MOCK_CLOUD=fail ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail 'a failed copy failed the backup'
first=$(dumps | head -1)
[ -s "$inst/backups/$first" ] && [ -s "$inst/backups/${first%.dump}.manifest.json" ] || fail 'a failed copy removed the backup'
grep -Fq 'warning: the cloud copy failed: The storage service could not be reached from this server.' "$inst/err" || fail "failure line: $(cat "$inst/err")"
grep -Fq 'The backup on this server is kept; the copy is tried again with the next backup.' "$inst/err" || fail 'failure line says nothing of what happens next'
[ "$(index state)" = idle ] && [ -n "$(index last_success_at)" ] || fail 'a failed copy marked the backup failed'
[ "$(cstat cloud_last_failure_reason)" = cloud_unreachable ] && [ -n "$(cstat cloud_last_failure_at)" ] && [ -z "$(cstat cloud_item)" ] || fail "failure keys: $(cat "$cst" 2>/dev/null)"
# A manifest that fails after its dump went: not "in the cloud".
run env MOCK_CLOUD=fail-manifest ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup failed'
[ -z "$(cstat cloud_item)" ] || fail 'a dump without its manifest was reported in the cloud'
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail 'third backup failed'
[ "$(grep 'backupctl upload' "$log" | grep -c '\.dump ')" = 3 ] || fail "retry did not copy every backup: $(grep upload "$log")"
[ "$(grep 'backupctl upload' "$log" | grep '\.dump ' | sed 's/.*--name \([^ ]*\).*/\1/' | tr '\n' ' ')" = "$(dumps | tr '\n' ' ')" ] || fail 'retry is not newest first'
[ "$(cstat cloud_item | wc -l | tr -d ' ')" = 3 ] || fail "after the retry: $(cat "$cst" 2>/dev/null)"
# The failure stays in the history; the success after it is newer.
[ -n "$(cstat cloud_last_failure_at)" ] && [ "$(printf '%s\n%s\n' "$(cstat cloud_last_failure_at)" "$(cstat cloud_last_success_at)" | LC_ALL=C sort | tail -1)" = "$(cstat cloud_last_success_at)" ] ||
  fail "history after the retry: $(cat "$cst" 2>/dev/null)"

# A backup too large for a copy is not tried again; the next ones are copied.
make_install toolarge
run env MOCK_CLOUD=toolarge ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail 'too-large copy failed the backup'
huge=$(dumps | head -1)
grep -Fq 'larger than a cloud copy can be' "$inst/err" && grep -Fq "skipped|$huge|" "$state" || fail "too large: $(cat "$inst/err") $(cat "$state")"
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup after too large failed'
! grep -Fq -- "--name $huge " "$log" && [ "$(grep -c 'backupctl upload' "$log")" = 2 ] || fail "too large retried: $(grep upload "$log")"

# Bounded: at most three backups per run, the newest first. Pre-upgrade and
# pre-restore backups made while the copy was off are picked up too.
make_install bound
mkdir -m 0700 "$inst/backups"
for n in 01 02 03 04; do
  printf 'PGDMP-old-%s' "$n" >"$inst/backups/tunnex-202612${n}T020000Z-scheduled.dump"
  printf '{}\n' >"$inst/backups/tunnex-202612${n}T020000Z-scheduled.manifest.json"
done
printf 'PGDMP-upg' >"$inst/backups/tunnex-20261205T020000Z-8a3c6f1e-1d2b-4c5d-9e8f-0123456789ab.dump"
printf '{}\n' >"$inst/backups/tunnex-20261205T020000Z-8a3c6f1e-1d2b-4c5d-9e8f-0123456789ab.manifest.json"
printf 'PGDMP-unverified' >"$inst/backups/tunnex-20261206T020000Z-manual.dump"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'bounded run failed'
uploaded=$(grep 'backupctl upload' "$log" | grep '\.dump ' | sed 's/.*--name \([^ ]*\).*/\1/' | tr '\n' ' ')
newest=$(dumps | head -1)
[ "$uploaded" = "$newest tunnex-20261205T020000Z-8a3c6f1e-1d2b-4c5d-9e8f-0123456789ab.dump tunnex-20261204T020000Z-scheduled.dump " ] || fail "bounded run copied: $uploaded"
! grep -Fq 'tunnex-20261206T020000Z-manual.dump' "$log" || fail 'a backup without its manifest (not verified) was copied'

# A scheduled run that is not due still retries what is not copied yet.
make_install notdue
run env MOCK_CLOUD=fail ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail 'scheduled backup failed'
: >"$log"
run env MOCK_CLOUD=ok MOCK_SCHEDULE=weekly ./upgrade.sh --backup --scheduled >"$inst/out" 2>&1 || fail 'second scheduled run failed'
grep -Fq 'scheduled backup not due' "$inst/out" || fail "not due: $(cat "$inst/out")"
[ "$(dumps | wc -l | tr -d ' ')" = 1 ] || fail "a not-due run took a backup: $(dumps)"
[ "$(cstat cloud_item | wc -l | tr -d ' ')" = 1 ] && grep -Fq 'cloud copy:' "$inst/out" || fail "not-due run did not retry the copy: $(cat "$cst" 2>/dev/null)"

# D8: a request from the console waits for the runner that runs the copy, so
# the copy gives way: before each file, and during one (the stream is cut and
# backupctl aborts the upload). That is not a failure.
make_install interrupt
mkdir -m 0700 "$inst/backups"
big=tunnex-20261201T020000Z-manual.dump
head -c 1048576 /dev/zero | tr '\0' P >"$inst/backups/$big"
printf '{}\n' >"$inst/backups/${big%.dump}.manifest.json"
run env MOCK_CLOUD=ok MOCK_REQUEST_ON="$big" MOCK_REQUEST_FILE="$inst/upgrade-state/requests/request" ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" ||
  fail 'an interrupted copy failed the backup'
grep -Fq 'an upgrade or a backup was requested from the console, so the copy stopped' "$inst/out" || fail "interrupted line: $(cat "$inst/out")"
! grep -Fq 'cloud copy failed' "$inst/err" || fail 'an interrupted copy was reported as failed'
! grep -q '^last_failure' "$state" && ! grep -Fq "uploaded|$big|" "$state" || fail "state after an interrupted copy: $(cat "$state")"
[ -z "$(cstat cloud_last_failure_at)" ] || fail 'an interrupted copy was recorded as a failure'
[ -z "$(ls -a "$inst/backups" | grep 'fifo\|cloud-out')" ] || fail "copy leftovers: $(ls -a "$inst/backups")"
# A request already waiting: nothing is sent.
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >"$inst/out" 2>&1 || fail 'backup with a waiting request failed'
! grep -Fq 'backupctl upload' "$log" || fail 'a copy started while a request was waiting'
rm -f "$inst/upgrade-state/requests/request"
: >"$inst/upgrade-state/requests/backup-request"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with a waiting backup request failed'
! grep -Fq 'backupctl upload' "$log" || fail 'a copy started while a backup request was waiting'
rm -f "$inst/upgrade-state/requests/backup-request"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup after the request failed'
grep -Fq "uploaded|$big|" "$state" || [ "$(grep -c '^uploaded|' "$state")" -ge 3 ] || fail "the copy did not continue: $(cat "$state")"

# A copy already running (live copy lock): this run does not copy.
make_install busy
mkdir -p "$inst/backups/.cloud.lock.d"
printf '%s\n' "$$" >"$inst/backups/.cloud.lock.d/pid"
: >"$inst/backups/.cloud.lock.d/boot"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >"$inst/out" 2>&1 || fail 'backup during a copy failed'
! grep -Fq 'backupctl upload' "$log" || fail 'two copies ran at once'
grep -Fq 'another copy to the cloud is running' "$inst/out" || fail "busy line: $(cat "$inst/out")"
# A stale copy lock (dead pid) is taken over.
printf '%s\n' 999999 >"$inst/backups/.cloud.lock.d/pid"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with a stale copy lock failed'
grep -Fq 'backupctl upload' "$log" || fail 'a stale copy lock blocked the copy'

# D10: keep-in-cloud. backupctl prune gets only the scheduled backups this
# server copied; what it deleted is never copied again.
make_install prune
for n in 1 2 3; do run env MOCK_CLOUD=ok ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail "scheduled backup $n failed"; done
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'manual backup failed'
oldest=$(dumps | grep scheduled | tail -1)
: >"$log"
run env MOCK_CLOUD=ok MOCK_KEEP=2 ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail 'scheduled backup with keep failed'
! grep -q manual "$MOCK_CLOUD_DIR.pruned-input" || fail 'a manual copy was offered for deletion'
[ "$(grep -c scheduled "$MOCK_CLOUD_DIR.pruned-input")" = 4 ] || fail "prune input: $(cat "$MOCK_CLOUD_DIR.pruned-input")"
[ ! -e "$MOCK_CLOUD_DIR/$oldest" ] || fail 'prune did not delete the oldest copy'
grep -Fq "removed|$oldest|" "$state" || fail "removed not recorded: $(cat "$state")"
[ -s "$inst/backups/$oldest" ] || fail 'keep-in-cloud deleted a backup on this server'
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup after prune failed'
! grep -Fq -- "--name $oldest " "$log" || fail 'a copy deleted by keep-in-cloud was uploaded again'
! grep -q "cloud_item=$oldest|" "$cst" || fail 'a deleted copy is still reported in the cloud'

# --list-cloud and --fetch, with the destination in the database.
make_install fetch
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup to fetch failed'
dump=$(dumps | head -1); man="${dump%.dump}.manifest.json"
run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud >"$inst/out" 2>"$inst/err" || fail "list failed: $(cat "$inst/err")"
grep -Fxq "  $dump" "$inst/out" && grep -Fq "./upgrade.sh --fetch $dump" "$inst/out" || fail "list output: $(cat "$inst/out")"
mkdir "$inst/elsewhere"; mv "$inst/backups/$dump" "$inst/backups/$man" "$inst/elsewhere/"
run env MOCK_CLOUD=ok ./upgrade.sh --fetch "$dump" >"$inst/out" 2>"$inst/err" || fail "fetch failed: $(cat "$inst/err")"
cmp -s "$inst/backups/$dump" "$inst/elsewhere/$dump" && cmp -s "$inst/backups/$man" "$inst/elsewhere/$man" || fail 'fetched files differ'
case "$(ls -l "$inst/backups/$dump")" in -rw-------*) ;; *) fail 'fetched dump is not private' ;; esac
grep -Fq "'$inst/upgrade.sh' --restore '$inst/backups/$dump' --manifest-file '$inst/backups/$man'" "$inst/out" || fail "restore command: $(cat "$inst/out")"
[ -z "$(ls -a "$inst/backups" | grep '\.next$')" ] || fail 'staging files left behind'
# Already here: refused, nothing replaced, the restore command still given.
if run env MOCK_CLOUD=ok ./upgrade.sh --fetch "$dump" >"$inst/out" 2>"$inst/err"; then fail 'a fetch replaced a backup'; fi
grep -Fq 'is already in' "$inst/err" && grep -Fq -- '--restore' "$inst/err" || fail "already-there message: $(cat "$inst/err")"
rm -f "${inst:?}/backups/$dump" "${inst:?}/backups/$man"
# Wrong key: exit 2, nothing kept.
status=0; run env MOCK_CLOUD=ok MOCK_FETCH=key ./upgrade.sh --fetch "$dump" >/dev/null 2>"$inst/err" || status=$?
[ "$status" = 2 ] || fail "wrong key exit $status"
grep -Fq 'master key' "$inst/err" && grep -Fq 'Restore on a new server from the cloud' "$inst/err" || fail "wrong key message: $(cat "$inst/err")"
[ -z "$(ls "$inst/backups" | grep "^${dump%.dump}")" ] || fail 'a refused fetch left files'
# Damaged copy: exit 1, nothing kept, not even the partial output.
if run env MOCK_CLOUD=ok MOCK_FETCH=corrupt ./upgrade.sh --fetch "$dump" >/dev/null 2>"$inst/err"; then fail 'a damaged copy was fetched'; fi
grep -Fq 'damaged or incomplete' "$inst/err" || fail "damaged message: $(cat "$inst/err")"
[ -z "$(ls -a "$inst/backups" | grep "^${dump%.dump}")" ] || fail 'a damaged fetch left files'
# Not in the cloud.
if run env MOCK_CLOUD=ok ./upgrade.sh --fetch tunnex-20200101T000000Z-manual.dump >/dev/null 2>"$inst/err"; then fail 'a missing copy was fetched'; fi
# Names that are not backup names never reach backupctl.
: >"$log"
for bad in ../../etc/shadow tunnex-20261213T100000Z-manual.manifest.json 'tunnex-20261213T100000Z-manual.dump;id' x.dump \
  tunnex-20261213T100000Z-other.dump; do
  status=0; run env MOCK_CLOUD=ok ./upgrade.sh --fetch "$bad" >/dev/null 2>"$inst/err" || status=$?
  [ "$status" = 64 ] || fail "bad name $bad: exit $status (want 64, not the wrong-key 2)"
done
[ ! -s "$log" ] || fail "a bad name reached docker: $(cat "$log")"
# The API is stopped (a new server): a one-off container of its image is used.
run env MOCK_CLOUD=ok MOCK_API_EXEC=down ./upgrade.sh --fetch "$dump" >/dev/null 2>"$inst/err" || fail "fetch with the API stopped: $(cat "$inst/err")"
grep -Fq 'run --rm --no-deps --pull never -T --entrypoint backupctl api fetch' "$log" || fail 'no one-off container was used'
rm -f "${inst:?}/backups/$dump" "${inst:?}/backups/$man"
# A backup is running: the fetch waits for nothing and refuses.
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$$" >"$inst/backups/.lock.d/pid"; printf 'backup\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
if run env MOCK_CLOUD=ok ./upgrade.sh --fetch "$dump" >/dev/null 2>"$inst/err"; then fail 'fetch ran during a backup'; fi
rm -rf "${inst:?}/backups/.lock.d"
# No destination in this database (a new server) and no file: what to do.
if run env MOCK_CLOUD=off ./upgrade.sh --fetch "$dump" >/dev/null 2>"$inst/err"; then fail 'fetch without a destination succeeded'; fi
grep -Fq -- '--destination-file' "$inst/err" || fail "no-destination message: $(cat "$inst/err")"

# D9: the destination file reaches backupctl on standard input only, and is
# refused unless it is private to the user running the command.
umask 077
printf '{"provider":"s3","secret_access_key":"%s"}\n' "$DEST_SECRET" >"$TMP/dest.json"
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --fetch "$dump" --destination-file "$TMP/dest.json" >"$inst/out" 2>"$inst/err" || fail "fetch with a file: $(cat "$inst/err")"
grep -Fq -- 'fetch --name '"$dump"' --destination-stdin' "$log" || fail "file not passed as stdin: $(cat "$log")"
grep -Fq "$DEST_SECRET" "$MOCK_CLOUD_DIR.stdin" || fail 'the destination did not reach backupctl'
grep -Fq -- "--restore" "$inst/out" || fail 'no restore command after a fetch with a file'
no_secret_in "$log" "$inst/out" "$inst/err" "$idx" "$inst/backups"
chmod 0644 "$TMP/dest.json"
if run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud --destination-file "$TMP/dest.json" >/dev/null 2>"$inst/err"; then fail 'a readable destination file was accepted'; fi
grep -Fq 'chmod 600' "$inst/err" || fail "permission message: $(cat "$inst/err")"
chmod 0600 "$TMP/dest.json"
ln -s "$TMP/dest.json" "$TMP/dest-link.json"
if run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud --destination-file "$TMP/dest-link.json" >/dev/null 2>"$inst/err"; then fail 'a symbolic link was accepted'; fi
if run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud --destination-file "$TMP/missing.json" >/dev/null 2>"$inst/err"; then fail 'a missing file was accepted'; fi
head -c 20000 /dev/zero | tr '\0' a >"$TMP/big.json"
if run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud --destination-file "$TMP/big.json" >/dev/null 2>"$inst/err"; then fail 'an oversized file was accepted'; fi
run env MOCK_CLOUD=ok ./upgrade.sh --list-cloud --destination-file "$TMP/dest.json" >/dev/null 2>"$inst/err" || fail "list with a file: $(cat "$inst/err")"
no_secret_in "$log" "$inst/err"

# Options do not mix.
for bad in '--backup --destination-file x' '--destination-file x' '--fetch' '--list-cloud --fetch x' '--fetch x --apply' '--list-cloud --note x'; do
  # shellcheck disable=SC2086
  if run ./upgrade.sh $bad >/dev/null 2>"$inst/err"; then fail "accepted: $bad"; fi
  grep -Fq 'usage: upgrade.sh' "$inst/err" || fail "no usage for: $bad"
done

# F2: the record belongs to one destination. Another destination starts a
# fresh record: everything is copied there, and nothing reads "In the cloud"
# until it is.
make_install newdest
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'first backup failed'
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'second backup failed'
[ "$(cstat cloud_item | wc -l | tr -d ' ')" = 2 ] || fail "before the change: $(cat "$cst")"
# The destination changed, and the store is down: nothing is "In the cloud" any more.
: >"$log"
run env MOCK_CLOUD=fail MOCK_DEST_ID=fedcba9876543210fedcba9876543210 ./upgrade.sh --backup >"$inst/out" 2>&1 || fail 'backup after the change failed'
grep -Fq 'the destination changed' "$inst/out" || fail "no change line: $(cat "$inst/out")"
grep -Fxq 'destination|fedcba9876543210fedcba9876543210' "$state" && ! grep -q '^uploaded|' "$state" || fail "record after the change: $(cat "$state")"
[ -z "$(cstat cloud_item)" ] || fail 'backups still read "In the cloud" after the destination changed'
: >"$log"
run env MOCK_CLOUD=ok MOCK_DEST_ID=fedcba9876543210fedcba9876543210 ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup to the new destination failed'
[ "$(grep 'backupctl upload' "$log" | grep -c '\.dump ')" = 3 ] || fail "not everything was copied to the new destination: $(grep upload "$log")"

# F3: one line per backup still on disk. Lines for backups gone are dropped,
# except uploaded scheduled ones keep-in-cloud may still delete; a backup
# keep-in-cloud deleted is never copied again while it is on disk.
make_install record
mkdir -m 0700 "$inst/backups"
printf 'destination|0123456789abcdef0123456789abcdef\n' >"$state"
for n in 01 02 03; do
  printf 'uploaded|tunnex-202612%sT020000Z-manual.dump|2026-12-%sT02:01:00Z\n' "$n" "$n" >>"$state"
  printf 'uploaded|tunnex-202612%sT020000Z-scheduled.dump|2026-12-%sT02:01:00Z\n' "$n" "$n" >>"$state"
done
printf 'removed|tunnex-20261104T020000Z-scheduled.dump|2026-12-04T02:01:00Z\n' >>"$state"
printf 'PGDMP-x' >"$inst/backups/tunnex-20261104T020000Z-scheduled.dump"
printf '{}\n' >"$inst/backups/tunnex-20261104T020000Z-scheduled.manifest.json"
chmod 0600 "$state"
: >"$log"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with an old record failed'
! grep -q 'manual.dump|2026-12-0' "$state" || fail "lines for manual backups that are gone stayed: $(cat "$state")"
[ "$(grep -c '^uploaded|tunnex-202612..T020000Z-scheduled' "$state")" = 3 ] || fail "uploaded scheduled copies were forgotten: $(cat "$state")"
grep -Fq 'removed|tunnex-20261104T020000Z-scheduled.dump|' "$state" || fail 'a removed backup still on disk was forgotten'
! grep -Fq -- '--name tunnex-20261104T020000Z-scheduled.dump ' "$log" || fail 'a backup deleted by keep-in-cloud was copied again'

# F7: a saved destination that no longer validates: recorded, said, retried.
make_install invalid
run env MOCK_CLOUD=ok MOCK_DEST_INVALID=1 ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail 'an invalid destination failed the backup'
[ "$(cstat cloud_last_failure_reason)" = cloud_destination_invalid ] || fail "invalid destination: $(cat "$cst" 2>/dev/null)"
grep -Fq 'save it again' "$inst/err" || fail "invalid destination sentence: $(cat "$inst/err")"
! grep -Fq 'backupctl upload' "$log" || fail 'uploaded to an invalid destination'

# F9: a copy that is stopped (an upgrade signals it, or Ctrl-C) is recorded
# as cloud_failed, leaves no lock, and the next run retries.
make_install stop
(cd "$inst" && exec env PATH="$TMP/bin:$PATH" MOCK_CLOUD=ok MOCK_SLOW_ON=tunnex-20261210T100001Z-manual.dump MOCK_STARTED="$inst/started" ./upgrade.sh --backup >"$inst/out" 2>"$inst/err") &
copy_pid=$!
tries=0
until [ -e "$inst/started" ] || [ "$tries" -gt 100 ]; do /bin/sleep 0.1; tries=$((tries + 1)); done
[ -e "$inst/started" ] || fail 'the slow copy did not start'
/bin/sleep 0.3
kill -TERM "$copy_pid"
status=0; wait "$copy_pid" || status=$?
[ "$status" = 130 ] || fail "stopped copy exit $status: $(cat "$inst/err")"
grep -q '^last_failure|.*|cloud_failed$' "$state" && [ "$(cstat cloud_last_failure_reason)" = cloud_failed ] || fail "stopped copy not recorded: $(cat "$state")"
[ ! -e "$inst/backups/.cloud.lock.d" ] || fail 'a stopped copy left its lock'
[ -s "$inst/backups/tunnex-20261210T100001Z-manual.dump" ] || fail 'stopping the copy removed the backup'
grep -Fq 'recorded as failed (cloud_failed)' "$inst/err" || fail "stop line: $(cat "$inst/err")"
/bin/sleep 5
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup after a stopped copy failed'
grep -Fq 'uploaded|tunnex-20261210T100001Z-manual.dump|' "$state" || fail 'the stopped copy was not retried'
index_is_bkpux1 'after a stopped copy'
# A scheduled run copies inside a subshell (the backup and the restore test of
# BKP-UX-3 each run in their own): the copy lock names the process that runs
# the copy, so the upgrade's signal stops the copy and not its parent, and the
# restore test does not start after a copy that was stopped.
make_install stopsched
(cd "$inst" && exec env PATH="$TMP/bin:$PATH" MOCK_CLOUD=ok MOCK_SLOW_ON='*-scheduled.dump' MOCK_STARTED="$inst/started" ./upgrade.sh --backup --scheduled >"$inst/out" 2>"$inst/err") &
run_pid=$!
tries=0
until [ -e "$inst/started" ] || [ "$tries" -gt 100 ]; do /bin/sleep 0.1; tries=$((tries + 1)); done
[ -e "$inst/started" ] || fail 'the slow scheduled copy did not start'
/bin/sleep 0.3
lock_pid=$(cat "$inst/backups/.cloud.lock.d/pid")
[ -n "$lock_pid" ] && [ "$lock_pid" != "$run_pid" ] || fail "the copy lock names the scheduled run ($run_pid), not its copy ($lock_pid)"
kill -0 "$lock_pid" || fail 'the copy lock names no live process'
kill -TERM "$lock_pid"
status=0; wait "$run_pid" || status=$?
[ "$status" = 130 ] || fail "stopped scheduled copy exit $status: $(cat "$inst/err")"
grep -q '^last_failure|.*|cloud_failed$' "$state" || fail "stopped scheduled copy not recorded: $(cat "$state")"
[ ! -e "$inst/backups/.cloud.lock.d" ] || fail 'a stopped scheduled copy left its lock'
! grep -Fq 'backupctl restore-test-setting' "$log" || fail 'the restore test ran after a stopped copy'
/bin/sleep 5

# F12: leftovers of an interrupted copy, a FIFO included, are removed after a
# day; anything else is left alone.
make_install leftovers
mkdir -m 0700 "$inst/backups"
mkfifo "$inst/backups/.cloud-out.Ab12Cd.fifo"
: >"$inst/backups/.cloud-out.Ab12Cd"
: >"$inst/backups/.cloud-out.Ab12Cd.reason"
: >"$inst/backups/.cloud-out.not-ours"
: >"$inst/backups/notes.txt"
touch -t 202001010000 "$inst/backups/.cloud-out.Ab12Cd.fifo" "$inst/backups/.cloud-out.Ab12Cd" "$inst/backups/.cloud-out.Ab12Cd.reason" "$inst/backups/.cloud-out.not-ours" "$inst/backups/notes.txt"
run env MOCK_CLOUD=ok ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with leftovers failed'
[ ! -e "$inst/backups/.cloud-out.Ab12Cd.fifo" ] && [ ! -e "$inst/backups/.cloud-out.Ab12Cd" ] && [ ! -e "$inst/backups/.cloud-out.Ab12Cd.reason" ] || fail "leftovers stayed: $(ls -a "$inst/backups")"
[ -e "$inst/backups/.cloud-out.not-ours" ] && [ -e "$inst/backups/notes.txt" ] || fail 'a file that is not a leftover was removed'

# F12: a fetched backup is never this server's upload: not copied back, never
# offered to keep-in-cloud.
make_install fetched
run env MOCK_CLOUD=ok ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail 'scheduled backup failed'
got=$(dumps | head -1)
cp "$inst/backups/$got" "$MOCK_CLOUD_DIR/tunnex-20261101T020000Z-scheduled.dump"
cp "$inst/backups/${got%.dump}.manifest.json" "$MOCK_CLOUD_DIR/tunnex-20261101T020000Z-scheduled.manifest.json"
run env MOCK_CLOUD=ok ./upgrade.sh --fetch tunnex-20261101T020000Z-scheduled.dump >/dev/null 2>"$inst/err" || fail "fetch failed: $(cat "$inst/err")"
grep -Fq 'fetched|tunnex-20261101T020000Z-scheduled.dump|' "$state" || fail "fetch not recorded: $(cat "$state")"
# Walk finding: a fetched backup is in the cloud, so the console says so; it
# was shown as "Not copied".
grep -q '^cloud_item=tunnex-20261101T020000Z-scheduled\.dump|20' "$cst" || fail "fetched backup not reported in the cloud: $(cat "$cst")"
: >"$log"
run env MOCK_CLOUD=ok MOCK_KEEP=1 ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail 'scheduled backup after fetch failed'
! grep -Fq -- '--name tunnex-20261101T020000Z-scheduled.dump ' "$log" || fail 'a fetched backup was copied back'
! grep -Fq 'tunnex-20261101T020000Z-scheduled.dump' "$MOCK_CLOUD_DIR.pruned-input" || fail 'a fetched backup was offered to keep-in-cloud'
[ -e "$MOCK_CLOUD_DIR/tunnex-20261101T020000Z-scheduled.dump" ] || fail 'keep-in-cloud deleted a fetched backup'

echo 'cloud contract: ok'
