#!/bin/sh
# BKP-UX-1 contract for the host half: ./upgrade.sh --backup, --export-key and
# --restore, the daily timer, retention, the backup index for the control
# plane and the "Back up now" request. Everything external is faked: no
# Docker daemon, database, systemd or root is needed, and none is touched.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(CDPATH= cd -- "$(mktemp -d)" && pwd -P)
trap 'rm -rf "${TMP:?}"' EXIT HUP INT TERM
fail() { echo "backup contract: $*" >&2; exit 1; }

MASTER_KEY_VALUE='S0VZLW5ldmVyLXByaW50ZWQtb3Itc3RvcmVkLWhlcmUhISE='
FINGERPRINT='fp-9f8e7d6c5b4a-never-shown'
export MASTER_KEY_VALUE FINGERPRINT

mkdir -p "$TMP/bin"
# The fake daemon. It answers only what the backup modes may ask; anything else
# fails the test, so a mode that pulled an image, verified a release or reached
# for another stack would be caught here.
cat >"$TMP/bin/docker" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$MOCK_DOCKER_LOG"
# The databases of the fake postgres service, one name per line.
dbs="$MOCK_PG"
has_db() { grep -Fxq "$1" "$dbs"; }
case "$*" in
  'ps -a --filter '*) [ -z "${MOCK_AA_IDS:-}" ] || printf '%s\n' "$MOCK_AA_IDS" ;;
  'inspect --format '*'com.docker.compose.oneoff'*)
    for last in "$@"; do :; done
    cat "$MOCK_AA_DIR/$last" ;;
  'inspect --format '*) printf '%s\n' "${MOCK_API_LABELS:-}" ;;
  *' ps -a -q api') [ "${MOCK_NO_API:-}" = 1 ] || echo api-container ;;
  *' cp api:/usr/share/tunnex/host/upgrade-runner.sh '*)
    [ "${MOCK_API:-}" != down ] || exit 1
    for last in "$@"; do :; done
    cp "$MOCK_RUNNER_SOURCE" "$last" ;;
  *'exec -T postgres sh -c '*pg_isready*) [ "${MOCK_DB:-}" != down ] ;;
  *'exec -T postgres sh -c '*pg_dump*)
    [ "${MOCK_DB:-}" != down ] || exit 1
    case "${MOCK_DUMP:-}" in
      fail) exit 1 ;;
      empty) ;;
      garbage) printf 'not-an-archive' ;;
      slow) # A long dump: what does the index say at its start and near its end?
        cp "$MOCK_INDEX" "$MOCK_INDEX_COPY.start"; /bin/sleep 3; cp "$MOCK_INDEX" "$MOCK_INDEX_COPY.end"
        printf 'PGDMP-test-backup' ;;
      *) printf 'PGDMP-test-backup' ;;
    esac ;;
  *'exec -T postgres pg_restore --list'*) head -c 5 | grep -Fxq PGDMP ;;
  *'exec -T postgres pg_restore --no-owner --single-transaction --exit-on-error --username '*)
    for last in "$@"; do :; done
    has_db "$last" || { echo "pg_restore into a database that does not exist: $last" >&2; exit 97; }
    case "$*" in *--clean*) exit 97 ;; esac
    cat >"$MOCK_RESTORED"
    printf '%s\n' "$last" >"$MOCK_RESTORED.target"
    [ "${MOCK_RESTORE:-}" != fail ] ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username '*' --dbname postgres -At -c SELECT 1 FROM pg_database WHERE datname = '*)
    [ "${MOCK_DB:-}" != down ] || exit 1
    name=$(printf '%s' "$*" | sed "s/.*datname = '\([^']*\)'$/\1/")
    ! has_db "$name" || echo 1 ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username '*' --dbname postgres -c DROP DATABASE IF EXISTS "'*)
    [ "${MOCK_DROP:-}" != fail ] || exit 1
    name=$(printf '%s' "$*" | sed 's/.*DROP DATABASE IF EXISTS "\([^"]*\)"$/\1/')
    grep -Fxv "$name" "$dbs" >"$dbs.next" || true
    mv "$dbs.next" "$dbs" ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username '*' --dbname postgres --single-transaction -f -')
    sql=$(cat); printf '%s\n' "$sql" >>"$MOCK_DOCKER_LOG.sql"
    [ "${MOCK_RENAME:-}" != fail ] || exit 1
    [ "${MOCK_RENAME:-}" != term ] || kill -TERM "$PPID"
    printf '%s\n' "$sql" | sed -n 's/^ALTER DATABASE "\([^"]*\)" RENAME TO "\([^"]*\)";$/\1 \2/p' | while read -r from to; do
      has_db "$from" || exit 1
      sed "s/^$from\$/$to/" "$dbs" >"$dbs.next" && mv "$dbs.next" "$dbs"
    done
    [ "${MOCK_RENAME:-}" != lost ] || exit 1 ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username '*' --dbname postgres -f -')
    sql=$(cat); printf '%s\n' "$sql" >>"$MOCK_DOCKER_LOG.sql"
    [ "${MOCK_CREATE:-}" != fail ] || exit 1
    printf '%s\n' "$sql" | grep -Fq "FROM pg_database WHERE datname = 'tunnex' \\gexec" || exit 97
    printf '%s\n' "$sql" | sed -n "s/.*'\(tunnex_restore_[0-9a-z]*\)', pg_get_userbyid.*/\1/p" >>"$dbs" ;;
  *'api preflight --database-dump'*) printf 'PGDMP-external' ;;
  *'api preflight --database-verify-archive'*) cat >/dev/null ;;
  *'exec -T api backupctl schedule')
    # The setting of the control plane. Unset: an older image without the subcommand.
    case "${MOCK_SETTING-old-image}" in
      old-image) echo 'tunnex backupctl - backup manifest tooling' >&2; exit 64 ;;
      api-down) exit 1 ;;
      *) printf '%b\n' "$MOCK_SETTING" ;;
    esac ;;
  *'api backupctl manifest '*)
    [ "${MOCK_MANIFEST:-}" != fail ] || { echo 'backupctl: the database schema could not be read' >&2; exit 1; }
    # An operator's Ctrl-C or a service stop, after the dump is in place.
    [ "${MOCK_MANIFEST:-}" != term ] || { kill -TERM "$PPID"; exit 1; }
    for last in "$@"; do :; done
    printf '{"note":"%s","dump_sha256":"recorded"}\n' "$last" ;;
  *'exec -T api backupctl verify --dump-sha256 '*)
    cat >/dev/null
    # The API container is stopped or restarting: exec cannot run anything.
    [ "${MOCK_API_EXEC:-}" != down ] || exit 1
    echo "ok: fingerprint $FINGERPRINT"
    echo "REFUSING: fingerprint $FINGERPRINT" >&2
    exit "${MOCK_VERIFY:-0}" ;;
  *'run --rm --no-deps --pull never -T --entrypoint backupctl api verify --dump-sha256 '*)
    cat >/dev/null
    [ "${MOCK_RUN:-}" != broken ] || exit 125
    echo "REFUSING: fingerprint $FINGERPRINT" >&2
    exit "${MOCK_VERIFY:-0}" ;;
  *'run --rm --no-deps --pull never -T --entrypoint backupctl api')
    [ "${MOCK_RUN:-}" != broken ] || exit 125
    exit 64 ;;
  *'exec -T api cat /var/lib/tunnex/secrets/master.key')
    [ "${MOCK_API:-}" != down ] || exit 1
    printf '%s\n' "$MASTER_KEY_VALUE" ;;
  *'exec -T api wget -qO-'*) [ "${MOCK_HEALTH:-}" != fail ] ;;
  # BKP-UX-2: no cloud copy destination is set on these installations.
  *'exec -T api backupctl destination-id') echo 'No cloud copy destination is set; nothing was copied.' >&2; exit 3 ;;
  *' stop api'|*' start api'|*' up -d --wait --wait-timeout 900'*) ;;
  *) echo "unexpected docker call: $*" >&2; exit 97 ;;
esac
SH
cat >"$TMP/bin/df" <<'SH'
#!/bin/sh
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on'
printf '/dev/fake 100000000 1 %s 1%% /\n' "${MOCK_FREE_KB:-90000000}"
SH
cat >"$TMP/bin/systemctl" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$MOCK_SYSTEMCTL_LOG"
case "$1" in
  is-enabled) if [ -e "$MOCK_SYSTEMD_STATE/$2.enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  enable) for unit in "$@"; do case "$unit" in tunnex-*) : >"$MOCK_SYSTEMD_STATE/$unit.enabled" ;; esac; done ;;
  daemon-reload) ;;
  *) echo "unexpected systemctl call: $*" >&2; exit 97 ;;
esac
SH
# Waiting is not what is under test. The heartbeat's minute is one second here.
printf '%s\n' '#!/bin/sh' 'case "$1" in 60) exec /bin/sleep 1 ;; esac' 'exit 0' >"$TMP/bin/sleep"
# Root-only commands are run as an ordinary user: "id -u" says 0 and ownership
# changes are dropped. Nothing outside the test directory is written.
mkdir "$TMP/bin-root"
printf '%s\n' '#!/bin/sh' 'if [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi' >"$TMP/bin-root/id"
printf '%s\n' '#!/bin/sh' 'exit 0' >"$TMP/bin-root/chown"
cat >"$TMP/bin-root/install" <<'SH'
#!/bin/sh
set -eu
for argument in "$@"; do
  shift
  case "$argument" in -o|-g) skip=1; continue ;; esac
  if [ "${skip:-}" = 1 ]; then skip=; continue; fi
  set -- "$@" "$argument"
done
exec /usr/bin/install "$@"
SH
# flock for a host without it: the same kernel lock on the inherited descriptor.
mkdir "$TMP/bin-flock"
if command -v flock >/dev/null 2>&1; then
  ln -s "$(command -v flock)" "$TMP/bin-flock/flock"
else
  cat >"$TMP/bin-flock/flock" <<'PY'
#!/usr/bin/env python3
import fcntl, sys
assert sys.argv[1] == '-n'
try:
    fcntl.flock(int(sys.argv[2]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    sys.exit(1)
PY
  # Only the stand-in: a symlink to the host's flock is left as it is.
  chmod 0755 "$TMP/bin-flock/flock"
fi
chmod 0755 "$TMP/bin-root/id" "$TMP/bin-root/chown" "$TMP/bin-root/install"
# The lock directory is used unless a section asks for flock.
TUNNEX_BACKUP_LOCK=dir
export TUNNEX_BACKUP_LOCK
# A fixed clock for the weekly and monthly cases only.
mkdir "$TMP/bin-clock"
cat >"$TMP/bin-clock/date" <<'SH'
#!/bin/sh
[ "$1" = -u ] || { echo "unexpected date call: $*" >&2; exit 97; }
case "$2" in
  +%Y%m%dT%H%M%SZ) printf '%s\n' "$MOCK_NOW" ;;
  +%Y%m%d) printf '%s\n' "$MOCK_NOW" | cut -c1-8 ;;
  +%Y-%m-%dT%H:%M:%SZ) printf '%s\n' "$MOCK_NOW" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3T\4:\5:\6Z/' ;;
  *) echo "unexpected date call: $*" >&2; exit 97 ;;
esac
SH
chmod 0755 "$TMP/bin/docker" "$TMP/bin/df" "$TMP/bin/systemctl" "$TMP/bin/sleep" "$TMP/bin-clock/date"

make_install() {
  inst="$TMP/$1"
  mkdir -p "$inst" "$TMP/systemd-$1" "$TMP/systemd-state-$1"
  cp "$ROOT/deploy/upgrade.sh" "$inst/upgrade.sh"
  cp "$ROOT/deploy/upgrade-runner.sh" "$inst/upgrade-runner.sh"
  chmod 0755 "$inst/upgrade.sh" "$inst/upgrade-runner.sh"
  printf '%s\n' '# installed compose' >"$inst/tunnex.yml"
  printf '%s\n' 'POSTGRES_USER=tunnex' 'POSTGRES_DB=tunnex' 'COMPOSE_PROJECT_NAME=tunnex' >"$inst/.env"
  log="$inst/docker.log"; : >"$log"
  idx="$inst/upgrade-state/status/backups"
  MOCK_DOCKER_LOG=$log MOCK_SYSTEMCTL_LOG="$inst/systemctl.log" MOCK_RESTORED="$inst/restored"
  MOCK_SYSTEMD_STATE="$TMP/systemd-state-$1" TUNNEX_SYSTEMD_DIR="$TMP/systemd-$1"
  MOCK_API_LABELS="tunnex|$inst|true|"
  MOCK_PG="$inst/pg-databases"; printf '%s\n' postgres tunnex >"$MOCK_PG"
  MOCK_INDEX=$idx MOCK_INDEX_COPY="$inst/index-copy" MOCK_RUNNER_SOURCE="$ROOT/deploy/upgrade-runner.sh"
  export MOCK_DOCKER_LOG MOCK_SYSTEMCTL_LOG MOCK_RESTORED MOCK_SYSTEMD_STATE TUNNEX_SYSTEMD_DIR MOCK_API_LABELS
  export MOCK_PG MOCK_INDEX MOCK_INDEX_COPY MOCK_RUNNER_SOURCE
}
with_runner() { mkdir -p "$inst/upgrade-state/requests" "$inst/upgrade-state/status" "$inst/upgrade-state/work"; }
run() { (cd "$inst" && PATH="$TMP/bin:$PATH" "$@"); }
index() { sed -n "s/^$1=//p" "$idx"; }
count() { ls "$1" | wc -l | tr -d ' '; }
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}
# Nothing an operator or the control plane can read may carry the key or its fingerprint.
no_secret_in() {
  for leak in "$@"; do
    [ ! -e "$leak" ] || ! grep -R -Fq -e "$MASTER_KEY_VALUE" -e "$FINGERPRINT" "$leak" || fail "a secret or key fingerprint reached $leak"
  done
}
fake_backup() { # NAME [no-manifest]
  printf 'PGDMP-old-%s' "$1" >"$inst/backups/$1.dump"
  [ "${2:-}" = no-manifest ] || printf '{}\n' >"$inst/backups/$1.manifest.json"
}
hold_lock() {
  mkdir "$inst/backups/.lock.d"
  printf '%s\n' "$$" >"$inst/backups/.lock.d/pid"
  printf '%s\n' "$1" >"$inst/backups/.lock.d/kind"
  : >"$inst/backups/.lock.d/boot"
}
no_lock() { [ ! -e "$inst/backups/.lock.d" ] && [ ! -e "$inst/backups/.lock.kind" ] && [ -z "$(ls -a "$inst/backups" | grep '^\.lock\.stale')" ] || fail "$1"; }
as_root() { run env PATH="$TMP/bin-root:$TMP/bin:$PATH" TUNNEX_ROOT_UPGRADE_DIR="$inst/root" "$@"; }

# ---------------------------------------------------------------------------
# D1: --backup takes a verified backup and nothing else.
make_install manual
with_runner
run ./upgrade.sh --backup --note 'before the audit' >"$inst/out" 2>"$inst/err" || { cat "$inst/err" >&2; fail '--backup failed'; }
dump=$(ls "$inst/backups" | grep '^tunnex-[0-9]\{8\}T[0-9]\{6\}Z-manual\.dump$') || fail 'manual dump has the wrong name'
manifest="${dump%.dump}.manifest.json"
[ -s "$inst/backups/$dump" ] && [ -s "$inst/backups/$manifest" ] || fail 'dump or manifest is missing'
[ "$(ls -a "$inst/backups" | wc -l | tr -d ' ')" = 4 ] || fail "unexpected files in the backups directory: $(ls -a "$inst/backups")"
case "$(ls -ld "$inst/backups")" in drwx------*) ;; *) fail 'backups directory is not mode 0700' ;; esac
case "$(ls -l "$inst/backups/$dump")" in -rw-------*) ;; *) fail 'dump is not private' ;; esac
grep -Fq '"note":"before the audit"' "$inst/backups/$manifest" || fail '--note did not reach the manifest'
sha=$(sha256_of "$inst/backups/$dump")
grep -Fq -- "exec -T -e TUNNEX_BACKUP_DUMP_SHA256=$sha api backupctl manifest before the audit" "$log" || fail 'manifest was not bound to the dump SHA256'
grep -Fq -- "api backupctl verify --dump-sha256 $sha" "$log" || fail 'manifest was not verified against the dump'
grep -Fq 'exec -T postgres pg_restore --list' "$log" || fail 'archive was not checked in the postgres container'
[ "$(grep -c . "$log")" = "$(grep -c -- "^compose --project-name tunnex --env-file $inst/.env -f $inst/tunnex.yml exec -T " "$log")" ] ||
  fail "--backup did more than exec into this installation: $(cat "$log")"
grep -Fq "dump:     $inst/backups/$dump (17 bytes)" "$inst/out" || fail 'dump path and size were not printed'
grep -Fq "manifest: $inst/backups/$manifest" "$inst/out" || fail 'manifest path was not printed'
grep -Fq 'The master key is not in this backup, and the backup cannot be restored without it.' "$inst/out" || fail 'master key reminder missing (D2)'
grep -Fq -- "$inst/upgrade.sh --export-key /root/tunnex-master.key" "$inst/out" || fail 'export command missing from the reminder'
[ "$(cat "$inst/tunnex.yml")" = '# installed compose' ] && [ "$(grep -c . "$inst/.env")" = 3 ] || fail '--backup changed deployment files'
! grep -Fq 'backupctl schedule' "$log" || fail 'a manual backup asked for the schedule; it is always taken'
no_secret_in "$inst/out" "$inst/err" "$inst/backups" "$inst/upgrade-state"

# D11: the index, exactly as the control plane parses it.
[ "$(sed -n 's/=.*//p' "$idx" | tr '\n' ' ')" = 'dir timer bridge schedule keep state reason_code updated_at last_success_at last_failure_at last_failure_reason last_restore_at last_restore_dump restore_test_at restore_test_result restore_test_reason restore_test_dump restore_test_seconds restore_test_skipped_at restore_test_skip_reason item ' ] || fail "index keys: $(cat "$idx")"
! grep -Evq '^[a-z_]+=[A-Za-z0-9:_.+/|-]*$' "$idx" || fail 'index has a value outside its alphabet'
[ "$(index dir)" = "$inst/backups" ] && [ "$(index state)" = idle ] && [ -z "$(index reason_code)" ] || fail 'index state after success'
[ "$(index timer)" = unavailable ] && [ "$(index bridge)" = unavailable ] && [ -z "$(index schedule)" ] && [ "$(index keep)" = 7 ] || fail 'index timer/schedule/keep before any scheduled run'
[ "$(index last_success_at)" = "$(index updated_at)" ] && [ -z "$(index last_failure_at)" ] || fail 'index success time'
stamp=${dump#tunnex-}; stamp=${stamp%-manual.dump}
taken=$(printf '%s' "$stamp" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3T\4:\5:\6Z/')
[ "$(index item)" = "$dump|manual|$taken|17|verified" ] || fail "index item: $(index item)"
[ -z "$(index last_restore_at)" ] && [ -z "$(index last_restore_dump)" ] || fail 'index names a restore that never happened'
case "$(ls -l "$idx")" in -rw-r--r--*) ;; *) fail 'index is not mode 0644' ;; esac
[ ! -e "$idx.next" ] || fail 'index staging file left behind'

# Options do not mix with the upgrade's, and a note is one bounded line.
for bad in '--backup --apply' '--backup --manifest x' '--backup --restore x' '--scheduled' '--note x' \
  '--export-key' '--backup --expected-sequence 1' '--directory .' '--backup --manifest-file x' '--export-key x --note y'; do
  # shellcheck disable=SC2086
  if run ./upgrade.sh $bad >/dev/null 2>"$inst/err"; then fail "accepted: $bad"; fi
  grep -Fq 'usage: upgrade.sh' "$inst/err" || fail "no usage for: $bad"
done
if run ./upgrade.sh --backup --note "$(printf 'two\nlines')" >/dev/null 2>"$inst/err"; then fail 'multi-line note accepted'; fi
if run env TUNNEX_UPGRADE_HANDOFF=1 ./upgrade.sh --backup >/dev/null 2>&1; then fail '--backup ran inside a hand-off'; fi
[ "$(count "$inst/backups")" = 2 ] || fail 'a refused command wrote a backup'

# Failures: nothing is kept, the reason code is the documented one, exit is 13.
expect_failure() {
  reason=$1 sentence=$2; shift 2
  before=$(ls -a "$inst/backups")
  status=0
  run env "$@" ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
  [ "$status" = 13 ] || fail "$reason: exit $status, expected 13: $(cat "$inst/err")"
  grep -Fq "$sentence" "$inst/err" || fail "$reason: message was: $(cat "$inst/err")"
  [ "$(ls -a "$inst/backups")" = "$before" ] || fail "$reason: a failed backup left files: $(ls -a "$inst/backups")"
  [ "$(index state)" = failed ] && [ "$(index reason_code)" = "$reason" ] && [ "$(index last_failure_reason)" = "$reason" ] ||
    fail "$reason: index says $(index state)/$(index reason_code)"
  [ "$(index last_failure_at)" = "$(index updated_at)" ] && [ -n "$(index last_success_at)" ] || fail "$reason: index lost its history"
  [ "$(index item)" = "$dump|manual|$taken|17|verified" ] || fail "$reason: index lost the earlier backup"
  no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state"
}
expect_failure backup_empty 'error: backup failed; database backup was empty. No backup was kept.' MOCK_DUMP=empty
expect_failure backup_failed 'error: backup failed; database backup failed. No backup was kept.' MOCK_DUMP=fail
expect_failure database_unreachable 'error: backup failed; database backup failed; the database could not be reached. No backup was kept.' MOCK_DB=down
expect_failure backup_verification_failed 'error: backup failed; database backup is not a valid PostgreSQL archive. No backup was kept.' MOCK_DUMP=garbage
expect_failure backup_failed 'error: backup failed; backup manifest creation failed. No backup was kept.' MOCK_MANIFEST=fail
grep -Fq 'the database schema could not be read' "$inst/err" || fail 'the manifest refusal sentence of backupctl was hidden (D5)'
expect_failure backup_verification_failed 'error: backup failed; backup manifest verification failed. No backup was kept.' MOCK_VERIFY=2
# D10: twice the newest dump (17 bytes: 2 kB) must be free, checked before the dump.
: >"$log"
expect_failure disk_space_low "error: backup failed; not enough free disk space for a backup in $inst/backups (about 1 MB must be free). No backup was kept." MOCK_FREE_KB=1
[ ! -s "$log" ] || fail "a backup refused for disk space still reached the database: $(cat "$log")"
run env MOCK_FREE_KB=2 ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "2 kB free refused for a 17 byte dump: $(cat "$inst/err")"
[ "$(index state)" = idle ] && [ -z "$(index reason_code)" ] && [ "$(index last_failure_reason)" = disk_space_low ] || fail 'index after recovery'

# With no dump yet the floor is 256 MB.
make_install empty-disk
if run env MOCK_FREE_KB=262143 ./upgrade.sh --backup >/dev/null 2>"$inst/err"; then fail 'less than 256 MB free accepted'; fi
grep -Fq '(about 256 MB must be free)' "$inst/err" || fail "256 MB floor message: $(cat "$inst/err")"
[ "$(count "$inst/backups")" = 0 ] || fail 'refused backup left a file'
# No dashboard runner on this host: no index, and the backup still works.
run env MOCK_FREE_KB=262144 ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || fail "backup without a runner failed: $(cat "$inst/err")"
[ "$(count "$inst/backups")" = 2 ] && [ ! -e "$inst/upgrade-state" ] || fail 'backup without a runner'
[ ! -s "$inst/err" ] || fail "backup without a runner warned: $(cat "$inst/err")"
# BYODB: the dump and the archive check go through the API connection.
printf '%s\n' TUNNEX_DATABASE_MODE=external >>"$inst/.env"
: >"$log"
run ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "external database backup failed: $(cat "$inst/err")"
grep -Fq 'api preflight --database-dump' "$log" && grep -Fq 'api preflight --database-verify-archive' "$log" && ! grep -Fq 'exec -T postgres' "$log" ||
  fail 'external database backup used the bundled postgres service'
# Not an installation: refused before anything.
mkdir "$TMP/not-an-install"
if (cd "$TMP/not-an-install" && PATH="$TMP/bin:$PATH" "$inst/upgrade.sh" --backup --directory "$TMP/not-an-install") >/dev/null 2>"$inst/err"; then
  fail 'backup ran outside an installation'
fi
grep -Fq 'does not hold a Tunnex installation' "$inst/err" || fail 'missing installation message'

# ---------------------------------------------------------------------------
# One upgrade, backup or restore at a time (the lock directory; flock is below).
make_install locking
with_runner
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'first backup'
first_index=$(cat "$idx")
without_time() { grep -v '^updated_at=' "$idx"; }
first_untimed=$(without_time)
hold_lock upgrade
: >"$log"
status=0; run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 13 ] && grep -Fq 'error: backup refused; an upgrade is running. Nothing was changed.' "$inst/err" || fail 'backup ran during an upgrade'
[ "$(index state)" = failed ] && [ "$(index reason_code)" = upgrade_running ] || fail 'upgrade_running not recorded'
[ ! -s "$log" ] && [ -d "$inst/backups/.lock.d" ] || fail 'a refused backup touched the stack or the lock'
printf '%s\n' "$first_index" >"$idx"
# D9: a scheduled backup is skipped, quietly, while an upgrade or a restore
# runs. H5: it still refreshes the index, and only its time changes.
for owner in upgrade restore backup; do
  printf '%s\n' "$owner" >"$inst/backups/.lock.d/kind"
  sed 's/^updated_at=.*/updated_at=2020-01-01T00:00:00Z/' "$idx" >"$idx.old" && mv "$idx.old" "$idx"
  run ./upgrade.sh --backup --scheduled >"$inst/out" 2>"$inst/err" || fail "scheduled backup failed instead of skipping ($owner)"
  grep -Fq 'scheduled backup skipped: ' "$inst/out" || fail 'no skip message'
  [ "$(without_time)" = "$first_untimed" ] && [ ! -s "$log" ] && [ "$(count "$inst/backups")" = 2 ] || fail "skipped scheduled backup changed something ($owner)"
  [ "$(index updated_at)" != 2020-01-01T00:00:00Z ] || fail "skipped scheduled backup did not refresh the index ($owner)"
done
# A refresh by a run that does not hold the lock does not end someone else's "running".
sed 's/^state=.*/state=running/' "$idx" >"$idx.old" && mv "$idx.old" "$idx"
run ./upgrade.sh --backup --scheduled >/dev/null 2>&1 || fail 'skip while running'
[ "$(index state)" = running ] || fail 'a skipped run declared a running backup finished'
printf '%s\n' "$first_index" >"$idx"
printf '%s\n' restore >"$inst/backups/.lock.d/kind"
if run ./upgrade.sh --backup >/dev/null 2>"$inst/err"; then fail 'backup ran during a restore'; fi
grep -Fq 'error: backup refused; a restore is running. Nothing was changed.' "$inst/err" || fail 'restore-running message'
# H5: the pid is alive, but it was recorded before the last boot: not the holder.
printf '%s\n' boot-before >"$inst/backups/.lock.d/boot"
printf '%s\n' boot-now >"$inst/boot-id"
if run env TUNNEX_BOOT_ID_FILE="$inst/boot-id" ./upgrade.sh --backup >/dev/null 2>"$inst/err"; then :; else fail "a lock from before the reboot blocked a backup: $(cat "$inst/err")"; fi
no_lock 'lock left behind after taking over a lock from before the reboot'
# Same boot, live pid: held.
hold_lock backup
printf '%s\n' boot-now >"$inst/backups/.lock.d/boot"
if run env TUNNEX_BOOT_ID_FILE="$inst/boot-id" ./upgrade.sh --backup >/dev/null 2>&1; then fail 'a held lock of this boot was taken over'; fi
# A lock whose process is gone does not block backups for ever.
sh -c 'exit 0' & dead=$!
wait "$dead"
printf '%s\n' "$dead" >"$inst/backups/.lock.d/pid"
run env TUNNEX_BOOT_ID_FILE="$inst/boot-id" ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "stale lock blocked a backup: $(cat "$inst/err")"
no_lock 'lock left behind after a backup'
# The takeover renames before it removes, so two processes cannot both win.
grep -Fq 'mv "$BACKUP_LOCK.d" "$_bl_stale"' "$inst/upgrade.sh" || fail 'stale lock is not taken over by rename'

# H5: flock, where the host has it. The kernel holds the lock on a descriptor,
# so it ends with its process, whatever a file says.
flock_run() { (cd "$inst" && TUNNEX_BACKUP_LOCK='' PATH="$TMP/bin-flock:$TMP/bin:$PATH" "$@"); }
rm -f "${inst:?}/held"
(
  PATH="$TMP/bin-flock:$PATH"
  exec 9>>"$inst/backups/.lock"
  flock -n 9 || exit 1
  printf '%s\n' upgrade >"$inst/backups/.lock.kind"
  : >"$inst/held"
  exec /bin/sleep 120
) &
holder=$!
tries=0
while [ ! -e "$inst/held" ]; do tries=$((tries + 1)); [ "$tries" -lt 100 ] || fail 'flock holder did not start'; /bin/sleep 0.1; done
: >"$log"; status=0
flock_run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 13 ] && grep -Fq 'error: backup refused; an upgrade is running. Nothing was changed.' "$inst/err" && [ ! -s "$log" ] || fail "flock: backup ran while the lock was held: $(cat "$inst/err")"
printf '%s\n' "$first_index" >"$idx"
flock_run ./upgrade.sh --backup --scheduled >"$inst/out" 2>&1 || fail 'flock: scheduled run did not skip'
grep -Fq 'scheduled backup skipped: an upgrade is running' "$inst/out" || fail 'flock: skip message'
[ "$(cat "$inst/backups/.lock.kind")" = upgrade ] || fail 'flock: a refused run rewrote the holder'
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null || true
# The holder is gone; its kind file is still there and means nothing.
before=$(count "$inst/backups")
flock_run ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "flock: a dead holder blocked a backup: $(cat "$inst/err")"
[ "$(count "$inst/backups")" = "$((before + 2))" ] && [ ! -e "$inst/backups/.lock.kind" ] && [ ! -e "$inst/backups/.lock.d" ] || fail 'flock: backup after the holder died'
[ "$(grep -c '^item=' "$idx")" = "$(ls "$inst/backups" | grep -c '\.dump$')" ] || fail 'flock: the lock file reached the index'
rm -f "${inst:?}/backups/.lock"

# ---------------------------------------------------------------------------
# H6: a long dump keeps the index fresh, and a dead run leaves nothing behind.
make_install heartbeat
with_runner
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup before the heartbeat'
run env MOCK_DUMP=slow ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "slow backup failed: $(cat "$inst/err")"
grep -Fxq 'state=running' "$inst/index-copy.start" && grep -Fxq 'state=running' "$inst/index-copy.end" || fail 'index did not say running during the dump'
[ "$(sed -n 's/^updated_at=//p' "$inst/index-copy.start")" != "$(sed -n 's/^updated_at=//p' "$inst/index-copy.end")" ] ||
  fail 'the index was not refreshed while the dump ran'
[ "$(index state)" = idle ] || fail 'index after a slow backup'
done_at=$(index updated_at)
/bin/sleep 2
[ "$(index state)" = idle ] && [ "$(index updated_at)" = "$done_at" ] || fail 'the heartbeat outlived its backup'
[ -z "$(ls "$inst/upgrade-state/status" | grep -v '^backups$')" ] || fail "index staging files left: $(ls "$inst/upgrade-state/status")"
# A TERM after the dump is in place and before its manifest: no backup is kept.
before=$(ls -a "$inst/backups"); status=0
run env MOCK_MANIFEST=term ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 130 ] || fail "interrupted backup exit $status"
[ "$(ls -a "$inst/backups")" = "$before" ] || fail "an interrupted backup left files: $(ls -a "$inst/backups")"
[ "$(index state)" = failed ] && [ "$(index reason_code)" = backup_failed ] || fail 'an interrupted backup is not recorded as failed'
no_lock 'an interrupted backup left the lock'
# Staging files of a dead run go after a day; nothing else does.
old() { : >"$inst/backups/$1"; touch -t 202001010000 "$inst/backups/$1"; }
old tunnex-20200101T000000Z-manual.dump.next
old tunnex-20200101T000000Z-scheduled.manifest.json.next
old tunnex-20200101T000000Z-manual.dump
old notes.dump.next
old tunnex-other.dump.next
: >"$inst/backups/tunnex-20261213T000000Z-manual.dump.next"
: >"$inst/precious"; touch -t 202001010000 "$inst/precious"
ln -s "$inst/precious" "$inst/backups/tunnex-20200102T000000Z-manual.dump.next"
mkdir "$inst/backups/tunnex-20200103T000000Z-manual.dump.next"
run ./upgrade.sh --backup >/dev/null 2>"$inst/err" || fail "backup with leftovers: $(cat "$inst/err")"
for gone in tunnex-20200101T000000Z-manual.dump.next tunnex-20200101T000000Z-scheduled.manifest.json.next; do
  [ ! -e "$inst/backups/$gone" ] || fail "an old staging file was kept: $gone"
done
for kept in tunnex-20200101T000000Z-manual.dump notes.dump.next tunnex-other.dump.next tunnex-20261213T000000Z-manual.dump.next \
  tunnex-20200102T000000Z-manual.dump.next tunnex-20200103T000000Z-manual.dump.next; do
  [ -e "$inst/backups/$kept" ] || [ -L "$inst/backups/$kept" ] || fail "leftover cleanup removed $kept"
done
[ -e "$inst/precious" ] || fail 'leftover cleanup followed a symbolic link'

# ---------------------------------------------------------------------------
# D9: the daily timer and the request path unit. H7: only root installs them,
# and the root copies the units start are refreshed first.
make_install scheduled
with_runner
units=$TUNNEX_SYSTEMD_DIR
if [ "$(/usr/bin/id -u)" != 0 ]; then
  : >"$units/tunnex-upgrade-runner.service"
  if run env TUNNEX_ROOT_UPGRADE_DIR="$inst/root" ./upgrade.sh --install-backup-units >/dev/null 2>"$inst/err"; then fail 'units installed without root'; fi
  grep -Fq 'must run as root' "$inst/err" || fail 'no root message'
  [ "$(count "$units")" = 1 ] && [ ! -e "$inst/root" ] || fail 'a refused unit install wrote files'
  rm -f "${units:?}/tunnex-upgrade-runner.service"
fi
# Without the dashboard runner unit there is nothing to attach the request to.
if as_root ./upgrade.sh --install-backup-units >/dev/null 2>"$inst/err"; then fail 'units installed without the runner'; fi
grep -Fq 'this server has no dashboard upgrade runner' "$inst/err" || fail 'no-runner message'
[ "$(count "$units")" = 0 ] && [ ! -e "$inst/root" ] || fail 'refused unit install left files'
: >"$units/tunnex-upgrade-runner.service"
# The root runner is from an older release and the API is down: refuse, change nothing.
mkdir "$inst/root"
printf '%s\n' '#!/bin/sh' '# an older runner' >"$inst/root/upgrade-runner.sh"
printf '%s\n' '#!/bin/sh' '# an older helper' >"$inst/root/upgrade.sh"
if as_root env MOCK_API=down ./upgrade.sh --install-backup-units >/dev/null 2>"$inst/err"; then fail 'units installed beside an old runner'; fi
grep -Fq 'is from an older release and the current one could not be copied out of the running API container' "$inst/err" || fail "old runner message: $(cat "$inst/err")"
[ "$(count "$units")" = 1 ] && grep -Fq 'an older runner' "$inst/root/upgrade-runner.sh" || fail 'a refused unit install changed the runner or wrote units'
as_root ./upgrade.sh --install-backup-units >"$inst/out" 2>"$inst/err" || fail "unit install failed: $(cat "$inst/err")"
cmp -s "$inst/upgrade.sh" "$inst/root/upgrade.sh" && cmp -s "$ROOT/deploy/upgrade-runner.sh" "$inst/root/upgrade-runner.sh" || fail 'root helpers were not refreshed before the units'
[ -x "$inst/root/upgrade.sh" ] && [ -x "$inst/root/upgrade-runner.sh" ] && [ -z "$(ls "$inst/root" | grep next)" ] || fail 'root helpers are not executable or left staging files'
grep -Fxq "ExecStart=$inst/root/upgrade.sh --backup --scheduled" "$units/tunnex-backup.service" || fail 'backup service command'
grep -Fxq "Environment=\"TUNNEX_DIR=$inst\"" "$units/tunnex-backup.service" || fail 'backup service installation directory'
grep -Fxq 'Type=oneshot' "$units/tunnex-backup.service" && grep -Fxq 'NoNewPrivileges=true' "$units/tunnex-backup.service" || fail 'backup service hardening'
grep -Fxq 'OnCalendar=*-*-* 02:00:00' "$units/tunnex-backup.timer" && grep -Fxq 'RandomizedDelaySec=3h' "$units/tunnex-backup.timer" &&
  grep -Fxq 'Persistent=true' "$units/tunnex-backup.timer" && grep -Fxq 'Unit=tunnex-backup.service' "$units/tunnex-backup.timer" || fail 'timer is not daily at a randomised time'
grep -Fxq "PathExists=$inst/upgrade-state/requests/backup-request" "$units/tunnex-backup-request.path" &&
  grep -Fxq 'Unit=tunnex-upgrade-runner.service' "$units/tunnex-backup-request.path" || fail 'request path unit'
for unit in tunnex-backup.service tunnex-backup.timer tunnex-backup-request.path; do
  case "$(ls -l "$units/$unit")" in -rw-r--r--*) ;; *) fail "$unit is not mode 0644" ;; esac
  [ ! -e "$units/$unit.next" ] || fail "$unit staging file left behind"
done
[ "$(cat "$inst/systemctl.log")" = 'daemon-reload
enable --now tunnex-backup-request.path
enable --now tunnex-backup.timer
is-enabled tunnex-backup.timer
is-enabled tunnex-backup-request.path' ] || fail "systemctl calls: $(cat "$inst/systemctl.log")"
[ "$(index timer)" = on ] && [ "$(index bridge)" = on ] && [ "$(index state)" = idle ] && [ -z "$(index last_success_at)" ] || fail 'index after unit install'
# Current helpers are left alone: no copy out of the API is needed.
: >"$log"
as_root env MOCK_API=down ./upgrade.sh --install-backup-units >/dev/null 2>"$inst/err" || fail "unit install with current helpers: $(cat "$inst/err")"
[ ! -s "$log" ] || fail 'a current runner was fetched again'
# The operator turns the timer off; a later install or upgrade does not turn it on again.
rm -f "${MOCK_SYSTEMD_STATE:?}/tunnex-backup.timer.enabled"
: >"$inst/systemctl.log"
as_root ./upgrade.sh --install-backup-units >/dev/null 2>&1 || fail 'second unit install'
! grep -Fq 'enable --now tunnex-backup.timer' "$inst/systemctl.log" || fail 'a disabled timer was enabled again'
[ "$(index timer)" = off ] && [ "$(index bridge)" = on ] || fail 'index does not say the timer is off'
: >"$MOCK_SYSTEMD_STATE/tunnex-backup.timer.enabled"
# H7: nobody watches the request file: bridge=off, or unavailable when the path
# unit belongs to another installation or is not there.
rm -f "${MOCK_SYSTEMD_STATE:?}/tunnex-backup-request.path.enabled"
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with the bridge disabled'
[ "$(index bridge)" = off ] && [ "$(index timer)" = on ] || fail 'a disabled request path is not bridge=off'
: >"$MOCK_SYSTEMD_STATE/tunnex-backup-request.path.enabled"
cp "$units/tunnex-backup-request.path" "$TMP/own.path"
sed "s|PathExists=$inst/|PathExists=$TMP/manual/|" "$TMP/own.path" >"$units/tunnex-backup-request.path"
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with a foreign path unit'
[ "$(index bridge)" = unavailable ] && [ "$(index timer)" = on ] || fail 'a foreign request path is reported as this bridge'
rm -f "${units:?}/tunnex-backup-request.path"
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup without a path unit'
[ "$(index bridge)" = unavailable ] && [ "$(index timer)" = on ] || fail 'a missing request path is not bridge=unavailable'
cp "$TMP/own.path" "$units/tunnex-backup-request.path"
# Units of another installation on the same host are not this one's schedule.
cp "$units/tunnex-backup.service" "$TMP/own.service"
sed "s|TUNNEX_DIR=$inst|TUNNEX_DIR=$TMP/manual|" "$TMP/own.service" >"$units/tunnex-backup.service"
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with foreign units'
[ "$(index timer)" = unavailable ] && [ "$(index bridge)" = on ] || fail 'foreign units reported as the timer of this installation'
cp "$TMP/own.service" "$units/tunnex-backup.service"
# The installation is reached through a symbolic link: still this installation.
ln -s "$inst" "$TMP/scheduled-link"
(cd "$TMP/scheduled-link" && PATH="$TMP/bin:$PATH" ./upgrade.sh --backup --directory "$TMP/scheduled-link") >/dev/null 2>&1 || fail 'backup through a link'
[ "$(index timer)" = on ] && [ "$(index bridge)" = on ] || fail 'units are not recognised through a symbolic link'
rm -f "${inst:?}/backups"/*

# D10: scheduled backups beyond "keep" (the setting) go; nothing else does.
printf '%s\n' TUNNEX_BACKUP_KEEP=1 >>"$inst/.env" # an old fallback knob: nothing reads it
for day in 01 02 03 04 05 06; do fake_backup "tunnex-202611${day}T020000Z-scheduled"; done
fake_backup tunnex-20261103T020000Z-scheduled-1
fake_backup tunnex-20261101T090000Z-manual
fake_backup tunnex-20261102T090000Z-12345678-1234-1234-1234-123456789abc
fake_backup tunnex-20261102T100000Z-scheduledx
: >"$inst/backups/notes-scheduled.dump"
: >"$log"
run env MOCK_SETTING='schedule=daily\nkeep=3' ./upgrade.sh --backup --scheduled >"$inst/out" 2>"$inst/err" || fail "scheduled backup failed: $(cat "$inst/err")"
[ "$(sed -n 1p "$log")" = "compose --project-name tunnex --env-file $inst/.env -f $inst/tunnex.yml exec -T api backupctl schedule" ] || fail 'a scheduled run did not ask the control plane first'
new=$(ls "$inst/backups" | grep "^tunnex-$(date -u +%Y)[0-9]*T[0-9]*Z-scheduled\.dump$" | tail -1)
[ -n "$new" ] && grep -Fq '"note":"scheduled"' "$inst/backups/${new%.dump}.manifest.json" || fail 'scheduled backup name or note'
[ "$(ls "$inst/backups" | grep -c -- '-scheduled\(-[0-9]*\)\{0,1\}\.dump$')" = 4 ] || fail "retention kept: $(ls "$inst/backups")"
for kept in "$new" tunnex-20261106T020000Z-scheduled.dump tunnex-20261105T020000Z-scheduled.dump \
  tunnex-20261101T090000Z-manual.dump tunnex-20261102T090000Z-12345678-1234-1234-1234-123456789abc.dump \
  tunnex-20261102T100000Z-scheduledx.dump notes-scheduled.dump; do
  [ -e "$inst/backups/$kept" ] || fail "retention deleted $kept"
done
for gone in tunnex-20261104T020000Z-scheduled tunnex-20261103T020000Z-scheduled-1 tunnex-20261103T020000Z-scheduled tunnex-20261101T020000Z-scheduled; do
  [ ! -e "$inst/backups/$gone.dump" ] && [ ! -e "$inst/backups/$gone.manifest.json" ] || fail "retention kept $gone or its manifest"
done
[ -e "$inst/backups/tunnex-20261101T090000Z-manual.manifest.json" ] || fail 'retention deleted a manual manifest'
grep -Fq 'scheduled backups kept: 3; manual and pre-upgrade backups are never deleted' "$inst/out" || fail 'retention line'
[ "$(index keep)" = 3 ] && [ "$(index schedule)" = daily ] && [ "$(index timer)" = on ] || fail 'index keep/schedule/timer'
[ "$(grep -c '^item=' "$idx")" = 6 ] || fail "index items: $(grep '^item=' "$idx")"
[ "$(sed -n 's/^item=//p' "$idx" | head -1 | cut -d'|' -f1,2,5)" = "$new|scheduled|verified" ] || fail 'newest item is not first'
grep -Fxq 'item=tunnex-20261102T090000Z-12345678-1234-1234-1234-123456789abc.dump|pre_upgrade|2026-11-02T09:00:00Z|70|verified' "$idx" || fail "pre-upgrade item: $(cat "$idx")"
grep -Fxq 'item=tunnex-20261101T090000Z-manual.dump|manual|2026-11-01T09:00:00Z|40|verified' "$idx" || fail 'manual item'
! grep -Fq notes-scheduled "$idx" || fail 'a foreign file reached the index'
# A manual backup never prunes, and the index keeps what the last scheduled run read.
run env MOCK_SETTING='schedule=off\nkeep=1' ./upgrade.sh --backup >/dev/null 2>&1 || fail 'manual backup after retention'
[ "$(ls "$inst/backups" | grep -c -- '-scheduled\(-[0-9]*\)\{0,1\}\.dump$')" = 4 ] || fail 'a manual backup pruned'
[ "$(index keep)" = 3 ] && [ "$(index schedule)" = daily ] || fail 'a manual backup changed the recorded schedule'

# D9: the schedule is a setting. Off, daily, weekly, monthly, and unreadable.
scheduled_run() { # SETTING NOW -> runs with a fixed clock
  : >"$log"; status=0
  run env PATH="$TMP/bin-clock:$TMP/bin:$PATH" MOCK_NOW="$2" ${1:+MOCK_SETTING="$1"} ./upgrade.sh --backup --scheduled >"$inst/out" 2>"$inst/err" || status=$?
  [ "$status" = 0 ] || fail "scheduled run ($1 at $2) exit $status: $(cat "$inst/err")"
}
start_with() { rm -f "${inst:?}/backups"/*; for name in "$@"; do fake_backup "$name"; done; }
taken() { [ -s "$inst/backups/tunnex-$1-scheduled.dump" ] && [ -s "$inst/backups/tunnex-$1-scheduled.manifest.json" ] || fail "$2: no backup was taken"; }
not_taken() { # NOW WHY SCHEDULE KEEP
  [ ! -e "$inst/backups/tunnex-$1-scheduled.dump" ] || fail "$2: a backup was taken"
  # BKP-UX-2 D8: a run that is not due may still retry the cloud copy of earlier backups.
  # BKP-UX-3 D5: the restore test then asks for its own setting (unreadable here: no test).
  [ "$(grep -v -e 'exec -T api backupctl upload ' -e 'exec -T api backupctl destination-id' -e 'exec -T api backupctl restore-test-setting$' "$log" | grep -c .)" = 1 ] && grep -Fq 'exec -T api backupctl schedule' "$log" || fail "$2: more than the setting was read: $(cat "$log")"
  [ "$(index schedule)" = "$3" ] && [ "$(index keep)" = "$4" ] && [ "$(index state)" = idle ] || fail "$2: index says $(index schedule)/$(index keep)/$(index state)"
  [ "$(index updated_at)" = "$(printf '%s' "$1" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3T\4:\5:\6Z/')" ] || fail "$2: index was not refreshed"
  no_lock "$2: lock left behind"
}
# Off: no backup, exit 0, the index still says what was read.
start_with tunnex-20261101T020000Z-scheduled
before_success=$(index last_success_at)
scheduled_run 'schedule=off\nkeep=4' 20261213T030000Z
not_taken 20261213T030000Z off off 4
grep -Fq 'scheduled backups are turned off in Settings, Backups; no backup was taken' "$inst/out" || fail 'off message'
[ "$(index last_success_at)" = "$before_success" ] && [ -e "$inst/backups/tunnex-20261101T020000Z-scheduled.dump" ] || fail 'off changed the history or pruned'
# Daily: always.
start_with tunnex-20261213T010000Z-scheduled
scheduled_run 'schedule=daily\nkeep=9' 20261213T030000Z
taken 20261213T030000Z daily
[ "$(index schedule)" = daily ] && [ "$(index keep)" = 9 ] && [ "$(index last_success_at)" = 2026-12-13T03:00:00Z ] || fail 'daily index'
# Weekly: when the newest scheduled backup is 7 days old or more, by date.
start_with tunnex-20261207T000100Z-scheduled tunnex-20261101T000000Z-scheduled
scheduled_run 'schedule=weekly\nkeep=9' 20261213T235900Z
not_taken 20261213T235900Z 'weekly, 6 days' weekly 9
grep -Fq 'scheduled backup not due: the schedule is weekly and the newest scheduled backup is 6 days old' "$inst/out" || fail 'weekly not-due message'
start_with tunnex-20261206T235900Z-scheduled
scheduled_run 'schedule=weekly\nkeep=9' 20261213T000100Z
taken 20261213T000100Z 'weekly, 7 days'
start_with tunnex-20261229T030000Z-scheduled
scheduled_run 'schedule=weekly\nkeep=9' 20270105T030000Z
taken 20270105T030000Z 'weekly across a year end'
start_with tunnex-20261230T030000Z-scheduled
scheduled_run 'schedule=weekly\nkeep=9' 20270105T030000Z
not_taken 20270105T030000Z 'weekly across a year end, 6 days' weekly 9
# No scheduled backup yet, or only one that never verified: due.
start_with tunnex-20261212T030000Z-manual
scheduled_run 'schedule=weekly\nkeep=9' 20261213T030000Z
taken 20261213T030000Z 'weekly with no scheduled backup'
start_with
fake_backup tunnex-20261212T030000Z-scheduled no-manifest
scheduled_run 'schedule=monthly\nkeep=9' 20261213T030000Z
taken 20261213T030000Z 'monthly with only an unverified scheduled backup'
# Monthly: 30 days or more.
start_with tunnex-20261114T030000Z-scheduled
scheduled_run 'schedule=monthly\nkeep=2' 20261213T030000Z
not_taken 20261213T030000Z 'monthly, 29 days' monthly 2
start_with tunnex-20261113T230000Z-scheduled tunnex-20261001T030000Z-scheduled tunnex-20260901T030000Z-scheduled
scheduled_run 'schedule=monthly\nkeep=2' 20261213T010000Z
taken 20261213T010000Z 'monthly, 30 days'
[ "$(ls "$inst/backups" | grep -c -- '-scheduled\.dump$')" = 2 ] && [ ! -e "$inst/backups/tunnex-20261001T030000Z-scheduled.dump" ] || fail 'monthly run did not prune to keep=2'
start_with tunnex-20260228T030000Z-scheduled
scheduled_run 'schedule=monthly\nkeep=2' 20260330T030000Z
taken 20260330T030000Z 'monthly across February'
# H4: unreadable. The backup is taken, nothing is deleted, and the index keeps
# the schedule and keep of the last run that could read them (monthly, 2).
for unreadable in '' api-down 'schedule=hourly\nkeep=7' 'schedule=daily\nkeep=0' 'schedule=daily\nkeep=91' 'schedule=daily\nkeep=07' \
  'schedule=daily\nkeep=seven' 'keep=7\nschedule=daily' 'schedule=daily' 'schedule=daily\nkeep=7\nextra=1' 'schedule=off \nkeep=7' \
  'schedule=off\nkeep=7 ' ' schedule=off\nkeep=7' 'schedule=off\nkeep=-1' 'SCHEDULE=off\nkeep=7' 'schedule=off\n\nkeep=7'; do
  start_with tunnex-20261213T010000Z-scheduled tunnex-20261201T010000Z-scheduled tunnex-20261202T010000Z-scheduled \
    tunnex-20261203T010000Z-scheduled tunnex-20261204T010000Z-scheduled tunnex-20261205T010000Z-scheduled
  scheduled_run "$unreadable" 20261213T030000Z
  taken 20261213T030000Z "unreadable setting '$unreadable'"
  grep -Fq 'the backup schedule could not be read from the control plane; taking the backup and deleting none' "$inst/out" || fail "unreadable '$unreadable': no notice"
  grep -Fq 'no scheduled backup was deleted in this run, because the setting could not be read' "$inst/out" || fail "unreadable '$unreadable': summary"
  [ "$(ls "$inst/backups" | grep -c -- '-scheduled\.dump$')" = 7 ] || fail "unreadable '$unreadable': a backup was deleted on a guess: $(ls "$inst/backups")"
  [ "$(index keep)" = 2 ] && [ "$(index schedule)" = monthly ] && [ "$(index state)" = idle ] || fail "unreadable '$unreadable': index says $(index schedule)/$(index keep)"
done
# The reviewer's case: thirty scheduled backups, keep 30 in Settings, API down at night.
start_with
day=1; while [ "$day" -le 30 ]; do fake_backup "tunnex-202611$(printf '%02d' "$day")T020000Z-scheduled"; day=$((day + 1)); done
scheduled_run 'schedule=daily\nkeep=30' 20261201T030000Z
scheduled_run api-down 20261202T030000Z
[ "$(ls "$inst/backups" | grep -c -- '-scheduled\.dump$')" = 31 ] && [ "$(index keep)" = 30 ] || fail "an unreadable night deleted backups: $(ls "$inst/backups" | wc -l)"
! grep -Fq TUNNEX_BACKUP_KEEP "$inst/upgrade.sh" || fail 'the helper still reads a fallback keep'
# An unverified leftover is listed as such, and the list stops at 20.
rm -f "${inst:?}/backups"/*
i=10
while [ "$i" -lt 35 ]; do fake_backup "tunnex-202610${i}T030000Z-manual"; i=$((i + 1)); done
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with many files'
[ "$(grep -c '^item=' "$idx")" = 20 ] || fail 'index lists more than 20 items'
[ "$(wc -c <"$idx" | tr -d ' ')" -lt 16384 ] || fail 'index is larger than the control plane accepts'
rm -f "${inst:?}/backups"/*
fake_backup tunnex-20261009T030000Z-manual no-manifest
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup with an unverified leftover'
grep -Fxq 'item=tunnex-20261009T030000Z-manual.dump|manual|2026-10-09T03:00:00Z|40|unverified' "$idx" || fail "unverified item: $(cat "$idx")"

# ---------------------------------------------------------------------------
# D11: "Back up now" travels through the runner and carries nothing.
make_install request
with_runner
request="$inst/upgrade-state/requests/backup-request"
printf '%s\n' 'request_id=12345678-1234-1234-1234-123456789abc' 'requested_by=87654321-4321-4321-4321-cba987654321' 'created_at=2026-12-13T10:00:00Z' >"$request"
run env TUNNEX_DIR="$inst" sh "$inst/upgrade-runner.sh" >"$inst/out" 2>"$inst/err" || fail "runner backup failed: $(cat "$inst/err")"
[ ! -e "$request" ] && [ -z "$(ls "$inst/upgrade-state/work")" ] || fail 'runner kept the request or its snapshot'
[ "$(ls "$inst/backups" | grep -c -- '-manual\.dump$')" = 1 ] && [ "$(index state)" = idle ] && [ -n "$(index last_success_at)" ] || fail 'runner backup result'
[ ! -e "$inst/upgrade-state/status/status" ] || fail 'a backup request wrote the upgrade status'
no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state"

# ---------------------------------------------------------------------------
# D3: --export-key.
make_install key
with_runner
mkdir "$inst/safe"
run ./upgrade.sh --export-key "$inst/safe/master.key" >"$inst/out" 2>"$inst/err" || fail "--export-key failed: $(cat "$inst/err")"
[ "$(cat "$inst/safe/master.key")" = "$MASTER_KEY_VALUE" ] || fail 'exported key differs'
case "$(ls -l "$inst/safe/master.key")" in -rw-------*) ;; *) fail 'exported key is not mode 0600' ;; esac
[ "$(ls -a "$inst/safe" | wc -l | tr -d ' ')" = 3 ] || fail "export left a temporary file: $(ls -a "$inst/safe")"
grep -Fq "master key written to $inst/safe/master.key (mode 0600)" "$inst/out" || fail 'export message'
no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state" "$inst/docker.log"
[ ! -e "$inst/backups" ] || fail 'export created the backups directory'
export_refused() { # MESSAGE COMMAND...
  message=$1; shift
  if run "$@" >"$inst/out" 2>"$inst/err"; then fail "export accepted: $*"; fi
  grep -Fq "$message" "$inst/err" || fail "export refusal for '$*' said: $(cat "$inst/err")"
  grep -Fq 'Nothing was written.' "$inst/err" || fail 'export refusal does not say nothing was written'
  no_secret_in "$inst/out" "$inst/err"
}
# An existing file is never replaced, and its content stays.
printf 'mine\n' >"$inst/safe/existing"
export_refused 'already exists' ./upgrade.sh --export-key "$inst/safe/existing"
[ "$(cat "$inst/safe/existing")" = mine ] || fail 'an existing file was overwritten'
ln -s "$inst/safe/nowhere" "$inst/safe/link"
export_refused 'already exists' ./upgrade.sh --export-key "$inst/safe/link"
[ ! -e "$inst/safe/nowhere" ] || fail 'export wrote through a symlink'
# Never beside the backups, however the path is spelled.
export_refused 'is inside the backups directory' ./upgrade.sh --export-key "$inst/backups"
mkdir -p "$inst/backups/sub"
ln -s "$inst/backups" "$inst/safe/elsewhere"
for inside in "$inst/backups/master.key" backups/master.key ./backups/sub/master.key "$inst/safe/elsewhere/master.key" "$inst/safe/../backups/master.key"; do
  export_refused 'is inside the backups directory' ./upgrade.sh --export-key "$inside"
done
export_refused 'is inside the backups directory' env TUNNEX_UPGRADE_BACKUP_DIR="$inst/safe" ./upgrade.sh --export-key "$inst/safe/other.key"
export_refused 'is inside upgrade-state' ./upgrade.sh --export-key "$inst/upgrade-state/status/master.key"
export_refused 'does not exist' ./upgrade.sh --export-key "$inst/missing/master.key"
export_refused 'could not be read from the running API container' env MOCK_API=down ./upgrade.sh --export-key "$inst/safe/down.key"
[ -z "$(find "$inst/backups" "$inst/upgrade-state" -type f)" ] || fail "a refused export wrote a file: $(find "$inst/backups" "$inst/upgrade-state" -type f)"
[ "$(ls -a "$inst/safe" | wc -l | tr -d ' ')" = 6 ] || fail "a refused export left a file: $(ls -a "$inst/safe")"

# ---------------------------------------------------------------------------
# D4: --restore.
make_install restore
with_runner
run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup before restore'
dump=$(ls "$inst/backups"/*.dump); manifest="${dump%.dump}.manifest.json"
restore_index=$(cat "$idx")
databases() { tr '\n' ' ' <"$MOCK_PG"; }
unchanged='postgres tunnex '
nothing_written() {
  ! grep -Eq "${1:- (stop|start|up|run) |pg_restore --no-owner|psql .* -f -|DROP DATABASE}" "$log" || fail "a refused restore changed the stack: $(cat "$log")"
  [ ! -e "$inst/restored" ] || fail 'a refused restore wrote the database'
  [ "$(databases)" = "$unchanged" ] || fail "a refused restore changed the databases: $(databases)"
  [ "$(cat "$idx")" = "$restore_index" ] || fail 'a refused restore rewrote the index'
  no_lock 'a refused restore left the lock'
  no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state"
}
verify_only=' (stop|start|up) |pg_restore --no-owner|psql .* -f -|DROP DATABASE|pg_dump'
# Dry run by default.
: >"$log"
run ./upgrade.sh --restore "$dump" --manifest-file "$manifest" >"$inst/out" 2>"$inst/err" || fail "restore dry run failed: $(cat "$inst/err")"
grep -Fq 'backup verified: the manifest matches this dump and this control plane holds its master key' "$inst/out" || fail 'dry run verification line'
grep -Fq 'dry run: nothing was changed.' "$inst/out" || fail 'dry run line'
# H9: every path in a command the operator copies is quoted.
grep -Fq "'$inst/upgrade.sh' --restore '$dump' --manifest-file '$manifest' --apply" "$inst/out" || fail "dry run does not print the apply command: $(cat "$inst/out")"
grep -Fq -- "exec -T api backupctl verify --dump-sha256 $(sha256_of "$dump")" "$log" || fail 'dry run did not verify the dump binding'
nothing_written
# A wrong key is exit 2, and nothing is written, with --apply too.
for apply in '' --apply; do
  : >"$log"; status=0
  # shellcheck disable=SC2086
  run env MOCK_VERIFY=2 ./upgrade.sh --restore "$dump" --manifest-file "$manifest" $apply >"$inst/out" 2>"$inst/err" || status=$?
  [ "$status" = 2 ] || fail "key mismatch exit $status, expected 2"
  grep -Fq 'error: restore refused; this control plane does not hold the master key this backup was made with.' "$inst/err" || fail 'key mismatch message'
  nothing_written
  : >"$log"; status=0
  # shellcheck disable=SC2086
  run env MOCK_VERIFY=1 ./upgrade.sh --restore "$dump" --manifest-file "$manifest" $apply >"$inst/out" 2>"$inst/err" || status=$?
  [ "$status" = 13 ] && grep -Fq 'error: restore refused; the manifest does not verify: ' "$inst/err" || fail "manifest refusal: $(cat "$inst/err")"
  ! grep -Fq 'could not run' "$inst/err" || fail 'a manifest that does not verify was reported as a check that could not run'
  nothing_written "$verify_only"
done
refused_allows=
refused() { # MESSAGE ENV...
  message=$1; shift
  : >"$log"; status=0
  run env "$@" ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >"$inst/out" 2>"$inst/err" || status=$?
  [ "$status" = 13 ] || fail "refusal '$message' exit $status: $(cat "$inst/err")"
  grep -Fq -- "$message" "$inst/err" || fail "refusal said: $(cat "$inst/err")"
  grep -Fq 'Nothing was changed.' "$inst/err" || fail 'refusal does not say nothing was changed'
  nothing_written "$refused_allows"
}
refused 'belongs to another installation (Compose project other)' MOCK_API_LABELS="other|$inst|true|"
refused 'belongs to another installation' MOCK_API_LABELS="tunnex|/srv/elsewhere|true|"
refused 'no control plane of this installation exists on this server' MOCK_NO_API=1
# H8: the check itself could not run, which is not the same as a bad manifest.
refused_allows=$verify_only
refused 'the check could not run: backupctl did not start in the API container or in a one-off container of its image' MOCK_API_EXEC=down MOCK_RUN=broken
refused 'the check could not run' MOCK_API_LABELS="tunnex|$inst|false|" MOCK_RUN=broken
refused 'the manifest does not verify' MOCK_API_EXEC=down MOCK_VERIFY=1
# The API is restarting: the check runs in a one-off container, and the safety
# backup, which needs the running API, is refused in so many words.
refused 'the API is not running (it is stopped or restarting), so the current database cannot be backed up first' MOCK_API_EXEC=down
grep -Fq -- '--no-safety-backup is the way; no way back is kept then. Nothing was changed.' "$inst/err" || fail 'the way out is not named'
grep -Fq -- 'run --rm --no-deps --pull never -T --entrypoint backupctl api verify --dump-sha256' "$log" || fail 'a restarting API was not checked with a one-off helper'
: >"$log"
run env MOCK_API_EXEC=down ./upgrade.sh --restore "$dump" --manifest-file "$manifest" >"$inst/out" 2>"$inst/err" || fail "dry run with a restarting API: $(cat "$inst/err")"
nothing_written "$verify_only"
refused_allows=
# POSTGRES_DB and POSTGRES_USER are the only words that reach SQL, and only as identifiers.
cp "$inst/.env" "$inst/.env.good"
for bad in 'POSTGRES_DB=tunnex"; DROP DATABASE x; --' 'POSTGRES_DB=tun nex' "POSTGRES_USER=o'brien" 'POSTGRES_DB=tunnex-prod' 'POSTGRES_USER=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; do
  grep -v "^${bad%%=*}=" "$inst/.env.good" >"$inst/.env"; printf '%s\n' "$bad" >>"$inst/.env"
  refused_allows=$verify_only
  refused 'POSTGRES_DB and POSTGRES_USER in .env' MOCK_NOTHING=1
  ! grep -Fq psql "$log" || fail "an unchecked identifier reached psql: $bad"
done
grep -v '^POSTGRES_DB=' "$inst/.env.good" >"$inst/.env"; printf '%s\n' POSTGRES_DB=other >>"$inst/.env"
refused 'the database other (POSTGRES_DB in .env) was not found in the postgres service' MOCK_NOTHING=1
refused_allows=
cp "$inst/.env.good" "$inst/.env"
for owner in upgrade restore backup; do
  hold_lock "$owner"
  : >"$log"
  if run ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >"$inst/out" 2>"$inst/err"; then fail "restore ran during a $owner"; fi
  grep -Fq 'error: restore refused; ' "$inst/err" && grep -Fq 'Nothing was changed.' "$inst/err" || fail "restore during a $owner said: $(cat "$inst/err")"
  [ -d "$inst/backups/.lock.d" ] || fail 'a refused restore removed a lock it did not hold'
  rm -rf "${inst:?}/backups/.lock.d"
  nothing_written "$verify_only"
done
if run ./upgrade.sh --restore "$dump" --apply >/dev/null 2>"$inst/err"; then fail 'restore without a manifest'; fi
grep -Fq 'usage: upgrade.sh' "$inst/err" || fail 'restore without a manifest: usage'
if run ./upgrade.sh --restore "$inst/missing.dump" --manifest-file "$manifest" --apply >/dev/null 2>"$inst/err"; then fail 'restore of a missing dump'; fi
grep -Fq 'is missing, empty or not readable. Nothing was changed.' "$inst/err" || fail 'missing dump message'
printf 'not-an-archive' >"$inst/bad.dump"
if run ./upgrade.sh --restore "$inst/bad.dump" --manifest-file "$manifest" --apply >/dev/null 2>"$inst/err"; then fail 'restore of a non-archive'; fi
grep -Fq 'is not a PostgreSQL archive this database can read' "$inst/err" || fail 'non-archive message'
nothing_written "$verify_only"
# The directory must be this installation.
mv "$inst/.env" "$inst/.env.away"
if run ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >/dev/null 2>"$inst/err"; then fail 'restore without .env'; fi
grep -Fq "does not hold this installation's .env and tunnex.yml" "$inst/err" || fail 'wrong directory message'
mv "$inst/.env.away" "$inst/.env"
if run env TUNNEX_COMPOSE_FILE="$TMP/manual/tunnex.yml" ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >/dev/null 2>"$inst/err"; then
  fail 'restore with a compose file from elsewhere'
fi
nothing_written "$verify_only"
# App Access keeps its own runner: refuse and print its command.
mkdir "$inst/aa"
printf 'tunnex|%s|api|volume:tunnex_app_restore;|||%s/tunnex.yml,%s/app-access.yml|False\n' "$inst" "$inst" "$inst" >"$inst/aa/aa-api"
: >"$log"; status=0
run env MOCK_AA_IDS=aa-api MOCK_AA_DIR="$inst/aa" ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 13 ] && grep -Fq 'error: restore refused; App Access is installed. Nothing was changed.' "$inst/err" || fail "App Access restore not refused: $(cat "$inst/err")"
grep -Fq "python3 '$inst/app-access-restore.py' --docker-socket /run/docker.sock --project tunnex --directory '$inst' --compose-file '$inst/tunnex.yml' --compose-file '$inst/app-access.yml' --dump '$dump' --manifest '$manifest' --operator NAME" "$inst/err" ||
  fail "App Access command: $(cat "$inst/err")"
! grep -Fq backupctl "$log" || fail 'App Access refusal came after verification'
nothing_written
: >"$inst/app-access.yml"
refused 'App Access is installed' MOCK_NOTHING=1
rm -f "${inst:?}/app-access.yml"
: >"$inst/local-sharing.yml"
refused 'Local Sharing is installed' MOCK_NOTHING=1
rm -f "${inst:?}/local-sharing.yml"
# The API container mounts a restore barrier, whatever its labels say: not a plain installation.
refused 'App Access is installed' MOCK_API_LABELS="tunnex|$inst|true|barrier"
! grep -Fq backupctl "$log" || fail 'a barrier refusal came after verification'
# BYODB: the check runs; the write is the operator's.
cp "$inst/.env" "$inst/.env.bundled"
printf '%s\n' TUNNEX_DATABASE_MODE=external >>"$inst/.env"
run ./upgrade.sh --restore "$dump" --manifest-file "$manifest" >"$inst/out" 2>"$inst/err" || fail "external dry run: $(cat "$inst/err")"
refused_allows=$verify_only
refused 'this installation uses an external database' MOCK_NOTHING=1
refused_allows=
cp "$inst/.env.bundled" "$inst/.env"

# --apply (H1): back up the current database (D13), stop the API, restore into a
# NEW database, swap the names in one transaction, start, wait for health,
# remove the previous database. The record is written at the swap (H2, D14).
: >"$log"; : >"$log.sql"
run ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >"$inst/out" 2>"$inst/err" || fail "restore failed: $(cat "$inst/err")"
cmp -s "$dump" "$inst/restored" || fail 'the database did not receive the dump'
new_db=$(cat "$inst/restored.target")
stamp=${new_db#tunnex_restore_}
case "$new_db" in tunnex_restore_[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]t[0-9][0-9][0-9][0-9][0-9][0-9]z) ;; *) fail "the dump was not restored into a new database: $new_db" ;; esac
[ "$(databases)" = 'postgres tunnex ' ] || fail "databases after a restore: $(databases)"
! grep -Fq -- '--clean' "$log" || fail 'the restore dropped objects in the live database'
grep -Fq "format('CREATE DATABASE %I OWNER %I TEMPLATE template0 ENCODING %L LC_COLLATE %L LC_CTYPE %L'," "$log.sql" || fail 'the new database does not take the owner, encoding and locale of the live one'
[ "$(grep -c '^ALTER DATABASE' "$log.sql")" = 2 ] &&
  grep -Fxq "ALTER DATABASE \"tunnex\" RENAME TO \"tunnex_before_restore_$stamp\";" "$log.sql" &&
  grep -Fxq "ALTER DATABASE \"$new_db\" RENAME TO \"tunnex\";" "$log.sql" || fail "the swap: $(cat "$log.sql")"
grep -Fq "WHERE datname IN ('tunnex', '$new_db') AND pid <> pg_backend_pid();" "$log.sql" || fail 'remaining connections were not ended before the swap'
# Nothing but the two checked identifiers and the stamp reaches SQL.
! grep -Fq -e "$inst" -e '.dump' "$log.sql" || fail 'a path reached SQL'
safety=$(ls "$inst/backups" | grep '^tunnex-[0-9]\{8\}T[0-9]\{6\}Z-prerestore\(-[0-9]*\)\{0,1\}\.dump$') || fail "no safety backup: $(ls "$inst/backups")"
[ -s "$inst/backups/$safety" ] && grep -Fq '"note":"pre-restore"' "$inst/backups/${safety%.dump}.manifest.json" || fail 'safety backup is not a verified backup'
line() { grep -n -- "$1" "$log" | tail -1 | cut -d: -f1; }
first() { grep -n -- "$1" "$log" | head -1 | cut -d: -f1; }
verify_line=$(first 'backupctl verify'); dump_line=$(line 'pg_dump'); safety_verify_line=$(line 'backupctl verify')
stop_line=$(line ' stop api'); create_line=$(first 'psql .* --dbname postgres -f -$'); restore_line=$(line 'pg_restore --no-owner')
swap_line=$(line 'psql .* --single-transaction -f -$'); up_line=$(line ' up -d --wait'); health_line=$(line 'wget -qO-'); drop_line=$(line 'DROP DATABASE IF EXISTS "tunnex_before_restore_')
[ "$verify_line" -lt "$dump_line" ] && [ "$dump_line" -lt "$safety_verify_line" ] && [ "$safety_verify_line" -lt "$stop_line" ] &&
  [ "$stop_line" -lt "$create_line" ] && [ "$create_line" -lt "$restore_line" ] && [ "$restore_line" -lt "$swap_line" ] &&
  [ "$swap_line" -lt "$up_line" ] && [ "$up_line" -lt "$health_line" ] && [ "$health_line" -lt "$drop_line" ] ||
  fail "restore order: $(cat "$log")"
grep -Fq -- "pg_restore --no-owner --single-transaction --exit-on-error --username tunnex --dbname $new_db" "$log" || fail 'pg_restore arguments'
grep -Fq 'restore complete; the control plane is healthy' "$inst/out" && grep -Fq '1. Sign in to the dashboard.' "$inst/out" &&
  grep -Fq '2. Open Gateways.' "$inst/out" || fail 'restore did not say what to check next'
grep -Fq 'The database from before the restore was removed from the server.' "$inst/out" &&
  grep -Fq 'The safety backup file is the way back. To undo this restore:' "$inst/out" || fail 'restore did not say what the way back is'
undo="'$inst/upgrade.sh' --restore '$inst/backups/$safety' --manifest-file '$inst/backups/${safety%.dump}.manifest.json' --apply"
grep -Fq "  safety backup: $inst/backups/$safety" "$inst/out" || fail 'safety backup path was not printed'
[ "$(grep -Fc -- "$undo" "$inst/out")" = 2 ] || fail "the command that undoes the restore was not printed before and after: $(cat "$inst/out")"
# D14: the record. A file name, never a path.
[ "$(index state)" = idle ] && [ -n "$(index last_restore_at)" ] && [ "$(index last_restore_dump)" = "${dump##*/}" ] || fail "index after restore: $(cat "$idx")"
grep -q "^item=$safety|pre_restore|20[0-9-]*T[0-9:]*Z|17|verified\$" "$idx" || fail "safety backup is not in the index as pre_restore: $(cat "$idx")"
no_lock 'restore left the lock'
no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state" "$log.sql"
# The record survives later backups, and a safety backup is never pruned.
restored_at=$(index last_restore_at)
fake_backup tunnex-20261101T020000Z-scheduled
run env MOCK_SETTING='schedule=daily\nkeep=1' ./upgrade.sh --backup --scheduled >/dev/null 2>"$inst/err" || fail "scheduled backup after a restore: $(cat "$inst/err")"
[ "$(index last_restore_at)" = "$restored_at" ] && [ "$(index last_restore_dump)" = "${dump##*/}" ] || fail 'a later backup dropped the restore record'
[ -e "$inst/backups/$safety" ] && [ -e "$dump" ] && [ ! -e "$inst/backups/tunnex-20261101T020000Z-scheduled.dump" ] || fail 'retention touched a safety or manual backup'
rm -f "${inst:?}/backups"/tunnex-*-scheduled.*
fresh() { # a clean slate for the next restore case
  rm -f "${inst:?}/restored" "${inst:?}/restored.target" "${inst:?}/backups"/tunnex-*-prerestore*
  printf '%s\n' postgres tunnex >"$MOCK_PG"
  run ./upgrade.sh --backup >/dev/null 2>&1 || fail 'backup to refresh the index'
  restore_index=$(cat "$idx"); : >"$log"; : >"$log.sql"; status=0
}
apply() { run env "$@" ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply >"$inst/out" 2>"$inst/err" || status=$?; }
recorded() { [ "$(index last_restore_at)" != "$(printf '%s\n' "$restore_index" | sed -n 's/^last_restore_at=//p')" ] || [ "$(index last_restore_dump)" != "$(printf '%s\n' "$restore_index" | sed -n 's/^last_restore_dump=//p')" ]; }
# H3: the name is recorded when it is a plain file name of at most 128 bytes, with any suffix.
mkdir "$inst/named"
record_of() { # FILE NAME -> expected last_restore_dump
  fresh
  named=$1
  cp "$dump" "$inst/named/$named"; cp "$manifest" "$inst/named/$named.manifest"
  sed 's/^last_restore_dump=.*/last_restore_dump=earlier.dump/' "$idx" >"$idx.old" && mv "$idx.old" "$idx"
  run ./upgrade.sh --restore "$inst/named/$named" --manifest-file "$inst/named/$named.manifest" --apply --no-safety-backup >"$inst/out" 2>"$inst/err" || fail "restore of $named: $(cat "$inst/err")"
  [ "$(index last_restore_dump)" = "$2" ] && [ -n "$(index last_restore_at)" ] || fail "last_restore_dump for '$named' is '$(index last_restore_dump)'"
}
record_of pre-upgrade.backup pre-upgrade.backup
record_of 'my backup (1).dump' ''
record_of 'a|b=c.dump' ''
record_of "$(printf 'a%.0s' $(seq 1 125)).bak" ''
record_of "$(printf 'b%.0s' $(seq 1 124)).bak" "$(printf 'b%.0s' $(seq 1 124)).bak"
# The safety backup fails: the restore refuses and nothing is changed.
for broken in MOCK_DUMP=fail MOCK_DUMP=empty MOCK_DUMP=garbage MOCK_MANIFEST=fail MOCK_FREE_KB=1; do
  fresh; files=$(ls -a "$inst/backups")
  apply "$broken"
  [ "$status" = 13 ] && grep -Fq 'error: restore refused; the safety backup of the current database failed (' "$inst/err" &&
    grep -Fq 'add --no-safety-backup; no way back is kept then. Nothing was changed.' "$inst/err" || fail "safety failure ($broken): $(cat "$inst/err")"
  ! grep -Eq ' (stop|start|up|run) |pg_restore --no-owner|psql .* -f -' "$log" || fail "safety failure ($broken) still touched the stack: $(cat "$log")"
  [ ! -e "$inst/restored" ] && [ "$(ls -a "$inst/backups")" = "$files" ] && [ "$(databases)" = "$unchanged" ] || fail "safety failure ($broken) wrote something"
  [ "$(index state)" = failed ] && [ -n "$(index reason_code)" ] || fail "safety failure ($broken) is not in the index"
  no_secret_in "$inst/out" "$inst/err" "$inst/upgrade-state"
done
# An interrupt during the safety backup leaves no dump and no "running".
fresh; files=$(ls -a "$inst/backups")
apply MOCK_MANIFEST=term
[ "$status" = 130 ] && [ "$(ls -a "$inst/backups")" = "$files" ] && [ "$(index state)" = failed ] && [ "$(databases)" = "$unchanged" ] ||
  fail "interrupted safety backup: exit $status, $(ls -a "$inst/backups")"
! grep -Eq ' (stop|start) ' "$log" || fail 'an interrupted safety backup touched the API'
# --no-safety-backup: typed explicitly, said plainly, and nothing is dumped.
fresh; files=$(ls "$inst/backups")
run env MOCK_DUMP=fail ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply --no-safety-backup >"$inst/out" 2>"$inst/err" || fail "restore without a safety backup: $(cat "$inst/err")"
cmp -s "$dump" "$inst/restored" || fail 'restore without a safety backup did not write the database'
! grep -Fq pg_dump "$log" && [ "$(ls "$inst/backups")" = "$files" ] || fail '--no-safety-backup still took a backup'
grep -Fq 'no safety backup was taken (--no-safety-backup): no way back to the current database is kept' "$inst/out" &&
  grep -Fq 'No safety backup was taken; this restore cannot be undone.' "$inst/out" || fail '--no-safety-backup was not said plainly'
if run ./upgrade.sh --backup --no-safety-backup >/dev/null 2>"$inst/err"; then fail '--no-safety-backup accepted outside a restore'; fi
grep -Fq 'usage: upgrade.sh' "$inst/err" || fail '--no-safety-backup outside a restore: usage'
# Before the swap, every failure removes the new database and changes nothing.
not_committed() { # WHY MESSAGE
  [ "$status" = 13 ] && grep -Fq "$2" "$inst/err" && grep -Fq 'The database was not changed. The API is being started again.' "$inst/err" || fail "$1: exit $status: $(cat "$inst/err")"
  [ "$(databases)" = "$unchanged" ] || fail "$1: databases are $(databases)"
  grep -Fq ' start api' "$log" && ! grep -Fq ' up -d' "$log" || fail "$1: the API was not started again"
  ! recorded || fail "$1: a restore that did not happen was recorded"
  no_lock "$1: lock left behind"
}
fresh; apply MOCK_CREATE=fail
not_committed 'create fails' 'error: restore failed; the new database could not be created.'
[ ! -e "$inst/restored" ] || fail 'create fails: pg_restore still ran'
fresh; apply MOCK_RESTORE=fail
not_committed 'pg_restore fails' 'error: restore failed; the dump could not be restored into the new database, which is being removed.'
grep -Fq 'DROP DATABASE IF EXISTS "tunnex_restore_' "$log" || fail 'pg_restore fails: the new database was not dropped'
! grep -Fq 'ALTER DATABASE' "$log.sql" || fail 'pg_restore fails: the swap still ran'
fresh; apply MOCK_RENAME=fail
not_committed 'swap fails' 'error: restore failed; the restored database could not take the place of the live one'
# The swap was committed although psql reported a failure (a lost connection): it counts.
fresh; apply MOCK_RENAME=lost
[ "$status" = 0 ] && [ "$(databases)" = 'postgres tunnex ' ] && recorded || fail "a committed swap with a lost answer: exit $status, $(databases)"
# H2: an unhealthy end (exit 14) is still a restore: recorded, and the previous database kept.
fresh; apply MOCK_HEALTH=fail
[ "$status" = 14 ] && grep -Fq 'the database was restored, but the control plane did not become healthy' "$inst/err" || fail "unhealthy restore: $(cat "$inst/err")"
[ -n "$(index last_restore_at)" ] && [ "$(index last_restore_at)" != "$(printf '%s\n' "$restore_index" | sed -n 's/^updated_at=//p')x" ] && [ "$(index last_restore_dump)" = "${dump##*/}" ] || fail 'an unhealthy restore left no record'
old_db=$(grep '^tunnex_before_restore_' "$MOCK_PG") || fail "the previous database was not kept: $(databases)"
! grep -Fq 'DROP DATABASE' "$log" || fail 'an unhealthy restore dropped the previous database'
grep -Fq "The database from before the restore is kept as \"$old_db\". To put it back:" "$inst/err" &&
  grep -Fq -- "-c 'ALTER DATABASE \"tunnex\" RENAME TO \"tunnex_failed_restore_${old_db#tunnex_before_restore_}\"'" "$inst/err" &&
  grep -Fq -- "-c 'ALTER DATABASE \"$old_db\" RENAME TO \"tunnex\"'" "$inst/err" || fail "swap-back commands: $(cat "$inst/err")"
grep -Fq 'The safety backup file restores the same state: ' "$inst/err" || fail 'unhealthy restore does not name the safety backup'
# Interrupted at the swap: the database says which side it is on, and a committed one is recorded.
fresh
sed 's/^last_restore_dump=.*/last_restore_dump=earlier.dump/' "$idx" >"$idx.old" && mv "$idx.old" "$idx"; restore_index=$(cat "$idx")
apply MOCK_RENAME=term
[ "$status" = 130 ] && recorded && grep -Fq 'The restore was committed before it was interrupted.' "$inst/err" || fail "interrupted swap: exit $status: $(cat "$inst/err")"
grep -q '^tunnex_before_restore_' "$MOCK_PG" && ! grep -q '^tunnex_restore_' "$MOCK_PG" || fail "interrupted swap: $(databases)"
# The previous database could not be removed: said, not hidden, and still a success.
fresh; apply MOCK_DROP=fail
[ "$status" = 0 ] && grep -Fq 'The database from before the restore could not be removed; it is "tunnex_before_restore_' "$inst/out" || fail "drop failure: exit $status"
# A new server: the API is stopped after its key was replaced. The check runs
# in a one-off container. The current database cannot be backed up with the
# API stopped, so the operator says that it is not worth keeping.
fresh
apply MOCK_API_LABELS="tunnex|$inst|false|"
[ "$status" = 13 ] && grep -Fq 'the API is not running (it is stopped or restarting), so the current database cannot be backed up first' "$inst/err" || fail "stopped API without the flag: $(cat "$inst/err")"
grep -Fq -- 'run --rm --no-deps --pull never -T --entrypoint backupctl api verify --dump-sha256' "$log" || fail 'stopped API was not checked with a one-off helper'
! grep -Fq 'exec -T api backupctl' "$log" || fail 'a stopped API was asked through exec'
nothing_written "$verify_only"
fresh
run env MOCK_API_LABELS="tunnex|$inst|false|" MOCK_VERIFY=2 ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply --no-safety-backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 2 ] || fail 'stopped API key mismatch'
nothing_written "$verify_only"
fresh
run env MOCK_API_LABELS="tunnex|$inst|false|" MOCK_RESTORE=fail ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply --no-safety-backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 13 ] && grep -Fq 'The API stays stopped, as it was.' "$inst/err" && ! grep -Fq ' start api' "$log" && [ "$(databases)" = "$unchanged" ] || fail 'a failed restore started an API that was stopped'
fresh
run env MOCK_API_LABELS="tunnex|$inst|false|" ./upgrade.sh --restore "$dump" --manifest-file "$manifest" --apply --no-safety-backup >"$inst/out" 2>"$inst/err" || fail "restore onto a stopped API: $(cat "$inst/err")"
cmp -s "$dump" "$inst/restored" || fail 'restore onto a stopped API did not write the database'
# --directory names the installation from anywhere.
fresh
(cd "$TMP" && PATH="$TMP/bin:$PATH" "$TMP/manual/upgrade.sh" --restore "$dump" --manifest-file "$manifest" --directory "$inst") >"$inst/out" 2>"$inst/err" ||
  fail "--directory dry run: $(cat "$inst/err")"
grep -Fq "control plane in $inst with this backup" "$inst/out" || fail '--directory did not select the installation'
[ ! -e "$inst/restored" ] || fail '--directory dry run wrote the database'
# H9: the installation is reached through a symbolic link, and Compose recorded
# the link in its labels: still this installation, by physical path on both sides.
ln -s "$inst" "$TMP/restore-link"
(cd "$TMP/restore-link" && PATH="$TMP/bin:$PATH" MOCK_API_LABELS="tunnex|$TMP/restore-link|true|" ./upgrade.sh --restore "$dump" --manifest-file "$manifest") >"$inst/out" 2>"$inst/err" ||
  fail "restore through a symbolic link was refused: $(cat "$inst/err")"
if (cd "$TMP/restore-link" && PATH="$TMP/bin:$PATH" MOCK_API_LABELS="tunnex|$TMP/manual|true|" ./upgrade.sh --restore "$dump" --manifest-file "$manifest") >"$inst/out" 2>"$inst/err"; then
  fail 'another installation was accepted through a symbolic link'
fi
# A path with a space or a quote is printed so that it can be pasted.
mkdir "$inst/odd dir"; cp "$dump" "$inst/odd dir/it's.dump"; cp "$manifest" "$inst/odd dir/it's.manifest.json"
run ./upgrade.sh --restore "$inst/odd dir/it's.dump" --manifest-file "$inst/odd dir/it's.manifest.json" >"$inst/out" 2>"$inst/err" || fail "dry run with an odd path: $(cat "$inst/err")"
pasted=$(sed -n 's/^    \(.*--apply\)$/\1/p' "$inst/out")
eval "set -- $pasted"
[ "$1" = "$inst/upgrade.sh" ] && [ "$3" = "$inst/odd dir/it's.dump" ] && [ "$5" = "$inst/odd dir/it's.manifest.json" ] || fail "the printed command does not survive a paste: $pasted"

echo 'backup contract passed'
