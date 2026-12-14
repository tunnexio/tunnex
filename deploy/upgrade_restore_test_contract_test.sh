#!/bin/sh
# BKP-UX-3 contract for the restore test: ./upgrade.sh --restore-test [DUMP],
# the test after the daily scheduled backup, the scratch database that is
# always dropped and never the live one, the index keys, and the yield to
# upgrades, backups and restores. Everything external is faked: no Docker
# daemon, database, systemd or root is needed, and none is touched.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(CDPATH= cd -- "$(mktemp -d)" && pwd -P)
trap 'rm -rf "${TMP:?}"' EXIT HUP INT TERM
fail() { echo "restore test contract: $*" >&2; exit 1; }

FINGERPRINT='fp-9f8e7d6c5b4a-never-shown'
export FINGERPRINT

mkdir -p "$TMP/bin"
# The fake daemon answers only what the restore test and the scheduled backup
# may ask; anything else fails the call and is caught by the assertions.
cat >"$TMP/bin/docker" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$MOCK_DOCKER_LOG"
dbs="$MOCK_PG"
has_db() { grep -Fxq "$1" "$dbs"; }
psql_admin="exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username tunnex --dbname postgres"
case "$*" in
  *"$psql_admin -At -c SELECT datname FROM pg_database WHERE datname ~ '^tunnex_drill_[0-9]{8}t[0-9]{6}z\$'")
    # Deliberately loose: the shell must check every name again.
    grep -F '_drill_' "$dbs" || true ;;
  *"$psql_admin -At -c SELECT pg_database_size('tunnex')")
    [ "${MOCK_LIVE_BYTES:-x}" != unreadable ] || exit 1
    echo "${MOCK_LIVE_BYTES:-10000000}" ;;
  *"$psql_admin -At -c SHOW max_wal_size")
    [ "${MOCK_WAL:-1GB}" != unreadable ] || exit 1
    echo "${MOCK_WAL:-1GB}" ;;
  *"$psql_admin -c SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '"*"' AND pid <> pg_backend_pid()") ;;
  *"$psql_admin -c DROP DATABASE IF EXISTS \""*)
    name=$(printf '%s' "$*" | sed 's/.*DROP DATABASE IF EXISTS "\([^"]*\)"$/\1/')
    printf '%s\n' "$name" >>"$MOCK_DOCKER_LOG.dropped"
    [ "${MOCK_DROP:-}" != fail ] || exit 1
    grep -Fxv "$name" "$dbs" >"$dbs.next" || true
    mv "$dbs.next" "$dbs" ;;
  *"$psql_admin -f -")
    sql=$(cat); printf '%s\n' "$sql" >>"$MOCK_DOCKER_LOG.sql"
    [ "${MOCK_CREATE:-}" != fail ] || exit 1
    printf '%s\n' "$sql" | grep -Fq "FROM pg_database WHERE datname = 'tunnex' \\gexec" || exit 97
    printf '%s\n' "$sql" | sed -n "s/.*'\(tunnex_drill_[0-9a-z]*\)', pg_get_userbyid.*/\1/p" >>"$dbs" ;;
  *'exec -T postgres df -Pk /var/lib/postgresql/data')
    [ "${MOCK_PG_FREE_KB:-x}" != unreadable ] || exit 1
    printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on'
    printf '/dev/fake 100000000 1 %s 1%% /var/lib/postgresql/data\n' "${MOCK_PG_FREE_KB:-90000000}" ;;
  *'exec -T postgres pg_restore --no-owner --single-transaction --exit-on-error --username tunnex --dbname '*)
    for last in "$@"; do :; done
    has_db "$last" || { echo "pg_restore into a database that does not exist: $last" >&2; exit 97; }
    case "$last" in tunnex_drill_*) ;; *) echo "pg_restore outside a drill database: $last" >&2; exit 97 ;; esac
    cat >"$MOCK_RESTORED"
    case "${MOCK_RESTORE:-}" in
      fail) exit 1 ;;
      term) kill -TERM "$(cat "$MOCK_LOCK_PID")"; /bin/sleep 5 ;;
      yield) printf 'upgrade\n' >"$MOCK_YIELD"; /bin/sleep 5 ;;
    esac ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username tunnex --dbname tunnex_drill_'*' -At -c SELECT count(*) || '*)
    printf '%s\n' "${MOCK_SCHEMA-1|261|false}" ;;
  *'exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username tunnex --dbname tunnex_drill_'*' -At -c SELECT (SELECT count(*) FROM organizations) >= 0 AND '*)
    [ "${MOCK_CORE:-t}" != error ] || exit 1
    printf '%s\n' "${MOCK_CORE:-t}" ;;
  *'exec -T postgres sh -c '*pg_isready*) [ "${MOCK_DB:-}" != down ] ;;
  *'exec -T postgres sh -c '*pg_dump*)
    [ "${MOCK_DUMP:-}" != fail ] || exit 1
    printf 'PGDMP-scheduled-backup' ;;
  *'exec -T postgres pg_restore --list'*) head -c 5 | grep -Fxq PGDMP ;;
  *'api preflight --database-dump'*) printf 'PGDMP-external' ;;
  *'api preflight --database-verify-archive'*) cat >/dev/null ;;
  *'exec -T api backupctl schedule') printf '%b\n' "${MOCK_SETTING:-schedule=daily\nkeep=7}" ;;
  *'exec -T api backupctl restore-test-setting')
    case "${MOCK_RT_SETTING:-weekly}" in
      api-down) exit 1 ;;
      garbage) printf 'restore_test=weekly\nrestore_test=off\n' ;;
      *) printf 'restore_test=%s\n' "${MOCK_RT_SETTING:-weekly}" ;;
    esac ;;
  # BKP-UX-2: no cloud copy destination is set on these installations.
  *'exec -T api backupctl destination-id') echo 'No cloud copy destination is set; nothing was copied.' >&2; exit 3 ;;
  *'api backupctl manifest '*)
    sha=$(printf '%s\n' "$*" | sed -n 's/.*TUNNEX_BACKUP_DUMP_SHA256=\([0-9a-f]*\) .*/\1/p')
    printf '{\n  "version": 1,\n  "schema_version": 261,\n  "dump_sha256": "%s"\n}\n' "$sha" ;;
  *'exec -T api backupctl verify --dump-sha256 '*)
    cat >/dev/null
    [ "${MOCK_API_EXEC:-}" != down ] || { echo 'service "api" is not running' >&2; exit 1; }
    echo "ok: fingerprint $FINGERPRINT"
    case "${MOCK_VERIFY:-0}" in
      0) ;;
      *) echo "REFUSING TO RESTORE: fingerprint $FINGERPRINT" >&2; exit "$MOCK_VERIFY" ;;
    esac ;;
  *) echo "unexpected docker call: $*" >&2; exit 97 ;;
esac
SH
mkdir "$TMP/bin-clock"
cat >"$TMP/bin-clock/date" <<'SH'
#!/bin/sh
[ "$1" = -u ] || { echo "unexpected date call: $*" >&2; exit 97; }
case "$2" in
  +%Y%m%dT%H%M%SZ) printf '%s\n' "$MOCK_NOW" ;;
  +%Y%m%dt%H%M%Sz) printf '%s\n' "$MOCK_NOW" | tr 'TZ' 'tz' ;;
  +%Y%m%d) printf '%s\n' "$MOCK_NOW" | cut -c1-8 ;;
  +%Y-%m-%dT%H:%M:%SZ) printf '%s\n' "$MOCK_NOW" | sed 's/^\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z$/\1-\2-\3T\4:\5:\6Z/' ;;
  +%s) echo 1797130000 ;;
  *) echo "unexpected date call: $*" >&2; exit 97 ;;
esac
SH
# The two-second poll is a twentieth of a second here; other waits are instant.
printf '%s\n' '#!/bin/sh' 'case "$1" in 2|60) exec /bin/sleep 0.05 ;; esac' 'exit 0' >"$TMP/bin/sleep"
printf '%s\n' '#!/bin/sh' 'printf "%s\n" "$*" >>"$MOCK_DOCKER_LOG.renice"' >"$TMP/bin/renice"
chmod 0755 "$TMP/bin/docker" "$TMP/bin-clock/date" "$TMP/bin/sleep" "$TMP/bin/renice"
# flock for a host without it (macOS): the same kernel lock on the inherited descriptor.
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
  chmod 0755 "$TMP/bin-flock/flock"
fi
lock_free() { # FILE: can the lock be taken now?
  python3 -c 'import fcntl,sys; fcntl.flock(open(sys.argv[1],"a"), fcntl.LOCK_EX|fcntl.LOCK_NB)' "$1" 2>/dev/null
}
TUNNEX_BACKUP_LOCK=dir
export TUNNEX_BACKUP_LOCK

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}
make_install() {
  inst="$TMP/$1"
  mkdir -p "$inst/backups" "$inst/upgrade-state/status" "$inst/upgrade-state/requests"
  chmod 0700 "$inst/backups"
  cp "$ROOT/deploy/upgrade.sh" "$inst/upgrade.sh"
  chmod 0755 "$inst/upgrade.sh"
  printf '%s\n' '# installed compose' >"$inst/tunnex.yml"
  printf '%s\n' 'POSTGRES_USER=tunnex' 'POSTGRES_DB=tunnex' 'COMPOSE_PROJECT_NAME=tunnex' >"$inst/.env"
  log="$inst/docker.log"; : >"$log"
  idx="$inst/upgrade-state/status/backups"
  MOCK_DOCKER_LOG=$log MOCK_RESTORED="$inst/restored" MOCK_PG="$inst/pg-databases"
  MOCK_LOCK_PID="$inst/backups/.lock.d/pid" MOCK_YIELD="$inst/backups/.restore-test-yield"
  printf '%s\n' postgres tunnex >"$MOCK_PG"
  export MOCK_DOCKER_LOG MOCK_RESTORED MOCK_PG MOCK_LOCK_PID MOCK_YIELD
}
# A verified backup as the helper writes it: the dump, and a manifest that
# records its SHA256 and schema version.
fake_backup() { # NAME [SCHEMA]
  printf 'PGDMP-%s' "$1" >"$inst/backups/$1.dump"
  printf '{\n  "version": 1,\n  "taken_at": "2026-12-13T03:00:00Z",\n  "master_key_fingerprint": "%s",\n  "schema_version": %s,\n  "note": "\\"schema_version\\": 1",\n  "dump_sha256": "%s"\n}\n' \
    "$FINGERPRINT" "${2:-261}" "$(sha256_of "$inst/backups/$1.dump")" >"$inst/backups/$1.manifest.json"
}
run() { (cd "$inst" && PATH="$TMP/bin-clock:$TMP/bin:$PATH" MOCK_NOW="${MOCK_NOW:-20261213T031000Z}" "$@"); }
index() { sed -n "s/^$1=//p" "$idx" 2>/dev/null; }
drills_left() { grep -c '_drill_' "$MOCK_PG" || true; }
no_lock() { [ ! -e "$inst/backups/.lock.d" ] && [ ! -e "$inst/backups/.restore-test-yield" ] || fail "$1"; }
never_touched_live() {
  [ ! -e "$log.dropped" ] || ! grep -Fxq tunnex "$log.dropped" || fail "$1: the live database was dropped"
  grep -Fxq tunnex "$MOCK_PG" || fail "$1: the live database is gone"
  ! grep -q 'RENAME\|ALTER DATABASE' "$log" "$log.sql" 2>/dev/null || fail "$1: a database was renamed"
  ! grep -Fqs -e "$FINGERPRINT" "$inst/out" "$inst/err" "$idx" || fail "$1: the key fingerprint was shown or stored"
}
rt() { # run --restore-test with the given environment; sets status
  : >"$log"; rm -f "$log.dropped" "$log.sql"; status=0
  run env "$@" ./upgrade.sh --restore-test >"$inst/out" 2>"$inst/err" || status=$?
}
rt_dump() { # DUMP, then environment
  _dump=$1; shift
  : >"$log"; rm -f "$log.dropped" "$log.sql"; status=0
  run env "$@" ./upgrade.sh --restore-test "$_dump" >"$inst/out" 2>"$inst/err" || status=$?
}

# ---------------------------------------------------------------------------
# D1, D2, D6: a test that passes.
make_install pass
fake_backup tunnex-20261212T030000Z-scheduled
fake_backup tunnex-20261213T030000Z-scheduled
printf 'PGDMP-no-manifest' >"$inst/backups/tunnex-20261213T040000Z-manual.dump"
rt
[ "$status" = 0 ] || fail "a passing test exited $status: $(cat "$inst/err")"
grep -Fq 'restore test passed: tunnex-20261213T030000Z-scheduled.dump was restored into a temporary database, checked (schema version 261) and removed' "$inst/out" ||
  fail "pass message: $(cat "$inst/out")"
[ "$(cat "$inst/restored")" = PGDMP-tunnex-20261213T030000Z-scheduled ] || fail 'the newest verified dump was not the one restored'
drill=$(sed -n 's/.*--dbname \(tunnex_drill_[0-9a-z]*\)$/\1/p' "$log" | head -1)
[ "$drill" = tunnex_drill_20261213t031000z ] || fail "scratch database name: $drill"
grep -Fq "'$drill', pg_get_userbyid(datdba), pg_encoding_to_char(encoding), datcollate, datctype)" "$log.sql" || fail 'the scratch database was not made like the live one'
[ "$(cat "$log.dropped")" = "$drill" ] && [ "$(drills_left)" = 0 ] || fail 'the scratch database was not dropped'
never_touched_live pass
[ "$(index restore_test_result)" = passed ] && [ "$(index restore_test_dump)" = tunnex-20261213T030000Z-scheduled.dump ] &&
  [ "$(index restore_test_at)" = 2026-12-13T03:10:00Z ] && [ "$(index restore_test_seconds)" = 0 ] && [ -z "$(index restore_test_reason)" ] &&
  [ -z "$(index restore_test_skipped_at)" ] || fail "index after a pass: $(cat "$idx")"
! grep -Evq '^[a-z_]+=[A-Za-z0-9:_.+/|-]*$' "$idx" || fail 'index has a value outside its alphabet'
[ "$(sed -n 's/=.*//p' "$idx" | grep '^restore_test' | tr '\n' ' ')" = 'restore_test_at restore_test_result restore_test_reason restore_test_dump restore_test_seconds restore_test_skipped_at restore_test_skip_reason ' ] ||
  fail "restore test keys: $(cat "$idx")"
grep -Fq 'api backupctl verify --dump-sha256 ' "$log" || fail 'the manifest was not checked against the master key'
grep -Eq '^-n 19 -p [0-9]+$' "$log.renice" || fail 'the test did not lower its priority'
no_lock 'pass: lock or yield file left'
# Every later index write carries the result on (a backup of another kind here: a skip).
cp "$idx" "$inst/index-after-pass"

# A DUMP given by path: its own manifest beside it; a link and a dump without manifest are refused.
mkdir "$inst/elsewhere"
cp "$inst/backups/tunnex-20261212T030000Z-scheduled.dump" "$inst/backups/tunnex-20261212T030000Z-scheduled.manifest.json" "$inst/elsewhere/"
rt_dump "$inst/elsewhere/tunnex-20261212T030000Z-scheduled.dump"
[ "$status" = 0 ] && [ "$(index restore_test_dump)" = tunnex-20261212T030000Z-scheduled.dump ] || fail "explicit dump: $status $(cat "$inst/err")"
ln -s "$inst/elsewhere/tunnex-20261212T030000Z-scheduled.dump" "$inst/link.dump"
rt_dump "$inst/link.dump"
[ "$status" = 13 ] && grep -Fq 'symbolic link' "$inst/err" && [ ! -s "$log" ] || fail 'a symbolic link was tested'
printf 'PGDMP-x' >"$inst/elsewhere/lonely.dump"
rt_dump "$inst/elsewhere/lonely.dump"
[ "$status" = 13 ] && grep -Fq 'manifest' "$inst/err" && [ ! -s "$log" ] || fail 'a dump without its manifest was tested'

# ---------------------------------------------------------------------------
# D1, D2: every failure drops the scratch database, records the reason and exits 13.
expect_failure() { # REASON LABEL
  [ "$status" = 13 ] || fail "$2: exit $status"
  [ "$(index restore_test_result)" = failed ] && [ "$(index restore_test_reason)" = "$1" ] || fail "$2: index says $(index restore_test_result)/$(index restore_test_reason)"
  grep -Fq 'error: restore test failed; ' "$inst/err" || fail "$2: no failure sentence: $(cat "$inst/err")"
  [ "$(drills_left)" = 0 ] || fail "$2: a scratch database was left"
  never_touched_live "$2"
  no_lock "$2: lock left"
}
rt MOCK_RESTORE=fail;                expect_failure restore_failed 'pg_restore failed'
rt MOCK_SCHEMA='1|260|false';        expect_failure schema_mismatch 'older schema'
rt MOCK_SCHEMA='1|261|true';         expect_failure schema_mismatch 'dirty schema'
rt MOCK_SCHEMA='2|261|false';        expect_failure schema_mismatch 'two schema rows'
rt MOCK_SCHEMA='';                   expect_failure schema_mismatch 'no schema_migrations'
rt MOCK_CORE=error;                  expect_failure sanity_check_failed 'missing core table'
rt MOCK_CORE=f;                      expect_failure sanity_check_failed 'core table check false'
rt MOCK_VERIFY=2;                    expect_failure wrong_master_key 'wrong master key'
[ ! -e "$log.sql" ] || fail 'a database was created for a backup the key cannot open'
rt MOCK_VERIFY=1;                    expect_failure manifest_refused 'manifest refused'
rt MOCK_CREATE=fail MOCK_DB=down;    expect_failure database_unreachable 'database down'
rt MOCK_CREATE=fail;                 expect_failure restore_failed 'create failed'
# The dump changed since it was taken: refused before anything is created.
cp "$inst/backups/tunnex-20261213T030000Z-scheduled.dump" "$inst/saved.dump"
printf 'PGDMP-tampered' >"$inst/backups/tunnex-20261213T030000Z-scheduled.dump"
rt;                                  expect_failure backup_damaged 'tampered dump'
[ ! -e "$log.sql" ] || fail 'a database was created for a damaged dump'
cp "$inst/saved.dump" "$inst/backups/tunnex-20261213T030000Z-scheduled.dump"
# The checks passed and the drop did not: a failure, and the name is said.
rt MOCK_DROP=fail
[ "$status" = 13 ] && [ "$(index restore_test_reason)" = cleanup_failed ] && grep -Fq 'tunnex_drill_20261213t031000z' "$inst/err" || fail "drop failed: $(cat "$inst/err")"
never_touched_live 'drop failed'
# ... and the next test sweeps it first.
rt
[ "$status" = 0 ] && [ "$(drills_left)" = 0 ] && grep -Fxq tunnex_drill_20261213t031000z "$log.dropped" || fail 'the leftover was not swept'

# ---------------------------------------------------------------------------
# D1.3, D2: the sweep drops only names that are this installation's drill databases.
printf '%s\n' tunnex_drill_20261201t030000z tunnex_drill_evil 'other_drill_20261201t030000z' 'tunnex_drill_20261201t030000z_x' >>"$MOCK_PG"
rt
[ "$status" = 0 ] || fail "sweep run: $(cat "$inst/err")"
grep -Fxq tunnex_drill_20261201t030000z "$log.dropped" || fail 'a leftover drill database was not dropped'
for kept in tunnex_drill_evil other_drill_20261201t030000z tunnex_drill_20261201t030000z_x; do
  grep -Fxq "$kept" "$MOCK_PG" && ! grep -Fxq "$kept" "$log.dropped" || fail "$kept was dropped"
done
never_touched_live sweep
grep -Fxv -e tunnex_drill_evil -e other_drill_20261201t030000z -e tunnex_drill_20261201t030000z_x "$MOCK_PG" >"$MOCK_PG.next"; mv "$MOCK_PG.next" "$MOCK_PG"

# ---------------------------------------------------------------------------
# D1, D6: skips. A skip does not replace the last result.
rt MOCK_RESTORE=fail
[ "$(index restore_test_result)" = failed ] || fail 'setup failure'
expect_skip() { # REASON LABEL
  [ "$status" = 13 ] && grep -Fq 'restore test skipped: ' "$inst/out" || fail "$2: exit $status $(cat "$inst/out" "$inst/err")"
  [ "$(index restore_test_skip_reason)" = "$1" ] && [ "$(index restore_test_skipped_at)" = 2026-12-13T03:10:00Z ] || fail "$2: skip not recorded: $(cat "$idx")"
  [ "$(index restore_test_result)" = failed ] && [ "$(index restore_test_reason)" = restore_failed ] || fail "$2: the skip replaced the last result"
  [ "$(drills_left)" = 0 ] && [ ! -e "$log.sql" ] || fail "$2: a scratch database was created"
  never_touched_live "$2"
  no_lock "$2: lock left"
}
rt MOCK_PG_FREE_KB=200000;           expect_skip disk_space_low 'little free space'
rt MOCK_LIVE_BYTES=900000000000;     expect_skip disk_space_low 'live database larger than the free space'
rt MOCK_PG_FREE_KB=unreadable;       expect_skip disk_space_low 'free space unknown'
rt MOCK_LIVE_BYTES=unreadable;       expect_skip disk_space_low 'live size unknown'
rt MOCK_API_EXEC=down;               expect_skip api_unavailable 'API down'
# Review R1: the space needed is the larger of twice the dump and the live database, plus
# max_wal_size, plus 1 GB. Live 10 MB, max_wal_size 1 GB: about 2,107,000 kB.
rt MOCK_PG_FREE_KB=2100000;          expect_skip disk_space_low 'no room for the WAL and the spill margin'
rt MOCK_PG_FREE_KB=2200000 MOCK_WAL=4GB; expect_skip disk_space_low 'a larger max_wal_size'
rt MOCK_PG_FREE_KB=2200000 MOCK_WAL=2048MB; expect_skip disk_space_low 'max_wal_size in MB'
rt MOCK_PG_FREE_KB=2200000
[ "$status" = 0 ] || fail "room for the database, the WAL and the margin: $status $(cat "$inst/out" "$inst/err")"
rt MOCK_PG_FREE_KB=2200000 MOCK_WAL=unreadable
[ "$status" = 0 ] || fail 'an unreadable max_wal_size is not taken as 1 GB'
rt MOCK_RESTORE=fail
# Review R10: a test that cannot take the lock writes nothing; the index is the holder's.
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$$" >"$inst/backups/.lock.d/pid"; printf 'upgrade\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
before=$(cat "$idx")
rt
[ "$status" = 13 ] && [ "$(cat "$idx")" = "$before" ] && [ ! -s "$log" ] && grep -Fq 'restore test skipped: an upgrade is running' "$inst/out" || fail 'a test ran, or wrote, during an upgrade'
[ -d "$inst/backups/.lock.d" ] && [ "$(cat "$inst/backups/.lock.d/kind")" = upgrade ] || fail "the upgrade's lock was touched"
rm -rf "${inst:?}/backups/.lock.d"
# Review R7a: a second test that cannot take the lock does not delete a waiter's request.
/bin/sleep 30 & other_test=$!
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$other_test" >"$inst/backups/.lock.d/pid"; printf 'restore_test\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
printf 'upgrade\n' >"$inst/backups/.restore-test-yield"
rt
[ "$status" = 13 ] && [ "$(cat "$inst/backups/.restore-test-yield")" = upgrade ] || fail "a busy second test removed the waiter's request"
kill "$other_test" 2>/dev/null || true
rm -rf "${inst:?}/backups/.lock.d" "${inst:?}/backups/.restore-test-yield"
# Review R11: a test leaves the backup state as it found it, a stale "running" included.
sed 's/^state=.*/state=running/' "$idx" >"$idx.next" && mv "$idx.next" "$idx"
rt
[ "$status" = 0 ] && [ "$(index state)" = running ] || fail "a test changed the backup state: $(index state)"
# Review R12a: a dump stamped in the future is not the newest.
fake_backup tunnex-20991231T000000Z-manual
rt
[ "$status" = 0 ] && [ "$(index restore_test_dump)" = tunnex-20261213T030000Z-scheduled.dump ] || fail "a future-stamped dump was tested: $(index restore_test_dump)"
rm -f "$inst/backups/tunnex-20991231T000000Z-manual.dump" "$inst/backups/tunnex-20991231T000000Z-manual.manifest.json"
rt MOCK_RESTORE=fail
# No verified backup at all.
make_install empty
printf 'PGDMP-no-manifest' >"$inst/backups/tunnex-20261213T040000Z-manual.dump"
rt
[ "$status" = 13 ] && [ "$(index restore_test_skip_reason)" = no_backup ] && [ -z "$(index restore_test_result)" ] || fail "no backup: $(cat "$idx")"
# An external database: nothing touches PostgreSQL, the skip says why.
make_install byodb
fake_backup tunnex-20261213T030000Z-scheduled
printf '%s\n' 'TUNNEX_DATABASE_MODE=external' >>"$inst/.env"
rt
[ "$status" = 13 ] && [ "$(index restore_test_skip_reason)" = external_database ] && [ ! -s "$log" ] &&
  grep -Fq 'not available with an external database' "$inst/out" || fail "external database: $(cat "$inst/out" "$log")"
# Identifiers other than letters, digits and underscores are never written into SQL.
make_install odd
fake_backup tunnex-20261213T030000Z-scheduled
printf '%s\n' 'POSTGRES_USER=tunnex' "POSTGRES_DB=tun'nex" >"$inst/.env"
rt
[ "$status" = 13 ] && [ ! -s "$log" ] && grep -Fq 'only letters, digits and underscores' "$inst/out" &&
  [ "$(index restore_test_skip_reason)" = identifiers_refused ] || fail "an unsafe database name reached SQL, or was not recorded: $(cat "$inst/out" "$inst/err")"

# ---------------------------------------------------------------------------
# D2: an interrupt drops the scratch database and records no result.
make_install interrupt
fake_backup tunnex-20261213T030000Z-scheduled
rt MOCK_RESTORE=term
[ "$status" -ne 0 ] && [ "$(drills_left)" = 0 ] && grep -Fxq tunnex_drill_20261213t031000z "$log.dropped" || fail "interrupt: $status, left $(drills_left)"
[ -z "$(index restore_test_result)" ] || fail 'an interrupted test was recorded as a result'
never_touched_live interrupt
no_lock 'interrupt: lock left'

# ---------------------------------------------------------------------------
# D4: a waiter asks the test to give way. The test stops, drops, records whose turn it is.
make_install yield
fake_backup tunnex-20261213T030000Z-scheduled
rt MOCK_RESTORE=yield
[ "$status" = 13 ] && [ "$(index restore_test_skip_reason)" = upgrade_running ] && [ "$(drills_left)" = 0 ] || fail "yield: $status $(cat "$inst/err")"
grep -Fq 'restore test stopped: an upgrade is running and has priority' "$inst/err" || fail 'yield message'
never_touched_live yield
no_lock 'yield: lock or yield file left'
# Review R6: with flock, a pg_restore client still running after the yield does not keep the lock.
make_install yield-flock
fake_backup tunnex-20261213T030000Z-scheduled
: >"$log"; status=0
(cd "$inst" && PATH="$TMP/bin-flock:$TMP/bin-clock:$TMP/bin:$PATH" MOCK_NOW=20261213T031000Z TUNNEX_BACKUP_LOCK= MOCK_RESTORE=yield \
  ./upgrade.sh --restore-test >"$inst/out" 2>"$inst/err") || status=$?
[ "$status" = 13 ] && [ "$(index restore_test_skip_reason)" = upgrade_running ] || fail "flock yield: $status $(cat "$inst/err")"
lock_free "$inst/backups/.lock" || fail 'the lock is still held after the test gave way (the pg_restore client kept it)'
make_install yield
fake_backup tunnex-20261213T030000Z-scheduled
# Review R7b: a waiting backup writes its request again; a test that removed it still sees it.
/bin/sleep 30 & holder=$!
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$holder" >"$inst/backups/.lock.d/pid"; printf 'restore_test\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
( n=0; while [ "$n" -lt 200 ]; do [ ! -e "$inst/backups/.restore-test-yield" ] || { rm -f "$inst/backups/.restore-test-yield"; break; }; n=$((n + 1)); /bin/sleep 0.01; done ) &
remover=$!
status=0; run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
wait "$remover" 2>/dev/null || true
[ "$status" = 13 ] && [ "$(cat "$inst/backups/.restore-test-yield" 2>/dev/null)" = backup ] || fail "a waiting backup did not ask again: $status"
[ "$(grep -c 'it is being stopped so that this backup can run' "$inst/err")" = 1 ] || fail 'the waiter said it more than once'
kill "$holder" 2>/dev/null || true
rm -rf "${inst:?}/backups/.lock.d" "${inst:?}/backups/.restore-test-yield"
# The waiter's side: a backup finds the lock held by a restore test, asks, and
# runs once the test has let go. One that never lets go is refused in time.
/bin/sleep 30 & holder=$!
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$holder" >"$inst/backups/.lock.d/pid"; printf 'restore_test\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
status=0; run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
[ "$status" = 13 ] && grep -Fq 'a restore test is running and did not stop in time' "$inst/err" && [ "$(cat "$inst/backups/.restore-test-yield")" = backup ] ||
  fail "a backup did not ask the test to stop: $status $(cat "$inst/err")"
( while [ -e "$inst/backups/.lock.d" ]; do
    if [ -e "$inst/backups/.restore-test-yield" ]; then rm -rf "${inst:?}/backups/.lock.d"; fi
    /bin/sleep 0.02
  done ) &
status=0; run ./upgrade.sh --backup >"$inst/out" 2>"$inst/err" || status=$?
kill "$holder" 2>/dev/null || true
[ "$status" = 0 ] && grep -Fq 'backup complete and verified' "$inst/out" || fail "the backup did not run after the test gave way: $status $(cat "$inst/err")"
wait 2>/dev/null || true

# ---------------------------------------------------------------------------
# D5: after the daily scheduled run, when due, and never changing its result.
make_install scheduled
sched() { # NOW, then environment
  _now=$1; shift
  : >"$log"; rm -f "$log.dropped" "$log.sql"; status=0
  (cd "$inst" && PATH="$TMP/bin-clock:$TMP/bin:$PATH" MOCK_NOW="$_now" env "$@" ./upgrade.sh --backup --scheduled >"$inst/out" 2>"$inst/err") || status=$?
}
asked() { grep -Fq 'exec -T api backupctl restore-test-setting' "$log"; }
sched 20261213T030000Z
[ "$status" = 0 ] && [ -s "$inst/backups/tunnex-20261213T030000Z-scheduled.dump" ] || fail "scheduled backup: $status $(cat "$inst/err")"
asked && [ "$(index restore_test_result)" = passed ] && [ "$(index restore_test_dump)" = tunnex-20261213T030000Z-scheduled.dump ] ||
  fail "the first scheduled run did not test: $(cat "$inst/out" "$inst/err")"
[ "$(index state)" = idle ] && [ "$(index last_success_at)" = 2026-12-13T03:00:00Z ] || fail 'the test changed the backup result in the index'
grep -Fq 'running the weekly restore test' "$inst/out" || fail 'scheduled test message'
grep -Eq '^-n 19 -p [0-9]+$' "$log.renice" || fail 'the scheduled test did not lower its priority'
no_lock 'scheduled: lock left'
# Passed 3 days ago: not due, and the control plane is not even asked.
sched 20261216T030000Z
[ "$status" = 0 ] && ! asked && [ "$(index restore_test_at)" = 2026-12-13T03:00:00Z ] || fail 'tested again within the week'
# 7 days later: weekly is due; monthly is not.
sched 20261220T030000Z MOCK_RT_SETTING=monthly
[ "$status" = 0 ] && asked && [ "$(index restore_test_at)" = 2026-12-13T03:00:00Z ] || fail 'monthly tested after a week'
sched 20261220T030000Z
[ "$status" = 0 ] && [ "$(index restore_test_at)" = 2026-12-20T03:00:00Z ] || fail 'weekly not tested after a week'
sched 20270120T030000Z MOCK_RT_SETTING=monthly
[ "$status" = 0 ] && [ "$(index restore_test_at)" = 2027-01-20T03:00:00Z ] || fail 'monthly not tested after a month'
# Off, unreadable, an older image: no test, nothing recorded, exit 0.
for setting in off api-down garbage; do
  sched 20270301T030000Z MOCK_RT_SETTING=$setting
  [ "$status" = 0 ] && asked && [ "$(index restore_test_at)" = 2027-01-20T03:00:00Z ] && [ -z "$(index restore_test_skipped_at)" ] || fail "setting $setting: tested or recorded"
done
# A failed test does not change the scheduled run's exit code, and is retried the next day.
sched 20270302T030000Z MOCK_RESTORE=fail
[ "$status" = 0 ] && [ "$(index restore_test_result)" = failed ] && [ -s "$inst/backups/tunnex-20270302T030000Z-scheduled.dump" ] || fail "a failed test changed the backup run: $status"
sched 20270303T030000Z
[ "$status" = 0 ] && [ "$(index restore_test_result)" = passed ] && [ "$(index restore_test_at)" = 2027-03-03T03:00:00Z ] || fail 'a failure was not retried the next day'
# A backup that failed is not followed by a test.
sched 20270320T030000Z MOCK_DUMP=fail
[ "$status" = 13 ] && ! asked && [ "$(index restore_test_at)" = 2027-03-03T03:00:00Z ] || fail "a failed backup was followed by a test: $status"
# Scheduled backups off: the setting still decides the test of the newest backup.
sched 20270321T030000Z MOCK_SETTING='schedule=off\nkeep=7'
[ "$status" = 0 ] && [ "$(index restore_test_at)" = 2027-03-21T03:00:00Z ] || fail 'schedule off with the test on: not tested'
# Review R12b: an external database is skipped before the control plane is asked.
printf '%s\n' 'TUNNEX_DATABASE_MODE=external' >>"$inst/.env"
sched 20270322T030000Z MOCK_DUMP=x
[ "$(index restore_test_skip_reason)" = external_database ] && ! asked || fail "scheduled external database: $(cat "$log")"
grep -v '^TUNNEX_DATABASE_MODE=' "$inst/.env" >"$inst/.env.next" && mv "$inst/.env.next" "$inst/.env"
# Review R12c: unusable identifiers are recorded as a skip, so Settings can say it.
cp "$inst/.env" "$inst/.env.saved"
printf '%s\n' 'POSTGRES_USER=tunnex' 'POSTGRES_DB=tun-nex' >"$inst/.env"
mkdir -p "$inst/hold"; mv "$inst/backups/"tunnex-* "$inst/hold/"
sed 's/^restore_test_at=.*/restore_test_at=2027-03-01T03:00:00Z/;s/^restore_test_result=.*/restore_test_result=failed/' "$idx" >"$idx.next" && mv "$idx.next" "$idx"
(cd "$inst" && PATH="$TMP/bin-clock:$TMP/bin:$PATH" MOCK_NOW=20270323T030000Z ./upgrade.sh --restore-test >"$inst/out" 2>"$inst/err") || true
[ "$(index restore_test_skip_reason)" = identifiers_refused ] || fail "identifiers: $(cat "$inst/out")"
mv "$inst/hold/"tunnex-* "$inst/backups/"; mv "$inst/.env.saved" "$inst/.env"
# A busy lock: the scheduled test says nothing and records nothing.
mkdir "$inst/backups/.lock.d"; printf '%s\n' "$$" >"$inst/backups/.lock.d/pid"; printf 'upgrade\n' >"$inst/backups/.lock.d/kind"; : >"$inst/backups/.lock.d/boot"
before=$(grep '^restore_test' "$idx")
sched 20270401T030000Z
[ "$status" = 0 ] && ! asked && [ "$(grep '^restore_test' "$idx")" = "$before" ] || fail 'a busy scheduled test was recorded'
rm -rf "${inst:?}/backups/.lock.d"

# ---------------------------------------------------------------------------
# D6: the restore-test keys survive every other index write.
make_install carried
fake_backup tunnex-20261213T030000Z-scheduled
rt
[ "$(index restore_test_result)" = passed ] || fail 'carry setup'
before=$(grep '^restore_test' "$idx")
status=0; run ./upgrade.sh --backup >/dev/null 2>&1 || status=$?
[ "$status" = 0 ] && [ "$(grep '^restore_test' "$idx")" = "$before" ] || fail "a backup dropped the restore test record: $(cat "$idx")"

echo 'restore test contract: ok'
