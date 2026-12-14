#!/bin/sh
# Behavioural proof for the mutating half of the host upgrade helper. Everything
# external is faked: no network, Docker daemon, database, or root is required.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

mkdir -p "$TMP/tunnex" "$TMP/bin"
# UPG-2: host files come from the digest-pinned API image, never from GitHub.
# Stage them as the image carries them; the staged upgrade.sh is marked so the
# tests can tell the exec'd target and the installed copies apart.
API_IMAGE=ghcr.io/tunnexio/tunnex-api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
MOCK_API_IMAGE=$API_IMAGE
MOCK_HOST_FILES="$TMP/image-host"
export MOCK_API_IMAGE MOCK_HOST_FILES
mkdir -p "$MOCK_HOST_FILES"
cp "$ROOT/deploy/HOST_ABI" "$MOCK_HOST_FILES/HOST_ABI"
for f in $(sed -n "s/^HOST_FILE_LIST='\(.*\)'\$/\1/p" "$ROOT/deploy/upgrade.sh"); do
  mkdir -p "$MOCK_HOST_FILES/$(dirname "$f")"
  cp "$ROOT/deploy/$f" "$MOCK_HOST_FILES/$f"
done
printf '%s\n' '# staged-target-marker' >>"$MOCK_HOST_FILES/upgrade.sh"
cp "$ROOT/deploy/upgrade.sh" "$TMP/tunnex/upgrade.sh"
chmod 0755 "$TMP/tunnex/upgrade.sh"
printf '%s\n' '# old compose' >"$TMP/tunnex/tunnex.yml"
cat >"$TMP/tunnex/.env" <<'ENV'
TUNNEX_RELEASE_PUBLIC_KEY=test-public-key
TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json
POSTGRES_USER=tunnex
POSTGRES_DB=tunnex
TUNNEX_SERVER_ACCESS_ENABLED=true
TUNNEX_SERVER_ACCESS_RECORDING_VOLUME=owned-test-recordings
TUNNEX_SERVER_ACCESS_RECORDING_VOLUME_EXTERNAL=true
ENV
printf '%s\n' '{"fixture":"installed release"}' >"$TMP/tunnex/release.json"
printf '%s\n' '{"fixture":"signed catalog for stdin transfer"}' >"$TMP/catalog.json"

cat >"$TMP/bin/curl" <<'SH'
#!/bin/sh
set -eu
[ "$1" = -fsSL ]
url=$2
[ "$3" = -o ]
out=$4
case "$url" in
  https://updates.example.test/release.json) cp "$MOCK_CATALOG" "$out" ;;
  *) echo "unexpected curl URL: $url" >&2; exit 1 ;;
esac
SH
# The image's tunnex.yml stands in for each target release's capabilities.
cat >"$TMP/bin/mock-compose" <<'SH'
#!/bin/sh
set -eu
out=$1
printf '%s\n' 'services:' '  api:' '    environment:' '      TUNNEX_ENV: production' '      TUNNEX_DATABASE_URL: ${TUNNEX_DATABASE_URL:-}' '# bundled-db' >"$out"
if [ -n "${MOCK_EDGE:-}" ]; then
  printf '%s\n' '  caddy:' '    environment:' '      TUNNEX_EDGE_LISTEN: ${TUNNEX_EDGE_LISTEN:?configured}' >>"$out"
  if [ "$MOCK_EDGE" = public-ip ]; then
    printf '%s\n' '      TUNNEX_EDGE_PUBLIC_IP: ${TUNNEX_EDGE_PUBLIC_IP:-}' >>"$out"
  fi
fi
if [ "${MOCK_EDGE_TRUST:-}" = 1 ]; then
  printf '%s\n' '# TUNNEX_EDGE_TRUSTED_PROXIES' >>"$out"
fi
if [ "${MOCK_AI:-}" = 1 ]; then
  printf '%s\n' '  bifrost:' '    image: ${TUNNEX_AI_ENGINE_IMAGE:?signed}' >>"$out"
fi
SH
chmod 0755 "$TMP/bin/mock-compose"
chmod 0755 "$TMP/bin/curl"

cat >"$TMP/bin/releaseverify" <<'SH'
#!/bin/sh
set -eu
[ "$1" = -manifest ]
[ "$3" = -public-key ]
[ "$4" = test-public-key ]
if [ "${MOCK_AI_TARGET_VERIFIER:-}" = 1 ]; then
  [ "$#" -eq 7 ]
  [ -s "$2" ]
  cmp -s "$2" "$MOCK_CATALOG"
  [ "$5" = -expected-source-sha ]
  [ "$6" = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ]
  [ "$7" = -print-env ]
  [ "${MOCK_AI_VERIFIER_FAIL:-}" != 1 ] || exit 42
fi
case " $* " in *' -print-env '*)
  cat <<'ENV'
TUNNEX_RELEASE_SOURCE_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
TUNNEX_RELEASE_VERSION=v9.9.9
TUNNEX_RELEASE_SEQUENCE=99
TUNNEX_API_IMAGE=ghcr.io/tunnexio/tunnex-api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
TUNNEX_WEB_IMAGE=web@sha256:bbb
TUNNEX_NGINX_IMAGE=nginx@sha256:ccc
TUNNEX_NODE_AGENT_IMAGE=node@sha256:ddd
TUNNEX_MIGRATE_IMAGE=migrate@sha256:eee
ENV
  case " $* " in *' -require-app-proxy '*) [ "${MOCK_AA_NO_PROXY:-}" != 1 ] || exit 1 ;; esac
  case " $* " in *' -require-beam-proxy '*) [ "${MOCK_LS_NO_PROXY:-}" != 1 ] || exit 1 ;; esac
  if [ "${MOCK_LS:-}" = 1 ] && [ "${MOCK_LS_NO_PROXY:-}" != 1 ]; then
    printf '%s\n' 'TUNNEX_BEAM_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-beam-proxy@sha256:9999999999999999999999999999999999999999999999999999999999999999'
  fi
  if [ "${MOCK_AA:-}" = 1 ] && [ "${MOCK_AA_NO_PROXY:-}" != 1 ]; then
    printf '%s\n' 'TUNNEX_APP_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-app-proxy@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
  fi
  if [ "${MOCK_AI:-}" = 1 ] && [ "${MOCK_AI_OLD_VERIFIER:-}" != 1 ]; then
    printf '%s\n' 'TUNNEX_AI_ENGINE_IMAGE=ghcr.io/tunnexio/tunnex-ai-engine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
  fi
;; esac
SH
chmod 0755 "$TMP/bin/releaseverify"

# No host pg_restore fake: bundled archives must be validated inside the
# postgres container that produced them (fresh hosts do not ship pg_restore).

cat >"$TMP/bin/docker" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$MOCK_DOCKER_LOG"
printf '%s|%s\n' "${COMPOSE_PROFILES:-}" "$*" >>"$MOCK_DOCKER_LOG.profiles"
case "$*" in
  "pull $MOCK_API_IMAGE") ;;
  "create --pull never --network none $MOCK_API_IMAGE") echo fixture-host-files ;;
  "cp fixture-host-files:/usr/share/tunnex/host/. "*)
    cp -R "$MOCK_HOST_FILES/." "$3/"
    "$(dirname "$0")/mock-compose" "$3/tunnex.yml" ;;
  'rm fixture-host-files') ;;
  'ps -a --filter '*) [ -z "${MOCK_AA_DIR:-}" ] || cat "$MOCK_AA_DIR/ids" ;;
  'network ls -q') [ -z "${MOCK_NETWORKS:-}" ] || printf '%s\n' n1 ;;
  'network inspect --format '*) printf '%s\n' "$MOCK_NETWORKS" ;;
  'inspect --format '*)
    for last in "$@"; do :; done
    cat "$MOCK_AA_DIR/$last" ;;
  *'--entrypoint backupctl api app-preflight'*)
    # The one-off helper must make only the marker mount writable.
    helper=
    previous=
    for argument in "$@"; do
      [ "$previous" != -f ] || case "$argument" in *app-access-preflight.yml) helper=$argument ;; esac
      previous=$argument
    done
    [ -n "$helper" ] && grep -Fq 'target: /var/lib/tunnex/app-restore' "$helper" && grep -Fq 'read_only: false' "$helper"
    case "$*" in *' run --rm --no-deps --pull never -T '*) ;; *) exit 1 ;; esac
    count=$(($(cat "$MOCK_AA_DIR/preflight-count" 2>/dev/null || echo 0) + 1))
    echo "$count" >"$MOCK_AA_DIR/preflight-count"
    if [ "$count" = 1 ]; then
      [ "${MOCK_AA_PRE:-}" != refuse ] || { echo 'app preflight refused' >&2; exit 1; }
      printf '%s\n' '{"schema_version":242,"supported_schema_version":242,"generation":"11111111-1111-4111-8111-111111111111","authority_version":7,"recovery_completed":true}'
    else
      generation=11111111-1111-4111-8111-111111111111
      [ "${MOCK_AA_POST:-}" != changed ] || generation=22222222-2222-4222-8222-222222222222
      printf '{"schema_version":243,"supported_schema_version":243,"generation":"%s","authority_version":7,"recovery_completed":true}\n' "$generation"
    fi ;;
  *'exec -T postgres pg_restore --list'*)
    head -c 5 | grep -Fxq PGDMP ;;
  *releaseverify*)
    # The Docker daemon cannot bind the runner's PrivateTmp files. Require the
    # already verified API image to receive the catalog through stdin instead.
    [ "$1" = run ]
    shift
    interactive=false network_none=false shell_entrypoint=false disposable=false
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --rm) disposable=true; shift ;;
        -i|--interactive) interactive=true; shift ;;
        --network) [ "$2" = none ]; network_none=true; shift 2 ;;
        --entrypoint) [ "$2" = sh ]; shell_entrypoint=true; shift 2 ;;
        "$MOCK_API_IMAGE") shift; break ;;
        *) echo "unexpected target verifier Docker argument: $1" >&2; exit 1 ;;
      esac
    done
    [ "$interactive" = true ] && [ "$network_none" = true ] &&
      [ "$shell_entrypoint" = true ] && [ "$disposable" = true ]
    [ "$1" = -c ]
    container_tmp=$(mktemp -d "${MOCK_DOCKER_LOG}.verifier.XXXXXX")
    trap 'rm -rf "$container_tmp"' EXIT HUP INT TERM
    cat >"$container_tmp/stdin"
    [ -s "$container_tmp/stdin" ]
    cmp -s "$container_tmp/stdin" "$MOCK_CATALOG"
    # Execute the actual container shell command in an isolated fixture /tmp.
    # The verifier validates the resulting file and original key/source args.
    verifier_script=$(printf '%s' "$2" | sed "s|/tmp/|$container_tmp/|g")
    shift 2
    MOCK_AI_TARGET_VERIFIER=1 MOCK_AI_OLD_VERIFIER=0 \
      sh -c "$verifier_script" "$@" <"$container_tmp/stdin" ;;
  *'tar -czf - -C /snapshot config logs'*)
    [ "${MOCK_AI_SNAPSHOT_FAIL:-}" != 1 ] || exit 42
    printf fixture-ai-snapshot ;;
  *'api preflight --database-dump'*) [ "${MOCK_FAIL_STAGE:-}" != backup ] || exit 42; printf 'PGDMP-test-external-backup' ;;
  *'api preflight --database-verify-archive'*) [ "${MOCK_FAIL_STAGE:-}" != archive ] || exit 42; cat >/dev/null ;;
  *'api preflight'*) [ "${MOCK_FAIL_STAGE:-}" != preflight ] || exit 42 ;;
  *'exec -T postgres sh -c '*pg_dump*) printf 'PGDMP-test-backup' ;;
  *'api backupctl manifest'*) printf '%s\n' '{"manifest":"test"}' ;;
  *'api backupctl verify'*) cat >/dev/null ;;
  *'exec -T api wget -qO-'*) printf '%s\n' ok ;;
  *'up -d --wait --wait-timeout 300 --no-deps beam-proxy'*) [ "${MOCK_LS_START:-}" != fail ] || exit 1 ;;
  *'up -d --wait --wait-timeout 900'*) [ "${MOCK_LS_MIGRATE:-}" != fail ] || exit 1 ;;
esac
SH
chmod 0755 "$TMP/bin/docker"

STATUS="$TMP/tunnex/status"
(
  cd "$TMP/tunnex"
  PATH="$TMP/bin:$PATH" \
    MOCK_CATALOG="$TMP/catalog.json" \
    MOCK_DOCKER_LOG="$TMP/docker.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" \
    TUNNEX_UPGRADE_STATUS_FILE="$STATUS" \
    TUNNEX_UPGRADE_REQUEST_ID=12345678-1234-1234-1234-123456789abc \
    ./upgrade.sh --apply \
      --expected-source-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
      --expected-sequence 99
)

grep -Fq 'state=healthy' "$STATUS"
grep -Fq 'target_version=v9.9.9' "$STATUS"
grep -Fq 'backup_dump=' "$STATUS"
grep -Fq 'backup_manifest=' "$STATUS"
dump=$(sed -n 's/^backup_dump=//p' "$STATUS")
manifest=$(sed -n 's/^backup_manifest=//p' "$STATUS")
[ -s "$TMP/tunnex/backups/$dump" ]
[ -s "$TMP/tunnex/backups/$manifest" ]
grep -Fq 'PGDMP-test-backup' "$TMP/tunnex/backups/$dump"
grep -Fq 'exec -T api backupctl verify' "$TMP/docker.log"
grep -Fq -- '--dump-sha256' "$TMP/docker.log"
grep -Fq 'exec -T -e TUNNEX_PREFLIGHT_BACKUP_CONFIRMED=yes api preflight' "$TMP/docker.log"
grep -Fq 'pull' "$TMP/docker.log"
grep -Fq 'up -d' "$TMP/docker.log"
grep -Fq 'TUNNEX_RELEASE_VERSION=v9.9.9' "$TMP/tunnex/.env"

# UPG-2: the installed helper handed off to the image's target script before
# any admission or backup, and the installed copy is now the target's.
[ "$(sed -n 1,4p "$TMP/docker.log")" = "pull $API_IMAGE
create --pull never --network none $API_IMAGE
cp fixture-host-files:/usr/share/tunnex/host/. $(sed -n 3p "$TMP/docker.log" | sed 's/^cp [^ ]* //')
rm fixture-host-files" ]
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$TMP/tunnex/upgrade.sh"
grep -Fq 'TUNNEX_ENV: production' "$TMP/tunnex/tunnex.yml" # the image's compose, not a URL's
backup_line=$(grep -n 'exec -T postgres sh -c' "$TMP/docker.log" | cut -d: -f1)
pull_line=$(grep -n 'pull' "$TMP/docker.log" | cut -d: -f1 | tail -1)
[ "$backup_line" -lt "$pull_line" ] || {
  echo 'database backup did not precede image mutation' >&2
  exit 1
}

# Any command failure after a request is accepted must leave a terminal result,
# not an intermediate state that makes subsequent UI requests ambiguous.
rm -f "$STATUS"
if (
  cd "$TMP/tunnex"
  PATH="$TMP/bin:$PATH" \
    MOCK_CATALOG="$TMP/catalog.json" \
    MOCK_DOCKER_LOG="$TMP/docker-failed.log" \
    MOCK_FAIL_STAGE=preflight \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" \
    TUNNEX_UPGRADE_STATUS_FILE="$STATUS" \
    TUNNEX_UPGRADE_REQUEST_ID=12345678-1234-1234-1234-123456789abc \
    ./upgrade.sh --apply \
      --expected-source-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
      --expected-sequence 99
); then
  echo 'preflight failure unexpectedly succeeded' >&2
  exit 1
fi
grep -Fq 'state=failed' "$STATUS"
grep -Fq 'reason_code=preflight_failed' "$STATUS"

# BYODB backs up through the CP connection, never through a bundled DB service.
printf '%s\n' TUNNEX_DATABASE_MODE=external >>"$TMP/tunnex/.env"
for outcome in success backup archive; do
  if (
    cd "$TMP/tunnex"
    PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" \
      MOCK_DOCKER_LOG="$TMP/external-$outcome.log" MOCK_FAIL_STAGE="$outcome" \
      TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$STATUS" \
      TUNNEX_UPGRADE_REQUEST_ID="external-$outcome" ./upgrade.sh --apply
  ); then
    [ "$outcome" = success ] || { echo 'backup failure did not block upgrade'; exit 1; }
    grep -Fq 'state=healthy' "$STATUS"
    grep -Fq 'COMPOSE_PROFILES=external-db' "$TMP/tunnex/.env"
  else
    [ "$outcome" != success ] || exit 1
    grep -Fq 'state=failed' "$STATUS"
    ! grep -Fq 'up -d' "$TMP/external-$outcome.log"
  fi
  grep -Fq 'api preflight --database-dump' "$TMP/external-$outcome.log"
  ! grep -Fq 'exec -T postgres' "$TMP/external-$outcome.log"
done

# The target must preserve the existing edge's certificate behavior. Exercise
# the real apply flow so a missing capability cannot damage .env or Compose.
make_edge_install() {
  edge_dir="$TMP/edge-$1"
  mkdir "$edge_dir"
  cp "$ROOT/deploy/upgrade.sh" "$edge_dir/upgrade.sh"
  printf '%s\n' '# installed deployment' >"$edge_dir/tunnex.yml"
  printf '%s\n' '{"fixture":"installed release"}' >"$edge_dir/release.json"
  cat >"$edge_dir/.env" <<ENV
TUNNEX_RELEASE_PUBLIC_KEY=test-public-key
TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json
APP_BASE_URL=$2
TUNNEX_TLS_MODE=$3
TUNNEX_COOKIE_SECURE=false
TUNNEX_EDGE_PUBLIC_IP=51.20.98.153
ENV
  for edge_file in .env tunnex.yml release.json upgrade.sh; do
    cp "$edge_dir/$edge_file" "$edge_dir/$edge_file.before"
  done
}
run_edge_upgrade() (
  cd "$edge_dir"
  PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" \
    MOCK_DOCKER_LOG="$edge_dir/docker.log" MOCK_EDGE="${1:-public-ip}" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" \
    TUNNEX_UPGRADE_STATUS_FILE="$edge_dir/status" ./upgrade.sh --apply
)
assert_edge_unmodified() {
  for edge_file in .env tunnex.yml release.json upgrade.sh; do
    cmp -s "$edge_dir/$edge_file.before" "$edge_dir/$edge_file"
  done
  grep -Fxq 'state=failed' "$edge_dir/status"
  ! grep -vFx "pull $API_IMAGE" "$edge_dir/docker.log" | grep -Eq '^pull |^compose .* (pull|up|stop|start)( |$)'
}
for edge_case in public-ip public-ip-port dns terminated implicit-terminated http; do
  case "$edge_case" in
    public-ip) edge_url=https://51.20.98.153; edge_mode=direct; edge_ip=51.20.98.153 ;;
    public-ip-port) edge_url=https://51.20.98.153:443; edge_mode=direct; edge_ip=51.20.98.153 ;;
    dns) edge_url=https://vpn.example.test; edge_mode=direct; edge_ip= ;;
    terminated) edge_url=https://51.20.98.153:8443; edge_mode=terminated; edge_ip= ;;
    implicit-terminated) edge_url=https://51.20.98.153; edge_mode=; edge_ip= ;;
    http) edge_url=http://51.20.98.153; edge_mode=http; edge_ip= ;;
  esac
  make_edge_install "$edge_case" "$edge_url" "$edge_mode"
  # Derivation must also work when the public-IP field was not installed yet.
  if [ "$edge_case" = public-ip ]; then
    sed '/^TUNNEX_EDGE_PUBLIC_IP=/d' "$edge_dir/.env" >"$edge_dir/.env.next"
    mv "$edge_dir/.env.next" "$edge_dir/.env"
  fi
  run_edge_upgrade >"$edge_dir/output"
  grep -Fxq 'state=healthy' "$edge_dir/status"
  grep -Fxq "TUNNEX_EDGE_PUBLIC_IP=$edge_ip" "$edge_dir/.env"
  [ -n "$edge_mode" ] || edge_mode=terminated
  grep -Fxq "TUNNEX_TLS_MODE=$edge_mode" "$edge_dir/.env"
  case "$edge_mode" in direct) edge_listen=$edge_url ;; *) edge_listen=http://:80 ;; esac
  grep -Fxq "TUNNEX_EDGE_LISTEN=$edge_listen" "$edge_dir/.env"
  case "$edge_url" in https:*) edge_secure=true ;; *) edge_secure=false ;; esac
  grep -Fxq "TUNNEX_COOKIE_SECURE=$edge_secure" "$edge_dir/.env"
done

make_edge_install unsupported https://51.20.98.153 direct
if (MOCK_AI=1 MOCK_AI_OLD_VERIFIER=1 run_edge_upgrade legacy) >"$edge_dir/output" 2>&1; then
  echo 'target without public-IP TLS support replaced the working deployment' >&2; exit 1
fi
grep -Fq 'target release does not support the installed public-IP HTTPS endpoint' "$edge_dir/output"
assert_edge_unmodified

# A pre-IP target remains usable for DNS and externally terminated TLS.
make_edge_install legacy-dns https://vpn.example.test direct
run_edge_upgrade legacy >"$edge_dir/output"
grep -Fxq 'state=healthy' "$edge_dir/status"
grep -Fxq 'TUNNEX_EDGE_PUBLIC_IP=' "$edge_dir/.env"

for edge_invalid in 10.0.0.1 192.0.2.10 127.0.0.1 224.0.0.1 51.020.98.153 51.20.98.999 51.20.98 51.20.98.153.1 51.20.98.153:8443 '[2001:4860:4860::8888]'; do
  make_edge_install "invalid-$edge_invalid" "https://$edge_invalid" direct
  if run_edge_upgrade >"$edge_dir/output" 2>&1; then
    echo "direct IP HTTPS accepted unsupported address: $edge_invalid" >&2; exit 1
  fi
  grep -Fq 'direct IP HTTPS requires a public IPv4 address on port 443' "$edge_dir/output"
  assert_edge_unmodified
done

# New scheme-aware releases require verified TLS proxy peers before mutation.
for trust_case in missing broad bad-ip valid legacy; do
  make_edge_install "proxy-$trust_case" https://vpn.example.test terminated
  case "$trust_case" in
    broad) peers='0.0.0.0/0' ;;
    bad-ip) peers='10.0.0.1/33' ;;
    valid) peers='10.20.0.12/32 2001:db8::12/128' ;;
    *) peers= ;;
  esac
  printf 'TUNNEX_EDGE_TRUSTED_PROXIES=%s\n' "$peers" >>"$edge_dir/.env"
  cp "$edge_dir/.env" "$edge_dir/.env.before"
  trust_feature=1; [ "$trust_case" != legacy ] || trust_feature=0
  if (MOCK_EDGE_TRUST=$trust_feature run_edge_upgrade) >"$edge_dir/output" 2>&1; then
    case "$trust_case" in valid|legacy) ;; *) echo 'terminated upgrade accepted missing/invalid peers' >&2; exit 1 ;; esac
    grep -Fxq 'state=healthy' "$edge_dir/status"
    grep -Fxq "TUNNEX_EDGE_TRUSTED_PROXIES=$peers" "$edge_dir/.env"
  else
    case "$trust_case" in valid|legacy) cat "$edge_dir/output"; exit 1 ;; esac
    grep -Fq 'set TUNNEX_EDGE_TRUSTED_PROXIES' "$edge_dir/output"
    assert_edge_unmodified
  fi
done
# Implicit legacy HTTPS-on-IP also means external termination; no bypass.
make_edge_install proxy-implicit https://51.20.98.153 ''
if (MOCK_EDGE_TRUST=1 run_edge_upgrade) >"$edge_dir/output" 2>&1; then
  echo 'implicit terminated upgrade bypassed explicit proxy trust' >&2; exit 1
fi
assert_edge_unmodified
# A legacy installed verifier can authenticate the extra signed image but does
# not export it. The upgrade obtains that pin from the verified target API.
mkdir "$TMP/ai-upgrade"
cp "$ROOT/deploy/upgrade.sh" "$TMP/ai-upgrade/upgrade.sh"
printf '%s\n' '# old compose' >"$TMP/ai-upgrade/tunnex.yml"
printf '%s\n' '{"fixture":"installed release"}' >"$TMP/ai-upgrade/release.json"
cat >"$TMP/ai-upgrade/.env" <<'ENV'
TUNNEX_RELEASE_PUBLIC_KEY=test-public-key
TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json
COMPOSE_PROJECT_NAME=ai-upgrade
APP_BASE_URL=http://192.0.2.10
ENV
run_ai_upgrade() (
  cd "${1:-$TMP/ai-upgrade}"
  PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_AI=1 MOCK_ROOT="$ROOT" \
    MOCK_RELEASEVERIFY="$TMP/bin/releaseverify" MOCK_DOCKER_LOG="$TMP/ai-upgrade.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" ./upgrade.sh --apply
)
# Rejection by the target verifier must retain the verified database backup and
# original deployment files, without pulling the Compose stack or restarting it.
mkdir "$TMP/ai-verifier-failure"
cp "$TMP/ai-upgrade/upgrade.sh" "$TMP/ai-verifier-failure/upgrade.sh"
cp "$TMP/ai-upgrade/.env" "$TMP/ai-verifier-failure/.env"
cp "$TMP/ai-upgrade/tunnex.yml" "$TMP/ai-verifier-failure/tunnex.yml"
printf '%s\n' '{"fixture":"installed release"}' >"$TMP/ai-verifier-failure/release.json"
cp "$TMP/ai-verifier-failure/release.json" "$TMP/ai-installed-release.json"
: >"$TMP/ai-upgrade.log"
if (MOCK_AI_OLD_VERIFIER=1 MOCK_AI_VERIFIER_FAIL=1 \
  TUNNEX_UPGRADE_STATUS_FILE="$TMP/ai-verifier-failure/status" \
  TUNNEX_UPGRADE_REQUEST_ID=target-verifier-failure \
  run_ai_upgrade "$TMP/ai-verifier-failure") >"$TMP/ai-verifier-failure-output" 2>&1; then
  echo 'target verifier failure did not block upgrade' >&2; exit 1
fi
grep -Fq 'target release verification failed' "$TMP/ai-verifier-failure-output"
grep -Fxq 'state=failed' "$TMP/ai-verifier-failure/status"
grep -Fxq 'reason_code=pulling_failed' "$TMP/ai-verifier-failure/status"
for file in .env tunnex.yml upgrade.sh; do
  cmp -s "$TMP/ai-upgrade/$file" "$TMP/ai-verifier-failure/$file"
done
cmp -s "$TMP/ai-installed-release.json" "$TMP/ai-verifier-failure/release.json"
[ ! -e "$TMP/ai-verifier-failure/ai-bootstrap.sh" ]
[ ! -e "$TMP/ai-verifier-failure/ai-engine.json" ]
[ ! -e "$TMP/ai-verifier-failure/ai-egress-policy.json" ]
for key in backup_dump backup_manifest; do
  backup=$(sed -n "s/^$key=//p" "$TMP/ai-verifier-failure/status")
  [ -n "$backup" ] && [ -s "$TMP/ai-verifier-failure/backups/$backup" ]
done
grep -Fxq "pull $API_IMAGE" "$TMP/ai-upgrade.log"
! grep -Eq '^compose .* (pull|up|stop|start)( |$)' "$TMP/ai-upgrade.log"

: >"$TMP/ai-upgrade.log"
MOCK_AI_OLD_VERIFIER=1 run_ai_upgrade >"$TMP/ai-upgrade-output"
grep -Fq -- '--entrypoint sh' "$TMP/ai-upgrade.log"
grep -qx 'TUNNEX_AI_GATEWAY_URL=http://bifrost:8080' "$TMP/ai-upgrade/.env"
grep -qx 'TUNNEX_AI_VPN_AUTO=true' "$TMP/ai-upgrade/.env"
grep -Fq 'saved HTTP policy is retained in Settings > AI Gateway transport' "$TMP/ai-upgrade-output"
[ -f "$TMP/ai-upgrade/ai-engine.json" ]
[ -f "$TMP/ai-upgrade/ai-egress-policy.json" ]
python3 - "$TMP/ai-upgrade" <<'PYTHON'
import json
from pathlib import Path
import sys

installation = Path(sys.argv[1]).resolve()
env = dict(line.split("=", 1) for line in (installation / ".env").read_text().splitlines() if "=" in line)
assert env["TUNNEX_AI_CUSTOM_PROXY_URL"] == "http://{}:{}@ai-egress:8190".format(
    env["TUNNEX_AI_CUSTOM_PROXY_USERNAME"], env["TUNNEX_AI_CUSTOM_PROXY_PASSWORD"])
assert Path(env["TUNNEX_AI_CUSTOM_ENDPOINTS_FILE"]).resolve() == installation / "ai-egress-policy.json"
policy = json.loads((installation / "ai-egress-policy.json").read_text())
assert policy["public_https"] and policy["endpoints"] == [] and policy["denied_cidrs"] == []
assert set(policy["protected_hosts"]) == {"api", "bifrost", "redis", "web", "nginx", "caddy", "ai-egress", "192.0.2.10", "postgres"}
PYTHON
for key in TUNNEX_AI_GATEWAY_ADMIN_USER TUNNEX_AI_GATEWAY_ADMIN_PASSWORD TUNNEX_AI_ENGINE_ENCRYPTION_KEY TUNNEX_AI_CUSTOM_PROXY_USERNAME TUNNEX_AI_CUSTOM_PROXY_PASSWORD TUNNEX_AI_CUSTOM_PROXY_URL; do
  value=$(sed -n "s/^$key=//p" "$TMP/ai-upgrade/.env")
  [ -n "$value" ]
  ! grep -Fq "$value" "$TMP/ai-upgrade-output"
done
# An operator's explicit opt-out survives reinstall/upgrade verbatim.
sed 's/^TUNNEX_AI_VPN_AUTO=true$/TUNNEX_AI_VPN_AUTO=false/' "$TMP/ai-upgrade/.env" >"$TMP/ai-opt-out.env"
cp "$TMP/ai-opt-out.env" "$TMP/ai-upgrade/.env"
cp "$TMP/ai-upgrade/.env" "$TMP/ai-before.env"
cp "$TMP/ai-upgrade/ai-engine.json" "$TMP/ai-before.json"
cp "$TMP/ai-upgrade/ai-egress-policy.json" "$TMP/ai-before-policy.json"
: >"$TMP/ai-upgrade.log"
run_ai_upgrade >"$TMP/ai-upgrade-rerun-output"
cmp -s "$TMP/ai-before.env" "$TMP/ai-upgrade/.env"
cmp -s "$TMP/ai-before.json" "$TMP/ai-upgrade/ai-engine.json"
cmp -s "$TMP/ai-before-policy.json" "$TMP/ai-upgrade/ai-egress-policy.json"
# AI-COMPAT-1: an unedited managed file that still carries the old 1 MB body
# limit is updated in place; a file with any other edit is preserved.
grep -Fq 'ai_refresh_engine_config "$DIR/ai-engine.json" "$TMPDIR/ai-engine.json"' "$ROOT/deploy/upgrade.sh"
grep -Fq 'ai_refresh_engine_config ai-engine.json "$STAGE_DIR/ai-engine.json"' "$ROOT/deploy/install.sh"
(
  . "$ROOT/deploy/ai-bootstrap.sh"
  release="$ROOT/deploy/ai-gateway/config-managed.json"
  mkdir "$TMP/ai-compat"
  sed 's/"max_request_body_size_mb": [0-9]*,/"max_request_body_size_mb": 1,/' "$release" >"$TMP/ai-compat/ai-engine.json"
  ! cmp -s "$release" "$TMP/ai-compat/ai-engine.json"
  cp "$release" "$TMP/ai-compat/next.json"
  ai_refresh_engine_config "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/next.json"
  cmp -s "$release" "$TMP/ai-compat/ai-engine.json"
  [ ! -e "$TMP/ai-compat/next.json" ]
  sed 's/"log_retention_days": [0-9]*/"log_retention_days": 3/; s/"max_request_body_size_mb": [0-9]*,/"max_request_body_size_mb": 1,/' "$release" >"$TMP/ai-compat/ai-engine.json"
  cp "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/edited.json"
  cp "$release" "$TMP/ai-compat/next.json"
  ai_refresh_engine_config "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/next.json" 2>"$TMP/ai-compat/stderr"
  cmp -s "$TMP/ai-compat/edited.json" "$TMP/ai-compat/ai-engine.json"
  grep -Fq 'ai-engine.json has local changes' "$TMP/ai-compat/stderr"
  # A trailing-newline edit is an edit too.
  cp "$release" "$TMP/ai-compat/ai-engine.json"
  printf '\n' >>"$TMP/ai-compat/ai-engine.json"
  cp "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/edited.json"
  cp "$release" "$TMP/ai-compat/next.json"
  ai_refresh_engine_config "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/next.json" 2>/dev/null
  cmp -s "$TMP/ai-compat/edited.json" "$TMP/ai-compat/ai-engine.json"
  rm "$TMP/ai-compat/ai-engine.json"
  cp "$release" "$TMP/ai-compat/next.json"
  ai_refresh_engine_config "$TMP/ai-compat/ai-engine.json" "$TMP/ai-compat/next.json"
  cmp -s "$release" "$TMP/ai-compat/ai-engine.json"
)
grep -Fq 'stop bifrost' "$TMP/ai-upgrade.log"
grep -Fq 'start bifrost' "$TMP/ai-upgrade.log"
grep -Fq 'ai-upgrade_ai_engine_config:/snapshot/config:ro' "$TMP/ai-upgrade.log"
find "$TMP/ai-upgrade/backups" -name '*.ai.tar.gz' -size +0c | grep -q .
python3 - "$TMP/ai-upgrade/backups" "$TMP/ai-before-policy.json" <<'PYTHON'
from pathlib import Path
import stat
import sys
snapshots = list(Path(sys.argv[1]).glob("*.ai-egress-policy.json"))
assert snapshots
assert any(path.read_bytes() == Path(sys.argv[2]).read_bytes() for path in snapshots)
assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in snapshots)
PYTHON

# Older automatic installs recorded three engine secrets and no egress setup.
# Adding the proxy must retain those existing encrypted-state credentials.
sed '/^TUNNEX_AI_CUSTOM_/d' "$TMP/ai-upgrade/.env" >"$TMP/ai-legacy.env"
cp "$TMP/ai-legacy.env" "$TMP/ai-upgrade/.env"
rm "$TMP/ai-upgrade/ai-egress-policy.json"
run_ai_upgrade >"$TMP/ai-upgrade-legacy-output"
for key in TUNNEX_AI_GATEWAY_ADMIN_USER TUNNEX_AI_GATEWAY_ADMIN_PASSWORD TUNNEX_AI_ENGINE_ENCRYPTION_KEY; do
  grep "^$key=" "$TMP/ai-before.env" >"$TMP/ai-secret-before"
  grep "^$key=" "$TMP/ai-upgrade/.env" >"$TMP/ai-secret-after"
  cmp -s "$TMP/ai-secret-before" "$TMP/ai-secret-after"
done
[ -f "$TMP/ai-upgrade/ai-egress-policy.json" ]

# An explicit operator policy path and exact rules survive upgrades intact.
cat >"$TMP/operator-ai-policy.json" <<'JSON'
{
  "public_https": false,
  "endpoints": [{"name":"Private model","url":"https://models.internal","allowed_cidrs":["10.20.0.0/16"]}],
  "protected_hosts": ["api", "bifrost"],
  "denied_cidrs": ["10.20.1.0/24"]
}
JSON
cp "$TMP/operator-ai-policy.json" "$TMP/operator-ai-policy-before.json"
sed "s|^TUNNEX_AI_CUSTOM_ENDPOINTS_FILE=.*|TUNNEX_AI_CUSTOM_ENDPOINTS_FILE=$TMP/operator-ai-policy.json|" \
  "$TMP/ai-upgrade/.env" >"$TMP/ai-before.env"
cp "$TMP/ai-before.env" "$TMP/ai-upgrade/.env"
run_ai_upgrade >"$TMP/ai-upgrade-custom-policy-output"
cmp -s "$TMP/ai-before.env" "$TMP/ai-upgrade/.env"
cmp -s "$TMP/operator-ai-policy-before.json" "$TMP/operator-ai-policy.json"
python3 - "$TMP/ai-upgrade/backups" "$TMP/operator-ai-policy-before.json" <<'PYTHON'
from pathlib import Path
import stat
import sys
matches = [path for path in Path(sys.argv[1]).glob("*.ai-egress-policy.json")
           if path.read_bytes() == Path(sys.argv[2]).read_bytes()]
assert matches
assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in matches)
PYTHON

mkdir "$TMP/ai-byodb-upgrade"
cp "$ROOT/deploy/upgrade.sh" "$TMP/ai-byodb-upgrade/upgrade.sh"
printf '%s\n' '# old compose' >"$TMP/ai-byodb-upgrade/tunnex.yml"
printf '%s\n' '{"fixture":"installed release"}' >"$TMP/ai-byodb-upgrade/release.json"
cat >"$TMP/ai-byodb-upgrade/.env" <<'ENV'
TUNNEX_RELEASE_PUBLIC_KEY=test-public-key
TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json
COMPOSE_PROJECT_NAME=ai-byodb-upgrade
APP_BASE_URL=https://PREVIEW.TUNNEX.TEST:8443
TUNNEX_TLS_MODE=terminated
TUNNEX_DATABASE_MODE=external
COMPOSE_PROFILES=external-db
TUNNEX_DATABASE_URL='postgres://fixture:byodb-secret@db.internal/cp?sslmode=verify-full'
ENV
run_ai_upgrade "$TMP/ai-byodb-upgrade" >"$TMP/ai-byodb-upgrade-output"
python3 - "$TMP/ai-byodb-upgrade/ai-egress-policy.json" <<'PYTHON'
import json
import sys
policy = json.load(open(sys.argv[1]))
assert "postgres" not in policy["protected_hosts"]
assert "preview.tunnex.test" in policy["protected_hosts"]
assert "caddy" in policy["protected_hosts"]
PYTHON
! grep -Fq byodb-secret "$TMP/ai-byodb-upgrade-output"

for fault in partial duplicate missing-policy operator-proxy; do
  mkdir "$TMP/ai-upgrade-$fault"
  cp "$ROOT/deploy/upgrade.sh" "$TMP/ai-upgrade-$fault/upgrade.sh"
  cp "$TMP/ai-upgrade/tunnex.yml" "$TMP/ai-upgrade-$fault/tunnex.yml"
  cp "$TMP/ai-upgrade/release.json" "$TMP/ai-upgrade-$fault/release.json"
  cp "$TMP/ai-before.env" "$TMP/ai-fault.env"
  case "$fault" in
    partial)
      expected='AI egress credentials are incomplete'
      sed '/^TUNNEX_AI_CUSTOM_PROXY_PASSWORD=/d' "$TMP/ai-before.env" >"$TMP/ai-fault.env" ;;
    duplicate)
      expected='AI egress configuration contains duplicate entries'
      grep '^TUNNEX_AI_CUSTOM_PROXY_PASSWORD=' "$TMP/ai-before.env" >>"$TMP/ai-fault.env" ;;
    missing-policy)
      expected='configured AI egress policy is missing or unreadable'
      sed "s|^TUNNEX_AI_CUSTOM_ENDPOINTS_FILE=.*|TUNNEX_AI_CUSTOM_ENDPOINTS_FILE=$TMP/no-such-policy.json|" \
        "$TMP/ai-before.env" >"$TMP/ai-fault.env" ;;
    operator-proxy)
      expected='operator-managed AI egress proxy'
      sed 's|^TUNNEX_AI_CUSTOM_PROXY_URL=.*|TUNNEX_AI_CUSTOM_PROXY_URL=http://operator:do-not-print@elsewhere:8190|' \
        "$TMP/ai-before.env" >"$TMP/ai-fault.env" ;;
  esac
  cp "$TMP/ai-fault.env" "$TMP/ai-upgrade-$fault/.env"
  : >"$TMP/ai-upgrade.log"
  if run_ai_upgrade "$TMP/ai-upgrade-$fault" >"$TMP/ai-upgrade-$fault-output" 2>&1; then
    echo "AI upgrade accepted $fault egress configuration" >&2; exit 1
  fi
  grep -Fq "$expected" "$TMP/ai-upgrade-$fault-output"
  cmp -s "$TMP/ai-fault.env" "$TMP/ai-upgrade-$fault/.env"
  ! grep -Fq 'up -d' "$TMP/ai-upgrade.log"
  ! grep -Fq do-not-print "$TMP/ai-upgrade-$fault-output"
  proxy_password=$(sed -n 's/^TUNNEX_AI_CUSTOM_PROXY_PASSWORD=//p' "$TMP/ai-before.env")
  ! grep -Fq "$proxy_password" "$TMP/ai-upgrade-$fault-output"
done

# Snapshot failure restarts the original backend and stops before publishing
# new settings or recreating any control-plane service.
: >"$TMP/ai-upgrade.log"
if MOCK_AI_SNAPSHOT_FAIL=1 run_ai_upgrade >"$TMP/ai-upgrade-failure" 2>&1; then
  echo 'AI snapshot failure did not block upgrade' >&2; exit 1
fi
grep -Fq 'start bifrost' "$TMP/ai-upgrade.log"
! grep -Fq 'up -d' "$TMP/ai-upgrade.log"
cmp -s "$TMP/ai-before.env" "$TMP/ai-upgrade/.env"

! grep -Fq 'app-preflight' "$TMP/docker.log"
! grep -Fq 'app-access' "$TMP/docker.log"
grep -Fq 'exec -T postgres pg_restore --list' "$TMP/docker.log"

# ---------------------------------------------------------------------------
# App Access: one invocation upgrades across a schema change (242 -> 243).
# Admission inspects only labels/mounts/ports; authority is snapshotted before
# backup, the proxy is stopped before the API migrates, and only an unchanged
# completed authority on the new schema lets the signed proxy start again.
make_aa_install() {
  aa_dir="$TMP/aa-$1"
  mkdir -p "$aa_dir/containers"
  aa_dir=$(CDPATH= cd -- "$aa_dir" && pwd -P)
  cp "$ROOT/deploy/upgrade.sh" "$aa_dir/upgrade.sh"
  printf '%s\n' '# installed deployment' >"$aa_dir/tunnex.yml"
  printf '%s\n' '# operator overlay' >"$aa_dir/legacy-app-access.yml"
  printf '%s\n' '{"fixture":"installed release"}' >"$aa_dir/release.json"
  cat >"$aa_dir/.env" <<'ENV'
TUNNEX_RELEASE_PUBLIC_KEY=test-public-key
TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json
COMPOSE_PROJECT_NAME=aa
POSTGRES_USER=tunnex
POSTGRES_DB=tunnex
TUNNEX_APP_ACCESS_BASE_DOMAIN=apps.example.test
TUNNEX_APP_PROXY_SECRETS_DIR=/srv/tunnex/app-proxy
ENV
  printf '%s\n' api proxy >"$aa_dir/containers/ids"
  aa_files="$aa_dir/tunnex.yml,$aa_dir/legacy-app-access.yml"
  printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/api"
  printf 'aa|%s|app-proxy|volume:aa_app_restore;|/srv/tunnex/app-proxy;|8443/tcp=127.0.0.1:443;|%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/proxy"
}
run_aa_upgrade() (
  cd "$aa_dir"
  PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_ROOT="$ROOT" MOCK_AA=1 \
    MOCK_AA_DIR="$aa_dir/containers" MOCK_DOCKER_LOG="$aa_dir/docker.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$aa_dir/status" \
    TUNNEX_UPGRADE_REQUEST_ID=aa-request ./upgrade.sh "$@"
)
snapshot_aa() {
  for aa_file in .env tunnex.yml release.json legacy-app-access.yml; do
    cp "$aa_dir/$aa_file" "$aa_dir/$aa_file.before"
  done
}
assert_aa_refused_unchanged() {
  for aa_file in .env tunnex.yml release.json legacy-app-access.yml; do
    cmp -s "$aa_dir/$aa_file.before" "$aa_dir/$aa_file"
  done
  [ ! -e "$aa_dir/app-access.yml" ]
  ! grep -Eq ' (pull|up|stop|start)( |$)' "$aa_dir/docker.log" 2>/dev/null
}
line_of() { grep -nF -- "$2" "$aa_dir/docker.log" | sed -n "${3:-1}p" | cut -d: -f1; }

# Success, adopting a hand-composed overlay, with Server Access configured too.
make_aa_install adopt
printf '%s\n' TUNNEX_SERVER_ACCESS_ENABLED=true TUNNEX_SERVER_ACCESS_RECORDING_VOLUME=owned-test-recordings \
  TUNNEX_SERVER_ACCESS_RECORDING_VOLUME_EXTERNAL=true >>"$aa_dir/.env"
snapshot_aa
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
grep -Fxq 'TUNNEX_APP_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-app-proxy@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' "$aa_dir/.env"
grep -Fxq 'COMPOSE_PROFILES=bundled-db,app-access' "$aa_dir/.env"
cmp -s "$ROOT/deploy/app-access/compose.yml" "$aa_dir/app-access.yml"
cmp -s "$ROOT/deploy/app-access/restore.py" "$aa_dir/app-access-restore.py"
cmp -s "$ROOT/deploy/app-access/tunnex-app-access.py" "$aa_dir/tunnex-app-access"
[ -x "$aa_dir/tunnex-app-access" ]
grep -Fxq "TUNNEX_APP_ACCESS_COMPOSE_SHA256=$(shasum -a 256 "$aa_dir/app-access.yml" | awk '{print $1}')" "$aa_dir/.env"
cmp -s "$aa_dir/legacy-app-access.yml.before" "$aa_dir/legacy-app-access.yml"
grep -Fxq 'TUNNEX_APP_ACCESS_BASE_DOMAIN=apps.example.test' "$aa_dir/.env"
grep -Fxq 'TUNNEX_SERVER_ACCESS_ENABLED=true' "$aa_dir/.env"
grep -Fxq 'TUNNEX_SERVER_ACCESS_RECORDING_VOLUME=owned-test-recordings' "$aa_dir/.env"
grep -Fxq 'TUNNEX_SERVER_ACCESS_RECORDING_VOLUME_EXTERNAL=true' "$aa_dir/.env"
pre=$(line_of x 'api app-preflight' 1)
dump=$(line_of x 'exec -T postgres sh -c' 1)
verify=$(line_of x 'exec -T postgres pg_restore --list' 1)
stop=$(line_of x 'stop app-proxy' 1)
migrate=$(line_of x 'up -d --wait --wait-timeout 900' 1)
post=$(line_of x 'api app-preflight' 2)
proxy=$(line_of x 'up -d --wait --wait-timeout 300 --no-deps app-proxy' 1)
for aa_line in "$pre" "$dump" "$verify" "$stop" "$migrate" "$post" "$proxy"; do [ -n "$aa_line" ]; done
[ "$pre" -lt "$dump" ] && [ "$dump" -lt "$verify" ] && [ "$verify" -lt "$stop" ] &&
  [ "$stop" -lt "$migrate" ] && [ "$migrate" -lt "$post" ] && [ "$post" -lt "$proxy" ] || {
  echo 'App Access upgrade ordering violated' >&2; cat "$aa_dir/docker.log" >&2; exit 1; }
# The managed overlay is composed for every post-adoption operation; the API is
# migrated without the proxy profile and the proxy starts only afterwards.
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log.profiles" | grep -Fq "bundled-db|"
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log" | grep -Fq -- "-f $aa_dir/app-access.yml"
grep -F -- '--no-deps app-proxy' "$aa_dir/docker.log.profiles" | grep -Fq 'bundled-db,app-access|'
grep -F 'pull' "$aa_dir/docker.log.profiles" | grep -Fq 'bundled-db,app-access|'
! grep -Fq 'legacy-app-access.yml' "$aa_dir/docker.log"

# A second run on the now-managed layout is the same single command, even with
# a leftover one-off helper container (Compose oneoff=True) in the project.
aa_files="$aa_dir/tunnex.yml,$aa_dir/app-access.yml"
printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/api"
printf 'aa|%s|app-proxy|volume:aa_app_restore;|/srv/tunnex/app-proxy;|8443/tcp=127.0.0.1:443;|%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/proxy"
sed 's/|False$/|True/' "$aa_dir/containers/api" >"$aa_dir/containers/helper"
printf '%s\n' helper >>"$aa_dir/containers/ids"
rm -f "$aa_dir/containers/preflight-count" "$aa_dir/docker.log"
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
# A changed managed overlay is refused like a changed tunnex.yml.
printf '%s\n' '# tampered' >>"$aa_dir/app-access.yml"
if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'tampered App Access overlay accepted' >&2; exit 1; fi
grep -Fq 'installed deployment files changed' "$aa_dir/output"

# Dry run: admission and the plan, no authority helper and no mutation.
make_aa_install dry
snapshot_aa
run_aa_upgrade >"$aa_dir/output" 2>&1
grep -Fq 'App Access' "$aa_dir/output"
! grep -Fq 'app-preflight' "$aa_dir/docker.log"
assert_aa_refused_unchanged

# Pending restore marker, dirty schema or incomplete authority: refused before
# any backup or mutation, and the operator is told nothing changed.
make_aa_install pending
snapshot_aa
if MOCK_AA_PRE=refuse run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'pending App Access barrier accepted' >&2; exit 1; fi
grep -Fxq 'reason_code=app_access_admission_failed' "$aa_dir/status"
unset MOCK_AA_PRE # POSIX sh may retain assignments made before a function call
grep -Fq 'restore marker' "$aa_dir/output"
[ ! -e "$aa_dir/backups" ] || [ -z "$(ls "$aa_dir/backups")" ]
assert_aa_refused_unchanged

# A target release without a signed proxy image is refused before backup.
make_aa_install no-proxy
snapshot_aa
if MOCK_AA_NO_PROXY=1 run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'release without signed proxy accepted' >&2; exit 1; fi
unset MOCK_AA_NO_PROXY
grep -Fq 'signed App Access proxy' "$aa_dir/output"
[ ! -e "$aa_dir/backups" ] || [ -z "$(ls "$aa_dir/backups")" ]
assert_aa_refused_unchanged

# ---------------------------------------------------------------------------
# LS-UX-1 D.2: Local Sharing is a managed optional profile, with or without
# App Access. The proxy is stopped before the API migrates and started from the
# signed pin only after the API is healthy; drift is refused before mutation.
make_ls_install() {
  make_aa_install "ls-$1"
  cp "$ROOT/deploy/beam/compose.yml" "$aa_dir/local-sharing.yml"
  sed -i.bak '/^TUNNEX_APP_ACCESS_BASE_DOMAIN=/d;/^TUNNEX_APP_PROXY_SECRETS_DIR=/d' "$aa_dir/.env"
  cat >>"$aa_dir/.env" <<ENV
COMPOSE_PROFILES=bundled-db,beam
TUNNEX_LOCAL_SHARING_COMPOSE_SHA256=$(shasum -a 256 "$aa_dir/local-sharing.yml" | awk '{print $1}')
TUNNEX_BEAM_BASE_DOMAIN=share-example.dev
TUNNEX_BEAM_PROXY_URL=https://cp.example.test:8447
TUNNEX_BEAM_PROXY_SECRETS_DIR=/srv/tunnex/beam
TUNNEX_BEAM_PUBLIC_BIND_IP=10.0.0.3
TUNNEX_BEAM_CONNECTOR_BIND_IP=10.0.0.2
TUNNEX_BEAM_CONNECTOR_PORT=8447
ENV
  ls_files="$aa_dir/tunnex.yml,$aa_dir/local-sharing.yml"
  printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$ls_files" >"$aa_dir/containers/api"
  printf '%s\n' api beam >"$aa_dir/containers/ids"
  rm -f "$aa_dir/containers/proxy"
  write_ls_proxy "$ls_files" '8443/tcp=10.0.0.3:443;8444/tcp=10.0.0.2:8447;'
}
write_ls_proxy() {
  printf 'aa|%s|beam-proxy|volume:aa_app_restore;|/srv/tunnex/beam;|%s|%s|False\n' "$aa_dir" "$2" "$1" >"$aa_dir/containers/beam"
}
run_ls_upgrade() { MOCK_LS=1 run_aa_upgrade "$@"; }
snapshot_ls() { snapshot_aa; cp "$aa_dir/local-sharing.yml" "$aa_dir/local-sharing.yml.before"; }
assert_ls_refused_unchanged() {
  assert_aa_refused_unchanged
  cmp -s "$aa_dir/local-sharing.yml.before" "$aa_dir/local-sharing.yml"
}

# Local Sharing only: no App Access admission, no App Access wording.
make_ls_install only
run_ls_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
grep -Fxq 'TUNNEX_BEAM_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-beam-proxy@sha256:9999999999999999999999999999999999999999999999999999999999999999' "$aa_dir/.env"
grep -Fxq 'COMPOSE_PROFILES=bundled-db,beam' "$aa_dir/.env"
cmp -s "$ROOT/deploy/beam/compose.yml" "$aa_dir/local-sharing.yml"
cmp -s "$ROOT/deploy/beam/tunnex-local-sharing.py" "$aa_dir/tunnex-local-sharing"
[ -x "$aa_dir/tunnex-local-sharing" ]
grep -Fxq "TUNNEX_LOCAL_SHARING_COMPOSE_SHA256=$(shasum -a 256 "$aa_dir/local-sharing.yml" | awk '{print $1}')" "$aa_dir/.env"
! grep -Fq 'app-preflight' "$aa_dir/docker.log"
! grep -Fq 'app-access' "$aa_dir/docker.log"
! grep -Fq 'App Access' "$aa_dir/output"
stop=$(line_of x 'stop beam-proxy' 1)
migrate=$(line_of x 'up -d --wait --wait-timeout 900' 1)
start=$(line_of x 'up -d --wait --wait-timeout 300 --no-deps beam-proxy' 1)
health=$(line_of x 'exec -T api wget -qO-' 1)
for ls_line in "$stop" "$migrate" "$start" "$health"; do [ -n "$ls_line" ]; done
[ "$stop" -lt "$migrate" ] && [ "$migrate" -lt "$health" ] && [ "$health" -lt "$start" ] || {
  echo 'Local Sharing upgrade ordering violated' >&2; cat "$aa_dir/docker.log" >&2; exit 1; }
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log" | grep -Fq -- "-f $aa_dir/local-sharing.yml"
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log.profiles" | grep -Fq 'bundled-db|'
grep -F -- '--no-deps beam-proxy' "$aa_dir/docker.log.profiles" | grep -Fq 'bundled-db,beam|'

# Local Sharing with managed App Access: both profiles, both pins.
make_ls_install with-app-access
cp "$ROOT/deploy/app-access/compose.yml" "$aa_dir/app-access.yml"
cat >>"$aa_dir/.env" <<ENV
TUNNEX_APP_ACCESS_BASE_DOMAIN=apps.example.test
TUNNEX_APP_PROXY_SECRETS_DIR=/srv/tunnex/app-proxy
TUNNEX_APP_ACCESS_COMPOSE_SHA256=$(shasum -a 256 "$aa_dir/app-access.yml" | awk '{print $1}')
ENV
sed -i.bak 's/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=bundled-db,app-access,beam/' "$aa_dir/.env"
ls_files="$aa_dir/tunnex.yml,$aa_dir/app-access.yml,$aa_dir/local-sharing.yml"
printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$ls_files" >"$aa_dir/containers/api"
printf 'aa|%s|app-proxy|volume:aa_app_restore;|/srv/tunnex/app-proxy;|8443/tcp=127.0.0.1:443;|%s|False\n' "$aa_dir" "$ls_files" >"$aa_dir/containers/proxy"
printf '%s\n' api proxy beam >"$aa_dir/containers/ids"
write_ls_proxy "$ls_files" '8443/tcp=10.0.0.3:443;8444/tcp=10.0.0.2:8447;'
run_ls_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
grep -Fxq 'COMPOSE_PROFILES=bundled-db,app-access,beam' "$aa_dir/.env"
grep -Fq 'TUNNEX_APP_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-app-proxy@sha256:' "$aa_dir/.env"
grep -Fq 'TUNNEX_BEAM_PROXY_IMAGE=ghcr.io/tunnexio/tunnex-beam-proxy@sha256:' "$aa_dir/.env"
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log" | grep -Fq -- "-f $aa_dir/app-access.yml -f $aa_dir/local-sharing.yml"
[ "$(line_of x 'stop beam-proxy' 1)" -lt "$(line_of x 'up -d --wait --wait-timeout 900' 1)" ]

# Refusals before any change, each with a readable reason for the dashboard.
for ls_case in hand-written no-image ports secrets missing-env tampered two-proxies; do
  make_ls_install "refuse-$ls_case"
  expected_reason=local_sharing_admission_failed
  case "$ls_case" in
    hand-written)
      rm "$aa_dir/local-sharing.yml"; printf '%s\n' '# hand-written' >"$aa_dir/beam.yml"; cp "$aa_dir/beam.yml" "$aa_dir/local-sharing.yml.before"
      ls_files="$aa_dir/tunnex.yml,$aa_dir/beam.yml"
      printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$ls_files" >"$aa_dir/containers/api"
      write_ls_proxy "$ls_files" '8443/tcp=10.0.0.3:443;8444/tcp=10.0.0.2:8447;'
      expected_reason=local_sharing_unmanaged expected='docker compose cp api:/usr/share/tunnex/host/beam/compose.yml' ;;
    no-image) expected='signed Local Sharing proxy image' ;;
    ports) write_ls_proxy "$aa_dir/tunnex.yml,$aa_dir/local-sharing.yml" '8443/tcp=10.0.0.9:443;8444/tcp=10.0.0.2:8447;'; expected='port bindings' ;;
    secrets) sed -i.bak 's#/srv/tunnex/beam;#/elsewhere;#' "$aa_dir/containers/beam"; expected='secrets directory' ;;
    missing-env) sed -i.bak '/^TUNNEX_BEAM_PROXY_SECRETS_DIR=/d' "$aa_dir/.env"; expected='requires TUNNEX_BEAM_PROXY_SECRETS_DIR' ;;
    tampered) printf '%s\n' '# tampered' >>"$aa_dir/local-sharing.yml"; expected='changed after it was installed' ;;
    two-proxies) cp "$aa_dir/containers/beam" "$aa_dir/containers/beam2"; printf '%s\n' beam2 >>"$aa_dir/containers/ids"; expected='exactly one Local Sharing proxy' ;;
  esac
  [ "$ls_case" = hand-written ] || snapshot_ls
  [ "$ls_case" != hand-written ] || snapshot_aa
  if [ "$ls_case" = no-image ]; then
    if MOCK_LS_NO_PROXY=1 run_ls_upgrade --apply >"$aa_dir/output" 2>&1; then echo "Local Sharing $ls_case accepted" >&2; exit 1; fi
    unset MOCK_LS_NO_PROXY
  elif run_ls_upgrade --apply >"$aa_dir/output" 2>&1; then echo "Local Sharing $ls_case accepted" >&2; exit 1; fi
  grep -Fq "$expected" "$aa_dir/output" || { echo "missing '$expected' for $ls_case" >&2; cat "$aa_dir/output" >&2; exit 1; }
  grep -Fq 'Nothing was changed' "$aa_dir/output"
  ! grep -Fq 'App Access' "$aa_dir/output"
  grep -Fxq 'state=failed' "$aa_dir/status"
  grep -Fxq "reason_code=$expected_reason" "$aa_dir/status"
  if [ "$ls_case" = hand-written ]; then assert_aa_refused_unchanged; else assert_ls_refused_unchanged; fi
done

# Single-IP edge layout with the host command's real .env values: upgrades
# normally, keeps the edge settings, and on a failed migration starts the proxy
# again so public 443 keeps serving the console.
make_ls_install edge
sed -i.bak 's/^TUNNEX_BEAM_PUBLIC_BIND_IP=.*/TUNNEX_BEAM_PUBLIC_BIND_IP=0.0.0.0/;s/^TUNNEX_BEAM_CONNECTOR_BIND_IP=.*/TUNNEX_BEAM_CONNECTOR_BIND_IP=0.0.0.0/' "$aa_dir/.env"
cat >>"$aa_dir/.env" <<'ENV'
TUNNEX_EDGE_HTTPS_PUBLISH=127.0.0.1:8446
TUNNEX_EDGE_PROXY_PROTOCOL_FROM=172.31.254.2/32
TUNNEX_BEAM_EDGE_DEFAULT=172.31.254.3:443
ENV
write_ls_proxy "$aa_dir/tunnex.yml,$aa_dir/local-sharing.yml" '8443/tcp=0.0.0.0:443;8444/tcp=0.0.0.0:8447;'
run_ls_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
for ls_key in TUNNEX_EDGE_HTTPS_PUBLISH=127.0.0.1:8446 TUNNEX_EDGE_PROXY_PROTOCOL_FROM=172.31.254.2/32 TUNNEX_BEAM_EDGE_DEFAULT=172.31.254.3:443 TUNNEX_BEAM_PUBLIC_BIND_IP=0.0.0.0; do
  grep -Fxq "$ls_key" "$aa_dir/.env" || { echo "edge setting lost: $ls_key" >&2; exit 1; }
done
rm -f "$aa_dir/docker.log"
if MOCK_LS_MIGRATE=fail run_ls_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'failed migration accepted' >&2; exit 1; fi
unset MOCK_LS_MIGRATE
[ "$(line_of x 'stop beam-proxy' 1)" -lt "$(line_of x 'up -d --no-deps beam-proxy' 1)" ] || { echo 'edge not restarted after failure' >&2; cat "$aa_dir/docker.log" >&2; exit 1; }
grep -Fq 'keeps public 443' "$aa_dir/output"

# LS-UX-1 F: an existing Docker network overlapping the internal edge subnet
# refuses before any change and names the fix; its own edge network does not.
make_ls_install edge-collision
snapshot_ls
if MOCK_NETWORKS='other|172.31.254.0/24 ' run_ls_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'edge subnet collision accepted' >&2; exit 1; fi
grep -Fq 'overlaps Docker network other' "$aa_dir/output"
grep -Fq 'TUNNEX_EDGE_SUBNET' "$aa_dir/output"
grep -Fxq 'reason_code=edge_network_conflict' "$aa_dir/status"
assert_ls_refused_unchanged
make_ls_install edge-own
MOCK_NETWORKS='aa_edge|172.31.254.0/29 ' run_ls_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"

# A proxy that does not become healthy leaves it stopped; the control plane stays upgraded.
make_ls_install start-fails
if MOCK_LS_START=fail run_ls_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'failed Local Sharing start accepted' >&2; exit 1; fi
unset MOCK_LS_START
grep -Fxq 'reason_code=local_sharing_start_failed' "$aa_dir/status"
[ "$(grep -c 'stop beam-proxy' "$aa_dir/docker.log")" -ge 2 ]
grep -Fq 'the proxy was left stopped' "$aa_dir/output"

# Authority must be unchanged after migration; otherwise the proxy stays
# stopped and rollback guidance names the supported restore runner + backup.
make_aa_install changed
if MOCK_AA_POST=changed run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'changed authority accepted' >&2; exit 1; fi
unset MOCK_AA_POST
grep -Fxq 'state=failed' "$aa_dir/status"
grep -Fxq 'reason_code=app_access_authority_changed' "$aa_dir/status"
! grep -Fq -- '--no-deps app-proxy' "$aa_dir/docker.log"
[ "$(grep -c 'stop app-proxy' "$aa_dir/docker.log")" -ge 2 ]
grep -Fq 'app-access-restore.py' "$aa_dir/output"
grep -Fq "$(sed -n 's/^backup_dump=//p' "$aa_dir/status")" "$aa_dir/output"
grep -Fq 'raw pg_restore' "$aa_dir/output"
grep -Fq 'Do not re-run this upgrade' "$aa_dir/output"
! grep -Fq 'safe to repeat' "$aa_dir/output"

# Identity drift is refused, never "fixed": barrier volume, proxy secrets,
# published port, HA participants, proxy without barrier, unknown layouts,
# and a missing reviewed domain.
for aa_case in volume secrets port ha proxy-only layout domain project; do
  make_aa_install "refuse-$aa_case"
  case "$aa_case" in
    volume) sed -i.bak 's/volume:aa_app_restore;/volume:other_app_restore;/' "$aa_dir/containers/api"; expected='restore barrier' ;;
    secrets) sed -i.bak 's|/srv/tunnex/app-proxy;|/elsewhere;|' "$aa_dir/containers/proxy"; expected='TUNNEX_APP_PROXY_SECRETS_DIR' ;;
    port) sed -i.bak 's/127.0.0.1:443;/0.0.0.0:443;/' "$aa_dir/containers/proxy"; expected='TUNNEX_APP_PROXY_BIND_IP' ;;
    ha) cp "$aa_dir/containers/api" "$aa_dir/containers/api2"; printf '%s\n' api2 >>"$aa_dir/containers/ids"; expected='one API' ;;
    proxy-only) sed -i.bak 's/|api|volume:aa_app_restore;|/|api||/' "$aa_dir/containers/api"; expected='restore barrier' ;;
    layout) sed -i.bak "s|legacy-app-access.yml|legacy-app-access.yml,$aa_dir/extra.yml|" "$aa_dir/containers/api" "$aa_dir/containers/proxy"; expected='composition' ;;
    domain) sed -i.bak '/^TUNNEX_APP_ACCESS_BASE_DOMAIN=/d' "$aa_dir/.env"; expected='TUNNEX_APP_ACCESS_BASE_DOMAIN' ;;
    project) sed -i.bak '/^COMPOSE_PROJECT_NAME=/d' "$aa_dir/.env"; expected='COMPOSE_PROJECT_NAME=aa' ;;
  esac
  snapshot_aa
  if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo "App Access $aa_case drift accepted" >&2; exit 1; fi
  grep -Fq "$expected" "$aa_dir/output" || { echo "missing '$expected' for $aa_case" >&2; cat "$aa_dir/output" >&2; exit 1; }
  ! grep -Fq 'app-preflight' "$aa_dir/docker.log"
  assert_aa_refused_unchanged
done

# ---------------------------------------------------------------------------
# AA-EN-1: admission accepts exactly the managed port set (public listener plus
# the gateway listener, both from .env) and a composition that
# tunnex-app-access adopt recorded; anything else stays refused.
aa_sha() { shasum -a 256 "$1" | awk '{print $1}'; }
managed_aa_install() {
  make_aa_install "$1"
  cp "$ROOT/deploy/app-access/compose.yml" "$aa_dir/app-access.yml"
  printf 'TUNNEX_APP_ACCESS_COMPOSE_SHA256=%s\nCOMPOSE_PROFILES=bundled-db,app-access\n' "$(aa_sha "$aa_dir/app-access.yml")" >>"$aa_dir/.env"
  aa_files="$aa_dir/tunnex.yml,$aa_dir/app-access.yml"
  printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/api"
  printf 'aa|%s|app-proxy|volume:aa_app_restore;|/srv/tunnex/app-proxy;|%s|%s|False\n' "$aa_dir" "$2" "$aa_files" >"$aa_dir/containers/proxy"
}
# Default gateway listener (0.0.0.0:8444) next to the default public listener.
managed_aa_install gw-default '8443/tcp=127.0.0.1:443;8444/tcp=0.0.0.0:8444;'
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
# Narrowed by .env (E6): the binding must match .env exactly.
managed_aa_install gw-narrow '8443/tcp=0.0.0.0:443;8444/tcp=10.70.0.2:8444;'
printf '%s\n' TUNNEX_APP_PROXY_BIND_IP=0.0.0.0 TUNNEX_APP_PROXY_GATEWAY_BIND_IP=10.70.0.2 >>"$aa_dir/.env"
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
for aa_case in gw-drift gw-extra gw-only; do
  case "$aa_case" in
    gw-drift) ports='8443/tcp=127.0.0.1:443;8444/tcp=10.70.0.2:8444;' ;;
    gw-extra) ports='8443/tcp=127.0.0.1:443;8444/tcp=0.0.0.0:8444;8445/tcp=0.0.0.0:8445;' ;;
    gw-only) ports='8444/tcp=0.0.0.0:8444;' ;;
  esac
  managed_aa_install "$aa_case" "$ports"
  cp "$aa_dir/.env" "$aa_dir/.env.before"
  if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo "App Access $aa_case port set accepted" >&2; exit 1; fi
  grep -Fq 'TUNNEX_APP_PROXY_GATEWAY_BIND_IP' "$aa_dir/output"
  cmp -s "$aa_dir/.env.before" "$aa_dir/.env"
  ! grep -Eq ' (pull|up|stop|start)( |$)' "$aa_dir/docker.log"
done

# The demo layout (two hand-written overlays, 443 and 8444 published) is
# refused until adopt records it, and the refusal names the command.
demo_aa_install() {
  make_aa_install "$1"
  printf '%s\n' '# hand-written demo overlay' >"$aa_dir/app-access-demo.yml"
  cp "$ROOT/deploy/app-access/compose.yml" "$aa_dir/app-access.yml"
  aa_files="$aa_dir/tunnex.yml,$aa_dir/app-access.yml,$aa_dir/app-access-demo.yml"
  printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/api"
  printf 'aa|%s|app-proxy|volume:aa_app_restore;|/srv/tunnex/app-proxy;|8443/tcp=0.0.0.0:443;8444/tcp=10.70.0.2:8444;|%s|False\n' "$aa_dir" "$aa_files" >"$aa_dir/containers/proxy"
  printf '%s\n' TUNNEX_APP_PROXY_BIND_IP=0.0.0.0 TUNNEX_APP_PROXY_GATEWAY_BIND_IP=10.70.0.2 >>"$aa_dir/.env"
}
adopt_record() {
  printf 'TUNNEX_APP_ACCESS_COMPOSE_SHA256=%s\nCOMPOSE_PROFILES=bundled-db,app-access\n' "$(aa_sha "$aa_dir/app-access.yml")" >>"$aa_dir/.env"
  printf 'TUNNEX_APP_ACCESS_ADOPTED_CONFIG_FILES=%s\nTUNNEX_APP_ACCESS_ADOPTED_OVERLAYS_SHA256=%s\n' "$aa_files" "$(aa_sha "$aa_dir/app-access-demo.yml")" >>"$aa_dir/.env"
}
demo_aa_install demo-unadopted
rm "$aa_dir/app-access.yml"
cp "$aa_dir/.env" "$aa_dir/.env.before"
if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo 'unadopted demo layout accepted' >&2; exit 1; fi
grep -Fq 'tunnex-app-access adopt' "$aa_dir/output"
cmp -s "$aa_dir/.env.before" "$aa_dir/.env"
# Adopted: admitted, recreated from the managed files only, record cleared.
demo_aa_install demo-adopted
adopt_record
cp "$aa_dir/app-access-demo.yml" "$aa_dir/app-access-demo.yml.before"
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
! grep -Fq 'app-access-demo.yml' "$aa_dir/docker.log"
grep -F 'up -d --wait --wait-timeout 900' "$aa_dir/docker.log" | grep -Fq -- "-f $aa_dir/app-access.yml"
! grep -Fq 'TUNNEX_APP_ACCESS_ADOPTED_' "$aa_dir/.env"
grep -Fxq 'TUNNEX_APP_PROXY_GATEWAY_BIND_IP=10.70.0.2' "$aa_dir/.env"
cmp -s "$aa_dir/app-access-demo.yml.before" "$aa_dir/app-access-demo.yml"
# Re-running after the upgrade failed mid-way on an adopted host: the API was
# already recreated from the managed files, the stopped proxy still carries the
# recorded adopted list. Admitted (the forward fix), but only that exact split.
demo_aa_install demo-rerun
adopt_record
managed_files="$aa_dir/tunnex.yml,$aa_dir/app-access.yml"
printf 'aa|%s|api|volume:aa_app_restore;|||%s|False\n' "$aa_dir" "$managed_files" >"$aa_dir/containers/api"
run_aa_upgrade --apply >"$aa_dir/output" 2>&1 || { cat "$aa_dir/output"; exit 1; }
grep -Fxq 'state=healthy' "$aa_dir/status"
! grep -Fq 'app-access-demo.yml' "$aa_dir/docker.log"
for aa_case in split-unrecorded split-api-unmanaged split-edited; do
  demo_aa_install "$aa_case"
  case "$aa_case" in
    split-unrecorded)
      printf 'TUNNEX_APP_ACCESS_COMPOSE_SHA256=%s\n' "$(aa_sha "$aa_dir/app-access.yml")" >>"$aa_dir/.env"
      printf 'aa|%s|api|volume:aa_app_restore;|||%s,%s|False\n' "$aa_dir" "$aa_dir/tunnex.yml" "$aa_dir/app-access.yml" >"$aa_dir/containers/api" ;;
    split-api-unmanaged)
      adopt_record
      printf 'aa|%s|api|volume:aa_app_restore;|||%s,%s|False\n' "$aa_dir" "$aa_dir/tunnex.yml" "$aa_dir/other.yml" >"$aa_dir/containers/api" ;;
    split-edited)
      adopt_record
      printf 'aa|%s|api|volume:aa_app_restore;|||%s,%s|False\n' "$aa_dir" "$aa_dir/tunnex.yml" "$aa_dir/app-access.yml" >"$aa_dir/containers/api"
      printf '%s\n' '# edited' >>"$aa_dir/app-access-demo.yml" ;;
  esac
  cp "$aa_dir/.env" "$aa_dir/.env.before"
  if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo "App Access $aa_case accepted" >&2; exit 1; fi
  grep -Fq 'different projects or composition files' "$aa_dir/output"
  cmp -s "$aa_dir/.env.before" "$aa_dir/.env"
  ! grep -Eq ' (pull|up|stop|start)( |$)' "$aa_dir/docker.log"
done
# A hand-written overlay changed after adoption, or a different file list, is drift.
for aa_case in demo-edited demo-other-files demo-unmanaged; do
  demo_aa_install "$aa_case"
  adopt_record
  case "$aa_case" in
    demo-edited) printf '%s\n' '# edited after adopt' >>"$aa_dir/app-access-demo.yml" ;;
    demo-other-files) sed -i.bak "s|app-access-demo.yml|other-demo.yml|" "$aa_dir/containers/api" "$aa_dir/containers/proxy"
      printf '%s\n' '# hand-written demo overlay' >"$aa_dir/other-demo.yml" ;;
    demo-unmanaged) printf '%s\n' '# not the managed overlay' >>"$aa_dir/app-access.yml" ;;
  esac
  cp "$aa_dir/.env" "$aa_dir/.env.before"
  if run_aa_upgrade --apply >"$aa_dir/output" 2>&1; then echo "App Access $aa_case accepted" >&2; exit 1; fi
  cmp -s "$aa_dir/.env.before" "$aa_dir/.env"
  ! grep -Eq ' (pull|up|stop|start)( |$)' "$aa_dir/docker.log"
done

grep -qx 'TUNNEX_SERVER_ACCESS_ENABLED=true' "$TMP/tunnex/.env"
grep -qx 'TUNNEX_SERVER_ACCESS_RECORDING_VOLUME=owned-test-recordings' "$TMP/tunnex/.env"
grep -qx 'TUNNEX_SERVER_ACCESS_RECORDING_VOLUME_EXTERNAL=true' "$TMP/tunnex/.env"
# ---------------------------------------------------------------------------
# UPG-2 U3: installed copies are replaced only after the target is healthy.
make_copy_install() {
  copy_dir="$TMP/copies-$1"
  mkdir -p "$copy_dir"
  cp "$ROOT/deploy/upgrade.sh" "$copy_dir/upgrade.sh"
  printf '%s\n' '# installed deployment' >"$copy_dir/tunnex.yml"
  printf '%s\n' '{"fixture":"installed release"}' >"$copy_dir/release.json"
  printf '%s\n' TUNNEX_RELEASE_PUBLIC_KEY=test-public-key TUNNEX_RELEASE_CATALOG_URL=https://updates.example.test/release.json \
    POSTGRES_USER=tunnex POSTGRES_DB=tunnex >"$copy_dir/.env"
}
run_copy_upgrade() (
  cd "$copy_dir"
  PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" \
    TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" "$@"
)
# A failed target leaves every installed copy alone; the next attempt hands off again.
make_copy_install failed
if run_copy_upgrade env MOCK_FAIL_STAGE=preflight TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=copies-failed \
  ./upgrade.sh --apply >"$copy_dir/output" 2>&1; then
  echo 'failed target unexpectedly succeeded' >&2; exit 1
fi
grep -Fxq 'reason_code=preflight_failed' "$copy_dir/status"
cmp -s "$ROOT/deploy/upgrade.sh" "$copy_dir/upgrade.sh"
[ ! -e "$copy_dir/root" ]
# Healthy and privileged: install-dir and root copies come from the image.
make_copy_install privileged
run_copy_upgrade env TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=copies-ok \
  ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
grep -Fxq 'state=healthy' "$copy_dir/status"
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/upgrade.sh"
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/root/upgrade.sh"
cmp -s "$MOCK_HOST_FILES/upgrade-runner.sh" "$copy_dir/root/upgrade-runner.sh"
for copy in "$copy_dir/upgrade.sh" "$copy_dir/root/upgrade.sh" "$copy_dir/root/upgrade-runner.sh"; do
  [ -x "$copy" ] && [ ! -e "$copy.next" ]
done
# Unprivileged (manual CLI): only the install-dir copy is refreshed.
make_copy_install manual
run_copy_upgrade env TUNNEX_UPGRADE_REQUEST_ID=copies-manual ./upgrade.sh --apply >"$copy_dir/output" 2>&1 ||
  { cat "$copy_dir/output" >&2; exit 1; }
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/upgrade.sh"
[ ! -e "$copy_dir/root" ]

# The dashboard runner drives the trampoline; the request ID stays continuous
# from the runner's request through the hand-off to the target's final status.
make_copy_install runner
mkdir -p "$copy_dir/upgrade-state/requests" "$copy_dir/upgrade-state/status" "$copy_dir/upgrade-state/work"
cp "$ROOT/deploy/upgrade-runner.sh" "$copy_dir/upgrade-runner.sh"
cat >"$copy_dir/upgrade-state/requests/request" <<'REQ'
request_id=12345678-1234-1234-1234-123456789abc
source_sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
target_version=v9.9.9
sequence=99
requested_by=87654321-4321-4321-4321-cba987654321
created_at=2026-08-20T00:00:00Z
REQ
run_copy_upgrade env TUNNEX_DIR="$copy_dir" TUNNEX_UPGRADE_HELPER="$copy_dir/upgrade.sh" \
  sh "$copy_dir/upgrade-runner.sh" >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
runner_status="$copy_dir/status" # the runner honours an explicit status path
grep -Fxq 'request_id=12345678-1234-1234-1234-123456789abc' "$runner_status"
grep -Fxq 'state=healthy' "$runner_status"
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/root/upgrade.sh"
grep -Fq "create --pull never --network none $API_IMAGE" "$copy_dir/docker.log"

# ---------------------------------------------------------------------------
# BKP-UX-1: the pre-upgrade backup is the same backup --backup takes. It reaches
# the index the control plane reads (D11), and a privileged upgrade gives an
# existing install the daily timer and the "Back up now" path unit (D9).
backup_index="$copy_dir/upgrade-state/status/backups"
runner_dump=$(ls "$copy_dir/backups" | grep -- '-12345678-1234-1234-1234-123456789abc\.dump$')
grep -q "^item=$runner_dump|pre_upgrade|20[0-9-]*T[0-9:]*Z|17|verified\$" "$backup_index"
grep -Fxq 'state=idle' "$backup_index"
grep -Fxq 'reason_code=' "$backup_index"
grep -Fxq 'timer=unavailable' "$backup_index"
grep -q '^last_success_at=20' "$backup_index"
# "set -e" ignores a failing "!" pipeline and all but the last command of an
# AND-OR list, so every negative check below ends in an explicit exit.
bkp_fail() { echo "backup in upgrade: $*" >&2; exit 1; }
! grep -Evq '^[a-z_]+=[A-Za-z0-9:_.+/|-]*$' "$backup_index" || bkp_fail 'index value outside its alphabet'
[ ! -e "$copy_dir/backups/.lock.d" ] && [ ! -e "$copy_dir/backups/.lock.kind" ] || bkp_fail 'lock not released when the upgrade ended'
mkdir -p "$TMP/bin-backup"
cat >"$TMP/bin-backup/systemctl" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$MOCK_SYSTEMCTL_LOG"
case "$1" in
  is-enabled) grep -Fxq "enable --now $2" "$MOCK_SYSTEMCTL_LOG" && echo enabled || { echo disabled; exit 1; } ;;
esac
SH
cat >"$TMP/bin-backup/df" <<'SH'
#!/bin/sh
printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' "/dev/fake 100 1 ${MOCK_FREE_KB:-90000000} 1% /"
SH
chmod 0755 "$TMP/bin-backup/systemctl" "$TMP/bin-backup/df"
run_backup_upgrade() (
  cd "$copy_dir"
  PATH="$TMP/bin-backup:$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
    MOCK_SYSTEMCTL_LOG="$copy_dir/systemctl.log" TUNNEX_SYSTEMD_DIR="$copy_dir/systemd" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" \
    TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" "$@"
)
make_backup_install() {
  make_copy_install "$1"
  mkdir -p "$copy_dir/upgrade-state/requests" "$copy_dir/upgrade-state/status" "$copy_dir/upgrade-state/work" "$copy_dir/systemd"
  : >"$copy_dir/systemd/tunnex-upgrade-runner.service"
  : >"$copy_dir/systemctl.log"
}
make_backup_install adopt
run_backup_upgrade env TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=adopt-units \
  ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
grep -Fxq 'state=healthy' "$copy_dir/status"
grep -Fxq "ExecStart=$copy_dir/root/upgrade.sh --backup --scheduled" "$copy_dir/systemd/tunnex-backup.service"
grep -Fxq "Environment=\"TUNNEX_DIR=$copy_dir\"" "$copy_dir/systemd/tunnex-backup.service"
grep -Fxq 'Unit=tunnex-backup.service' "$copy_dir/systemd/tunnex-backup.timer"
grep -Fxq "PathExists=$copy_dir/upgrade-state/requests/backup-request" "$copy_dir/systemd/tunnex-backup-request.path"
grep -Fxq 'enable --now tunnex-backup.timer' "$copy_dir/systemctl.log"
grep -Fxq 'enable --now tunnex-backup-request.path' "$copy_dir/systemctl.log"
grep -Fxq 'timer=on' "$copy_dir/upgrade-state/status/backups"
# The units are installed only after the upgrade is healthy and the helper is in place.
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/root/upgrade.sh"
# An operator who turned the timer off keeps it off across the next upgrade.
: >"$copy_dir/systemctl.log"
run_backup_upgrade env TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=adopt-again \
  ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
! grep -Fq 'enable --now tunnex-backup.timer' "$copy_dir/systemctl.log" || bkp_fail 'a disabled timer was enabled again'
grep -Fxq 'timer=off' "$copy_dir/upgrade-state/status/backups"
# An upgrade never reads or changes the schedule setting.
if grep -Fq 'backupctl schedule' "$copy_dir/docker.log"; then bkp_fail 'the upgrade asked for the backup schedule'; fi
[ "$(grep -c '^item=' "$copy_dir/upgrade-state/status/backups")" = 2 ]
# A command-line upgrade by an ordinary user installs no unit and leaves the
# root copies alone, even where they exist.
make_backup_install cli
mkdir "$copy_dir/root"
run_backup_upgrade env TUNNEX_UPGRADE_REQUEST_ID=cli-units ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
[ ! -e "$copy_dir/systemd/tunnex-backup.timer" ] || bkp_fail 'an unprivileged upgrade installed units'
[ ! -s "$copy_dir/systemctl.log" ] || bkp_fail 'an unprivileged upgrade called systemctl'
[ -z "$(ls -A "$copy_dir/root")" ] || bkp_fail 'an unprivileged upgrade wrote the root copies'
# Walk finding: an upgrade run from the command line has no request id. Its
# backup is still named by an id, so the console shows it as taken before an
# upgrade, never as a manual backup, and its cloud copy name stays valid. The
# upgrade status keeps request_id=manual. A request id that is not an id is
# treated the same way.
for cli_id in none not-an-id; do
  make_backup_install "cli-$cli_id"
  if [ "$cli_id" = none ]; then
    run_backup_upgrade env -u TUNNEX_UPGRADE_REQUEST_ID ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
    grep -Fxq 'request_id=manual' "$copy_dir/status" || bkp_fail "status request id: $(cat "$copy_dir/status")"
  else
    run_backup_upgrade env TUNNEX_UPGRADE_REQUEST_ID="$cli_id" ./upgrade.sh --apply >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
  fi
  cli_dump=$(ls "$copy_dir/backups" | grep '\.dump$' || true)
  printf '%s\n' "$cli_dump" | grep -Eq '^tunnex-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.dump$' ||
    bkp_fail "command-line upgrade backup name: $cli_dump"
  grep -q "^item=$cli_dump|pre_upgrade|" "$copy_dir/upgrade-state/status/backups" ||
    bkp_fail "command-line upgrade backup kind: $(cat "$copy_dir/upgrade-state/status/backups")"
done
# H7: the same command run as root, on a host that has the dashboard runner,
# refreshes the root copies the units start and adopts the backup units. "id -u"
# says 0 here and ownership changes are dropped; nothing outside is written.
mkdir -p "$TMP/bin-backup-root"
printf '%s\n' '#!/bin/sh' 'if [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi' >"$TMP/bin-backup-root/id"
cat >"$TMP/bin-backup-root/install" <<'SH'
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
chmod 0755 "$TMP/bin-backup-root/id" "$TMP/bin-backup-root/install"
make_backup_install rootcli
mkdir "$copy_dir/root"
printf '%s\n' '#!/bin/sh' '# an older runner' >"$copy_dir/root/upgrade-runner.sh"
(cd "$copy_dir" && PATH="$TMP/bin-backup-root:$TMP/bin-backup:$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
  MOCK_SYSTEMCTL_LOG="$copy_dir/systemctl.log" TUNNEX_SYSTEMD_DIR="$copy_dir/systemd" TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" \
  TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" TUNNEX_UPGRADE_REQUEST_ID=root-cli \
  ./upgrade.sh --apply) >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
grep -Fxq 'state=healthy' "$copy_dir/status"
cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/root/upgrade.sh" || bkp_fail 'a root command-line upgrade left the root helper stale'
cmp -s "$MOCK_HOST_FILES/upgrade-runner.sh" "$copy_dir/root/upgrade-runner.sh" || bkp_fail 'a root command-line upgrade left the root runner stale'
grep -Fxq "ExecStart=$copy_dir/root/upgrade.sh --backup --scheduled" "$copy_dir/systemd/tunnex-backup.service"
grep -Fxq 'enable --now tunnex-backup-request.path' "$copy_dir/systemctl.log"
grep -Fxq 'bridge=on' "$copy_dir/upgrade-state/status/backups"
# A host without the root helper directory has no runner to refresh.
make_backup_install rootless
(cd "$copy_dir" && PATH="$TMP/bin-backup-root:$TMP/bin-backup:$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
  MOCK_SYSTEMCTL_LOG="$copy_dir/systemctl.log" TUNNEX_SYSTEMD_DIR="$copy_dir/systemd" TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" \
  TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" TUNNEX_UPGRADE_REQUEST_ID=root-less \
  ./upgrade.sh --apply) >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
[ ! -e "$copy_dir/root" ] || bkp_fail 'a root upgrade created root helpers on a host without the runner'
[ ! -e "$copy_dir/systemd/tunnex-backup.timer" ] || bkp_fail 'a root upgrade installed units on a host without the runner'
# D10: an upgrade does not fill the disk either; it stops before the dump.
make_backup_install disk
if run_backup_upgrade env MOCK_FREE_KB=1000 TUNNEX_UPGRADE_REQUEST_ID=disk-low ./upgrade.sh --apply >"$copy_dir/output" 2>&1; then
  echo 'upgrade continued without room for its backup' >&2; exit 1
fi
grep -Fxq 'reason_code=disk_space_low' "$copy_dir/status"
grep -Fq 'error: upgrade blocked; not enough free disk space for a backup' "$copy_dir/output"
grep -Fxq 'state=failed' "$copy_dir/upgrade-state/status/backups"
grep -Fxq 'reason_code=disk_space_low' "$copy_dir/upgrade-state/status/backups"
! grep -Eq 'pg_dump| (up|stop) ' "$copy_dir/docker.log" || bkp_fail 'an upgrade without room for its backup reached the stack'
[ -z "$(ls -A "$copy_dir/backups" | grep -v '^\.lock$')" ] || bkp_fail "a refused upgrade left files: $(ls -A "$copy_dir/backups")"
# An upgrade does not start while a restore holds the lock.
make_backup_install locked
mkdir -p "$copy_dir/backups/.lock.d"
printf '%s\n' "$$" >"$copy_dir/backups/.lock.d/pid"
printf '%s\n' restore >"$copy_dir/backups/.lock.d/kind"
: >"$copy_dir/backups/.lock.d/boot"
if run_backup_upgrade env TUNNEX_BACKUP_LOCK=dir TUNNEX_UPGRADE_REQUEST_ID=locked ./upgrade.sh --apply >"$copy_dir/output" 2>&1; then
  echo 'upgrade ran during a restore' >&2; exit 1
fi
grep -Fq 'error: upgrade blocked; another upgrade, backup or restore is running on this server. Nothing was changed.' "$copy_dir/output"
grep -Fxq 'reason_code=backup_failed' "$copy_dir/status"
[ -d "$copy_dir/backups/.lock.d" ] || bkp_fail 'the upgrade removed a lock it did not hold'
! grep -Fq pg_dump "$copy_dir/docker.log" || bkp_fail 'the upgrade backed up during a restore'
# BKP-UX-3 D4: a restore test gives way to an upgrade. The upgrade asks once,
# and goes on as soon as the test has let go of the lock.
mkdir -p "$TMP/bin-fastsleep"
printf '%s\n' '#!/bin/sh' 'exit 0' >"$TMP/bin-fastsleep/sleep"
chmod 0755 "$TMP/bin-fastsleep/sleep"
hold_restore_test_lock() {
  mkdir -p "$copy_dir/backups/.lock.d"
  printf '%s\n' "$1" >"$copy_dir/backups/.lock.d/pid"
  printf '%s\n' restore_test >"$copy_dir/backups/.lock.d/kind"
  : >"$copy_dir/backups/.lock.d/boot"
}
make_backup_install yielded
/bin/sleep 60 & rt_holder=$!
hold_restore_test_lock "$rt_holder"
( while [ -d "$copy_dir/backups/.lock.d" ] && [ "$(cat "$copy_dir/backups/.lock.d/kind" 2>/dev/null)" = restore_test ]; do
    if [ -e "$copy_dir/backups/.restore-test-yield" ]; then
      grep -Fxq upgrade "$copy_dir/backups/.restore-test-yield" && rm -rf "${copy_dir:?}/backups/.lock.d"
    fi
    /bin/sleep 0.02
  done ) &
run_backup_upgrade env TUNNEX_BACKUP_LOCK=dir TUNNEX_UPGRADE_REQUEST_ID=yielded ./upgrade.sh --apply >"$copy_dir/output" 2>&1 ||
  { kill "$rt_holder" 2>/dev/null; cat "$copy_dir/output" >&2; bkp_fail 'the upgrade did not run after the restore test gave way'; }
kill "$rt_holder" 2>/dev/null || true
wait 2>/dev/null || true
grep -Fq 'a restore test is running; it is being stopped so that this upgrade can run' "$copy_dir/output" || bkp_fail 'the upgrade did not ask the restore test to stop'
grep -Fq pg_dump "$copy_dir/docker.log" || bkp_fail 'the upgrade did not take its backup after the restore test gave way'
# A test that never lets go: the upgrade asks once and keeps its own limit.
make_backup_install stuck
/bin/sleep 120 & rt_holder=$!
hold_restore_test_lock "$rt_holder"
if run_backup_upgrade env PATH="$TMP/bin-fastsleep:$TMP/bin-backup:$TMP/bin:$PATH" TUNNEX_BACKUP_LOCK=dir TUNNEX_UPGRADE_REQUEST_ID=stuck ./upgrade.sh --apply >"$copy_dir/output" 2>&1; then
  kill "$rt_holder" 2>/dev/null; bkp_fail 'the upgrade ran while a restore test held the lock'
fi
kill "$rt_holder" 2>/dev/null || true
wait 2>/dev/null || true
grep -Fq 'error: upgrade blocked; another upgrade, backup or restore is running on this server. Nothing was changed.' "$copy_dir/output" || bkp_fail 'stuck restore test: wrong refusal'
[ "$(grep -c 'it is being stopped so that this upgrade can run' "$copy_dir/output")" = 1 ] || bkp_fail 'the upgrade asked the restore test more than once'
grep -Fxq upgrade "$copy_dir/backups/.restore-test-yield" || bkp_fail 'the yield request does not name the upgrade'
! grep -Fq pg_dump "$copy_dir/docker.log" || bkp_fail 'the upgrade backed up while a restore test held the lock'

# ---------------------------------------------------------------------------
# UPG-2 U6, population 1: a v0.1.45 host with the dashboard runner and no App
# Access. Its old helper applies the first UPG-2 release and, being privileged,
# installs the new helper from the release source; the next upgrade hands off.
if git -C "$ROOT" cat-file -e v0.1.45:deploy/upgrade.sh 2>/dev/null; then
  mkdir -p "$TMP/bin-legacy"
  cat >"$TMP/bin-legacy/curl" <<'SH'
#!/bin/sh
set -eu
[ "$1" = -fsSL ] && [ "$3" = -o ]
case "$2" in
  https://updates.example.test/release.json) cp "$MOCK_CATALOG" "$4" ;;
  https://raw.githubusercontent.com/tunnexio/tunnex/*/deploy/tunnex.yml) "$MOCK_BIN/mock-compose" "$4" ;;
  https://raw.githubusercontent.com/tunnexio/tunnex/*/deploy/upgrade.sh) cp "$MOCK_ROOT/deploy/upgrade.sh" "$4" ;;
  https://raw.githubusercontent.com/tunnexio/tunnex/*/deploy/upgrade-runner.sh) cp "$MOCK_ROOT/deploy/upgrade-runner.sh" "$4" ;;
  *) echo "unexpected curl URL: $2" >&2; exit 1 ;;
esac
SH
  # v0.1.45 validates bundled dumps with the host pg_restore.
  printf '%s\n' '#!/bin/sh' 'head -c 5 "$2" | grep -Fxq PGDMP' >"$TMP/bin-legacy/pg_restore"
  # Not root here: keep everything but the ownership change.
  cat >"$TMP/bin-legacy/install" <<'SH'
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
  chmod 0755 "$TMP/bin-legacy/curl" "$TMP/bin-legacy/pg_restore" "$TMP/bin-legacy/install"
  make_copy_install legacy
  git -C "$ROOT" show v0.1.45:deploy/upgrade.sh >"$copy_dir/upgrade.sh"
  chmod 0755 "$copy_dir/upgrade.sh"
  (cd "$copy_dir" && PATH="$TMP/bin-legacy:$TMP/bin:$PATH" MOCK_BIN="$TMP/bin" MOCK_ROOT="$ROOT" \
    MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" \
    TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=legacy-first \
    ./upgrade.sh --apply) >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
  grep -Fxq 'state=healthy' "$copy_dir/status"
  # The old helper did not hand off (it cannot) but installed the new one.
  ! grep -Fq 'create --pull never' "$copy_dir/docker.log"
  cmp -s "$ROOT/deploy/upgrade.sh" "$copy_dir/upgrade.sh"
  cmp -s "$ROOT/deploy/upgrade.sh" "$copy_dir/root/upgrade.sh"
  cmp -s "$ROOT/deploy/upgrade-runner.sh" "$copy_dir/root/upgrade-runner.sh"
  # The next dashboard upgrade runs the installed root copy, which hands off.
  : >"$copy_dir/docker.log"
  (cd "$copy_dir" && PATH="$TMP/bin:$PATH" MOCK_CATALOG="$TMP/catalog.json" MOCK_DOCKER_LOG="$copy_dir/docker.log" \
    TUNNEX_RELEASEVERIFY="$TMP/bin/releaseverify" TUNNEX_UPGRADE_STATUS_FILE="$copy_dir/status" TUNNEX_DIR="$copy_dir" \
    TUNNEX_ROOT_UPGRADE_DIR="$copy_dir/root" TUNNEX_UPGRADE_PRIVILEGED=1 TUNNEX_UPGRADE_REQUEST_ID=legacy-second \
    "$copy_dir/root/upgrade.sh" --apply) >"$copy_dir/output" 2>&1 || { cat "$copy_dir/output" >&2; exit 1; }
  grep -Fxq 'request_id=legacy-second' "$copy_dir/status"
  grep -Fxq 'state=healthy' "$copy_dir/status"
  [ "$(sed -n 2p "$copy_dir/docker.log")" = "create --pull never --network none $API_IMAGE" ]
  cmp -s "$MOCK_HOST_FILES/upgrade.sh" "$copy_dir/root/upgrade.sh"
  echo 'v0.1.45 bootstrap: first upgrade installed the hand-off helper; the next one handed off'
else
  echo 'v0.1.45 bootstrap rehearsal skipped: tag v0.1.45 is not available in this checkout'
fi

echo 'upgrade apply contract passed'
