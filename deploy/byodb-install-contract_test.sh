#!/bin/sh
set -eu
unset TUNNEX_DATABASE_URL TUNNEX_DATABASE_URL_FILE TUNNEX_DATABASE_MODE TUNNEX_DATABASE_TLS_SOURCE TUNNEX_DATABASE_CA_FILE
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'chmod -R u+w "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT HUP INT TERM
sed -n '/^# BEGIN BYODB INPUT/,/^# END BYODB INPUT/p' "$ROOT/deploy/install.sh" >"$TMP/input.sh"
run_input() (
  DIR="$TMP/new-install"
  have_tty() { return 1; }
  die() { echo "$*" >&2; exit 1; }
  . "$TMP/input.sh"
  configure_database
  [ "$DB_MODE" = "$EXPECTED_MODE" ]
)
(EXPECTED_MODE=bundled run_input)
(TUNNEX_DATABASE_URL='postgres://u:p$literal@db.internal/cp?sslmode=verify-full' EXPECTED_MODE=external run_input)
printf '%s\n' 'postgres://u:p@db.internal/cp?sslmode=verify-full' >"$TMP/url"
chmod 600 "$TMP/url"
(TUNNEX_DATABASE_URL_FILE="$TMP/url" EXPECTED_MODE=external run_input)
if (TUNNEX_DATABASE_MODE=external run_input) 2>"$TMP/error"; then exit 1; fi
if (TUNNEX_DATABASE_MODE=bundled TUNNEX_DATABASE_URL='postgres://secret@db/cp' run_input) 2>"$TMP/error"; then exit 1; fi
if (TUNNEX_DATABASE_URL="postgres://TOPSECRET'@db/cp" run_input) 2>"$TMP/error"; then exit 1; fi
! grep -q TOPSECRET "$TMP/error"
mkdir "$TMP/new-install"
printf '%s\n' TUNNEX_DATABASE_MODE=external >"$TMP/new-install/.env"
printf '%s\n' "TUNNEX_DATABASE_URL='postgres://u:p@db.internal/cp?sslmode=verify-full'" >>"$TMP/new-install/.env"
(EXPECTED_MODE=external run_input)
(TUNNEX_DATABASE_URL_FILE="$TMP/url" EXPECTED_MODE=external run_input)
if (TUNNEX_DATABASE_MODE=bundled run_input) 2>"$TMP/error"; then exit 1; fi
if (TUNNEX_DATABASE_URL='postgres://replacement@db/cp' run_input) 2>"$TMP/error"; then exit 1; fi

# BYODB-UX-1 D2: the CA certificate. Every refusal names no credential.
fail() { echo "BYODB installer contract: $*" >&2; exit 1; }
ca_input() ( # prints DB_URL, DB_TLS_SOURCE and DB_CA_FILE
  DIR="$TMP/ca-install"
  have_tty() { return 1; }
  die() { echo "$*" >&2; exit 1; }
  . "$TMP/input.sh"
  configure_database
  printf '%s\n%s\n%s\n' "$DB_URL" "$DB_TLS_SOURCE" "$DB_CA_FILE"
)
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'MIIBfixture' '-----END CERTIFICATE-----' >"$TMP/ca.pem"
printf 'not a certificate\n' >"$TMP/not-ca.pem"
CA_PATH=/etc/tunnex/database-tls/ca.crt
(cd "$TMP" && TUNNEX_DATABASE_URL='postgres://u:SECRET@db.internal/cp?sslmode=verify-full' TUNNEX_DATABASE_CA_FILE=ca.pem ca_input) >"$TMP/out"
[ "$(sed -n 1p "$TMP/out")" = "postgres://u:SECRET@db.internal/cp?sslmode=verify-full&sslrootcert=$CA_PATH" ] || fail "sslrootcert not added: $(sed -n 1p "$TMP/out")"
[ "$(sed -n 2p "$TMP/out")" = ./database-tls ] || fail 'TLS source is not the installation copy'
[ "$(sed -n 3p "$TMP/out")" = "$(cd "$TMP" && pwd -P)/ca.pem" ] || fail "CA path is not absolute: $(sed -n 3p "$TMP/out")"
(TUNNEX_DATABASE_URL='postgres://u:SECRET@db.internal/cp' TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem" ca_input) >"$TMP/out"
[ "$(sed -n 1p "$TMP/out")" = "postgres://u:SECRET@db.internal/cp?sslrootcert=$CA_PATH" ] || fail 'sslrootcert not added without a query'
for named in "$CA_PATH" '%2Fetc%2Ftunnex%2Fdatabase-tls%2Fca.crt'; do
  (TUNNEX_DATABASE_URL="postgres://u:SECRET@db.internal/cp?sslmode=verify-full&sslrootcert=$named" TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem" ca_input) >"$TMP/out"
  [ "$(sed -n 1p "$TMP/out")" = "postgres://u:SECRET@db.internal/cp?sslmode=verify-full&sslrootcert=$named" ] || fail "a URL naming the mounted CA was changed: $named"
done
refused() { # MESSAGE, then the inputs as environment
  message=$1; shift
  if (env "$@" sh -c ". '$TMP/input.sh'; DIR='$TMP/ca-install'; have_tty() { return 1; }; die() { echo \"\$*\" >&2; exit 1; }; configure_database") >/dev/null 2>"$TMP/error"; then
    fail "accepted: $message"
  fi
  grep -Fq -- "$message" "$TMP/error" || fail "refusal said: $(cat "$TMP/error")"
  ! grep -Fq SECRET "$TMP/error" || fail "a credential reached the refusal: $message"
}
refused "change sslrootcert in the URL to $CA_PATH" TUNNEX_DATABASE_URL='postgres://u:SECRET@db/cp?sslmode=verify-full&sslrootcert=/etc/ssl/rds.pem' TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem"
grep -Fq 'sslrootcert=/etc/ssl/rds.pem' "$TMP/error" || fail 'the refusal does not name the path found'
refused 'holds no PEM certificate' TUNNEX_DATABASE_URL='postgres://u:SECRET@db/cp' TUNNEX_DATABASE_CA_FILE="$TMP/not-ca.pem"
refused 'holds no PEM certificate' TUNNEX_DATABASE_URL='postgres://u:SECRET@db/cp' TUNNEX_DATABASE_CA_FILE="$TMP/missing.pem"
refused 'Choose either TUNNEX_DATABASE_CA_FILE or TUNNEX_DATABASE_TLS_SOURCE' TUNNEX_DATABASE_URL='postgres://u:SECRET@db/cp' TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem" TUNNEX_DATABASE_TLS_SOURCE="$TMP"
refused 'but no CA certificate was given' TUNNEX_DATABASE_URL="postgres://u:SECRET@db/cp?sslrootcert=$CA_PATH"
refused 'External database inputs conflict with bundled mode' TUNNEX_DATABASE_MODE=bundled TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem"
# TUNNEX_DATABASE_TLS_SOURCE keeps working, untouched.
(TUNNEX_DATABASE_URL='postgres://u:SECRET@db/cp?sslrootcert=/etc/tunnex/database-tls/root.pem' TUNNEX_DATABASE_TLS_SOURCE="$TMP" ca_input) >"$TMP/out"
[ "$(sed -n 2p "$TMP/out")" = "$TMP" ] && [ -z "$(sed -n 3p "$TMP/out")" ] || fail 'TUNNEX_DATABASE_TLS_SOURCE no longer works'
# A rerun with the same URL file matches the URL saved with sslrootcert added;
# a CA on a rerun is a change and is refused.
mkdir "$TMP/ca-install"
printf '%s\n' TUNNEX_DATABASE_MODE=external "TUNNEX_DATABASE_URL='postgres://u:p@db.internal/cp?sslmode=verify-full&sslrootcert=$CA_PATH'" TUNNEX_DATABASE_TLS_SOURCE=./database-tls >"$TMP/ca-install/.env"
(TUNNEX_DATABASE_URL_FILE="$TMP/url" ca_input) >/dev/null || fail 'a rerun with the same URL file was refused'
refused 'change its CA certificate with ./upgrade.sh' TUNNEX_DATABASE_CA_FILE="$TMP/ca.pem"
rm -rf "$TMP/ca-install"
# The copy: readable only by the API user (UID 10001).
mkdir "$TMP/copy"
(
  cd "$TMP/copy"
  die() { echo "$*" >&2; exit 1; }
  as_root() { printf '%s\n' "$*" >>"$TMP/as-root.log"; }
  . "$TMP/input.sh"
  install_database_ca "$TMP/ca.pem"
)
cmp -s "$TMP/ca.pem" "$TMP/copy/database-tls/ca.crt" || fail 'CA was not copied'
case "$(ls -ln "$TMP/copy/database-tls/ca.crt")" in -r--------*) ;; *) fail 'CA copy is not 0400' ;; esac
case "$(ls -lnd "$TMP/copy/database-tls")" in dr-x------*) ;; *) fail 'CA directory is not 0500' ;; esac
grep -Fxq 'chown -R 10001:10001 database-tls' "$TMP/as-root.log" || fail 'CA was not given to UID 10001'
chmod -R u+w "$TMP/copy"
mkdir "$TMP/portable-copy"
(
  cd "$TMP/portable-copy"
  die() { echo "$*" >&2; exit 1; }
  as_root() { echo "as_root $*" >>"$TMP/portable-as-root.log"; }
  PORTABLE_CONTROL_PLANE=true
  . "$TMP/input.sh"
  install_database_ca "$TMP/ca.pem"
)
case "$(ls -ln "$TMP/portable-copy/database-tls/ca.crt")" in -r--r--r--*) ;; *) fail 'portable CA copy is not 0444' ;; esac
[ ! -e "$TMP/portable-as-root.log" ] || fail 'portable CA copy was given to UID 10001'
chmod -R u+w "$TMP/portable-copy"
# A target for people: host and database, never user, password or parameters.
(. "$TMP/input.sh"; database_url_target 'postgres://admin:p@ss/w0rd@db.example.com:5432/tunnex?password=x&sslmode=verify-full') >"$TMP/out"
[ "$(cat "$TMP/out")" = 'host db.example.com:5432, database tunnex' ] || fail "target: $(cat "$TMP/out")"
# D3: the check container gets the URL from a 0600 file, never an argument,
# and the full check only from a release that names it.
mkdir "$TMP/check"
(
  die() { echo "$*" >&2; exit 1; }
  docker_cli() {
    printf '%s\n' "$*" >"$TMP/check.args"
    while [ "$#" -gt 0 ]; do
      [ "$1" != --env-file ] || { ls -ln "$2" >"$TMP/check.envmode"; cp "$2" "$TMP/check.env"; }
      shift
    done
    return 3
  }
  . "$TMP/input.sh"
  DB_URL='postgres://u:SECRET@db/cp?sslrootcert=/etc/tunnex/database-tls/ca.crt' DB_CA_FILE="$TMP/ca.pem" DB_TLS_SOURCE=./database-tls
  printf '%s\n' '# answers preflight --database-check' >"$TMP/check/tunnex.yml"
  status=0; run_database_check image@sha256:x "$TMP/check" "$TMP/check/tunnex.yml" || status=$?
  [ "$status" = 3 ] || fail 'the check status was not returned'
)
grep -Fq -- "run --rm --env-file $TMP/check/database.env -v $TMP/check/database-tls:/etc/tunnex/database-tls:ro --entrypoint preflight image@sha256:x --database-check" "$TMP/check.args" || fail "check arguments: $(cat "$TMP/check.args")"
! grep -Fq SECRET "$TMP/check.args" || fail 'the password reached the command line'
grep -Fxq 'TUNNEX_DATABASE_URL=postgres://u:SECRET@db/cp?sslrootcert=/etc/tunnex/database-tls/ca.crt' "$TMP/check.env" || fail 'the env file does not hold the URL'
case "$(cat "$TMP/check.envmode")" in -rw-------*) ;; *) fail 'the env file is not 0600' ;; esac
[ ! -e "$TMP/check/database.env" ] && [ ! -e "$TMP/check/database-tls" ] || fail 'the check left its files behind'
: >"$TMP/check/tunnex.yml"
(
  die() { echo "$*" >&2; exit 1; }
  docker_cli() { printf '%s\n' "$*" >"$TMP/check.args"; }
  . "$TMP/input.sh"
  DB_URL='postgres://u:SECRET@db/cp' DB_CA_FILE= DB_TLS_SOURCE=tunnex_database_tls
  run_database_check image "$TMP/check" "$TMP/check/tunnex.yml"
)
case "$(cat "$TMP/check.args")" in *' -v '*) fail 'a CA was mounted without one' ;; *' --database-only') ;; *) fail "older release: $(cat "$TMP/check.args")" ;; esac
echo 'BYODB-UX-1 installer contracts passed: CA copy and sslrootcert, rerun, database check without argv secrets'

# BYODB-UX-1 D8, D12: the API is the only service that holds a database URL or
# mounts the database CA, and the release names its database check.
awk '/^  [a-z-]+:$/ { service = $1 } /DATABASE_URL|database-tls/ && !/^ *#/ { print service }' "$ROOT/deploy/tunnex.yml" | sort -u >"$TMP/holders"
[ "$(cat "$TMP/holders")" = 'api:' ] || { echo "services holding the database URL: $(cat "$TMP/holders")" >&2; exit 1; }
grep -Fq 'preflight --database-check' "$ROOT/deploy/tunnex.yml"
! grep -Eq '(DATABASE_URL|POSTGRES_PASSWORD):\?' "$ROOT/deploy/tunnex.yml"

# Parse actual Compose without starting a daemon or touching a project.
export POSTGRES_PASSWORD=fixture DATABASE_URL=postgres://fixture@postgres/tunnex
export APP_BASE_URL=https://vpn.example.test TUNNEX_EDGE_LISTEN=http://:80
export TUNNEX_NODE_ENDPOINT=vpn.example.test:51820
export TUNNEX_AI_ENGINE_IMAGE=ghcr.io/tunnexio/tunnex-ai-engine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export TUNNEX_AI_GATEWAY_ADMIN_USER=fixture-admin TUNNEX_AI_GATEWAY_ADMIN_PASSWORD=fixture-password
export TUNNEX_AI_ENGINE_ENCRYPTION_KEY=fixture-encryption-key
export TUNNEX_AI_CUSTOM_ENDPOINTS_FILE=/tmp/byodb-ai-fixture-policy.json
export TUNNEX_AI_CUSTOM_PROXY_USERNAME=fixture-proxy TUNNEX_AI_CUSTOM_PROXY_PASSWORD=fixture-proxy-password
export TUNNEX_AI_CUSTOM_PROXY_URL=http://fixture-proxy:fixture-proxy-password@ai-egress:8190
COMPOSE_PROFILES=bundled-db docker compose --project-name tunnex-byodb-contract -f "$ROOT/deploy/tunnex.yml" config --services >"$TMP/bundled"
# D12: an external installation has no bundled password or URL in .env.
(unset POSTGRES_PASSWORD DATABASE_URL
 COMPOSE_PROFILES=external-db docker compose --project-name tunnex-byodb-contract -f "$ROOT/deploy/tunnex.yml" config --services >"$TMP/external")
grep -qx postgres "$TMP/bundled"
! grep -qx postgres "$TMP/external"
grep -qx api "$TMP/external"
echo 'BYODB installer contracts passed: selection, secret file, redaction, rerun preservation and Compose profiles'
grep -Fq -- '--start-period=900s' "$ROOT/deploy/docker/api.Dockerfile"
[ "$(grep -c -- '--wait-timeout 900' "$ROOT/deploy/install.sh")" -eq 2 ]
grep -Fq 'compose_up -d --wait --wait-timeout 900' "$ROOT/deploy/upgrade.sh"
echo 'BYODB startup grace and bounded installer/upgrade waits passed'
