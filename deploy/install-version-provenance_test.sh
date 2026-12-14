#!/bin/sh
# Behavioural contract for the public bootstrap and canonical installer. No
# network, Docker, or root required.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
	printf 'installer provenance test: %s\n' "$*" >&2
	exit 1
}

# get.tunnex.io is intentionally a launcher, not a second full installer.
# The site is synced asynchronously, so it must delegate to the canonical
# implementation that owns TLS and compose environment variables.
grep -Fq "CANONICAL_INSTALLER_URL='https://raw.githubusercontent.com/tunnexio/tunnex/main/deploy/install.sh'" "$ROOT/deploy/get.sh" ||
	fail "get.sh does not use the canonical installer"
grep -Fq 'sh "$installer" "$@"' "$ROOT/deploy/get.sh" ||
	fail "get.sh does not preserve caller arguments when it delegates"
if grep -Fq 'compose -f' "$ROOT/deploy/get.sh" || grep -Fq 'TUNNEX_EDGE_LISTEN=' "$ROOT/deploy/get.sh"; then
	fail "get.sh regained installer/compose implementation that can drift"
fi

mkdir -p "$TMP/bin" "$TMP/scratch"
cat >"$TMP/bin/curl" <<'EOF'
#!/bin/sh
set -eu
out=''
while [ "$#" -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift 2 ;;
	https://raw.githubusercontent.com/tunnexio/tunnex/main/deploy/install.sh)
		printf '%s\n' "$1" >"$MOCK_CURL_RECORD"
		shift
		;;
	*) shift ;;
	esac
done
[ -n "$out" ]
cat >"$out" <<'SCRIPT'
#!/bin/sh
printf '%s|%s\n' "${TUNNEX_PUBLIC_BASE_URL:-}" "${1:-}" >"$MOCK_CHILD_RECORD"
SCRIPT
EOF
chmod 755 "$TMP/bin/curl"
MOCK_CURL_RECORD="$TMP/curl-url" MOCK_CHILD_RECORD="$TMP/child" \
	TUNNEX_PUBLIC_BASE_URL='https://vpn.acme.com' TMPDIR="$TMP/scratch" PATH="$TMP/bin:$PATH" \
	"$ROOT/deploy/get.sh" --yes
[ "$(cat "$TMP/curl-url")" = 'https://raw.githubusercontent.com/tunnexio/tunnex/main/deploy/install.sh' ] ||
	fail "bootstrap fetched an unexpected installer URL"
[ "$(cat "$TMP/child")" = 'https://vpn.acme.com|--yes' ] ||
	fail "bootstrap lost environment or arguments"
[ -z "$(find "$TMP/scratch" -type f -print -quit)" ] ||
	fail "bootstrap left its downloaded installer on disk"

extract_resolver() {
	sed -n '/^# BEGIN INSTALL VERSION RESOLVER/,/^# END INSTALL VERSION RESOLVER/p' "$1"
}
extract_resolver "$ROOT/deploy/install.sh" >"$TMP/install.resolver"
[ -s "$TMP/install.resolver" ] || fail "install.sh resolver block is missing"

die() {
	printf '%s\n' "$*" >&2
	exit 1
}

curl() {
	[ "${MOCK_CURL_MUST_NOT_RUN:-0}" = "0" ] || fail "resolver called the API for an explicit override"
	case "$2" in
	*/releases/latest) printf '%s' "${MOCK_LATEST_RELEASE:-}" ;;
	*/commits/*) printf '%s' "${MOCK_TAG_COMMIT:-}" ;;
	*) fail "unexpected resolver API URL '$2'" ;;
	esac
}

API="https://api.example.invalid/repos/tunnexio/tunnex"
# shellcheck disable=SC1090
. "$TMP/install.resolver"

resolve_result() {
	resolve_install_version
	printf '%s|%s|%s' "$VERSION" "$SOURCE_REF" "$VERSION_PROVENANCE"
}

SHA="b3c7bcd4895f31c63fe4b882a8cd622415b80ae4"
MOCK_LATEST_RELEASE='{"tag_name":"v1.2.3"}'
MOCK_TAG_COMMIT="{\"sha\":\"${SHA}\"}"
export MOCK_LATEST_RELEASE MOCK_TAG_COMMIT

actual="$(unset TUNNEX_VERSION TUNNEX_SOURCE_REF; resolve_result)"
expected="v1.2.3|${SHA}|latest published release v1.2.3 (${SHA})"
[ "$actual" = "$expected" ] || fail "latest-release resolution mismatch: got '$actual'"

actual="$(TUNNEX_VERSION=v1.2.3 TUNNEX_SOURCE_REF="$SHA" MOCK_CURL_MUST_NOT_RUN=1 resolve_result)"
[ "$actual" = "v1.2.3|${SHA}|operator override v1.2.3 (source ${SHA})" ] ||
	fail "explicit release source override mismatch: got '$actual'"

for required in \
	'/releases/latest' \
	'/commits/${VERSION}' \
	'${RAW}/${SOURCE_REF}/deploy/tunnex.yml' \
	'${RAW}/${SOURCE_REF}/deploy/upgrade.sh' \
	'${RAW}/${SOURCE_REF}/deploy/upgrade-runner.sh' \
	'sh -n "$STAGE_DIR/upgrade.sh"' \
	'sh -n "$STAGE_DIR/upgrade-runner.sh"' \
	'chmod 0644 "$STAGE_DIR/release.json"' \
	'chmod 0755 upgrade.sh' \
	'ROOT_UPGRADE_DIR=/usr/local/lib/tunnex' \
	'as_root install -d -o root -g root -m 0755 "$ROOT_UPGRADE_DIR"' \
	'as_root install -m 0755 -o root -g root "$STAGE_DIR/upgrade-runner.sh" "$ROOT_UPGRADE_DIR/upgrade-runner.sh.next"' \
	'WorkingDirectory=${INSTALL_DIR}' \
	'ExecStart=${ROOT_UPGRADE_DIR}/upgrade-runner.sh' \
	'Environment="TUNNEX_DIR=${INSTALL_DIR}"' \
	'Verify the staged descriptor before publishing' \
	'Preserving existing .env configuration' \
	'systemctl enable --now tunnex-upgrade-runner.path' \
	"grep -Fq -- '--export-key' upgrade.sh && grep -Fq -- '--install-backup-units' upgrade.sh" \
	'as_root env TUNNEX_DIR="$INSTALL_DIR" "$ROOT_UPGRADE_DIR/upgrade.sh" --install-backup-units' \
	'[ "$BACKUP_COMMANDS" = true ] && [ "$LOCAL_BUNDLE" != true ]' \
	'mv upgrade.sh tunnex-backup-helper.sh' \
	'./upgrade.sh --export-key /root/tunnex-master.key' \
	'TUNNEX_COMPOSE_SHA256=$(file_sha256 tunnex.yml)' \
	'COMPOSE_PROJECT_NAME=${INSTALL_COMPOSE_PROJECT}' \
	'docker_cli compose --project-name "$INSTALL_COMPOSE_PROJECT" --env-file .env -f tunnex.yml' \
	'RELEASE_DESCRIPTOR_TAG="$VERSION"' \
	'expected-source-sha "$SOURCE_REF"' \
	'images pinned by digest' \
	'TUNNEX_EDGE_LISTEN=${EDGE_LISTEN}' \
	'TUNNEX_TLS_MODE=${TLS_MODE}' \
	'BEGIN MASKED SECRET READER'; do
	grep -Fq "$required" "$ROOT/deploy/install.sh" ||
		fail "canonical installer lacks required contract: $required"
done

if grep -Fq 'WorkingDirectory="${INSTALL_DIR}"' "$ROOT/deploy/install.sh"; then
	fail "systemd runner writes a quoted WorkingDirectory that systemd rejects"
fi

# BKP-UX-1 D9: the backup units have one author, the helper, so the installer
# and an upgrade of an existing server cannot drift apart. The installer only
# asks for them after the dashboard runner exists.
if grep -Eq 'tunnex-backup(-request)?\.(service|timer|path)' "$ROOT/deploy/install.sh"; then
	fail "installer writes backup units itself instead of asking the helper"
fi
runner_line=$(grep -n 'systemctl enable --now tunnex-upgrade-runner.path' "$ROOT/deploy/install.sh" | cut -d: -f1)
units_line=$(grep -n -- '--install-backup-units >/dev/null' "$ROOT/deploy/install.sh" | cut -d: -f1)
[ -n "$units_line" ] && [ "$runner_line" -lt "$units_line" ] ||
	fail "installer asks for the backup units before the runner they attach to"
for unit_contract in 'ExecStart=${_iu_root}/upgrade.sh --backup --scheduled' 'OnCalendar=*-*-* 02:00:00' 'RandomizedDelaySec=3h' \
	'PathExists=${DIR}/upgrade-state/requests/backup-request' 'Unit=tunnex-upgrade-runner.service'; do
	grep -Fq "$unit_contract" "$ROOT/deploy/upgrade.sh" || fail "helper lacks backup unit contract: $unit_contract"
done

if grep -Fq 'install -d -o 10001 -g 10001' "$ROOT/deploy/install.sh"; then
	fail "canonical installer requires a nonexistent host user for the API request directory"
fi

grep -Fq 'DOCKER_METADATA_SHORT_SHA_LENGTH: "7"' "$ROOT/.github/workflows/ci.yml" ||
	fail "CI no longer pins the SHA abbreviation length consumed by installers"
bash "$ROOT/deploy/release-completion-contract_test.sh" ||
	fail "CI release completion did not preserve versioned-latest and immutable-source behavior"
grep -Fq 'powershell_installer_url: `https://raw.githubusercontent.com/tunnexio/tunnex/${sha}/deploy/install.ps1`' "$ROOT/.github/workflows/ci.yml" ||
	fail "installer-site sync does not carry the immutable PowerShell launcher URL"
grep -Fq 'deploy/install.ps1 deploy/install.ps1.sha256' "$ROOT/.github/workflows/ci.yml" ||
	fail "release assets do not publish the PowerShell launcher with its checksum"
[ -f "$ROOT/deploy/install.ps1" ] || fail "native PowerShell launcher is missing"

for variable in TUNNEX_ADMIN_EMAIL SMTP_HOST SMTP_PORT SMTP_FROM SMTP_USERNAME SMTP_PASSWORD TUNNEX_EDGE_LISTEN TUNNEX_COOKIE_SECURE; do
	grep -Fq "\${${variable}" "$ROOT/deploy/tunnex.yml" ||
		fail "deploy/tunnex.yml does not consume ${variable}"
done
grep -Fq '${TUNNEX_HOST_UPGRADE_REQUEST_SOURCE:-./upgrade-state/requests}:/var/lib/tunnex/upgrade/requests' "$ROOT/deploy/tunnex.yml" ||
	fail "compose does not mount the bounded upgrade request directory"
grep -Fq '${TUNNEX_HOST_UPGRADE_STATUS_SOURCE:-./upgrade-state/status}:/var/lib/tunnex/upgrade/status:ro' "$ROOT/deploy/tunnex.yml" ||
	fail "compose does not mount upgrade status read-only"
grep -Fq 'TUNNEX_HOST_UPGRADE_REQUEST_SOURCE=tunnex_host_upgrade_requests' "$ROOT/deploy/install.sh" ||
	fail "portable installer runtimes do not select the named request volume"
grep -Fq 'TUNNEX_HOST_UPGRADE_STATUS_SOURCE=tunnex_host_upgrade_status' "$ROOT/deploy/install.sh" ||
	fail "portable installer runtimes do not select the named status volume"

printf 'installer provenance contract: PASS\n'
