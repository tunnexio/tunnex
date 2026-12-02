#!/bin/sh
# A tagged release must not become latest while the public launcher still runs
# an older installer against its new deployment files. Compare public bytes;
# accepting a repository dispatch alone does not prove website deployment.
set -eu
# Character ranges below must mean ASCII in every locale.
LC_ALL=C
export LC_ALL

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
SOURCE_SHA=${1:-${GITHUB_SHA:-}}
case "$SOURCE_SHA" in
  ''|*[!0-9a-f]*) echo 'error: installer site verification requires a full lowercase source SHA' >&2; exit 1 ;;
esac
[ "${#SOURCE_SHA}" -eq 40 ] || {
  echo 'error: installer site verification requires a full lowercase source SHA' >&2
  exit 1
}

# REL-CI-1: the website sync is a reviewed pull request in another repository,
# opened by this same workflow minutes before this check. A tagged release may
# wait for it. The comparison is unchanged; only when it is made changes.
WAIT_SECONDS=${TUNNEX_INSTALLER_SITE_WAIT_SECONDS:-0}
INTERVAL_SECONDS=${TUNNEX_INSTALLER_SITE_INTERVAL_SECONDS:-30}
for value in "$WAIT_SECONDS" "$INTERVAL_SECONDS"; do
  case "$value" in
    ''|*[!0-9]*) echo 'error: installer site wait and interval must be whole seconds' >&2; exit 1 ;;
  esac
done
[ "$WAIT_SECONDS" -le 7200 ] || { echo 'error: installer site wait must be at most 7200 seconds' >&2; exit 1; }
[ "$INTERVAL_SECONDS" -ge 1 ] || { echo 'error: installer site interval must be at least 1 second' >&2; exit 1; }

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/tunnex-installer-site.XXXXXX")
trap 'rm -rf "$STAGE"' 0 HUP INT TERM

# No tokens or cookies: these are the same public responses customers fetch.
fetch_public() {
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 30 --header 'Accept: text/plain' \
    https://get.tunnex.io -o "$STAGE/get.sh" || {
    echo 'error: public POSIX installer is unavailable; refusing tagged release promotion' >&2
    return 1
  }
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 30 --header 'Accept: text/plain' \
    https://get.tunnex.io/install.ps1 -o "$STAGE/install.ps1" || {
    echo 'error: public Windows installer is unavailable; refusing tagged release promotion' >&2
    return 1
  }
}

compare_public() {
python3 - "$ROOT" "$STAGE" "$SOURCE_SHA" <<'PY'
import sys
from pathlib import Path

root, stage = map(Path, sys.argv[1:3])
source_sha = sys.argv[3]
canonical = b"https://raw.githubusercontent.com/tunnexio/tunnex/main/deploy/install.sh"
launcher = (root / "deploy/get.sh").read_bytes()
if canonical not in launcher:
    sys.exit("error: canonical launcher URL is missing; refusing tagged release promotion")
# Match the website handler's first replacement exactly. All other bytes,
# including newlines and the PowerShell BOM, must remain unchanged.
expected = launcher.replace(canonical, canonical.replace(b"/main/", f"/{source_sha}/".encode()), 1)
if (stage / "get.sh").read_bytes() != expected:
    sys.exit("error: public POSIX launcher does not match this release source; deploy its installer sync before promoting the tagged release")
if (stage / "install.ps1").read_bytes() != (root / "deploy/install.ps1").read_bytes():
    sys.exit("error: public Windows installer bytes do not match this release source; deploy its installer sync before promoting the tagged release")
print(f"Verified public platform installers for source {source_sha}")
PY
}

# Without a wait this fails at once, so an incomplete release stays a draft.
waited=0
told=0
while :; do
  if fetch_public 2>"$STAGE/error" && compare_public 2>>"$STAGE/error"; then
    exit 0
  fi
  if [ "$waited" -ge "$WAIT_SECONDS" ]; then
    cat "$STAGE/error" >&2
    [ "$WAIT_SECONDS" -eq 0 ] || echo "error: waited ${waited} seconds for the public installers; merge the installer sync pull request for ${SOURCE_SHA} in tunnexio/tunnex-web, then re-run this job" >&2
    exit 1
  fi
  if [ "$told" -eq 0 ]; then
    short=$(printf '%s' "$SOURCE_SHA" | cut -c1-7)
    echo "::notice::Waiting for get.tunnex.io to serve this release. Merge the pull request \"sync platform installers from Tunnex ${short}\" in tunnexio/tunnex-web; this job continues by itself once the website has deployed (up to ${WAIT_SECONDS} seconds)."
    told=1
  fi
  sleep "$INTERVAL_SECONDS"
  waited=$((waited + INTERVAL_SECONDS))
done
