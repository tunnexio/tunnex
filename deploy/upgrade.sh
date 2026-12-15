#!/bin/sh
# Tunnex host-side upgrade gate. No mutation occurs without --apply.
set -eu

# BKP-UX-1: --directory names the installation for --backup, --export-key and
# --restore. It is read first because every default below derives from it.
_bk_prev=
for _bk_arg in "$@"; do
  case "$_bk_prev" in
    --directory)
      TUNNEX_DIR=$(CDPATH= cd -- "$_bk_arg" 2>/dev/null && pwd -P) || {
        echo "error: --directory $_bk_arg is not a directory" >&2; exit 2; }
      unset TUNNEX_ENV_FILE TUNNEX_COMPOSE_FILE
      _bk_prev=; continue ;;
    --manifest|--public-key|--airgap|--expected-source-sha|--expected-sequence|--note|--export-key|--restore|--manifest-file|--fetch|--destination-file|--database-url-file|--database-ca-file)
      _bk_prev=; continue ;;
  esac
  _bk_prev=$_bk_arg
done
# The installer places this helper next to tunnex.yml and .env. Resolve defaults
# from that installation directory so the customer command stays portable.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DIR=${TUNNEX_DIR:-$SCRIPT_DIR}
ENV_FILE=${TUNNEX_ENV_FILE:-$DIR/.env}
COMPOSE=${TUNNEX_COMPOSE_FILE:-$DIR/tunnex.yml}

# Read only updater settings from dotenv. Never source deployment configuration as
# shell code: it is operator-controlled input.
dotenv_value() {
  _name=$1
  [ -r "$ENV_FILE" ] || return 0
  sed -n "s/^${_name}=//p" "$ENV_FILE" | head -1
}

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# An explicit file is the air-gapped/import path. Online installations discover
# the next candidate from the signed catalog; neither path ever falls back to a
# mutable image tag.
MANIFEST=${TUNNEX_RELEASE_MANIFEST:-}
MANIFEST_EXPLICIT=false
if [ -n "$MANIFEST" ]; then MANIFEST_EXPLICIT=true; fi
PUBLIC_KEY=${TUNNEX_RELEASE_PUBLIC_KEY:-}
[ -n "$PUBLIC_KEY" ] || PUBLIC_KEY=$(dotenv_value TUNNEX_RELEASE_PUBLIC_KEY)
CATALOG_URL=${TUNNEX_RELEASE_CATALOG_URL:-}
[ -n "$CATALOG_URL" ] || CATALOG_URL=$(dotenv_value TUNNEX_RELEASE_CATALOG_URL)
COMPOSE_SHA256=${TUNNEX_COMPOSE_SHA256:-}
[ -n "$COMPOSE_SHA256" ] || COMPOSE_SHA256=$(dotenv_value TUNNEX_COMPOSE_SHA256)
PROJECT=${TUNNEX_COMPOSE_PROJECT:-${COMPOSE_PROJECT_NAME:-}}
[ -n "$PROJECT" ] || PROJECT=$(dotenv_value COMPOSE_PROJECT_NAME)
# BEGIN APP ACCESS COMPOSITION CLASSIFIER
# Inspect labels, mounts and port bindings only; never read or emit container
# environment secrets. Sets AA_* facts; refusal decisions are made by the caller.
AA_MARKER_DIR=/var/lib/tunnex/app-restore
AA_PROXY_SECRETS_TARGET=/etc/tunnex/app-proxy
classify_existing_app_access() {
  _aa_project=$1 _aa_directory=$2
  AA_API_COUNT=0 AA_PROXY_COUNT=0 AA_PROJECT_FOUND= AA_API_MARKER= AA_PROXY_MARKER=
  AA_PROXY_SECRETS= AA_PROXY_PORTS= AA_CONFIG_FILES= AA_CONFIG_CONFLICT=false
  AA_API_FILES= AA_PROXY_FILES= AA_FILES_SPLIT=false
  LS_PROXY_COUNT=0 LS_INIT_COUNT=0 LS_PROXY_FILES= LS_PROXY_SECRETS= LS_PROXY_PORTS= LS_PROXY_MARKER= LS_IN_COMPOSITION=false
  if [ -n "$_aa_project" ]; then
    _aa_filter="label=com.docker.compose.project=$_aa_project"
  else
    # Compose top-level name and first-file directory can override basename.
    # With no explicit project, scope inspection to the actual Compose checkout.
    _aa_filter="label=com.docker.compose.project.working_dir=$_aa_directory"
  fi
  _aa_ids=$(docker ps -a --filter "$_aa_filter" --format '{{.ID}}' 2>/dev/null) || {
    echo 'error: existing installation inspection failed; upgrade refused' >&2; return 1;
  }
  for _aa_id in $_aa_ids; do
    _aa_info=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{range .Mounts}}{{if eq .Destination "/var/lib/tunnex/app-restore"}}{{.Type}}:{{.Name}};{{end}}{{end}}|{{range .Mounts}}{{if or (eq .Destination "/etc/tunnex/app-proxy") (eq .Destination "/etc/tunnex/beam")}}{{.Source}};{{end}}{{end}}|{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{$p}}={{.HostIp}}:{{.HostPort}};{{end}}{{end}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.oneoff"}}' "$_aa_id" 2>/dev/null) || {
      echo 'error: existing installation inspection failed; upgrade refused' >&2; return 1;
    }
    case "$_aa_info" in
      *'|'*'|'*'|'*'|'*'|'*'|'*'|'*'|'*) echo 'error: existing installation inspection failed; upgrade refused' >&2; return 1 ;;
      *'|'*'|'*'|'*'|'*'|'*'|'*) ;;
      *) echo 'error: existing installation inspection failed; upgrade refused' >&2; return 1 ;;
    esac
    _aa_saved_ifs=$IFS
    IFS='|' read -r _aa_found_project _aa_found_directory _aa_service _aa_marker _aa_secrets _aa_ports _aa_files _aa_oneoff <<EOF
$_aa_info
EOF
    IFS=$_aa_saved_ifs
    [ "$_aa_found_directory" = "$_aa_directory" ] || continue
    [ -z "$_aa_project" ] || [ "$_aa_found_project" = "$_aa_project" ] || continue
    [ -n "$_aa_found_project" ] && [ "$_aa_found_project" != '<no value>' ] || {
      echo 'error: existing installation inspection failed; upgrade refused' >&2; return 1;
    }
    # One-off helper containers (compose run) are not serving participants.
    [ "$_aa_oneoff" != True ] || continue
    # LS-UX-1 D.2: the managed Local Sharing overlay is always the last file of
    # a composition; App Access checks see the composition without it.
    case "$_aa_service" in
      api|app-proxy)
        case "$_aa_files" in
          *",$_aa_directory/local-sharing.yml") _aa_files=${_aa_files%,*}; LS_IN_COMPOSITION=true ;;
        esac ;;
    esac
    case "$_aa_service" in
      api) [ -n "$_aa_marker" ] || continue
        AA_API_COUNT=$((AA_API_COUNT + 1)); AA_API_MARKER=$_aa_marker ;;
      app-proxy)
        AA_PROXY_COUNT=$((AA_PROXY_COUNT + 1)); AA_PROXY_MARKER=$_aa_marker
        AA_PROXY_SECRETS=$_aa_secrets AA_PROXY_PORTS=$_aa_ports ;;
      # LS-UX-1 D.2: Local Sharing serving participants.
      beam-proxy)
        LS_PROXY_COUNT=$((LS_PROXY_COUNT + 1)); LS_PROXY_FILES=$_aa_files
        LS_PROXY_SECRETS=$_aa_secrets LS_PROXY_PORTS=$_aa_ports LS_PROXY_MARKER=$_aa_marker
        continue ;;
      beam-restore-init) LS_INIT_COUNT=$((LS_INIT_COUNT + 1)); continue ;;
      *) continue ;;
    esac
    [ -z "$AA_PROJECT_FOUND" ] || [ "$AA_PROJECT_FOUND" = "$_aa_found_project" ] || AA_CONFIG_CONFLICT=true
    AA_PROJECT_FOUND=$_aa_found_project
    # Same-service participants must agree. The API and the proxy may differ only
    # in one case the caller checks: an upgrade recreated the API from the managed
    # files and then failed while the stopped proxy kept the adopted file list.
    if [ "$_aa_service" = api ]; then
      [ -z "$AA_API_FILES" ] || [ "$AA_API_FILES" = "$_aa_files" ] || AA_CONFIG_CONFLICT=true
      AA_API_FILES=$_aa_files
    else
      [ -z "$AA_PROXY_FILES" ] || [ "$AA_PROXY_FILES" = "$_aa_files" ] || AA_CONFIG_CONFLICT=true
      AA_PROXY_FILES=$_aa_files
    fi
  done
  AA_CONFIG_FILES=${AA_API_FILES:-$AA_PROXY_FILES}
  [ -z "$AA_API_FILES" ] || [ -z "$AA_PROXY_FILES" ] || [ "$AA_API_FILES" = "$AA_PROXY_FILES" ] || AA_FILES_SPLIT=true
}
# END APP ACCESS COMPOSITION CLASSIFIER

# AA-EN-1: true when the running composition is exactly the one that
# tunnex-app-access adopt recorded (tunnex.yml, the now-managed app-access.yml,
# then the hand-written overlays in order) and every hand-written overlay still
# has the hash recorded at adoption. Anything else is unknown drift.
aa_adopted_composition() {
  _aad_running=${2:-$AA_CONFIG_FILES}
  _aad_files=$(dotenv_value TUNNEX_APP_ACCESS_ADOPTED_CONFIG_FILES)
  _aad_hashes=$(dotenv_value TUNNEX_APP_ACCESS_ADOPTED_OVERLAYS_SHA256)
  [ -n "$_aad_files" ] && [ -n "$_aad_hashes" ] && [ "$_aad_files" = "$_aad_running" ] || return 1
  [ -f "$AA_OVERLAY" ] || return 1
  _aad_rest=${_aad_running#*,}
  case "$_aad_rest" in
    "$AA_OVERLAY",*|"$1/app-access.yml",*) _aad_rest=${_aad_rest#*,} ;;
    *) return 1 ;;
  esac
  _aad_actual=
  _aad_saved_ifs=$IFS; IFS=,
  for _aad_file in $_aad_rest; do
    IFS=$_aad_saved_ifs
    case "$_aad_file" in /*) ;; *) return 1 ;; esac
    [ -f "$_aad_file" ] && [ ! -L "$_aad_file" ] || return 1
    _aad_actual="${_aad_actual:+$_aad_actual,}$(file_sha256 "$_aad_file")"
  done
  IFS=$_aad_saved_ifs
  [ "$_aad_actual" = "$_aad_hashes" ]
}

# App Access is an optional overlay owned by this upgrade once present. Every
# check below is a refusal before any temporary state, backup or mutation.
AA_PRESENT=false
AA_PROXY=false
AA_OVERLAY="$DIR/app-access.yml"
AA_COMPOSE_ACTIVE=false
AA_PROFILE_ON=false
AA_PROJECT=
AA_PROXY_PIN=
AA_MUTATION_STARTED=false
AA_AUTHORITY_CHANGED=false
aa_refuse() {
  echo "error: upgrade blocked; App Access $*. Nothing was changed." >&2
  exit 13
}
admit_app_access() {
  _aa_dir_real=$1
  classify_existing_app_access "$PROJECT" "$_aa_dir_real" || exit 13
  # LS-UX-1 D.2: a hand-written Local Sharing setup is named as such, before
  # App Access admission could misreport its overlay.
  if [ "$LS_PROXY_COUNT" -gt 0 ] || [ "$LS_INIT_COUNT" -gt 0 ]; then
    case "$LS_PROXY_FILES" in ''|*",$_aa_dir_real/local-sharing.yml") ;; *) LS_PROXY_FILES=unmanaged ;; esac
    if [ ! -f "$LS_OVERLAY" ] || [ "$LS_PROXY_FILES" = unmanaged ]; then
      ls_refuse local_sharing_unmanaged "was set up by hand and is not yet managed by the upgrade. To adopt it: $ls_adopt_steps"
    fi
  fi
  if [ "$AA_API_COUNT" -eq 0 ] && [ "$AA_PROXY_COUNT" -eq 0 ] && [ ! -f "$AA_OVERLAY" ]; then
    return 0
  fi
  # LS-UX-1 D.2: the API mounts the restore volume for Local Sharing alone; that
  # is not App Access (features stay independent).
  if [ "$AA_PROXY_COUNT" -eq 0 ] && [ ! -f "$AA_OVERLAY" ] && [ "$LS_IN_COMPOSITION" = true ]; then
    case "$AA_CONFIG_FILES" in "$COMPOSE"|"$_aa_dir_real/${COMPOSE##*/}") return 0 ;; esac
  fi
  AA_PRESENT=true
  [ "$AA_CONFIG_CONFLICT" = false ] ||
    aa_refuse 'participants were created from different projects or composition files; inspect them before upgrading'
  if [ "$AA_FILES_SPLIT" = true ]; then
    # Re-running a failed upgrade of an adopted layout: the API already runs from
    # the managed files and the stopped proxy still carries the recorded adopted
    # composition (hash-bound). Anything else is unknown drift.
    case "$AA_API_FILES" in
      "$COMPOSE,$AA_OVERLAY"|"$_aa_dir_real/${COMPOSE##*/},$_aa_dir_real/app-access.yml") ;;
      *) aa_refuse 'participants were created from different projects or composition files; inspect them before upgrading' ;;
    esac
    aa_adopted_composition "$_aa_dir_real" "$AA_PROXY_FILES" ||
      aa_refuse 'participants were created from different projects or composition files; inspect them before upgrading'
  fi
  [ "$AA_API_COUNT" -le 1 ] && [ "$AA_PROXY_COUNT" -le 1 ] ||
    aa_refuse 'upgrade supports exactly one API and one proxy on this host; HA participants need a separately fenced procedure'
  if [ "$AA_PROXY_COUNT" -eq 1 ] && [ "$AA_API_COUNT" -eq 0 ]; then
    aa_refuse 'proxy exists but the API does not mount the external restore barrier; restore the reviewed composition first'
  fi
  AA_PROJECT=${AA_PROJECT_FOUND:-${PROJECT:-tunnex}}
  [ -z "$PROJECT" ] || [ "$AA_PROJECT" = "$PROJECT" ] ||
    aa_refuse "containers belong to Compose project $AA_PROJECT; set COMPOSE_PROJECT_NAME in .env to match"
  if [ -z "$PROJECT" ] && [ "$AA_PROJECT" != tunnex ]; then
    aa_refuse "containers belong to Compose project $AA_PROJECT; set COMPOSE_PROJECT_NAME=$AA_PROJECT in .env"
  fi
  _aa_volume="volume:${AA_PROJECT}_app_restore;"
  for _aa_found_marker in "$AA_API_MARKER" "$AA_PROXY_MARKER"; do
    [ -z "$_aa_found_marker" ] || [ "$_aa_found_marker" = "$_aa_volume" ] ||
      aa_refuse "restore barrier is not the dedicated volume ${AA_PROJECT}_app_restore; it was preserved, migrate it with the reviewed procedure first"
  done
  [ "$AA_PROXY_COUNT" -eq 0 ] || [ -n "$AA_PROXY_MARKER" ] ||
    aa_refuse 'proxy does not mount the external restore barrier'
  if [ -n "$AA_CONFIG_FILES" ]; then
    _aa_base=${AA_CONFIG_FILES%%,*}
    _aa_overlay=${AA_CONFIG_FILES#*,}
    case "$_aa_base" in
      "$COMPOSE"|"$_aa_dir_real/${COMPOSE##*/}") ;;
      *) aa_refuse 'composition is not based on this installation tunnex.yml' ;;
    esac
    if [ "$AA_CONFIG_FILES" != "$_aa_base" ] && aa_adopted_composition "$_aa_dir_real"; then
      # AA-EN-1: tunnex-app-access adopt recorded exactly this running
      # composition and its hand-written overlays; this upgrade recreates it
      # from the managed files. The recorded overlays must be unchanged.
      :
    else
      case "$_aa_overlay" in
        "$AA_CONFIG_FILES"|*,*|'') aa_refuse 'composition must be tunnex.yml plus exactly one App Access overlay (a hand-written multi-file layout must be converted first with tunnex-app-access adopt)' ;;
      esac
      case "$_aa_overlay" in
        "$AA_OVERLAY"|"$_aa_dir_real/app-access.yml") ;;
        *) [ ! -f "$AA_OVERLAY" ] ||
             aa_refuse 'composition uses a different overlay than the managed app-access.yml' ;;
      esac
    fi
  elif [ "$AA_API_COUNT" -gt 0 ] || [ "$AA_PROXY_COUNT" -gt 0 ]; then
    aa_refuse 'composition files are unknown'
  fi
  if [ "$AA_PROXY_COUNT" -eq 1 ]; then
    AA_PROXY=true
  elif [ -f "$AA_OVERLAY" ]; then
    case ",$(dotenv_value COMPOSE_PROFILES)," in *,app-access,*) AA_PROXY=true ;; esac
  fi
  [ -n "$(dotenv_value TUNNEX_APP_ACCESS_BASE_DOMAIN)" ] ||
    aa_refuse 'requires TUNNEX_APP_ACCESS_BASE_DOMAIN in .env'
  if [ "$AA_PROXY" = true ]; then
    _aa_secrets=$(dotenv_value TUNNEX_APP_PROXY_SECRETS_DIR)
    [ -n "$_aa_secrets" ] || aa_refuse 'requires TUNNEX_APP_PROXY_SECRETS_DIR in .env'
    [ "$AA_PROXY_COUNT" -eq 0 ] || [ "$AA_PROXY_SECRETS" = "$_aa_secrets;" ] ||
      aa_refuse 'proxy credential directory differs from TUNNEX_APP_PROXY_SECRETS_DIR in .env'
    _aa_bind=$(dotenv_value TUNNEX_APP_PROXY_BIND_IP); _aa_port=$(dotenv_value TUNNEX_APP_PROXY_PUBLIC_PORT)
    _aa_gbind=$(dotenv_value TUNNEX_APP_PROXY_GATEWAY_BIND_IP); _aa_gport=$(dotenv_value TUNNEX_APP_PROXY_GATEWAY_PORT)
    _aa_public="8443/tcp=${_aa_bind:-127.0.0.1}:${_aa_port:-443};"
    # Exactly the managed port set: the public listener alone (overlays before
    # AA-EN-1), or the public listener plus the gateway listener (AA-EN-1 E6).
    [ "$AA_PROXY_COUNT" -eq 0 ] || [ "$AA_PROXY_PORTS" = "$_aa_public" ] ||
      [ "$AA_PROXY_PORTS" = "${_aa_public}8444/tcp=${_aa_gbind:-0.0.0.0}:${_aa_gport:-8444};" ] ||
      aa_refuse 'proxy port bindings differ from TUNNEX_APP_PROXY_BIND_IP/TUNNEX_APP_PROXY_PUBLIC_PORT and TUNNEX_APP_PROXY_GATEWAY_BIND_IP/TUNNEX_APP_PROXY_GATEWAY_PORT in .env'
  fi
  if [ -f "$AA_OVERLAY" ]; then
    _aa_sha=$(dotenv_value TUNNEX_APP_ACCESS_COMPOSE_SHA256)
    [ -n "$_aa_sha" ] && [ "$(file_sha256 "$AA_OVERLAY")" = "$_aa_sha" ] || {
      echo "error: update blocked; installed deployment files changed after provisioning" >&2
      exit 13
    }
    AA_COMPOSE_ACTIVE=true
    AA_PROFILE_ON=$AA_PROXY
  fi
}

# LS-UX-1 D.2: Local Sharing is a managed optional profile like App Access. It
# is admitted independently; every check is a refusal before any mutation.
LS_PRESENT=false
LS_PROXY=false
LS_OVERLAY="$DIR/local-sharing.yml"
LS_COMPOSE_ACTIVE=false
LS_PROFILE_ON=false
LS_PROXY_PIN=
LS_MUTATION_STARTED=false
ls_refuse() {
  [ "$APPLY" != true ] || write_status failed "$1"
  shift
  echo "error: upgrade blocked; Local Sharing $*. Nothing was changed." >&2
  exit 13
}
ls_adopt_steps='copy the managed overlay from the running API (docker compose cp api:/usr/share/tunnex/host/beam/compose.yml local-sharing.yml), record its hash as TUNNEX_LOCAL_SHARING_COMPOSE_SHA256 in .env, recreate the stack with -f local-sharing.yml as the last file, then run the upgrade again (deploy/beam/README.md, "Adopting a hand-written setup")'
admit_local_sharing() {
  _ls_dir=$1
  if [ "$LS_PROXY_COUNT" -eq 0 ] && [ "$LS_INIT_COUNT" -eq 0 ] && [ "$LS_IN_COMPOSITION" = false ] && [ ! -f "$LS_OVERLAY" ]; then
    return 0
  fi
  LS_PRESENT=true
  [ "$LS_PROXY_COUNT" -le 1 ] ||
    ls_refuse local_sharing_admission_failed 'upgrade supports exactly one Local Sharing proxy on this host'
  [ -f "$LS_OVERLAY" ] && [ ! -L "$LS_OVERLAY" ] ||
    ls_refuse local_sharing_unmanaged "was set up by hand and is not yet managed by the upgrade. To adopt it: $ls_adopt_steps"
  _ls_expected="$_ls_dir/${COMPOSE##*/}"
  [ "$AA_COMPOSE_ACTIVE" != true ] || _ls_expected="$_ls_expected,$_ls_dir/app-access.yml"
  _ls_expected="$_ls_expected,$_ls_dir/local-sharing.yml"
  if [ "$LS_PROXY_COUNT" -eq 1 ]; then
    [ "$LS_PROXY_FILES" = "$_ls_expected" ] ||
      ls_refuse local_sharing_unmanaged "proxy runs from a different composition than the managed one (tunnex.yml, app-access.yml when App Access is installed, then local-sharing.yml). To adopt it: $ls_adopt_steps"
    _ls_project=${AA_PROJECT_FOUND:-${PROJECT:-tunnex}}
    [ "$LS_PROXY_MARKER" = "volume:${_ls_project}_app_restore;" ] ||
      ls_refuse local_sharing_admission_failed "proxy does not mount the restore barrier volume ${_ls_project}_app_restore"
  fi
  _ls_sha=$(dotenv_value TUNNEX_LOCAL_SHARING_COMPOSE_SHA256)
  [ -n "$_ls_sha" ] && [ "$(file_sha256 "$LS_OVERLAY")" = "$_ls_sha" ] ||
    ls_refuse local_sharing_admission_failed 'overlay local-sharing.yml changed after it was installed (its hash differs from TUNNEX_LOCAL_SHARING_COMPOSE_SHA256 in .env)'
  for _ls_key in TUNNEX_BEAM_BASE_DOMAIN TUNNEX_BEAM_PROXY_URL TUNNEX_BEAM_PROXY_SECRETS_DIR TUNNEX_BEAM_PUBLIC_BIND_IP TUNNEX_BEAM_CONNECTOR_BIND_IP; do
    [ -n "$(dotenv_value "$_ls_key")" ] || ls_refuse local_sharing_admission_failed "requires $_ls_key in .env"
  done
  if [ "$LS_PROXY_COUNT" -eq 1 ]; then
    LS_PROXY=true
    [ "$LS_PROXY_SECRETS" = "$(dotenv_value TUNNEX_BEAM_PROXY_SECRETS_DIR);" ] ||
      ls_refuse local_sharing_admission_failed 'proxy secrets directory differs from TUNNEX_BEAM_PROXY_SECRETS_DIR in .env'
    _ls_port=$(dotenv_value TUNNEX_BEAM_CONNECTOR_PORT)
    [ "$LS_PROXY_PORTS" = "8443/tcp=$(dotenv_value TUNNEX_BEAM_PUBLIC_BIND_IP):443;8444/tcp=$(dotenv_value TUNNEX_BEAM_CONNECTOR_BIND_IP):${_ls_port:-443};" ] ||
      ls_refuse local_sharing_admission_failed 'proxy port bindings differ from TUNNEX_BEAM_PUBLIC_BIND_IP, TUNNEX_BEAM_CONNECTOR_BIND_IP and TUNNEX_BEAM_CONNECTOR_PORT in .env'
  else
    case ",$(dotenv_value COMPOSE_PROFILES)," in *,beam,*) LS_PROXY=true ;; esac
  fi
  LS_COMPOSE_ACTIVE=true
  LS_PROFILE_ON=$LS_PROXY
}

# LS-UX-1 F: App Access and Local Sharing use the internal `edge` network with
# a fixed subnet. Refuse before any change if it overlaps another network.
ipv4_range() {
  printf '%s\n' "$1" | awk -F'[./]' 'NF==5 { s=0; for (i=1;i<=4;i++) s=s*256+$i; n=2^(32-$5); s=s-(s%n); printf "%.0f %.0f\n", s, s+n-1 }'
}
check_edge_subnet() {
  [ "$AA_PRESENT" = true ] || [ "$LS_PRESENT" = true ] || return 0
  _es=$(dotenv_value TUNNEX_EDGE_SUBNET); _es=${_es:-172.31.254.0/29}
  _er=$(ipv4_range "$_es")
  [ -n "$_er" ] || { [ "$APPLY" != true ] || write_status failed edge_network_conflict
    echo "error: upgrade blocked; TUNNEX_EDGE_SUBNET ($_es) must be an IPv4 CIDR. Nothing was changed." >&2; exit 13; }
  _own="${AA_PROJECT_FOUND:-${PROJECT:-tunnex}}_edge"
  for _net in $(docker network ls -q 2>/dev/null); do
    _info=$(docker network inspect --format '{{.Name}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$_net" 2>/dev/null) || continue
    [ "${_info%%|*}" != "$_own" ] || continue
    for _sub in ${_info#*|}; do
      case "$_sub" in *:*) continue ;; esac
      _or=$(ipv4_range "$_sub"); [ -n "$_or" ] || continue
      if [ "${_or% *}" -le "${_er#* }" ] && [ "${_er% *}" -le "${_or#* }" ]; then
        [ "$APPLY" != true ] || write_status failed edge_network_conflict
        echo "error: upgrade blocked; the internal edge network $_es overlaps Docker network ${_info%%|*} ($_sub). Set TUNNEX_EDGE_SUBNET to a free /29 and TUNNEX_EDGE_PROXY_ADDRESS, TUNNEX_EDGE_CADDY_ADDRESS and TUNNEX_EDGE_APP_PROXY_ADDRESS to its .2, .3 and .4 in .env, then run the upgrade again. Nothing was changed." >&2
        exit 13
      fi
    done
  done
}

VERIFY=${TUNNEX_RELEASEVERIFY:-}
APPLY=false
AIRGAP=
EXPECTED_SOURCE_SHA=${TUNNEX_UPGRADE_EXPECTED_SOURCE_SHA:-}
EXPECTED_SEQUENCE=${TUNNEX_UPGRADE_EXPECTED_SEQUENCE:-}
STATUS_FILE=${TUNNEX_UPGRADE_STATUS_FILE:-}
REQUEST_ID=${TUNNEX_UPGRADE_REQUEST_ID:-manual}
TARGET_SOURCE_SHA=
TARGET_VERSION=
BACKUP_DUMP=
BACKUP_MANIFEST=
CURRENT_STAGE=
TERMINAL_STATUS=false
AI_SNAPSHOT_STOPPED=false
ACCEPT_INSTALLED_UNKNOWN=false
MODE=
BACKUP_SCHEDULED=false
BACKUP_NOTE=
EXPORT_KEY_FILE=
RESTORE_DUMP=
RESTORE_MANIFEST=
RESTORE_API_RUNNING=false
RESTORE_SAFETY_BACKUP=true
# BKP-UX-2: cloud copies.
CLOUD_FETCH_NAME=
CLOUD_DEST_FILE=
# BKP-UX-3: restore test.
RESTORE_TEST_DUMP=
# BYODB-UX-1: database URL change and move.
DB_NEW_URL_FILE=
DB_NEW_CA_FILE=
MOVE_BACK=false
MOVE_DISCARD=false
UPGRADE_OPTION=false
MODE_OPTION=false
usage() {
  {
    echo "usage: upgrade.sh [--manifest FILE] [--public-key KEY] [--apply] [--airgap DIR] [--expected-source-sha SHA] [--expected-sequence N] [--accept-installed-unknown]"
    echo "       upgrade.sh --backup [--note TEXT] [--directory DIR]"
    echo "       upgrade.sh --export-key FILE [--directory DIR]"
    echo "       upgrade.sh --restore DUMP --manifest-file MANIFEST [--apply] [--no-safety-backup] [--directory DIR]"
    echo "       upgrade.sh --list-cloud [--destination-file FILE] [--directory DIR]"
    echo "       upgrade.sh --fetch NAME [--destination-file FILE] [--directory DIR]"
    echo "       upgrade.sh --restore-test [DUMP] [--directory DIR]"
    echo "       upgrade.sh --database-url-file FILE [--database-ca-file CA] [--apply] [--directory DIR]"
    echo "       upgrade.sh --move-database --database-url-file FILE [--database-ca-file CA] [--apply] [--directory DIR]"
    echo "       upgrade.sh --move-database --back [--discard-changes-since-move] [--apply] [--directory DIR]"
  } >&2
  exit 2
}
set_mode() { [ -z "$MODE" ] || usage; MODE=$1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --manifest) MANIFEST=${2:-}; MANIFEST_EXPLICIT=true; UPGRADE_OPTION=true; shift 2;;
    --public-key) PUBLIC_KEY=${2:-}; UPGRADE_OPTION=true; shift 2;;
    --airgap) AIRGAP=${2:-}; UPGRADE_OPTION=true; shift 2;;
    --expected-source-sha) EXPECTED_SOURCE_SHA=${2:-}; UPGRADE_OPTION=true; shift 2;;
    --expected-sequence) EXPECTED_SEQUENCE=${2:-}; UPGRADE_OPTION=true; shift 2;;
    --apply) APPLY=true; shift;;
    --accept-installed-unknown) ACCEPT_INSTALLED_UNKNOWN=true; UPGRADE_OPTION=true; shift;;
    # BKP-UX-1
    --backup) set_mode backup; shift;;
    --scheduled) BACKUP_SCHEDULED=true; MODE_OPTION=true; shift;;
    --note) [ "$#" -ge 2 ] || usage; BACKUP_NOTE=$2; MODE_OPTION=true; shift 2;;
    --export-key) [ "$#" -ge 2 ] || usage; set_mode export-key; EXPORT_KEY_FILE=$2; shift 2;;
    --restore) [ "$#" -ge 2 ] || usage; set_mode restore; RESTORE_DUMP=$2; shift 2;;
    --manifest-file) [ "$#" -ge 2 ] || usage; RESTORE_MANIFEST=$2; MODE_OPTION=true; shift 2;;
    --no-safety-backup) RESTORE_SAFETY_BACKUP=false; MODE_OPTION=true; shift;;
    --directory) [ "$#" -ge 2 ] || usage; MODE_OPTION=true; shift 2;;
    --install-backup-units) set_mode install-backup-units; shift;;
    # BKP-UX-2
    --list-cloud) set_mode list-cloud; shift;;
    --fetch) [ "$#" -ge 2 ] || usage; set_mode fetch; CLOUD_FETCH_NAME=$2; shift 2;;
    --destination-file) [ "$#" -ge 2 ] || usage; CLOUD_DEST_FILE=$2; MODE_OPTION=true; shift 2;;
    # BKP-UX-3 D1: one restore test into a scratch database; DUMP is optional.
    --restore-test) set_mode restore-test; shift
      case "${1:-}" in ''|--*) ;; *) RESTORE_TEST_DUMP=$1; shift ;; esac ;;
    # BYODB-UX-1 D8 and D10.
    --database-url-file) [ "$#" -ge 2 ] || usage; DB_NEW_URL_FILE=$2; MODE_OPTION=true; shift 2;;
    --database-ca-file) [ "$#" -ge 2 ] || usage; DB_NEW_CA_FILE=$2; MODE_OPTION=true; shift 2;;
    --move-database) set_mode move-database; shift;;
    --back) MOVE_BACK=true; MODE_OPTION=true; shift;;
    --discard-changes-since-move) MOVE_DISCARD=true; MODE_OPTION=true; shift;;
    *) usage;;
  esac
done
# D8: a URL file on its own changes the URL of the external database.
[ -n "$MODE" ] || [ -z "$DB_NEW_URL_FILE" ] || MODE=rotate-database
# The backup modes take none of the upgrade's options, and the reverse.
if [ -z "$MODE" ]; then
  [ "$MODE_OPTION" = false ] || usage
else
  [ "$UPGRADE_OPTION" = false ] && [ "${TUNNEX_UPGRADE_HANDOFF:-}" != 1 ] || usage
  case "$MODE" in restore|rotate-database|move-database) ;; *) [ "$APPLY" = false ] || usage ;; esac
  case "$MODE" in
    rotate-database) [ -n "$DB_NEW_URL_FILE" ] && [ "$MOVE_BACK" = false ] && [ "$MOVE_DISCARD" = false ] || usage ;;
    move-database)
      [ "$MOVE_DISCARD" = false ] || [ "$MOVE_BACK" = true ] || usage
      if [ "$MOVE_BACK" = true ]; then
        [ -z "$DB_NEW_URL_FILE" ] && [ -z "$DB_NEW_CA_FILE" ] || usage
      else
        [ -n "$DB_NEW_URL_FILE" ] || usage
      fi ;;
    *) [ -z "$DB_NEW_URL_FILE" ] && [ -z "$DB_NEW_CA_FILE" ] && [ "$MOVE_BACK" = false ] && [ "$MOVE_DISCARD" = false ] || usage ;;
  esac
  [ "$MODE" = backup ] || { [ "$BACKUP_SCHEDULED" = false ] && [ -z "$BACKUP_NOTE" ]; } || usage
  [ "$MODE" = restore ] || { [ -z "$RESTORE_MANIFEST" ] && [ "$RESTORE_SAFETY_BACKUP" = true ]; } || usage
  [ "$MODE" = fetch ] || [ "$MODE" = list-cloud ] || [ -z "$CLOUD_DEST_FILE" ] || usage
fi
case "$EXPECTED_SOURCE_SHA" in ''|*[!0-9a-f]*) [ -z "$EXPECTED_SOURCE_SHA" ] || usage ;; esac
[ -z "$EXPECTED_SOURCE_SHA" ] || [ "${#EXPECTED_SOURCE_SHA}" -eq 40 ] || usage
case "$EXPECTED_SEQUENCE" in ''|*[!0-9]*) [ -z "$EXPECTED_SEQUENCE" ] || usage ;; esac
base_profile() {
  case "$(dotenv_value TUNNEX_DATABASE_MODE)" in external) printf external-db ;; *) printf bundled-db ;; esac
}
compose() {
  COMPOSE_PROFILES=$(base_profile)
  if [ "$LS_COMPOSE_ACTIVE" = true ]; then
    [ "$LS_PROFILE_ON" != true ] || COMPOSE_PROFILES="$COMPOSE_PROFILES,beam"
    set -- -f "$LS_OVERLAY" "$@"
  fi
  if [ "$AA_COMPOSE_ACTIVE" = true ]; then
    [ "$AA_PROFILE_ON" != true ] || COMPOSE_PROFILES="$COMPOSE_PROFILES,app-access"
    set -- -f "$COMPOSE" -f "$AA_OVERLAY" "$@"
  else
    set -- -f "$COMPOSE" "$@"
  fi
  export COMPOSE_PROFILES
  if [ -n "$PROJECT" ]; then
    docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" "$@"
  else
    docker compose --env-file "$ENV_FILE" "$@"
  fi
}
compose_up() {
  if [ "$(dotenv_value TUNNEX_GATEWAY_PLACEMENT)" = separate ]; then
    compose up "$@" --scale node-agent=0
    return
  fi
  case "$(dotenv_value TUNNEX_PORTABLE_CONTROL_PLANE)" in
    true) compose up "$@" --scale node-agent=0 ;;
    *) compose up "$@" ;;
  esac
}
healthcheck() {
  i=0
  while [ "$i" -lt 30 ]; do
    if compose exec -T api wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 2
  done
  return 1
}
# BEGIN BKP-UX-1 BACKUP, KEY EXPORT AND RESTORE
# Shared by the upgrade (the pre-upgrade backup) and by the --backup,
# --export-key and --restore modes. Those modes run in the installed helper:
# they verify no release, pull nothing and never hand off.
BACKUP_DIR=${TUNNEX_UPGRADE_BACKUP_DIR:-$DIR/backups}
# D11: the index lives in the status directory the API mounts read-only. The
# API never sees the backups directory itself.
BACKUP_INDEX=${TUNNEX_BACKUP_INDEX_FILE:-$DIR/upgrade-state/status/backups}
BACKUP_LOCK="$BACKUP_DIR/.lock"
BACKUP_LOCK_HELD=false # false | flock | dir
BACKUP_LOCK_OWNER=
BACKUP_REASON=
BACKUP_ERROR=
MASTER_KEY_PATH=/var/lib/tunnex/secrets/master.key
SYSTEMD_UNIT_DIR=${TUNNEX_SYSTEMD_DIR:-/etc/systemd/system}

# The index alphabet (D11). Anything else is written as an empty value.
backup_safe() {
  case "$1" in *[!A-Za-z0-9:_.+/-]*) return 1 ;; esac
}
backup_now() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }
backup_index_value() {
  _bv=$(sed -n "s/^$1=//p" "$BACKUP_INDEX" 2>/dev/null | head -1)
  backup_safe "$_bv" || _bv=
  printf '%s' "$_bv"
}
# The schedule (off, daily, weekly, monthly) and how many scheduled backups to
# keep (1 to 90) are a setting of the control plane, chosen in Settings,
# Backups. A scheduled run reads it; these hold what that run read.
BACKUP_SET_SCHEDULE=
BACKUP_SET_KEEP=
# D14: set by a successful restore; every later index write carries them on.
BACKUP_SET_RESTORE_AT=
BACKUP_SET_RESTORE_DUMP=
# backup_read_setting: ask the control plane. Exactly two lines are accepted,
# "schedule=off|daily|weekly|monthly" and "keep=1..90"; anything else (the API
# is down, an older image, other output) is unreadable and returns 1.
backup_read_setting() {
  _rs_out=$(compose exec -T api backupctl schedule 2>/dev/null) || return 1
  [ "$(printf '%s\n' "$_rs_out" | wc -l | tr -d ' ')" -eq 2 ] || return 1
  _rs_schedule=$(printf '%s\n' "$_rs_out" | sed -n '1s/^schedule=//p')
  _rs_keep=$(printf '%s\n' "$_rs_out" | sed -n '2s/^keep=//p')
  case "$_rs_schedule" in off|daily|weekly|monthly) ;; *) return 1 ;; esac
  case "$_rs_keep" in ''|*[!0-9]*|0*|???*) return 1 ;; esac
  [ "$_rs_keep" -ge 1 ] && [ "$_rs_keep" -le 90 ] || return 1
  BACKUP_SET_SCHEDULE=$_rs_schedule
  BACKUP_SET_KEEP=$_rs_keep
}
# Days between the UTC date of the newest verified scheduled backup and today.
# Prints nothing when there is none. Whole days are compared, because the
# timer fires at a different minute every day.
backup_verified_scheduled_names() {
  for _ad_file in "$BACKUP_DIR"/tunnex-*-scheduled*.dump; do
    [ -f "$_ad_file" ] && [ ! -L "$_ad_file" ] && [ -s "${_ad_file%.dump}.manifest.json" ] || continue
    _ad_name=${_ad_file##*/}
    case "$_ad_name" in
      *[!A-Za-z0-9_.-]*) continue ;;
      tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-scheduled.dump) ;;
      tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-scheduled-[0-9]*.dump) ;;
      *) continue ;;
    esac
    printf '%s\n' "$_ad_name"
  done
}
backup_scheduled_age_days() {
  _ad_newest=$(backup_verified_scheduled_names | LC_ALL=C sort -r | head -1)
  [ -n "$_ad_newest" ] || return 0
  _ad_then=${_ad_newest#tunnex-}
  awk -v a="$(printf '%s' "$_ad_then" | cut -c1-8)" -v b="$(date -u '+%Y%m%d')" '
    function days(d,  y, m, n) {
      y = substr(d, 1, 4) + 0; m = substr(d, 5, 2) + 0; n = substr(d, 7, 2) + 0
      if (m <= 2) { y--; m += 12 }
      return 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + n
    }
    BEGIN { print days(b) - days(a) }'
}
# The state of a unit of THIS installation directory: on (installed and
# enabled), off (installed, disabled), unavailable (no systemd, no unit, or a
# unit that belongs to another installation on the same host).
backup_unit_state() {
  command -v systemctl >/dev/null 2>&1 || { printf unavailable; return 0; }
  case "$1" in
    timer)
      _us_unit=tunnex-backup.timer
      [ -f "$SYSTEMD_UNIT_DIR/$_us_unit" ] && [ -f "$SYSTEMD_UNIT_DIR/tunnex-backup.service" ] || { printf unavailable; return 0; }
      _us_dir=$(sed -n 's/^Environment="TUNNEX_DIR=\(.*\)"$/\1/p' "$SYSTEMD_UNIT_DIR/tunnex-backup.service" | head -1) ;;
    *)
      _us_unit=tunnex-backup-request.path
      [ -f "$SYSTEMD_UNIT_DIR/$_us_unit" ] || { printf unavailable; return 0; }
      _us_dir=$(sed -n 's|^PathExists=\(.*\)/upgrade-state/requests/backup-request$|\1|p' "$SYSTEMD_UNIT_DIR/$_us_unit" | head -1) ;;
  esac
  _us_dir=$(CDPATH= cd -- "$_us_dir" 2>/dev/null && pwd -P) || _us_dir=
  [ -n "$_us_dir" ] && [ "$_us_dir" = "$(CDPATH= cd -- "$DIR" && pwd -P)" ] || { printf unavailable; return 0; }
  case "$(systemctl is-enabled "$_us_unit" 2>/dev/null || true)" in
    enabled|enabled-runtime) printf on ;;
    *) printf off ;;
  esac
}
# One "item=" line per dump, newest first, at most 20. Only names this helper
# writes are listed; a file an operator dropped in the directory is ignored.
backup_index_items() {
  [ -d "$BACKUP_DIR" ] || return 0
  for _bi_file in "$BACKUP_DIR"/tunnex-*.dump; do
    [ -f "$_bi_file" ] && [ ! -L "$_bi_file" ] || continue
    printf '%s\n' "${_bi_file##*/}"
  done | LC_ALL=C sort -r | while IFS= read -r _bi_name; do
    case "$_bi_name" in
      *[!A-Za-z0-9_.-]*) continue ;;
      tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-?*.dump) ;;
      *) continue ;;
    esac
    _bi_rest=${_bi_name#tunnex-????????T??????Z-}
    _bi_rest=${_bi_rest%.dump}
    case "$_bi_rest" in
      manual|manual-[0-9]*) _bi_kind=manual ;;
      prerestore|prerestore-[0-9]*) _bi_kind=pre_restore ;;
      scheduled|scheduled-[0-9]*) _bi_kind=scheduled ;;
      *) _bi_kind=pre_upgrade ;;
    esac
    _bi_at=$(printf '%s\n' "$_bi_name" | sed 's/^tunnex-\(....\)\(..\)\(..\)T\(..\)\(..\)\(..\)Z-.*$/\1-\2-\3T\4:\5:\6Z/')
    _bi_size=$(wc -c <"$BACKUP_DIR/$_bi_name" 2>/dev/null | tr -d ' ')
    case "$_bi_size" in ''|*[!0-9]*) continue ;; esac
    # The manifest is moved into place only after backupctl verify passed.
    if [ -s "$BACKUP_DIR/${_bi_name%.dump}.manifest.json" ]; then _bi_ok=verified; else _bi_ok=unverified; fi
    printf 'item=%s|%s|%s|%s|%s\n' "$_bi_name" "$_bi_kind" "$_bi_at" "$_bi_size" "$_bi_ok"
  done | head -20
}
# write_backup_index STATE [REASON] [success]. Written after every backup
# attempt, prune and restore. It carries no path but "dir", no host name, no
# secret and no key fingerprint. A host without the status directory (no
# dashboard runner) has no index; the backup itself is unaffected.
write_backup_index() {
  [ -d "${BACKUP_INDEX%/*}" ] || return 0
  _wi_state=$1 _wi_reason=${2:-} _wi_now=$(backup_now)
  _wi_success=$(backup_index_value last_success_at)
  _wi_fail_at=$(backup_index_value last_failure_at)
  _wi_fail_reason=$(backup_index_value last_failure_reason)
  [ "${3:-}" != success ] || _wi_success=$_wi_now
  if [ "$_wi_state" = asis ]; then
    # BKP-UX-3: a restore test writes only its own keys; the backup state and
    # its reason stay exactly as found, a stale "running" included.
    _wi_state=$(backup_index_value state)
    _wi_reason=$(backup_index_value reason_code)
    case "$_wi_state" in idle|running|failed) ;; *) _wi_state=idle _wi_reason= ;; esac
  elif [ "$_wi_state" = keep ]; then
    # A prune, restore or unit install re-lists the files; the last result stays.
    _wi_state=$(backup_index_value state)
    _wi_reason=$(backup_index_value reason_code)
    case "$_wi_state" in
      failed) ;;
      # Someone else's run is in progress: this refresh does not end it.
      running) [ "$BACKUP_LOCK_HELD" = false ] || _wi_state=idle; _wi_reason= ;;
      *) _wi_state=idle _wi_reason= ;;
    esac
  elif [ "$_wi_state" = failed ]; then
    _wi_fail_at=$_wi_now
    _wi_fail_reason=$_wi_reason
  else
    _wi_reason=
  fi
  _wi_dir=$(CDPATH= cd -- "$BACKUP_DIR" 2>/dev/null && pwd -P) || _wi_dir=$BACKUP_DIR
  backup_safe "$_wi_dir" || _wi_dir=
  # schedule and keep are what the last scheduled run read from the setting.
  _wi_schedule=${BACKUP_SET_SCHEDULE:-$(backup_index_value schedule)}
  case "$_wi_schedule" in off|daily|weekly|monthly) ;; *) _wi_schedule= ;; esac
  _wi_keep=${BACKUP_SET_KEEP:-$(backup_index_value keep)}
  case "$_wi_keep" in ''|*[!0-9]*|0*|???*) _wi_keep=7 ;; esac
  [ "$_wi_keep" -le 90 ] || _wi_keep=7
  _wi_restore_at=${BACKUP_SET_RESTORE_AT:-$(backup_index_value last_restore_at)}
  _wi_restore_dump=${BACKUP_SET_RESTORE_DUMP:-$(backup_index_value last_restore_dump)}
  # A file name only, never a path; at most 128 bytes, or nothing.
  case "$_wi_restore_dump" in *[!A-Za-z0-9_.-]*|.*) _wi_restore_dump= ;; esac
  [ "${#_wi_restore_dump}" -le 128 ] || _wi_restore_dump=
  _wi_next="${BACKUP_INDEX}.next.$$"
  {
    printf 'dir=%s\n' "$_wi_dir"
    printf 'timer=%s\n' "$(backup_unit_state timer)"
    printf 'bridge=%s\n' "$(backup_unit_state bridge)"
    printf 'schedule=%s\n' "$_wi_schedule"
    printf 'keep=%s\n' "$_wi_keep"
    printf 'state=%s\n' "$_wi_state"
    printf 'reason_code=%s\n' "$_wi_reason"
    printf 'updated_at=%s\n' "$_wi_now"
    printf 'last_success_at=%s\n' "$_wi_success"
    printf 'last_failure_at=%s\n' "$_wi_fail_at"
    printf 'last_failure_reason=%s\n' "$_wi_fail_reason"
    printf 'last_restore_at=%s\n' "$_wi_restore_at"
    printf 'last_restore_dump=%s\n' "$_wi_restore_dump"
    restore_test_index_lines
    backup_index_items
  } >"$_wi_next" 2>/dev/null &&
    chmod 0644 "$_wi_next" 2>/dev/null &&
    mv "$_wi_next" "$BACKUP_INDEX" 2>/dev/null || {
      rm -f "$_wi_next" 2>/dev/null || true
      echo "warning: the backup list for the dashboard could not be updated ($BACKUP_INDEX)" >&2
    }
}
# One upgrade, backup or restore at a time, in the private backups directory.
# With flock (util-linux and busybox ship it) the kernel holds the lock on an
# open descriptor: it cannot outlive its process or a reboot. Without flock,
# or with TUNNEX_BACKUP_LOCK=dir for a filesystem where flock does not work,
# a lock directory records the pid and the boot id of its holder.
backup_dir_ready() {
  umask 077
  mkdir -p "$BACKUP_DIR" 2>/dev/null && chmod 0700 "$BACKUP_DIR" 2>/dev/null && [ -w "$BACKUP_DIR" ]
}
backup_boot_id() {
  cat "${TUNNEX_BOOT_ID_FILE:-/proc/sys/kernel/random/boot_id}" 2>/dev/null | head -1 || true
}
backup_lock_mode() {
  if [ "${TUNNEX_BACKUP_LOCK:-}" != dir ] && command -v flock >/dev/null 2>&1; then printf flock; else printf dir; fi
}
backup_lock_acquire() {
  BACKUP_LOCK_OWNER=
  if [ "$(backup_lock_mode)" = flock ]; then
    exec 9>>"$BACKUP_LOCK" || { BACKUP_LOCK_OWNER=unknown; return 1; }
    if flock -n 9; then
      printf '%s\n' "$1" >"$BACKUP_LOCK.kind"
      BACKUP_LOCK_HELD=flock
      return 0
    fi
    exec 9>&-
    BACKUP_LOCK_OWNER=$(cat "$BACKUP_LOCK.kind" 2>/dev/null || true)
    return 1
  fi
  _bl_try=0
  while [ "$_bl_try" -lt 3 ]; do
    if mkdir "$BACKUP_LOCK.d" 2>/dev/null; then
      backup_boot_id >"$BACKUP_LOCK.d/boot"
      printf '%s\n' "$1" >"$BACKUP_LOCK.d/kind"
      printf '%s\n' "$$" >"$BACKUP_LOCK.d/pid"
      BACKUP_LOCK_HELD=dir
      return 0
    fi
    _bl_pid=$(cat "$BACKUP_LOCK.d/pid" 2>/dev/null || true)
    if [ -z "$_bl_pid" ]; then
      # The holder may be between mkdir and writing its pid.
      sleep 1
      _bl_pid=$(cat "$BACKUP_LOCK.d/pid" 2>/dev/null || true)
    fi
    _bl_boot=$(cat "$BACKUP_LOCK.d/boot" 2>/dev/null || true)
    _bl_now=$(backup_boot_id)
    _bl_live=false
    case "$_bl_pid" in
      ''|*[!0-9]*) ;;
      *) # A pid from before the last boot is another process now.
         if { [ -z "$_bl_now" ] || [ -z "$_bl_boot" ] || [ "$_bl_boot" = "$_bl_now" ]; } && kill -0 "$_bl_pid" 2>/dev/null; then
           _bl_live=true
         fi ;;
    esac
    if [ "$_bl_live" = true ]; then
      BACKUP_LOCK_OWNER=$(cat "$BACKUP_LOCK.d/kind" 2>/dev/null || true)
      return 1
    fi
    # Take a stale lock over by renaming it: of two processes that see it,
    # one rename succeeds, and both then compete for a fresh mkdir.
    _bl_stale="$BACKUP_LOCK.stale.$$"
    if mv "$BACKUP_LOCK.d" "$_bl_stale" 2>/dev/null; then
      rm -rf "${_bl_stale:?}"
    fi
    _bl_try=$((_bl_try + 1))
  done
  BACKUP_LOCK_OWNER=unknown
  return 1
}
backup_lock_release() {
  case "$BACKUP_LOCK_HELD" in
    flock) rm -f "${BACKUP_LOCK:?}.kind"; exec 9>&- ;;
    dir) rm -rf "${BACKUP_LOCK:?}.d" ;;
  esac
  BACKUP_LOCK_HELD=false
}
# H6: while a dump runs, the index is refreshed about once a minute, so the
# control plane can tell a long backup from a dead one.
BACKUP_HEARTBEAT_PID=
backup_heartbeat_start() {
  [ -d "${BACKUP_INDEX%/*}" ] || return 0
  (
    # Not a holder of the lock, and gone as soon as it is told or orphaned.
    [ "$BACKUP_LOCK_HELD" != flock ] || exec 9>&-
    _hb_sleep=
    trap 'kill "$_hb_sleep" 2>/dev/null; exit 0' TERM INT
    while :; do
      sleep 60 &
      _hb_sleep=$!
      wait "$_hb_sleep" || exit 0
      kill -0 "$$" 2>/dev/null || exit 0
      write_backup_index running
    done
  ) &
  BACKUP_HEARTBEAT_PID=$!
}
backup_heartbeat_stop() {
  [ -n "$BACKUP_HEARTBEAT_PID" ] || return 0
  kill "$BACKUP_HEARTBEAT_PID" 2>/dev/null || true
  wait "$BACKUP_HEARTBEAT_PID" 2>/dev/null || true
  BACKUP_HEARTBEAT_PID=
}
# Staging files of a run that died are removed after a day. Only this helper's
# own names, only regular files, only in the backups directory itself.
backup_remove_leftovers() {
  find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'tunnex-*.dump.next' -o -name 'tunnex-*.manifest.json.next' \) -mtime +0 2>/dev/null |
    while IFS= read -r _lo_file; do
      _lo_name=${_lo_file##*/}
      case "$_lo_name" in
        *[!A-Za-z0-9_.-]*) continue ;;
        tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-?*.dump.next) ;;
        tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-?*.manifest.json.next) ;;
        *) continue ;;
      esac
      [ -f "$BACKUP_DIR/$_lo_name" ] && [ ! -L "$BACKUP_DIR/$_lo_name" ] || continue
      rm -f "${BACKUP_DIR:?}/${_lo_name:?}"
    done
}
# D10: refuse before dumping when the backups filesystem has less free space
# than twice the newest dump, or 256 MB when there is none yet.
backup_space_ok() {
  _sp_free=$(df -Pk "$BACKUP_DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')
  case "$_sp_free" in ''|*[!0-9]*) return 0 ;; esac
  _sp_newest=$(for _sp_file in "$BACKUP_DIR"/tunnex-*.dump; do
    [ -f "$_sp_file" ] && printf '%s\n' "${_sp_file##*/}"
  done | LC_ALL=C sort -r | head -1)
  BACKUP_NEED_KB=262144
  if [ -n "$_sp_newest" ]; then
    _sp_bytes=$(wc -c <"$BACKUP_DIR/$_sp_newest" 2>/dev/null | tr -d ' ')
    case "$_sp_bytes" in ''|*[!0-9]*) _sp_bytes=0 ;; esac
    BACKUP_NEED_KB=$(((_sp_bytes + 1023) / 1024 * 2))
  fi
  [ "$_sp_free" -ge "$BACKUP_NEED_KB" ]
}
database_dump() {
  if [ "$(dotenv_value TUNNEX_DATABASE_MODE)" = external ]; then
    compose exec -T api preflight --database-dump
  else
    compose exec -T postgres sh -c 'pg_dump --format=custom --no-owner --username "$POSTGRES_USER" "$POSTGRES_DB"'
  fi
}
database_verify_archive() {
  if [ "$(dotenv_value TUNNEX_DATABASE_MODE)" = external ]; then
    compose exec -T api preflight --database-verify-archive <"$1"
  else
    # Validate with the same container/version that produced the dump; hosts
    # need not ship PostgreSQL client tools.
    compose exec -T postgres pg_restore --list <"$1"
  fi
}
# Only the bundled database can be probed from here; an external one is
# reached through the API, whose failed dump is reported as backup_failed.
database_reachable() {
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" != external ] || return 0
  compose exec -T postgres sh -c 'pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1
}
# upgrade_backup_name: the pre-upgrade backup is named by the upgrade request
# id. An upgrade run from the command line has none (REQUEST_ID=manual), so it
# gets a new random id: the backup still reads as taken before an upgrade, not
# as a manual one, and its cloud copy name stays valid.
upgrade_backup_name() {
  if printf '%s\n' "$REQUEST_ID" | grep -Eqx '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'; then
    printf '%s\n' "$REQUEST_ID"
    return 0
  fi
  od -An -N16 -tx1 /dev/urandom | tr -d ' \n' |
    sed -E 's/^(.{8})(.{4}).(.{3}).(.{3})(.{12})$/\1-\2-4\3-8\4-\5/'
}
# backup_prepare NAME: choose the file names. NAME is the third field of the
# name: "manual", "scheduled", "prerestore" or the upgrade request id.
backup_prepare() {
  backup_dir_ready || return 1
  backup_remove_leftovers
  BACKUP_STAMP=$(date -u '+%Y%m%dT%H%M%SZ')
  BACKUP_BASE="tunnex-${BACKUP_STAMP}-$1"
  _backup_base=$BACKUP_BASE
  _backup_suffix=0
  while [ -e "$BACKUP_DIR/${BACKUP_BASE}.dump" ] || [ -e "$BACKUP_DIR/${BACKUP_BASE}.ai.tar.gz" ]; do
    _backup_suffix=$((_backup_suffix + 1))
    BACKUP_BASE="${_backup_base}-${_backup_suffix}"
  done
  BACKUP_DUMP="$BACKUP_DIR/${BACKUP_BASE}.dump"
  BACKUP_MANIFEST="$BACKUP_DIR/${BACKUP_BASE}.manifest.json"
}
# backup_run NOTE: dump, refuse an empty dump, check the archive, hash it,
# write the key-bound manifest and verify it. On failure BACKUP_REASON is the
# reason code and BACKUP_ERROR the sentence; nothing is printed here.
BACKUP_INCOMPLETE=false
backup_run() {
  backup_heartbeat_start
  _br_status=0
  backup_run_steps "$@" || _br_status=$?
  backup_heartbeat_stop
  return "$_br_status"
}
backup_run_steps() {
  BACKUP_REASON= BACKUP_ERROR=
  umask 077
  backup_space_ok || {
    BACKUP_REASON=disk_space_low
    BACKUP_ERROR="not enough free disk space for a backup in $BACKUP_DIR (about $(((BACKUP_NEED_KB + 1023) / 1024)) MB must be free)"
    return 1
  }
  database_dump >"${BACKUP_DUMP}.next" || {
    rm -f "${BACKUP_DUMP}.next"
    if database_reachable; then
      BACKUP_REASON=backup_failed BACKUP_ERROR='database backup failed'
    else
      BACKUP_REASON=database_unreachable BACKUP_ERROR='database backup failed; the database could not be reached'
    fi
    return 1
  }
  [ -s "${BACKUP_DUMP}.next" ] || {
    rm -f "${BACKUP_DUMP}.next"
    BACKUP_REASON=backup_empty BACKUP_ERROR='database backup was empty'
    return 1
  }
  # From here until the manifest is in place the dump is not yet a backup.
  BACKUP_INCOMPLETE=true
  mv "${BACKUP_DUMP}.next" "$BACKUP_DUMP"
  database_verify_archive "$BACKUP_DUMP" >/dev/null 2>&1 || {
    BACKUP_REASON=backup_verification_failed BACKUP_ERROR='database backup is not a valid PostgreSQL archive'
    return 1
  }
  DUMP_SHA256=$(file_sha256 "$BACKUP_DUMP")
  compose exec -T -e TUNNEX_BACKUP_DUMP_SHA256="$DUMP_SHA256" api backupctl manifest "$1" >"${BACKUP_MANIFEST}.next" || {
    rm -f "${BACKUP_MANIFEST}.next"
    BACKUP_REASON=backup_failed BACKUP_ERROR='backup manifest creation failed'
    return 1
  }
  # backupctl verify prints the key fingerprint; it is never shown or stored.
  compose exec -T api backupctl verify --dump-sha256 "$DUMP_SHA256" <"${BACKUP_MANIFEST}.next" >/dev/null 2>&1 || {
    rm -f "${BACKUP_MANIFEST}.next"
    BACKUP_REASON=backup_verification_failed BACKUP_ERROR='backup manifest verification failed'
    return 1
  }
  mv "${BACKUP_MANIFEST}.next" "$BACKUP_MANIFEST"
  BACKUP_INCOMPLETE=false
}
# D10: after a successful scheduled backup keep the newest "keep" scheduled
# backups. "keep" is the setting this run read; a run that could not read it
# deletes nothing. Manual, pre-upgrade and pre-restore backups are never deleted.
backup_prune() {
  _bp_keep=$BACKUP_SET_KEEP
  case "$_bp_keep" in ''|*[!0-9]*|0*) return 0 ;; esac
  for _bp_file in "$BACKUP_DIR"/tunnex-*-scheduled*.dump; do
    [ -f "$_bp_file" ] && [ ! -L "$_bp_file" ] || continue
    printf '%s\n' "${_bp_file##*/}"
  done | LC_ALL=C sort -r | {
    _bp_seen=0
    while IFS= read -r _bp_name; do
      case "$_bp_name" in
        *[!A-Za-z0-9_.-]*) continue ;;
        tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-scheduled.dump) ;;
        tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-scheduled-?*.dump)
          _bp_n=${_bp_name#tunnex-????????T??????Z-scheduled-}
          case "${_bp_n%.dump}" in *[!0-9]*) continue ;; esac ;;
        *) continue ;;
      esac
      _bp_seen=$((_bp_seen + 1))
      [ "$_bp_seen" -gt "$_bp_keep" ] || continue
      _bp_base=${_bp_name%.dump}
      rm -f "${BACKUP_DIR:?}/${_bp_base:?}.dump" "${BACKUP_DIR:?}/${_bp_base:?}.manifest.json"
    done
  }
}
backup_human_size() {
  awk -v b="$1" 'BEGIN {
    if (b >= 1073741824) printf "%.1f GB", b / 1073741824
    else if (b >= 1048576) printf "%.1f MB", b / 1048576
    else if (b >= 1024) printf "%.1f kB", b / 1024
    else printf "%d bytes", b }'
}
mode_compose_prefix() {
  _mc="docker compose"
  [ -z "$PROJECT" ] || _mc="$_mc --project-name $PROJECT"
  printf '%s --env-file %s -f %s' "$_mc" "$ENV_FILE" "$COMPOSE"
}
master_key_reminder() {
  echo 'The master key is not in this backup, and the backup cannot be restored without it.'
  echo '  It lives in the tunnex_secrets Docker volume of this server. Copy it out once'
  echo '  and keep it somewhere the backups are not:'
  echo "    $DIR/upgrade.sh --export-key /root/tunnex-master.key"
}
mode_require_install() {
  [ -f "$COMPOSE" ] && [ -f "$ENV_FILE" ] || {
    echo "error: $DIR does not hold a Tunnex installation (.env and tunnex.yml). Run this from the installation directory or pass --directory." >&2
    exit 1
  }
}

# --- ./upgrade.sh --backup [--scheduled] [--note TEXT] (D1, D9, D10) -------
BACKUP_MODE_DONE=false
backup_mode_exit() {
  _bm_status=$?
  trap - EXIT
  backup_heartbeat_stop
  if [ "$BACKUP_LOCK_HELD" != false ] && [ "$BACKUP_MODE_DONE" = false ]; then
    # Interrupted: a dump without its manifest is not a backup, so none is kept.
    [ "$BACKUP_INCOMPLETE" != true ] || rm -f "${BACKUP_DUMP:?}" 2>/dev/null || true
    rm -f "${BACKUP_DUMP:+${BACKUP_DUMP}.next}" "${BACKUP_MANIFEST:+${BACKUP_MANIFEST}.next}" 2>/dev/null || true
    write_backup_index failed backup_failed
  fi
  backup_lock_release
  exit "$_bm_status"
}
backup_mode() {
  mode_require_install
  _bm_kind=manual
  [ "$BACKUP_SCHEDULED" != true ] || _bm_kind=scheduled
  _bm_note=${BACKUP_NOTE:-$_bm_kind}
  _bm_note_bytes=$(printf '%s' "$_bm_note" | wc -c | tr -d ' ')
  [ "$(printf '%s' "$_bm_note" | LC_ALL=C tr -d '\001-\037\177' | wc -c | tr -d ' ')" -eq "$_bm_note_bytes" ] ||
    { echo 'error: --note must be one line of plain text' >&2; exit 2; }
  [ "$_bm_note_bytes" -le 200 ] || { echo 'error: --note is limited to 200 bytes' >&2; exit 2; }
  backup_dir_ready || {
    echo "error: backup failed; the backups directory $BACKUP_DIR cannot be created or written. Run this command as the user that owns it (usually root)." >&2
    exit 13
  }
  if ! backup_lock_acquire backup && ! restore_test_yield_acquire backup; then
    case "$BACKUP_LOCK_OWNER" in
      upgrade) _bm_busy='an upgrade is running' ;;
      restore) _bm_busy='a restore is running' ;;
      restore_test) _bm_busy='a restore test is running and did not stop in time' ;;
      *) _bm_busy='another backup is running' ;;
    esac
    if [ "$BACKUP_SCHEDULED" = true ]; then
      # The index still says that this server looked: timer, bridge, time.
      write_backup_index keep
      echo "scheduled backup skipped: $_bm_busy"
      exit 0
    fi
    [ "$BACKUP_LOCK_OWNER" != upgrade ] || write_backup_index failed upgrade_running
    echo "error: backup refused; $_bm_busy. Nothing was changed." >&2
    exit 13
  fi
  trap backup_mode_exit EXIT
  trap 'exit 130' INT TERM
  if [ "$BACKUP_SCHEDULED" = true ]; then
    # D9: the administrator chooses the schedule in Settings, Backups. If it
    # cannot be read, the backup is taken: the failure that matters is having none.
    if backup_read_setting; then
      _bm_age=$(backup_scheduled_age_days)
      _bm_every=
      case "$BACKUP_SET_SCHEDULE" in weekly) _bm_every=7 ;; monthly) _bm_every=30 ;; esac
      if [ "$BACKUP_SET_SCHEDULE" = off ]; then
        write_backup_index keep
        BACKUP_MODE_DONE=true
        echo 'scheduled backups are turned off in Settings, Backups; no backup was taken'
        exit 0
      elif [ -n "$_bm_every" ] && [ -n "$_bm_age" ] && [ "$_bm_age" -ge 0 ] && [ "$_bm_age" -lt "$_bm_every" ]; then
        write_backup_index keep
        BACKUP_MODE_DONE=true
        echo "scheduled backup not due: the schedule is $BACKUP_SET_SCHEDULE and the newest scheduled backup is $_bm_age days old"
        cloud_after_backup
        exit 0
      fi
    else
      # H4: without the setting nothing is pruned and the index keeps the
      # schedule and keep it had: a guess must not delete backups.
      echo 'the backup schedule could not be read from the control plane; taking the backup and deleting none'
    fi
  fi
  backup_prepare "$_bm_kind"
  write_backup_index running
  echo "backing up the database to $BACKUP_DIR"
  if ! backup_run "$_bm_note"; then
    # A dump that did not verify is not a backup; do not leave it behind.
    rm -f "${BACKUP_DUMP:?}" "${BACKUP_DUMP:?}.next" "${BACKUP_MANIFEST:?}.next"
    write_backup_index failed "$BACKUP_REASON"
    BACKUP_MODE_DONE=true
    echo "error: backup failed; $BACKUP_ERROR. No backup was kept." >&2
    exit 13
  fi
  if [ "$BACKUP_SCHEDULED" = true ]; then
    backup_prune
  fi
  write_backup_index idle '' success
  BACKUP_MODE_DONE=true
  _bm_bytes=$(wc -c <"$BACKUP_DUMP" | tr -d ' ')
  echo 'backup complete and verified'
  echo "  dump:     $BACKUP_DUMP ($(backup_human_size "$_bm_bytes"))"
  echo "  manifest: $BACKUP_MANIFEST"
  if [ "$BACKUP_SCHEDULED" = true ]; then
    if [ -n "$BACKUP_SET_KEEP" ]; then
      echo "  scheduled backups kept: $BACKUP_SET_KEEP; manual and pre-upgrade backups are never deleted"
    else
      echo '  no scheduled backup was deleted in this run, because the setting could not be read'
    fi
  fi
  master_key_reminder
  cloud_after_backup
  exit 0
}

# --- ./upgrade.sh --export-key FILE (D3) ------------------------------------
export_key_mode() {
  mode_require_install
  [ -n "$EXPORT_KEY_FILE" ] || usage
  _ek_parent=$(CDPATH= cd -- "$(dirname -- "$EXPORT_KEY_FILE")" 2>/dev/null && pwd -P) || {
    echo "error: key export refused; the directory of $EXPORT_KEY_FILE does not exist. Nothing was written." >&2
    exit 1
  }
  _ek_name=$(basename -- "$EXPORT_KEY_FILE")
  case "$_ek_name" in ''|.|..|/) echo 'error: key export refused; give a file name, not a directory. Nothing was written.' >&2; exit 1 ;; esac
  _ek_target="${_ek_parent%/}/$_ek_name"
  if [ -e "$_ek_target" ] || [ -L "$_ek_target" ]; then
    echo "error: key export refused; $_ek_target already exists. Choose a new file name. Nothing was written." >&2
    exit 1
  fi
  # The key must never sit beside the backups it unlocks, nor in the directory
  # the control plane exchanges files with the host.
  _ek_backups=$(CDPATH= cd -- "$BACKUP_DIR" 2>/dev/null && pwd -P) ||
    _ek_backups="$(CDPATH= cd -- "$(dirname -- "$BACKUP_DIR")" 2>/dev/null && pwd -P)/$(basename -- "$BACKUP_DIR")"
  _ek_state="$(CDPATH= cd -- "$DIR" && pwd -P)/upgrade-state"
  case "$_ek_target" in
    "$_ek_backups"|"$_ek_backups"/*)
      echo "error: key export refused; $_ek_target is inside the backups directory. A backup and its key must not be kept together. Nothing was written." >&2
      exit 1 ;;
    "$_ek_state"|"$_ek_state"/*)
      echo "error: key export refused; $_ek_target is inside upgrade-state. Choose a private location. Nothing was written." >&2
      exit 1 ;;
  esac
  umask 077
  _ek_tmp=$(mktemp "$_ek_parent/.tunnex-key.XXXXXX") || {
    echo "error: key export refused; $_ek_parent is not writable. Nothing was written." >&2
    exit 1
  }
  trap 'rm -f "${_ek_tmp:?}"' EXIT
  trap 'exit 130' INT TERM
  if ! compose exec -T api cat "$MASTER_KEY_PATH" >"$_ek_tmp" 2>/dev/null || [ ! -s "$_ek_tmp" ]; then
    echo "error: key export failed; the master key could not be read from the running API container. Start the control plane first ($(mode_compose_prefix) up -d). Nothing was written." >&2
    exit 1
  fi
  # noclobber: never replace a file that appeared since the check above.
  if ! (set -C; cat "$_ek_tmp" >"$_ek_target") 2>/dev/null; then
    echo "error: key export refused; $_ek_target could not be created or already exists. Nothing was written." >&2
    exit 1
  fi
  chmod 0600 "$_ek_target"
  echo "master key written to $_ek_target (mode 0600)"
  echo '  Move it off this server and keep it somewhere the backups are not.'
  echo '  Anyone who has this file and a backup can read every sealed secret.'
  echo '  The key does not change between backups; one copy is enough.'
  exit 0
}

# --- ./upgrade.sh --restore DUMP --manifest-file MANIFEST [--apply] (D4) ----
restore_refuse() {
  echo "error: ${DB_ACTION:-restore} refused; $*. Nothing was changed." >&2
  exit 13
}
# Single-quote a path for a command the operator will copy.
shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}
# H1: the dump is restored into a new database, which then takes the place of
# the live one. Only POSTGRES_DB and POSTGRES_USER from .env, checked against
# [A-Za-z0-9_], are ever written into SQL.
RESTORE_DB=
RESTORE_USER=
RESTORE_NEW_DB=
RESTORE_OLD_DB=
RESTORE_STAGE=
RESTORE_UNDO=
RESTORE_SAFETY_DUMP=
restore_psql() {
  compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username "$RESTORE_USER" --dbname postgres "$@"
}
restore_database_exists() {
  [ "$(restore_psql -At -c "SELECT 1 FROM pg_database WHERE datname = '$1'" 2>/dev/null)" = 1 ]
}
restore_drop_database() {
  restore_psql -c "DROP DATABASE IF EXISTS \"$1\"" >/dev/null 2>&1
}
# Renaming is the commit point. Both renames are one transaction: either the
# restored database is live, or nothing changed.
restore_swap() {
  restore_psql --single-transaction -f - >/dev/null 2>&1 <<SQL
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname IN ('$RESTORE_DB', '$RESTORE_NEW_DB') AND pid <> pg_backend_pid();
ALTER DATABASE "$RESTORE_DB" RENAME TO "$RESTORE_OLD_DB";
ALTER DATABASE "$RESTORE_NEW_DB" RENAME TO "$RESTORE_DB";
SQL
}
restore_committed() {
  BACKUP_SET_RESTORE_AT=$(backup_now)
  BACKUP_SET_RESTORE_DUMP=$(printf '%s' "${RESTORE_DUMP##*/}" | cut -c1-200)
  RESTORE_STAGE=committed
  # H2: the record is written at the commit, not after the health check.
  write_backup_index keep
}
restore_swap_back_help() {
  {
    echo "  The database from before the restore is kept as \"$RESTORE_OLD_DB\". To put it back:"
    echo "    $(mode_compose_prefix) stop api"
    echo "    $(mode_compose_prefix) exec -T postgres psql --username $RESTORE_USER --dbname postgres -c 'ALTER DATABASE \"$RESTORE_DB\" RENAME TO \"${RESTORE_DB}_failed_restore_${RESTORE_STAMP}\"'"
    echo "    $(mode_compose_prefix) exec -T postgres psql --username $RESTORE_USER --dbname postgres -c 'ALTER DATABASE \"$RESTORE_OLD_DB\" RENAME TO \"$RESTORE_DB\"'"
    echo "    $(mode_compose_prefix) up -d"
    [ -z "$RESTORE_UNDO" ] || echo "  The safety backup file restores the same state: $RESTORE_UNDO"
  } >&2
}
restore_mode_exit() {
  _rm_status=$?
  trap - EXIT
  # A signal can arrive inside a command whose output is discarded; what this
  # handler says must still reach the operator.
  exec 1>&7 2>&8
  backup_heartbeat_stop
  if [ "$RESTORE_STAGE" = safety ]; then
    # An interrupted safety backup is not a backup and not "running".
    [ "${BACKUP_INCOMPLETE:-false}" != true ] || rm -f "${BACKUP_DUMP:?}" 2>/dev/null || true
    rm -f "${BACKUP_DUMP:+${BACKUP_DUMP}.next}" "${BACKUP_MANIFEST:+${BACKUP_MANIFEST}.next}" 2>/dev/null || true
    write_backup_index failed backup_failed
  fi
  if [ "$RESTORE_STAGE" = swapping ]; then
    # Interrupted at the commit point: ask the database which side it is on.
    if restore_database_exists "$RESTORE_OLD_DB"; then
      restore_committed
      echo 'The restore was committed before it was interrupted. Start the control plane:' >&2
      echo "  $(mode_compose_prefix) up -d" >&2
      restore_swap_back_help
    else
      RESTORE_STAGE=created
    fi
  fi
  if [ "$RESTORE_STAGE" = external ]; then
    # D9: the restore runs in one transaction; an interrupted one is rolled
    # back by the server. The API stays stopped so that someone looks first.
    echo 'The restore into the external database was interrupted. It runs in one transaction, so the server rolls it back.' >&2
    echo "  The API stays stopped. Check the database, then start it: $(mode_compose_prefix) up -d" >&2
    [ -z "$RESTORE_UNDO" ] || echo "  The safety backup puts the state from before the restore back: $RESTORE_UNDO" >&2
  fi
  if [ "$RESTORE_STAGE" = created ]; then
    restore_drop_database "$RESTORE_NEW_DB" ||
      echo "warning: the unused database \"$RESTORE_NEW_DB\" could not be removed; drop it when the database is reachable" >&2
    RESTORE_STAGE=stopped
  fi
  if [ "$_rm_status" -ne 0 ] && [ "$RESTORE_STAGE" = stopped ] && [ "$RESTORE_API_RUNNING" = true ]; then
    compose start api >/dev/null 2>&1 || true
  fi
  backup_lock_release
  exit "$_rm_status"
}
# H8: backupctl runs in the API container when that works, and in a one-off
# container otherwise (API stopped or restarting). Sets RESTORE_VERIFY to
# ok, wrong_key, refused (the manifest does not verify) or unavailable (the
# check could not run at all), and RESTORE_API_EXEC when the API answered.
restore_verify() {
  RESTORE_API_EXEC=false
  _rv_status=1
  if [ "$RESTORE_API_RUNNING" = true ]; then
    _rv_status=0
    compose exec -T api backupctl verify --dump-sha256 "$1" <"$RESTORE_MANIFEST" >/dev/null 2>&1 || _rv_status=$?
    case "$_rv_status" in 0|2) RESTORE_API_EXEC=true ;; esac
  fi
  case "$_rv_status" in
    0|2) ;;
    *) _rv_status=0
       compose run --rm --no-deps --pull never -T --entrypoint backupctl api verify --dump-sha256 "$1" \
         <"$RESTORE_MANIFEST" >/dev/null 2>&1 || _rv_status=$? ;;
  esac
  case "$_rv_status" in
    0) RESTORE_VERIFY=ok ;;
    2) RESTORE_VERIFY=wrong_key ;;
    *) # Could backupctl run at all? Without arguments it prints its usage and exits 64.
       _rv_probe=0
       compose run --rm --no-deps --pull never -T --entrypoint backupctl api </dev/null >/dev/null 2>&1 || _rv_probe=$?
       if [ "$_rv_probe" -eq 64 ]; then RESTORE_VERIFY=refused; else RESTORE_VERIFY=unavailable; fi ;;
  esac
}
# BYODB-UX-1 D9: restore into the external database, with the API stopped.
# The API image's pg_restore (matching the server) reads the dump on its
# standard input; the password reaches it from .env through the environment,
# never a command line. Objects owned by the Tunnex role are cleared and the
# dump restored in one transaction. When that fails, the safety backup is
# restored the same way. Ends the restore mode.
restore_external() {
  _re_target=$(db_url_target "$(db_current_url)")
  echo "restoring into the external PostgreSQL server ($_re_target)"
  RESTORE_STAGE=external
  if ! db_restore_dump "$RESTORE_DUMP"; then
    if [ -n "$RESTORE_SAFETY_DUMP" ]; then
      echo 'error: restore failed; the dump could not be restored into the external database. The safety backup is being restored the same way.' >&2
      if db_restore_dump "$RESTORE_SAFETY_DUMP"; then
        RESTORE_STAGE=stopped
        echo "The database holds the state from before the restore again. $_rs_after" >&2
        exit 13
      fi
      RESTORE_STAGE=failed
      echo 'error: the safety backup could not be restored either. The API stays stopped.' >&2
      echo "  Look at the database server, then put the safety backup back: $RESTORE_UNDO" >&2
      exit 14
    fi
    RESTORE_STAGE=stopped
    echo "error: restore failed; the dump could not be restored into the external database. The restore runs in one transaction, so the database was not changed. $_rs_after" >&2
    exit 13
  fi
  restore_committed
  echo 'the external database holds the backup; starting the control plane'
  if ! compose_up -d --wait --wait-timeout 900 || ! healthcheck; then
    echo "error: the database was restored, but the control plane did not become healthy. Look at its log: $(mode_compose_prefix) logs --tail 100 api" >&2
    [ -z "$RESTORE_UNDO" ] || echo "  The safety backup puts the state from before the restore back: $RESTORE_UNDO" >&2
    exit 14
  fi
  echo 'restore complete; the control plane is healthy'
  echo 'Check next:'
  echo '  1. Sign in to the dashboard. Everyone signs in again.'
  echo '  2. Open Gateways. Each gateway reconnects on its own within a few minutes.'
  echo '  3. Keep the dump, its manifest and the master key until you have checked both.'
  if [ -n "$RESTORE_UNDO" ]; then
    echo 'The safety backup file is the way back. To undo this restore:'
    echo "  $RESTORE_UNDO"
  else
    echo 'No safety backup was taken; this restore cannot be undone.'
  fi
  exit 0
}
# The installation in $DIR is the one running here, and it is a plain one:
# App Access and Local Sharing keep a restore barrier and their own runners.
# Sets RESTORE_API_RUNNING. Shared by --restore and the BYODB-UX-1 modes.
restore_check_installation() {
  _rs_dir=$(CDPATH= cd -- "$DIR" && pwd -P)
  _rs_api=$(compose ps -a -q api 2>/dev/null | head -1) || _rs_api=
  [ -n "$_rs_api" ] ||
    restore_refuse "no control plane of this installation exists on this server (no api container for $DIR). Install or start it first"
  _rs_labels=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{.State.Running}}|{{range .Mounts}}{{if eq .Destination "/var/lib/tunnex/app-restore"}}barrier{{end}}{{end}}' "$_rs_api" 2>/dev/null) ||
    restore_refuse 'the control plane container could not be inspected'
  _rs_project=${_rs_labels%%|*}; _rs_rest=${_rs_labels#*|}
  _rs_found_dir=${_rs_rest%%|*}; _rs_rest=${_rs_rest#*|}
  _rs_running=${_rs_rest%%|*}; _rs_barrier=${_rs_rest#*|}
  # H9: an installation reached through a symbolic link is compared by its
  # physical path on both sides.
  _rs_found_real=$(CDPATH= cd -- "$_rs_found_dir" 2>/dev/null && pwd -P) || _rs_found_real=$_rs_found_dir
  [ "$_rs_found_real" = "$_rs_dir" ] && { [ -z "$PROJECT" ] || [ "$_rs_project" = "$PROJECT" ]; } ||
    restore_refuse "the control plane on this server belongs to another installation (Compose project $_rs_project), not to $DIR"
  # App Access and Local Sharing keep a restore barrier. The API container
  # itself says whether it mounts one, whatever path its labels carry.
  classify_existing_app_access "$PROJECT" "$_rs_dir" || restore_refuse 'the running installation could not be inspected'
  if [ "$AA_API_COUNT" -gt 0 ] || [ "$AA_PROXY_COUNT" -gt 0 ] || [ -f "$AA_OVERLAY" ] || [ "$LS_PROXY_COUNT" -gt 0 ] ||
     [ "$LS_INIT_COUNT" -gt 0 ] || [ "$LS_IN_COMPOSITION" = true ] || [ -f "$LS_OVERLAY" ] || [ -n "$_rs_barrier" ]; then
    [ -z "$DB_ACTION" ] ||
      restore_refuse 'App Access or Local Sharing is installed on this control plane, and this command does not recreate their composition yet. Contact support for a reviewed procedure'
    if [ "$AA_PROXY_COUNT" -eq 0 ] && [ ! -f "$AA_OVERLAY" ] &&
       { [ "$LS_PROXY_COUNT" -gt 0 ] || [ "$LS_INIT_COUNT" -gt 0 ] || [ "$LS_IN_COMPOSITION" = true ] || [ -f "$LS_OVERLAY" ]; }; then
      restore_refuse 'Local Sharing is installed, and its proxy credential must be revoked and issued again around a restore. Follow "Returning to the previous release" in deploy/beam/README.md'
    fi
    {
      echo 'error: restore refused; App Access is installed. Nothing was changed.'
      echo '  An App Access installation is restored with its own runner, which also renews browser authority.'
      echo '  Review the dry run, then add --apply:'
      echo "    python3 $(shell_quote "$DIR/app-access-restore.py") --docker-socket /run/docker.sock --project ${AA_PROJECT_FOUND:-${PROJECT:-${_rs_project:-tunnex}}} --directory $(shell_quote "$DIR") --compose-file $(shell_quote "$COMPOSE") --compose-file $(shell_quote "$AA_OVERLAY") --dump $(shell_quote "$RESTORE_DUMP") --manifest $(shell_quote "$RESTORE_MANIFEST") --operator NAME"
    } >&2
    exit 13
  fi
  RESTORE_API_RUNNING=false
  [ "$_rs_running" != true ] || RESTORE_API_RUNNING=true
}
restore_mode() {
  [ -n "$RESTORE_DUMP" ] && [ -n "$RESTORE_MANIFEST" ] || usage
  # 1. This directory is the installation, and it is the one that is running.
  [ "$ENV_FILE" = "$DIR/.env" ] && [ "$COMPOSE" = "$DIR/tunnex.yml" ] && [ -f "$ENV_FILE" ] && [ -f "$COMPOSE" ] ||
    restore_refuse "$DIR does not hold this installation's .env and tunnex.yml; run this from the installation directory or pass --directory"
  for _rs_file in "$RESTORE_DUMP" "$RESTORE_MANIFEST"; do
    [ -f "$_rs_file" ] && [ -r "$_rs_file" ] && [ -s "$_rs_file" ] ||
      restore_refuse "$_rs_file is missing, empty or not readable"
  done
  restore_check_installation
  # 2. Verify before anything is written. Key mismatch is exit 2.
  _rs_sha=$(file_sha256 "$RESTORE_DUMP")
  restore_verify "$_rs_sha"
  case "$RESTORE_VERIFY" in
    ok) ;;
    wrong_key)
      echo 'error: restore refused; this control plane does not hold the master key this backup was made with. Put the master key that belongs to the backup in place first (docs/backup-restore.md, "Restore on a new server"). Nothing was changed.' >&2
      exit 2 ;;
    refused) restore_refuse 'the manifest does not verify: it does not belong to this dump, it is damaged, or its schema is newer than this release' ;;
    *) restore_refuse "the check could not run: backupctl did not start in the API container or in a one-off container of its image. Look at $(mode_compose_prefix) ps and the API log" ;;
  esac
  _rs_external=false
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" != external ] || _rs_external=true
  if [ "$_rs_external" = false ]; then
    RESTORE_DB=$(dotenv_value POSTGRES_DB); RESTORE_DB=${RESTORE_DB:-tunnex}
    RESTORE_USER=$(dotenv_value POSTGRES_USER); RESTORE_USER=${RESTORE_USER:-tunnex}
    for _rs_id in "$RESTORE_DB" "$RESTORE_USER"; do
      case "$_rs_id" in
        *[!A-Za-z0-9_]*) restore_refuse 'POSTGRES_DB and POSTGRES_USER in .env may contain only letters, digits and underscores for this command' ;;
      esac
      [ "${#_rs_id}" -le 30 ] || restore_refuse 'POSTGRES_DB and POSTGRES_USER in .env are longer than 30 characters, which this command does not support'
    done
    database_verify_archive "$RESTORE_DUMP" >/dev/null 2>&1 ||
      restore_refuse "$RESTORE_DUMP is not a PostgreSQL archive this database can read, or the database is not running"
    restore_database_exists "$RESTORE_DB" ||
      restore_refuse "the database $RESTORE_DB (POSTGRES_DB in .env) was not found in the postgres service"
  else
    # BYODB-UX-1 D9: the archive is read by the API image's pg_restore, in the
    # running API or, when it is stopped, in a one-off container of its image.
    if [ "$RESTORE_API_RUNNING" = true ] &&
       compose exec -T api preflight --database-verify-archive <"$RESTORE_DUMP" >/dev/null 2>&1; then
      :
    elif compose run --rm --no-deps --pull never -T --entrypoint preflight api --database-verify-archive \
         <"$RESTORE_DUMP" >/dev/null 2>&1; then
      :
    else
      restore_refuse "$RESTORE_DUMP is not a PostgreSQL archive this release can read"
    fi
  fi
  echo 'backup verified: the manifest matches this dump and this control plane holds its master key'
  if [ "$APPLY" != true ]; then
    echo 'dry run: nothing was changed.'
    echo "  A restore replaces the whole database of the control plane in $DIR with this backup."
    # D9: the target is named; its credentials never are.
    [ "$_rs_external" = false ] ||
      echo "  Target: the external PostgreSQL server, $(db_url_target "$(db_current_url)")."
    echo '  Everything changed after the backup was taken is lost. The control plane is stopped while it runs.'
    echo '  With --apply the current database is backed up first, so the restore can be undone.'
    echo '  To restore, run the same command with --apply:'
    echo "    $(shell_quote "$DIR/upgrade.sh") --restore $(shell_quote "$RESTORE_DUMP") --manifest-file $(shell_quote "$RESTORE_MANIFEST") --apply"
    exit 0
  fi
  # D9: an external database is restored by the API image of a release that can.
  [ "$_rs_external" = false ] || db_supported ||
    restore_refuse 'this installation uses an external database, and its release cannot restore into one. Upgrade to a newer release first; the verification above has passed'
  backup_dir_ready || restore_refuse "the backups directory $BACKUP_DIR cannot be created or written; run this command as the user that owns it (usually root)"
  if ! backup_lock_acquire restore && ! restore_test_yield_acquire restore; then
    case "$BACKUP_LOCK_OWNER" in
      upgrade) restore_refuse 'an upgrade is running' ;;
      restore) restore_refuse 'another restore is running' ;;
      restore_test) restore_refuse 'a restore test is running and did not stop in time; try again in a few minutes' ;;
      *) restore_refuse 'a backup is running; try again when it has finished' ;;
    esac
  fi
  _rs_after='The API is being started again.'
  [ "$RESTORE_API_RUNNING" = true ] || _rs_after='The API stays stopped, as it was.'
  exec 7>&1 8>&2
  trap restore_mode_exit EXIT
  trap 'exit 130' INT TERM
  # D13: a restore can be undone. Before anything is stopped or written, the
  # current database is backed up and verified like any other backup.
  if [ "$RESTORE_SAFETY_BACKUP" = true ]; then
    [ "$RESTORE_API_EXEC" = true ] ||
      restore_refuse 'the API is not running (it is stopped or restarting), so the current database cannot be backed up first: the backup manifest is written by the running API. If the API can be started, start it and run this again. If it cannot, or the current database is not worth keeping (a new server), --no-safety-backup is the way; no way back is kept then'
    echo 'backing up the current database first, so this restore can be undone'
    RESTORE_STAGE=safety
    backup_prepare prerestore
    write_backup_index running
    if ! backup_run pre-restore; then
      rm -f "${BACKUP_DUMP:?}" "${BACKUP_DUMP:?}.next" "${BACKUP_MANIFEST:?}.next"
      write_backup_index failed "$BACKUP_REASON"
      RESTORE_STAGE=
      restore_refuse "the safety backup of the current database failed ($BACKUP_ERROR). If that database is broken and cannot be backed up at all, add --no-safety-backup; no way back is kept then"
    fi
    write_backup_index idle '' success
    RESTORE_STAGE=
    RESTORE_SAFETY_DUMP=$BACKUP_DUMP
    RESTORE_UNDO="$(shell_quote "$DIR/upgrade.sh") --restore $(shell_quote "$BACKUP_DUMP") --manifest-file $(shell_quote "$BACKUP_MANIFEST") --apply"
    echo "  safety backup: $BACKUP_DUMP"
    echo '  To put the current state back after this restore:'
    echo "    $RESTORE_UNDO"
  else
    echo 'no safety backup was taken (--no-safety-backup): no way back to the current database is kept'
  fi
  RESTORE_STAMP=$(date -u '+%Y%m%dt%H%M%Sz')
  RESTORE_NEW_DB="${RESTORE_DB}_restore_${RESTORE_STAMP}"
  RESTORE_OLD_DB="${RESTORE_DB}_before_restore_${RESTORE_STAMP}"
  # 3. Stop the only service that writes the database. The stage is set first,
  # so a stop that half fails is undone too.
  echo 'stopping the control plane API'
  RESTORE_STAGE=stopped
  compose stop api
  [ "$(file_sha256 "$RESTORE_DUMP")" = "$_rs_sha" ] || {
    echo "error: restore stopped; the dump changed after it was verified. The database was not changed. $_rs_after" >&2
    exit 13
  }
  [ "$_rs_external" = false ] || restore_external
  # 4. Restore into a new, empty database with the live one's owner, encoding
  # and locale. The live database is not touched: a dump older than the
  # running schema restores cleanly, because nothing of the newer schema is there.
  echo "restoring into a new database ($RESTORE_NEW_DB)"
  RESTORE_STAGE=created
  if ! restore_psql -f - >/dev/null 2>&1 <<SQL
SELECT format('CREATE DATABASE %I OWNER %I TEMPLATE template0 ENCODING %L LC_COLLATE %L LC_CTYPE %L',
              '$RESTORE_NEW_DB', pg_get_userbyid(datdba), pg_encoding_to_char(encoding), datcollate, datctype)
  FROM pg_database WHERE datname = '$RESTORE_DB' \gexec
SQL
  then
    echo "error: restore failed; the new database could not be created. The database was not changed. $_rs_after" >&2
    exit 13
  fi
  if ! compose exec -T postgres pg_restore --no-owner --single-transaction --exit-on-error \
       --username "$RESTORE_USER" --dbname "$RESTORE_NEW_DB" <"$RESTORE_DUMP" >/dev/null; then
    echo "error: restore failed; the dump could not be restored into the new database, which is being removed. The database was not changed. $_rs_after" >&2
    exit 13
  fi
  # 5. The commit: the restored database takes the live name.
  RESTORE_STAGE=swapping
  if ! restore_swap && ! restore_database_exists "$RESTORE_OLD_DB"; then
    RESTORE_STAGE=created
    echo "error: restore failed; the restored database could not take the place of the live one (is something else connected to it?). The database was not changed. $_rs_after" >&2
    exit 13
  fi
  restore_committed
  # 6. Start the stack. The API migrates the restored schema forward when it starts.
  echo 'the restored database is live; starting the control plane'
  if ! compose_up -d --wait --wait-timeout 900 || ! healthcheck; then
    echo "error: the database was restored, but the control plane did not become healthy. Look at its log: $(mode_compose_prefix) logs --tail 100 api" >&2
    restore_swap_back_help
    exit 14
  fi
  if restore_drop_database "$RESTORE_OLD_DB"; then
    _rs_old_note="The database from before the restore was removed from the server."
  else
    _rs_old_note="The database from before the restore could not be removed; it is \"$RESTORE_OLD_DB\" in the postgres service."
    echo "warning: $_rs_old_note Drop it when you no longer need it." >&2
  fi
  echo 'restore complete; the control plane is healthy'
  echo 'Check next:'
  echo '  1. Sign in to the dashboard. Everyone signs in again.'
  echo '  2. Open Gateways. Each gateway reconnects on its own within a few minutes.'
  echo '  3. Keep the dump, its manifest and the master key until you have checked both.'
  echo "$_rs_old_note"
  if [ -n "$RESTORE_UNDO" ]; then
    echo 'The safety backup file is the way back. To undo this restore:'
    echo "  $RESTORE_UNDO"
  else
    echo 'No safety backup was taken; this restore cannot be undone.'
  fi
  exit 0
}

# --- BYODB-UX-1: --database-url-file (D8) and --move-database (D10) --------
# Both change which database the control plane uses. A new URL is checked by
# the installed release's database check before anything is written; the URL
# reaches containers through the environment, never a command line or a log.
DB_ACTION=
DB_CA_PATH=/etc/tunnex/database-tls/ca.crt
DB_NEW_URL=
DB_NEW_TLS=
DB_CHECK_TLS=
DB_CUR_TLS=
DB_STAGE=
DB_DONE=false
DB_STOPPED=
DB_ENV_PREVIOUS=
DB_FINAL_DUMP=
DB_CA_STAGED=false
DB_CA_SWAPPED=false
DB_UP_TIMEOUT=900
db_supported() { grep -Fq 'preflight --database-check' "$COMPOSE" 2>/dev/null; }
db_strip_quotes() { _dsq=${1#\'}; printf '%s\n' "${_dsq%\'}"; }
db_current_url() { db_strip_quotes "$(dotenv_value TUNNEX_DATABASE_URL)"; }
db_url_param() {
  case "$1" in *\?*) ;; *) return 0 ;; esac
  _dup=${1#*\?}; _dup=${_dup%%#*}
  printf '%s\n' "$_dup" | tr '&' '\n' | sed -n "s/^$2=//p" | head -1
}
db_url_path() { printf '%s\n' "$1" | sed -e 's/%2[Ff]/\//g' -e 's/%2[Ee]/./g' -e 's/%2[Dd]/-/g' -e 's/%5[Ff]/_/g'; }
# "host H, database D": nothing left of the last @ and no parameter is printed.
db_url_target() {
  _dut=${1#*://}; _dut=${_dut%%\?*}; _dut=${_dut%%#*}
  case "$_dut" in *@*) _dut=${_dut##*@} ;; esac
  _dut_host=${_dut%%/*}; _dut_db=
  case "$_dut" in */*) _dut_db=${_dut#*/} ;; esac
  printf 'host %s, database %s\n' "${_dut_host:-unknown}" "${_dut_db:-(the user name)}"
}
# Sets DB_NEW_URL to the URL with sslrootcert naming the mounted CA, or refuses
# when it names another file.
db_url_with_ca() {
  _dwc=$(db_url_param "$1" sslrootcert)
  if [ -n "$_dwc" ]; then
    _dwc=$(db_url_path "$_dwc")
    [ "$_dwc" = "$DB_CA_PATH" ] ||
      restore_refuse "the URL names sslrootcert=$_dwc, but the CA certificate is mounted at $DB_CA_PATH. Change sslrootcert in the URL file to $DB_CA_PATH, or remove it"
    DB_NEW_URL=$1
    return 0
  fi
  case "$1" in
    *\#*) restore_refuse 'the URL ends with a #fragment, which PostgreSQL does not use; remove it' ;;
    *\?*) DB_NEW_URL="$1&sslrootcert=$DB_CA_PATH" ;;
    *) DB_NEW_URL="$1?sslrootcert=$DB_CA_PATH" ;;
  esac
}
# The install is this directory's, running here, plain, and on a release that
# can do this. Sets RESTORE_API_RUNNING.
db_check_installation() {
  [ "$ENV_FILE" = "$DIR/.env" ] && [ "$COMPOSE" = "$DIR/tunnex.yml" ] && [ -f "$ENV_FILE" ] && [ -f "$COMPOSE" ] ||
    restore_refuse "$DIR does not hold this installation's .env and tunnex.yml; run this from the installation directory or pass --directory"
  restore_check_installation
  db_supported ||
    restore_refuse "the installed release ($(dotenv_value TUNNEX_RELEASE_VERSION)) cannot do this. Upgrade to a newer release first"
  db_clear_stale_previous
}
# Reads --database-url-file and --database-ca-file into DB_NEW_URL and
# DB_NEW_TLS (the TLS source the new URL needs).
db_read_inputs() {
  [ -f "$DB_NEW_URL_FILE" ] && [ -r "$DB_NEW_URL_FILE" ] && [ -s "$DB_NEW_URL_FILE" ] ||
    restore_refuse "the URL file $DB_NEW_URL_FILE is missing, empty or not readable"
  DB_NEW_URL=$(cat "$DB_NEW_URL_FILE")
  case "$DB_NEW_URL" in postgres://*|postgresql://*) ;; *)
    restore_refuse "$DB_NEW_URL_FILE does not hold a PostgreSQL connection URL (postgres://...)" ;; esac
  case "$DB_NEW_URL" in *"'"*|*'\'*|*"
"*|*"$(printf '\r')"*) restore_refuse 'the URL contains a quote, a backslash or a line break; percent-encode them' ;; esac
  DB_CUR_TLS=$(dotenv_value TUNNEX_DATABASE_TLS_SOURCE)
  DB_CUR_TLS=${DB_CUR_TLS:-tunnex_database_tls}
  DB_NEW_TLS=$DB_CUR_TLS
  if [ -n "$DB_NEW_CA_FILE" ]; then
    [ -f "$DB_NEW_CA_FILE" ] && [ -r "$DB_NEW_CA_FILE" ] && [ "$(wc -c <"$DB_NEW_CA_FILE" | tr -d ' ')" -le 1048576 ] &&
      grep -q -- '-----BEGIN CERTIFICATE-----' "$DB_NEW_CA_FILE" ||
      restore_refuse "$DB_NEW_CA_FILE is not readable, is larger than 1 MB, or holds no PEM certificate (-----BEGIN CERTIFICATE-----)"
    db_url_with_ca "$DB_NEW_URL"
    DB_NEW_TLS=./database-tls
  elif [ "$DB_NEW_TLS" = ./database-tls ]; then
    # The CA copied at installation stays; the new URL names it too.
    db_url_with_ca "$DB_NEW_URL"
  fi
  DB_CHECK_TLS=$DB_NEW_TLS
}
# A new CA is staged in database-tls.next, readable only by the API user, and
# checked from there. It takes the place of database-tls only with --apply.
db_stage_ca() {
  [ -n "$DB_NEW_CA_FILE" ] || return 0
  db_rm_tree "${DIR:?}/database-tls.next"
  DB_CA_STAGED=true
  # Docker Desktop and Colima (macOS and Windows hosts) read bind mounts as the
  # host user; there the public certificate is readable by everyone instead.
  # Decided by the host kernel, not TUNNEX_PORTABLE_CONTROL_PLANE: the
  # installer also sets that on Linux when the gateway runs on another host.
  _dsc_file=0400 _dsc_dir=0500
  case "${TUNNEX_HOST_KERNEL:-$(uname -s)}" in
    Darwin|MINGW*|MSYS*|CYGWIN*) _dsc_file=0444 _dsc_dir=0555 ;;
  esac
  (umask 077 && mkdir "$DIR/database-tls.next" && cp "$DB_NEW_CA_FILE" "$DIR/database-tls.next/ca.crt" &&
    chmod "$_dsc_file" "$DIR/database-tls.next/ca.crt" && chmod "$_dsc_dir" "$DIR/database-tls.next") ||
    restore_refuse "the CA certificate could not be copied into $DIR"
  [ "$_dsc_file" = 0444 ] || chown -R 10001:10001 "$DIR/database-tls.next" 2>/dev/null ||
    restore_refuse 'the CA certificate could not be given to the API user (UID 10001); run this as root'
  DB_CHECK_TLS=./database-tls.next
}
# The swap is marked before its first move, so an interruption between the
# two moves is undone too: database-tls.previous, when there is one, is the
# CA that was in use.
DB_CA_HAD_PREVIOUS=false
# The CA directories are read-only (0500) by design; make them removable first.
db_rm_tree() { [ ! -e "$1" ] || { chmod -R u+w "$1" 2>/dev/null || true; rm -rf "$1"; }; }
db_ca_swap_in() {
  [ "$DB_CA_STAGED" = true ] || return 0
  db_rm_tree "${DIR:?}/database-tls.previous"
  DB_CA_HAD_PREVIOUS=false
  [ ! -e "$DIR/database-tls" ] || DB_CA_HAD_PREVIOUS=true
  DB_CA_SWAPPED=true
  [ "$DB_CA_HAD_PREVIOUS" = false ] || mv "$DIR/database-tls" "$DIR/database-tls.previous"
  mv "$DIR/database-tls.next" "$DIR/database-tls"
  DB_CA_STAGED=false
}
db_ca_swap_back() {
  [ "$DB_CA_SWAPPED" = true ] || return 0
  if [ -e "$DIR/database-tls.previous" ]; then
    db_rm_tree "${DIR:?}/database-tls"
    mv "$DIR/database-tls.previous" "$DIR/database-tls"
  elif [ "$DB_CA_HAD_PREVIOUS" = false ]; then
    db_rm_tree "${DIR:?}/database-tls"
  fi
  DB_CA_SWAPPED=false
}
# db_preflight FLAG URL TLS_SOURCE: the installed API image's preflight
# against URL, in a one-off container that is removed again.
db_preflight() {
  (
    TUNNEX_DATABASE_URL=$2 TUNNEX_DATABASE_TLS_SOURCE=$3
    export TUNNEX_DATABASE_URL TUNNEX_DATABASE_TLS_SOURCE
    compose run --rm --no-deps --pull never -T --entrypoint preflight api "$1" </dev/null
  )
}
# db_restore_dump DUMP [URL TLS_SOURCE]: preflight --database-restore with the
# dump on standard input; the installed URL when none is given.
db_restore_dump() {
  (
    if [ -n "${2:-}" ]; then
      TUNNEX_DATABASE_URL=$2 TUNNEX_DATABASE_TLS_SOURCE=$3
      export TUNNEX_DATABASE_URL TUNNEX_DATABASE_TLS_SOURCE
    fi
    compose run --rm --no-deps --pull never -T --entrypoint sh api \
      -c 'cat >/tmp/tunnex-restore.dump && exec preflight --database-restore /tmp/tunnex-restore.dump' <"$1"
  )
}
# db_env_next: $ENV_FILE.next from $ENV_FILE, readable only by its owner. Keys
# in DBE_SET take the value of DBV_<key> from the environment (so no value is
# ever an argument); keys in DBE_DEL are removed. db_env_commit swaps it in.
db_env_next() {
  (
    umask 077
    awk -v set="$DBE_SET" -v del="$DBE_DEL" '
      BEGIN { n = split(set, s, " "); for (i = 1; i <= n; i++) want[s[i]] = 1
              n = split(del, d, " "); for (i = 1; i <= n; i++) drop[d[i]] = 1 }
      { k = $0; sub(/=.*/, "", k) }
      k in drop { next }
      k in want { if (!(k in done)) print k "=" ENVIRON["DBV_" k]; done[k] = 1; next }
      { print }
      END { for (k in want) if (!(k in done)) print k "=" ENVIRON["DBV_" k] }
    ' "$ENV_FILE" >"$ENV_FILE.next" && chmod 0600 "$ENV_FILE.next"
  ) || { rm -f "$ENV_FILE.next"; restore_refuse "$ENV_FILE could not be prepared"; }
}
db_env_commit() { mv "$ENV_FILE.next" "$ENV_FILE"; }
# db_profiles_swap LIST FROM TO: the COMPOSE_PROFILES list with FROM replaced
# by TO, TO present once, and the other profiles kept in their order.
db_profiles_swap() {
  _dps_out= _dps_seen=false _dps_ifs=$IFS
  IFS=,
  for _dps_p in $1; do
    [ -n "$_dps_p" ] || continue
    [ "$_dps_p" != "$2" ] || _dps_p=$3
    if [ "$_dps_p" = "$3" ]; then
      [ "$_dps_seen" = false ] || continue
      _dps_seen=true
    fi
    _dps_out="${_dps_out:+$_dps_out,}$_dps_p"
  done
  IFS=$_dps_ifs
  [ "$_dps_seen" = true ] || _dps_out="$3${_dps_out:+,$_dps_out}"
  printf '%s\n' "$_dps_out"
}
# The previous .env, which holds the previous URL, is kept until the new one is
# healthy and then deleted.
db_env_keep_previous() {
  DB_ENV_PREVIOUS="$DIR/.env.database-previous"
  (umask 077 && cp "$ENV_FILE" "$DB_ENV_PREVIOUS" && chmod 0600 "$DB_ENV_PREVIOUS") ||
    restore_refuse "a copy of $ENV_FILE could not be kept"
}
# --- The AI egress policy protects the control plane's database by name. It
# must name the database in use: "postgres" for the bundled one, the server's
# host for an external one. ai-egress reads the file only at start, through a
# single-file bind mount, so a changed file needs ai-egress recreated.
DB_POLICY=
DB_POLICY_PREVIOUS=
DB_POLICY_CHANGED=false
# db_url_host URL: the lowercase host of a PostgreSQL URL, nothing else.
db_url_host() {
  _duh=${1#*://}; _duh=${_duh%%/*}; _duh=${_duh%%\?*}; _duh=${_duh##*@}
  case "$_duh" in
    \[*\]*) _duh=${_duh#\[}; _duh=${_duh%%\]*}; case "$_duh" in ''|*[![:xdigit:].:]*) return 1 ;; esac ;;
    *) _duh=${_duh%%:*}; case "$_duh" in ''|*[![:alnum:].-]*) return 1 ;; esac ;;
  esac
  printf '%s\n' "$_duh" | tr '[:upper:]' '[:lower:]'
}
db_policy_file() {
  grep -Fq 'ai-egress' "$COMPOSE" 2>/dev/null || return 1
  _dpf=$(dotenv_value TUNNEX_AI_CUSTOM_ENDPOINTS_FILE)
  case "$_dpf" in /*) ;; '') _dpf="$DIR/ai-egress-policy.json" ;; *) return 1 ;; esac
  [ -f "$_dpf" ] || return 1
  printf '%s\n' "$_dpf"
}
# db_policy_rewrite FILE OLD NEW: FILE with OLD removed from protected_hosts
# and NEW added once. Everything else is kept as it is. Fails when the file
# has no protected_hosts list it can read.
db_policy_rewrite() {
  awk -v old="$2" -v new="$3" '
    { text = text (NR > 1 ? "\n" : "") $0 }
    END {
      start = match(text, /"protected_hosts"[ \t\r\n]*:[ \t\r\n]*\[/)
      if (!start) exit 3
      head = substr(text, 1, RSTART + RLENGTH - 1); rest = substr(text, RSTART + RLENGTH)
      close_at = index(rest, "]"); if (!close_at) exit 3
      list = substr(rest, 1, close_at - 1); tail = substr(rest, close_at)
      n = split(list, items, ","); out = ""; seen = 0
      fixed["api"]; fixed["bifrost"]; fixed["redis"]; fixed["web"]; fixed["nginx"]; fixed["caddy"]; fixed["ai-egress"]
      for (i = 1; i <= n; i++) {
        item = items[i]; gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", item)
        if (item == "") continue
        if (item !~ /^"[^"\\]*"$/) exit 3
        name = tolower(substr(item, 2, length(item) - 2))
        if (name == old && !(name in fixed)) continue
        if (name == new) { if (seen) continue; seen = 1 }
        out = out (out == "" ? "" : ",") item
      }
      if (!seen) out = out (out == "" ? "" : ",") "\"" new "\""
      printf "%s%s%s\n", head, out, tail
    }' "$1"
}
# db_policy_prepare OLD NEW: stage the policy for NEW next to it. Nothing is
# staged when there is no AI stack or the host does not change.
db_policy_prepare() {
  DB_POLICY_CHANGED=false
  [ "$1" != "$2" ] || return 0
  DB_POLICY=$(db_policy_file) || { DB_POLICY=; return 0; }
  (umask 022 && db_policy_rewrite "$DB_POLICY" "$1" "$2" >"$DB_POLICY.database-next" &&
    chmod 0644 "$DB_POLICY.database-next") || {
    rm -f "$DB_POLICY.database-next"
    restore_refuse "the AI egress policy $DB_POLICY has no protected_hosts list this command can update; restore it from the installation first"
  }
  DB_POLICY_CHANGED=true
}
# Swapped in together with .env; the previous file is kept until healthy.
db_policy_commit() {
  [ "$DB_POLICY_CHANGED" = true ] || return 0
  DB_POLICY_PREVIOUS="$DB_POLICY.database-previous"
  cp -p "$DB_POLICY" "$DB_POLICY_PREVIOUS"
  mv "$DB_POLICY.database-next" "$DB_POLICY"
}
db_policy_put_back() {
  [ -n "$DB_POLICY_PREVIOUS" ] && [ -f "$DB_POLICY_PREVIOUS" ] || return 0
  mv "$DB_POLICY_PREVIOUS" "$DB_POLICY"
  DB_POLICY_PREVIOUS=
  db_egress_recreate >/dev/null 2>&1 || true
}
db_egress_recreate() {
  [ "$DB_POLICY_CHANGED" = true ] || return 0
  echo 'starting the AI egress proxy again with the protected database host'
  compose up -d --no-deps --force-recreate --wait --wait-timeout 300 ai-egress
}
db_env_put_back() {
  [ -n "$DB_ENV_PREVIOUS" ] && [ -f "$DB_ENV_PREVIOUS" ] || return 1
  mv "$DB_ENV_PREVIOUS" "$ENV_FILE"
  DB_ENV_PREVIOUS=
  db_ca_swap_back
  db_policy_put_back
}
db_env_forget_previous() {
  [ -z "$DB_ENV_PREVIOUS" ] || rm -f "$DB_ENV_PREVIOUS"
  DB_ENV_PREVIOUS=
  db_rm_tree "${DIR:?}/database-tls.previous"
  [ -z "$DB_POLICY_PREVIOUS" ] || rm -f "$DB_POLICY_PREVIOUS"
  DB_POLICY_PREVIOUS=
}
db_lock() {
  backup_dir_ready || restore_refuse "the backups directory $BACKUP_DIR cannot be created or written; run this command as the user that owns it (usually root)"
  if ! backup_lock_acquire restore && ! restore_test_yield_acquire restore; then
    case "$BACKUP_LOCK_OWNER" in
      upgrade) restore_refuse 'an upgrade is running' ;;
      restore) restore_refuse 'a restore or another database change is running' ;;
      restore_test) restore_refuse 'a restore test is running and did not stop in time; try again in a few minutes' ;;
      *) restore_refuse 'a backup is running; try again when it has finished' ;;
    esac
  fi
}
# db_backup NOTE: a verified backup before the change, kept like a manual one.
db_backup() {
  echo 'taking a verified backup first'
  DB_STAGE=backup
  backup_prepare manual
  write_backup_index running
  if ! backup_run "$1"; then
    rm -f "${BACKUP_DUMP:?}" "${BACKUP_DUMP:?}.next" "${BACKUP_MANIFEST:?}.next"
    write_backup_index failed "$BACKUP_REASON"
    DB_STAGE=
    restore_refuse "the backup failed ($BACKUP_ERROR)"
  fi
  write_backup_index idle '' success
  DB_STAGE=
  echo "  backup: $BACKUP_DUMP"
}
db_stop() {
  DB_STOPPED="$*"
  DB_STAGE=stopped
  compose stop "$@"
}
db_start_all() { compose_up -d --wait --wait-timeout "$DB_UP_TIMEOUT" && healthcheck; }
db_mode_exit() {
  _dme_status=$?
  trap - EXIT
  exec 1>&7 2>&8
  backup_heartbeat_stop
  if [ "$DB_DONE" != true ]; then
    if [ "$DB_STAGE" = backup ]; then
      [ "${BACKUP_INCOMPLETE:-false}" != true ] || rm -f "${BACKUP_DUMP:?}" 2>/dev/null || true
      rm -f "${BACKUP_DUMP:+${BACKUP_DUMP}.next}" "${BACKUP_MANIFEST:+${BACKUP_MANIFEST}.next}" 2>/dev/null || true
      write_backup_index failed backup_failed
    elif [ "$DB_STAGE" = switched ]; then
      # Interrupted after the switch: the previous configuration comes back.
      if db_env_put_back; then
        echo 'The previous database configuration was put back; starting the control plane with it.' >&2
        db_start_all >/dev/null 2>&1 || echo "  It did not become healthy. Look at: $(mode_compose_prefix) logs --tail 100 api" >&2
      fi
    elif [ "$DB_STAGE" = stopped ] && [ -n "$DB_STOPPED" ]; then
      # shellcheck disable=SC2086
      compose start $DB_STOPPED >/dev/null 2>&1 || true
    fi
  fi
  [ "$DB_CA_STAGED" != true ] || db_rm_tree "${DIR:?}/database-tls.next"
  rm -f "${ENV_FILE:?}.next" 2>/dev/null || true
  [ -z "$DB_FINAL_DUMP" ] || rm -f "$DB_FINAL_DUMP" 2>/dev/null || true
  [ -z "$DB_BACK_DUMP" ] || rm -f "$DB_BACK_DUMP" 2>/dev/null || true
  [ -z "$DB_POLICY" ] || rm -f "$DB_POLICY.database-next" 2>/dev/null || true
  # A copy of the previous configuration stays only while it can still be put back.
  [ -z "$DB_ENV_PREVIOUS" ] || [ "$DB_STAGE" = switched ] || rm -f "$DB_ENV_PREVIOUS" 2>/dev/null || true
  backup_lock_release
  exit "$_dme_status"
}
db_begin() {
  exec 7>&1 8>&2
  trap db_mode_exit EXIT
  trap 'exit 130' INT TERM
}
# D8: the new URL must reach this installation's own database. JSON from
# preflight --database-identity --json: {"empty":bool,"schema_version":N,"installation_id":"...","server_version_num":N}.
db_json_field() { printf '%s\n' "$1" | tr -d '\n' | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\).*/\1/p"; }
db_identity() { # URL TLS_SOURCE -> DB_ID_EMPTY DB_ID_SCHEMA DB_ID_INSTALLATION
  DB_ID_JSON=$( (
    TUNNEX_DATABASE_URL=$1 TUNNEX_DATABASE_TLS_SOURCE=$2
    export TUNNEX_DATABASE_URL TUNNEX_DATABASE_TLS_SOURCE
    compose run --rm --no-deps --pull never -T --entrypoint preflight api --database-identity --json </dev/null
  ) ) || return 1
  DB_ID_EMPTY=$(db_json_field "$DB_ID_JSON" empty)
  DB_ID_SCHEMA=$(db_json_field "$DB_ID_JSON" schema_version)
  DB_ID_INSTALLATION=$(db_json_field "$DB_ID_JSON" installation_id)
  DB_ID_SERVER_VERSION=$(db_json_field "$DB_ID_JSON" server_version_num)
  case "$DB_ID_EMPTY" in true|false) ;; *) return 1 ;; esac
}
# A dump restores into the same or a newer PostgreSQL major version, never an
# older one. Refuses carrying the external data back into an older bundled
# PostgreSQL; when either version cannot be read, the restore itself decides.
db_check_back_versions() {
  _dbv_tls=$(dotenv_value TUNNEX_DATABASE_TLS_SOURCE); _dbv_tls=${_dbv_tls:-tunnex_database_tls}
  db_identity "$(db_current_url)" "$_dbv_tls" >/dev/null 2>&1 || return 0
  case "$DB_ID_SERVER_VERSION" in ''|*[!0-9]*) return 0 ;; esac
  _dbv_ext=$((DB_ID_SERVER_VERSION / 10000))
  _dbv_bundled=$(compose run --rm --no-deps --pull never -T --entrypoint cat postgres /var/lib/postgresql/data/PG_VERSION </dev/null 2>/dev/null | tr -d '[:space:]') || return 0
  case "$_dbv_bundled" in ''|*[!0-9]*) return 0 ;; esac
  [ "$_dbv_ext" -le "$_dbv_bundled" ] ||
    restore_refuse "the external database runs PostgreSQL $_dbv_ext and the bundled database PostgreSQL $_dbv_bundled; a dump cannot be restored into an older major version, so the data cannot be carried back. Return with --discard-changes-since-move to use the bundled database as it was at the move, or keep the external database"
}
# "host:port/database" of a URL, credentials and parameters left out, host in
# lower case, port 5432 when the URL names none.
db_url_endpoint() {
  _due=${1#*://}; _due=${_due%%\?*}; _due=${_due%%#*}
  case "$_due" in *@*) _due=${_due##*@} ;; esac
  _due_hp=${_due%%/*}; _due_db=
  case "$_due" in */*) _due_db=${_due#*/} ;; esac
  case "$_due_hp" in
    \[*\]:*|[!\[]*:*) ;;
    *) _due_hp="$_due_hp:5432" ;;
  esac
  printf '%s/%s\n' "$(printf '%s' "$_due_hp" | tr '[:upper:]' '[:lower:]')" "$(db_url_path "$_due_db")"
}
db_check_same_installation() {
  if ! db_identity "$(db_current_url)" "$DB_CUR_TLS"; then
    # A password or user changed at the provider first leaves the URL in use unable to sign in. The new
    # URL then names the same host, port and database, so it is the same database; it must still hold
    # an installation. Any other change needs the identity of the database in use.
    [ "$(db_url_endpoint "$(db_current_url)")" = "$(db_url_endpoint "$DB_NEW_URL")" ] ||
      restore_refuse 'the identity of the database in use could not be read (the reason is above). If its password was changed at the provider, the new URL must name the same host, port and database'
    db_identity "$DB_NEW_URL" "$DB_CHECK_TLS" ||
      restore_refuse 'the identity of the database behind the new URL could not be read (the reason is above)'
    [ "$DB_ID_EMPTY" = false ] && [ -n "$DB_ID_INSTALLATION" ] ||
      restore_refuse 'the new URL reaches an empty database, not the one this control plane uses'
    echo 'the URL in use no longer connects; the new URL names the same host, port and database and reaches an installation'
    return 0
  fi
  _dsi_schema=$DB_ID_SCHEMA _dsi_installation=$DB_ID_INSTALLATION
  db_identity "$DB_NEW_URL" "$DB_CHECK_TLS" ||
    restore_refuse 'the identity of the database behind the new URL could not be read (the reason is above)'
  [ "$DB_ID_EMPTY" = false ] ||
    restore_refuse 'the new URL reaches an empty database, not the one this control plane uses. A new URL must reach the same database (a new password or user, a new host name for the same server). To move to another database, restore a backup into it'
  [ -n "$_dsi_installation" ] && [ "$DB_ID_INSTALLATION" = "$_dsi_installation" ] ||
    restore_refuse 'the new URL reaches the database of another installation, not the one this control plane uses'
  [ "$DB_ID_SCHEMA" = "$_dsi_schema" ] ||
    restore_refuse "the new URL reaches a copy of this installation at schema version ${DB_ID_SCHEMA:-unknown}, but the database in use is at ${_dsi_schema:-unknown}; it is not the same database"
  echo 'the new URL reaches the database this control plane uses (same installation and schema version)'
}
# A run that was killed can leave the previous configuration, which holds the
# previous URL. It is removed once the configuration in use is healthy.
db_clear_stale_previous() {
  _dcs_policy=$(db_policy_file 2>/dev/null) || _dcs_policy=
  _dcs_found=
  for _dcs in "$DIR/.env.database-previous" "$DIR/database-tls.previous" ${_dcs_policy:+"$_dcs_policy.database-previous"}; do
    [ ! -e "$_dcs" ] || _dcs_found="$_dcs_found $_dcs"
  done
  [ -n "$_dcs_found" ] || return 0
  [ "$RESTORE_API_RUNNING" = true ] && healthcheck ||
    restore_refuse "an interrupted database change left the previous configuration in$_dcs_found, and the control plane is not healthy now. Compare it with $ENV_FILE, keep the one that works, delete the other, then run this again"
  for _dcs in $_dcs_found; do db_rm_tree "$_dcs"; done
  echo "an interrupted database change had left the previous configuration behind; the configuration in use is healthy, so it was deleted:$_dcs_found"
}
db_check_target() {
  echo "checking $(db_url_target "$DB_NEW_URL") with the database check of the installed release"
  db_preflight --database-check "$DB_NEW_URL" "$DB_CHECK_TLS" ||
    restore_refuse 'the new URL did not pass the database check (the reason is above)'
  echo 'database check passed: TLS verified, supported version, writable primary, privileges, pooling and connections'
}

# --- ./upgrade.sh --database-url-file FILE [--database-ca-file CA] [--apply] (D8)
rotate_database_mode() {
  DB_ACTION='database URL change'
  db_check_installation
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" = external ] ||
    restore_refuse 'this installation uses the bundled database, whose password the installation manages. To move onto your own PostgreSQL, use --move-database'
  db_read_inputs
  [ "$DB_NEW_URL" != "$(db_current_url)" ] || [ -n "$DB_NEW_CA_FILE" ] ||
    restore_refuse "$DB_NEW_URL_FILE holds the URL that is already in use"
  _rd_host=$(db_url_host "$DB_NEW_URL") || restore_refuse 'the host of the new URL could not be read'
  db_begin
  db_stage_ca
  db_check_target
  db_check_same_installation
  _rd_tls_change=false
  [ "$DB_NEW_TLS" = "$DB_CUR_TLS" ] || _rd_tls_change=true
  if [ "$APPLY" != true ]; then
    echo 'dry run: nothing was changed.'
    echo "  Now:   $(db_url_target "$(db_current_url)")"
    echo "  After: $(db_url_target "$DB_NEW_URL")"
    echo '  With --apply:'
    echo "  1. TUNNEX_DATABASE_URL in $ENV_FILE is replaced in one step; the file stays readable only by its owner."
    if [ -n "$DB_NEW_CA_FILE" ]; then
      echo "  2. The CA certificate is copied to $DIR/database-tls/ca.crt, readable only by the API (UID 10001), and mounted at $DB_CA_PATH."
    else
      echo '  2. The CA certificate stays as it is.'
    fi
    echo '  3. The API, the only service that holds the URL, is started again with it. Gateways stay connected.'
    echo '  4. If the API is not healthy, the previous URL is put back and the API started again with it.'
    echo '  5. When it is healthy, the copy of the previous URL is deleted: no second credential stays on disk.'
    echo '  To change it, run the same command with --apply:'
    _rd_cmd="$(shell_quote "$DIR/upgrade.sh") --database-url-file $(shell_quote "$DB_NEW_URL_FILE")"
    [ -z "$DB_NEW_CA_FILE" ] || _rd_cmd="$_rd_cmd --database-ca-file $(shell_quote "$DB_NEW_CA_FILE")"
    echo "    $_rd_cmd --apply"
    exit 0
  fi
  db_lock
  db_env_keep_previous
  DB_SET='TUNNEX_DATABASE_URL'
  [ "$_rd_tls_change" = false ] || DB_SET="$DB_SET TUNNEX_DATABASE_TLS_SOURCE"
  (DBV_TUNNEX_DATABASE_URL="'$DB_NEW_URL'" DBV_TUNNEX_DATABASE_TLS_SOURCE=$DB_NEW_TLS
   export DBV_TUNNEX_DATABASE_URL DBV_TUNNEX_DATABASE_TLS_SOURCE
   DBE_SET=$DB_SET DBE_DEL= db_env_next)
  db_policy_prepare "$(db_url_host "$(db_current_url)" || echo unknown)" "$_rd_host"
  DB_STAGE=switched
  db_ca_swap_in
  db_policy_commit
  db_env_commit
  echo 'starting the API again with the new URL'
  if db_egress_recreate && compose up -d --no-deps --force-recreate --wait --wait-timeout 300 api && healthcheck; then
    db_env_forget_previous
    DB_DONE=true
    echo 'the API is healthy with the new URL; the copy of the previous URL was deleted'
    echo "  Delete $DB_NEW_URL_FILE now, or keep it somewhere safe: the URL is kept in $ENV_FILE."
    echo '  Revoke the previous credential on the database server when you no longer need it.'
    echo "  Older copies of .env can still hold it: $DIR/.env.bak.* (installer reruns) and the .ai.env files of pre-upgrade backups in $BACKUP_DIR."
    exit 0
  fi
  DB_DONE=true
  echo 'error: the API did not become healthy with the new URL; the previous URL is being put back.' >&2
  db_env_put_back
  if compose up -d --no-deps --force-recreate --wait --wait-timeout 300 api && healthcheck; then
    echo "  The API is healthy again with the previous URL. Look at what the new URL got: $(mode_compose_prefix) logs --tail 100 api" >&2
  else
    echo "  The previous URL is back in $ENV_FILE, but the API is not healthy with it either. Look at: $(mode_compose_prefix) logs --tail 100 api" >&2
  fi
  exit 14
}

# --- ./upgrade.sh --move-database --database-url-file FILE [--database-ca-file CA] [--apply] (D10)
move_database_mode() {
  [ "$MOVE_BACK" = false ] || { move_back_mode; return; }
  DB_ACTION='database move'
  db_check_installation
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" != external ] ||
    restore_refuse 'this installation already uses an external database. To change its URL, use --database-url-file without --move-database'
  [ -n "$(dotenv_value POSTGRES_PASSWORD)" ] ||
    restore_refuse 'POSTGRES_PASSWORD is missing from .env, and it is kept so that --move-database --back can return to the bundled database'
  db_read_inputs
  _md_host=$(db_url_host "$DB_NEW_URL") || restore_refuse 'the host of the new URL could not be read'
  db_begin
  db_stage_ca
  db_check_target
  _md_empty=0
  db_preflight --database-empty-check "$DB_NEW_URL" "$DB_CHECK_TLS" || _md_empty=$?
  case "$_md_empty" in
    0) echo 'the target database is empty' ;;
    1) restore_refuse 'the target database is not empty: the role owns tables or other objects in it. Move onto an empty database (an installed citext extension is fine)' ;;
    *) restore_refuse 'whether the target database is empty could not be checked (the reason is above)' ;;
  esac
  if [ "$APPLY" != true ]; then
    echo 'dry run: nothing was changed.'
    echo "  From: the bundled PostgreSQL of $DIR"
    echo "  To:   $(db_url_target "$DB_NEW_URL")"
    echo '  With --apply:'
    echo '  1. A verified backup of the bundled database is taken into the backups directory.'
    echo '  2. The API is stopped. Gateways keep their tunnels; the dashboard is down until step 6.'
    echo '  3. The backup is restored into the target with the API image'"'"'s pg_restore, in one transaction.'
    echo '  4. The bundled PostgreSQL is stopped. Its data volume is kept untouched.'
    echo "  5. $ENV_FILE is switched in one step: TUNNEX_DATABASE_MODE=external, the new URL, COMPOSE_PROFILES external-db."
    [ -z "$DB_NEW_CA_FILE" ] ||
      echo "     The CA certificate is copied to $DIR/database-tls/ca.crt, readable only by the API (UID 10001)."
    echo '  6. The control plane is started and must become healthy. If it does not, it goes back to the bundled database.'
    echo '  To move, run the same command with --apply:'
    _md_cmd="$(shell_quote "$DIR/upgrade.sh") --move-database --database-url-file $(shell_quote "$DB_NEW_URL_FILE")"
    [ -z "$DB_NEW_CA_FILE" ] || _md_cmd="$_md_cmd --database-ca-file $(shell_quote "$DB_NEW_CA_FILE")"
    echo "    $_md_cmd --apply"
    echo '  Afterwards, --move-database --back --apply returns to the bundled database and carries the data back.'
    exit 0
  fi
  [ "$RESTORE_API_RUNNING" = true ] ||
    restore_refuse 'the API is not running, and the backup that is moved needs it. Start it and run this again'
  db_lock
  db_backup 'before moving the database'
  echo 'stopping the control plane API'
  db_stop api
  # What moves is a dump taken after the API stopped, so nothing written
  # between the verified backup and the stop is left behind. The verified
  # backup stays the way back. The final dump is not a backup and is removed.
  DB_FINAL_DUMP="$BACKUP_DIR/.database-move.dump"
  rm -f "$DB_FINAL_DUMP"
  (umask 077 && database_dump >"$DB_FINAL_DUMP") && [ -s "$DB_FINAL_DUMP" ] &&
    database_verify_archive "$DB_FINAL_DUMP" >/dev/null 2>&1 || {
    echo 'error: database move failed; the bundled database could not be dumped after the API stopped. Nothing was moved, and the control plane is started again.' >&2
    exit 13
  }
  echo "restoring the database into $(db_url_target "$DB_NEW_URL")"
  db_restore_dump "$DB_FINAL_DUMP" "$DB_NEW_URL" "$DB_CHECK_TLS" || {
    echo 'error: database move failed; the backup could not be restored into the target. The bundled database was not changed, and the control plane is started again on it.' >&2
    echo '  The restore runs in one transaction. If the target is no longer empty, empty it before trying again.' >&2
    exit 13
  }
  echo 'stopping the bundled PostgreSQL; its data volume is kept'
  db_stop api postgres
  db_env_keep_previous
  _md_profiles=$(dotenv_value COMPOSE_PROFILES)
  _md_profiles=$(db_profiles_swap "$_md_profiles" bundled-db external-db)
  DB_SET='TUNNEX_DATABASE_MODE TUNNEX_DATABASE_URL COMPOSE_PROFILES TUNNEX_DATABASE_BUNDLED_RETAINED'
  [ "$DB_NEW_TLS" = "$DB_CUR_TLS" ] || DB_SET="$DB_SET TUNNEX_DATABASE_TLS_SOURCE"
  (DBV_TUNNEX_DATABASE_MODE=external DBV_TUNNEX_DATABASE_URL="'$DB_NEW_URL'" DBV_COMPOSE_PROFILES=$_md_profiles
   DBV_TUNNEX_DATABASE_BUNDLED_RETAINED=true DBV_TUNNEX_DATABASE_TLS_SOURCE=$DB_NEW_TLS
   export DBV_TUNNEX_DATABASE_MODE DBV_TUNNEX_DATABASE_URL DBV_COMPOSE_PROFILES DBV_TUNNEX_DATABASE_BUNDLED_RETAINED DBV_TUNNEX_DATABASE_TLS_SOURCE
   DBE_SET=$DB_SET DBE_DEL= db_env_next)
  db_policy_prepare postgres "$_md_host"
  DB_STAGE=switched
  db_ca_swap_in
  db_policy_commit
  db_env_commit
  echo 'starting the control plane on the external database'
  if db_egress_recreate && db_start_all; then
    db_env_forget_previous
    DB_DONE=true
    echo 'database move complete; the control plane is healthy on the external database'
    echo "  The bundled database volume is kept untouched. $DIR/upgrade.sh --move-database --back --apply returns to it, with the data."
    echo "  Delete $DB_NEW_URL_FILE now, or keep it somewhere safe: the URL is kept in $ENV_FILE."
    echo '  The scheduled restore test does not run against an external database; use the point-in-time recovery of your provider.'
    exit 0
  fi
  DB_DONE=true
  echo 'error: the control plane did not become healthy on the external database; going back to the bundled database.' >&2
  db_env_put_back
  if db_start_all; then
    echo '  The control plane is healthy again on the bundled database, which was not changed.' >&2
  else
    echo "  The bundled configuration is back in $ENV_FILE, but the control plane is not healthy. Look at: $(mode_compose_prefix) logs --tail 100 api" >&2
  fi
  echo '  The target now holds a copy of the data; empty it before trying again.' >&2
  exit 14
}

# --- ./upgrade.sh --move-database --back [--discard-changes-since-move] [--apply] (D10)
# The data comes back with the installation: what changed on the external
# database since the move (revocations, removed users, rotated secrets) is
# restored into the bundled database, the way --restore restores it: into a
# new database that then takes the live name. --discard-changes-since-move
# returns to the bundled database as it was at the move instead.
DB_BACK_DUMP=
move_back_mode() {
  DB_ACTION='return to the bundled database'
  db_check_installation
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" = external ] && [ "$(dotenv_value TUNNEX_DATABASE_BUNDLED_RETAINED)" = true ] ||
    restore_refuse 'this installation was not moved from its bundled database with --move-database, so there is no bundled database to return to'
  [ -n "$(dotenv_value POSTGRES_PASSWORD)" ] ||
    restore_refuse 'POSTGRES_PASSWORD, the password of the bundled database, is missing from .env'
  [ -n "$PROJECT" ] && docker volume inspect "${PROJECT}_postgres_data" >/dev/null 2>&1 ||
    restore_refuse 'the data volume of the bundled database is not on this server'
  RESTORE_DB=$(dotenv_value POSTGRES_DB); RESTORE_DB=${RESTORE_DB:-tunnex}
  RESTORE_USER=$(dotenv_value POSTGRES_USER); RESTORE_USER=${RESTORE_USER:-tunnex}
  for _mb_id in "$RESTORE_DB" "$RESTORE_USER"; do
    case "$_mb_id" in *[!A-Za-z0-9_]*) restore_refuse 'POSTGRES_DB and POSTGRES_USER in .env may contain only letters, digits and underscores for this command' ;; esac
    [ "${#_mb_id}" -le 30 ] || restore_refuse 'POSTGRES_DB and POSTGRES_USER in .env are longer than 30 characters, which this command does not support'
  done
  [ "$MOVE_DISCARD" = true ] || db_check_back_versions
  db_begin
  if [ "$APPLY" != true ]; then
    echo 'dry run: nothing was changed.'
    echo "  From: $(db_url_target "$(db_current_url)")"
    echo "  To:   the bundled PostgreSQL of $DIR"
    echo '  With --apply:'
    echo '  1. A verified backup of the external database is taken into the backups directory.'
    echo '  2. The API is stopped.'
    if [ "$MOVE_DISCARD" = true ]; then
      echo '  3. (--discard-changes-since-move) Nothing is carried back: the bundled database is used as it was at the move.'
      echo '     Everything changed since then is undone: revoked devices and removed users come back, rotated secrets go back.'
    else
      echo '  3. The external database, as it is once the API has stopped, is restored into the bundled one: into a new database'
      echo '     that then takes the live name, so everything changed since the move comes back with the installation.'
    fi
    echo "  4. $ENV_FILE is switched in one step: TUNNEX_DATABASE_MODE=bundled, COMPOSE_PROFILES bundled-db; the external URL is removed."
    echo '  5. The bundled PostgreSQL and the control plane are started and must become healthy; if not, the external configuration comes back.'
    echo '  The external database is not changed.'
    echo '  To return, run the same command with --apply:'
    _mb_cmd="$(shell_quote "$DIR/upgrade.sh") --move-database --back"
    [ "$MOVE_DISCARD" = false ] || _mb_cmd="$_mb_cmd --discard-changes-since-move"
    echo "    $_mb_cmd --apply"
    exit 0
  fi
  [ "$RESTORE_API_RUNNING" = true ] ||
    restore_refuse 'the API is not running, and the backup taken first needs it. Start it and run this again'
  db_lock
  db_backup 'before returning to the bundled database'
  echo 'stopping the control plane API'
  db_stop api
  if [ "$MOVE_DISCARD" = false ]; then
    # What comes back is a dump taken after the API stopped.
    DB_BACK_DUMP="$BACKUP_DIR/.database-back.dump"
    rm -f "$DB_BACK_DUMP"
    (umask 077 && compose run --rm --no-deps --pull never -T --entrypoint preflight api --database-dump </dev/null >"$DB_BACK_DUMP") &&
      [ -s "$DB_BACK_DUMP" ] &&
      compose run --rm --no-deps --pull never -T --entrypoint preflight api --database-verify-archive <"$DB_BACK_DUMP" >/dev/null 2>&1 || {
      echo 'error: return to the bundled database failed; the external database could not be dumped after the API stopped. Nothing was switched, and the control plane is started again on the external database.' >&2
      exit 13
    }
  fi
  db_env_keep_previous
  _mb_profiles=$(dotenv_value COMPOSE_PROFILES)
  _mb_profiles=$(db_profiles_swap "$_mb_profiles" external-db bundled-db)
  (DBV_TUNNEX_DATABASE_MODE=bundled DBV_TUNNEX_DATABASE_URL="''" DBV_COMPOSE_PROFILES=$_mb_profiles
   export DBV_TUNNEX_DATABASE_MODE DBV_TUNNEX_DATABASE_URL DBV_COMPOSE_PROFILES
   DBE_SET='TUNNEX_DATABASE_MODE TUNNEX_DATABASE_URL COMPOSE_PROFILES' DBE_DEL=TUNNEX_DATABASE_BUNDLED_RETAINED db_env_next)
  db_policy_prepare "$(db_url_host "$(db_current_url)" || echo unknown)" postgres
  DB_STAGE=switched
  db_policy_commit
  db_env_commit
  if [ "$MOVE_DISCARD" = false ]; then
    echo 'starting the bundled PostgreSQL'
    compose up -d --no-deps --wait --wait-timeout 300 postgres || {
      echo 'error: the bundled PostgreSQL did not start; the external configuration is being put back.' >&2
      exit 13
    }
    _mb_stamp=$(date -u '+%Y%m%dt%H%M%Sz')
    RESTORE_NEW_DB="${RESTORE_DB}_restore_${_mb_stamp}"
    RESTORE_OLD_DB="${RESTORE_DB}_before_restore_${_mb_stamp}"
    echo "restoring the external database into the bundled one ($RESTORE_NEW_DB)"
    if ! restore_psql -f - >/dev/null 2>&1 <<SQL
SELECT format('CREATE DATABASE %I OWNER %I TEMPLATE template0 ENCODING %L LC_COLLATE %L LC_CTYPE %L',
              '$RESTORE_NEW_DB', pg_get_userbyid(datdba), pg_encoding_to_char(encoding), datcollate, datctype)
  FROM pg_database WHERE datname = '$RESTORE_DB' \gexec
SQL
    then
      echo 'error: return to the bundled database failed; a new database could not be created in it. The external configuration is being put back.' >&2
      exit 13
    fi
    if ! compose exec -T postgres pg_restore --no-owner --single-transaction --exit-on-error \
         --username "$RESTORE_USER" --dbname "$RESTORE_NEW_DB" <"$DB_BACK_DUMP" >/dev/null; then
      restore_drop_database "$RESTORE_NEW_DB" || true
      echo 'error: return to the bundled database failed; the external database could not be restored into it. The external configuration is being put back.' >&2
      exit 13
    fi
    if ! restore_swap && ! restore_database_exists "$RESTORE_OLD_DB"; then
      restore_drop_database "$RESTORE_NEW_DB" || true
      echo 'error: return to the bundled database failed; the restored database could not take the live name. The external configuration is being put back.' >&2
      exit 13
    fi
  fi
  echo 'starting the control plane on the bundled database'
  if db_egress_recreate && db_start_all; then
    db_env_forget_previous
    DB_DONE=true
    if [ "$MOVE_DISCARD" = false ]; then
      restore_drop_database "$RESTORE_OLD_DB" ||
        echo "warning: the bundled database as it was at the move could not be removed; it is \"$RESTORE_OLD_DB\" in the postgres service" >&2
      echo 'the control plane is healthy on the bundled database again, with everything changed since the move'
    else
      echo 'the control plane is healthy on the bundled database again, as it was at the move (--discard-changes-since-move)'
    fi
    echo "  The backup of the external database: $BACKUP_DUMP"
    echo '  The external database was not changed; remove it on your provider when you no longer need it.'
    exit 0
  fi
  DB_DONE=true
  echo 'error: the control plane did not become healthy on the bundled database; the external configuration is being put back.' >&2
  db_env_put_back
  if db_start_all; then
    echo '  The control plane is healthy again on the external database, which was not changed.' >&2
  else
    echo "  The external configuration is back in $ENV_FILE, but the control plane is not healthy. Look at: $(mode_compose_prefix) logs --tail 100 api" >&2
  fi
  [ "$MOVE_DISCARD" = true ] || [ -z "$RESTORE_OLD_DB" ] ||
    echo "  The bundled database as it was at the move is kept as \"$RESTORE_OLD_DB\"." >&2
  exit 14
}

# --- BKP-UX-3: ./upgrade.sh --restore-test [DUMP] (D1-D6) -------------------
# Restores the newest verified backup (or DUMP) into a scratch database
# <POSTGRES_DB>_drill_<stamp> in the bundled PostgreSQL, checks it and drops
# it. The live database is never renamed, written or dropped: one function
# drops a drill database, and it checks the name immediately before each DROP.
RESTORE_TEST_YIELD="$BACKUP_DIR/.restore-test-yield"
RT_SCHEDULED=false
RT_DB=
RT_STAGE=
RT_PID=
RT_DUMP_PATH=
RT_DUMP_NAME=
RT_STARTED=
# What this run records (D6): '' (nothing), test or skip, and the values.
RT_RECORD=
RT_AT= RT_RESULT= RT_REASON= RT_SECONDS= RT_SKIP_AT= RT_SKIP_REASON=
# The seven index keys, carried forward by every index write (D6). A skip keeps
# the last test as it was.
restore_test_index_lines() {
  if [ "$RT_RECORD" = test ]; then
    _rl_at=$RT_AT _rl_result=$RT_RESULT _rl_reason=$RT_REASON _rl_dump=$RT_DUMP_NAME _rl_seconds=$RT_SECONDS
    _rl_skip_at= _rl_skip_reason=
  else
    _rl_at=$(backup_index_value restore_test_at)
    _rl_result=$(backup_index_value restore_test_result)
    _rl_reason=$(backup_index_value restore_test_reason)
    _rl_dump=$(backup_index_value restore_test_dump)
    _rl_seconds=$(backup_index_value restore_test_seconds)
    _rl_skip_at=$(backup_index_value restore_test_skipped_at)
    _rl_skip_reason=$(backup_index_value restore_test_skip_reason)
    if [ "$RT_RECORD" = skip ]; then _rl_skip_at=$RT_SKIP_AT _rl_skip_reason=$RT_SKIP_REASON; fi
  fi
  case "$_rl_result" in passed|failed) ;; *) _rl_result= ;; esac
  # A file name only, never a path; at most 128 bytes, or nothing.
  case "$_rl_dump" in *[!A-Za-z0-9_.-]*|.*) _rl_dump= ;; esac
  [ "${#_rl_dump}" -le 128 ] || _rl_dump=
  case "$_rl_seconds" in *[!0-9]*) _rl_seconds= ;; esac
  for _rl_value in "$_rl_at" "$_rl_reason" "$_rl_skip_at" "$_rl_skip_reason"; do
    backup_safe "$_rl_value" || { _rl_at= _rl_result= _rl_reason= _rl_skip_at= _rl_skip_reason=; break; }
  done
  printf 'restore_test_at=%s\n' "$_rl_at"
  printf 'restore_test_result=%s\n' "$_rl_result"
  printf 'restore_test_reason=%s\n' "$_rl_reason"
  printf 'restore_test_dump=%s\n' "$_rl_dump"
  printf 'restore_test_seconds=%s\n' "$_rl_seconds"
  printf 'restore_test_skipped_at=%s\n' "$_rl_skip_at"
  printf 'restore_test_skip_reason=%s\n' "$_rl_skip_reason"
}
# D4: a waiter (an upgrade, a backup, a restore) that found the lock held by a
# restore test asks it to stop. A backup or a restore waits here up to three
# minutes, asking again every five seconds. The upgrade passes "nowait": it
# asks on every pass of its own loop and keeps its own 15-minute limit.
RT_YIELD_SAID=false
restore_test_yield_acquire() {
  [ "$BACKUP_LOCK_OWNER" = restore_test ] || return 1
  printf '%s\n' "$1" >"$RESTORE_TEST_YIELD" 2>/dev/null || return 1
  if [ "$RT_YIELD_SAID" = false ]; then
    RT_YIELD_SAID=true
    echo "a restore test is running; it is being stopped so that this $1 can run" >&2
  fi
  [ "${2:-}" != nowait ] || return 1
  _ry_try=0
  while [ "$_ry_try" -lt 36 ]; do
    sleep 5
    if backup_lock_acquire "$1"; then return 0; fi
    [ "$BACKUP_LOCK_OWNER" = restore_test ] || return 1
    printf '%s\n' "$1" >"$RESTORE_TEST_YIELD" 2>/dev/null || true
    _ry_try=$((_ry_try + 1))
  done
  return 1
}
restore_test_is_drill_name() {
  case "$1" in
    "${RESTORE_DB}"_drill_[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]t[0-9][0-9][0-9][0-9][0-9][0-9]z) return 0 ;;
  esac
  return 1
}
# D2: the only DROP. Never the live database, only a drill database's name.
restore_test_drop() {
  _rd_name=$1
  [ -n "$RESTORE_DB" ] && [ "$_rd_name" != "$RESTORE_DB" ] && restore_test_is_drill_name "$_rd_name" || {
    echo "error: refusing to drop \"$_rd_name\": it is not a restore test database" >&2
    return 1
  }
  restore_psql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$_rd_name' AND pid <> pg_backend_pid()" >/dev/null 2>&1 || true
  [ "$_rd_name" != "$RESTORE_DB" ] && restore_test_is_drill_name "$_rd_name" || return 1
  restore_psql -c "DROP DATABASE IF EXISTS \"$_rd_name\"" >/dev/null 2>&1
}
# D1.3: drill databases a killed run left behind.
restore_test_sweep() {
  _rs_left=$(restore_psql -At -c "SELECT datname FROM pg_database WHERE datname ~ '^${RESTORE_DB}_drill_[0-9]{8}t[0-9]{6}z\$'" 2>/dev/null) || return 0
  for _rs_name in $_rs_left; do
    restore_test_is_drill_name "$_rs_name" || continue
    restore_test_drop "$_rs_name" || echo "warning: the leftover restore test database \"$_rs_name\" could not be removed" >&2
  done
}
restore_test_now_seconds() {
  _ns=$(date -u '+%s' 2>/dev/null) || _ns=
  case "$_ns" in ''|*[!0-9]*) _ns= ;; esac
  printf '%s' "$_ns"
}
restore_test_reason_words() {
  case "$1" in
    backup_damaged) echo 'the backup file does not match the checksum recorded when it was taken' ;;
    wrong_master_key) echo "this server's master key is not the one the backup was taken with" ;;
    manifest_refused) echo "the backup's manifest was refused" ;;
    schema_mismatch) echo 'the restored database does not have the schema version the backup recorded' ;;
    sanity_check_failed) echo 'core tables are missing from the restored database' ;;
    cleanup_failed) echo 'the temporary test database could not be removed afterwards' ;;
    database_unreachable) echo 'the database could not be reached' ;;
    no_backup) echo 'there is no verified backup to test' ;;
    external_database) echo 'not available with an external database' ;;
    disk_space_low) echo 'there is not enough free disk space for a temporary copy of the database' ;;
    upgrade_running) echo 'an upgrade is running' ;;
    backup_running) echo 'a backup is running' ;;
    restore_running) echo 'a restore is running' ;;
    api_unavailable) echo 'the control plane API is not running, so the backup could not be checked against the master key' ;;
    identifiers_refused) echo 'POSTGRES_DB and POSTGRES_USER in .env may contain only letters, digits and underscores, at most 30 characters, for this test' ;;
    *) echo 'the backup could not be restored into a temporary database' ;;
  esac
}
# Drop the scratch database (when there is one), then record and say the result.
restore_test_finish() {
  _rf_kind=$1 _rf_reason=${2:-}
  if [ "$RT_STAGE" = created ]; then
    if restore_test_drop "$RT_DB"; then
      RT_STAGE=
    else
      RT_STAGE=left
      _rf_kind=failed _rf_reason=cleanup_failed
    fi
  fi
  _rf_now=$(backup_now)
  _rf_end=$(restore_test_now_seconds)
  case "$_rf_kind" in
    passed|failed)
      RT_RECORD=test RT_AT=$_rf_now RT_RESULT=$_rf_kind RT_REASON=
      [ "$_rf_kind" = passed ] || RT_REASON=$_rf_reason
      RT_SECONDS=
      if [ -n "$RT_STARTED" ] && [ -n "$_rf_end" ] && [ "$_rf_end" -ge "$RT_STARTED" ]; then RT_SECONDS=$((_rf_end - RT_STARTED)); fi ;;
    *) RT_RECORD=skip RT_SKIP_AT=$_rf_now RT_SKIP_REASON=$_rf_reason ;;
  esac
  write_backup_index asis
  rm -f "${RESTORE_TEST_YIELD:?}" 2>/dev/null || true
  case "$_rf_kind" in
    passed)
      echo "restore test passed: $RT_DUMP_NAME was restored into a temporary database, checked (schema version $RT_SCHEMA) and removed${RT_SECONDS:+ in ${RT_SECONDS}s}"
      _rf_status=0 ;;
    failed)
      echo "error: restore test failed; $(restore_test_reason_words "$_rf_reason")${RT_DUMP_NAME:+ (backup $RT_DUMP_NAME)}." >&2
      case "$_rf_reason" in
        cleanup_failed) echo "  The temporary database is \"$RT_DB\" in the postgres service. Run this command again: it removes leftover test databases first." >&2 ;;
        wrong_master_key) echo '  Put back the master key this server had when the backup was taken, or take a new backup now (./upgrade.sh --backup).' >&2 ;;
        *) echo "  Take a new backup (./upgrade.sh --backup) and run this command again. The detail is above; nothing on the live database was changed." >&2 ;;
      esac
      _rf_status=13 ;;
    *)
      echo "restore test skipped: $(restore_test_reason_words "$_rf_reason")."
      _rf_status=13 ;;
  esac
  RT_DONE=true
  [ "$RT_SCHEDULED" != true ] || _rf_status=0
  exit "$_rf_status"
}
RT_DONE=false
restore_test_exit() {
  _rx_status=$?
  trap - EXIT
  if [ -n "$RT_PID" ]; then kill "$RT_PID" 2>/dev/null || true; fi
  if [ "$RT_DONE" != true ] && [ "$RT_STAGE" = created ]; then
    # Interrupted: an interrupted test is not a result, but a database left on
    # the server's disk is, and is said.
    if restore_test_drop "$RT_DB"; then
      echo 'restore test interrupted; the temporary database was removed' >&2
    else
      RT_RECORD=test RT_AT=$(backup_now) RT_RESULT=failed RT_REASON=cleanup_failed RT_SECONDS=
      write_backup_index asis
      echo "warning: restore test interrupted; the temporary database \"$RT_DB\" could not be removed. Run ./upgrade.sh --restore-test again: it removes it first." >&2
    fi
  fi
  backup_lock_release
  exit "$_rx_status"
}
# D4: a waiter asked for the lock. Stop, clean up and record whose turn it is.
restore_test_check_yield() {
  [ -e "$RESTORE_TEST_YIELD" ] || return 0
  case "$(head -c 32 "$RESTORE_TEST_YIELD" 2>/dev/null)" in
    upgrade*) _cy_reason=upgrade_running ;;
    restore*) _cy_reason=restore_running ;;
    *) _cy_reason=backup_running ;;
  esac
  if [ -n "$RT_PID" ]; then kill "$RT_PID" 2>/dev/null || true; wait "$RT_PID" 2>/dev/null || true; RT_PID=; fi
  echo "restore test stopped: $(restore_test_reason_words "$_cy_reason") and has priority" >&2
  restore_test_finish skipped "$_cy_reason"
}
# A PostgreSQL size setting (SHOW max_wal_size: "1GB", "512MB", "64kB", or a
# number of megabytes) in kB; nothing when it cannot be read.
restore_test_size_kb() {
  _sk=$(printf '%s' "$1" | tr -d ' ')
  _sk_n=$(printf '%s' "$_sk" | sed -n 's/^\([0-9][0-9]*\)[A-Za-z]*$/\1/p')
  [ -n "$_sk_n" ] && [ "${#_sk_n}" -le 9 ] || return 0
  case "${_sk#"$_sk_n"}" in
    kB) printf '%s' "$_sk_n" ;;
    ''|MB) printf '%s' "$((_sk_n * 1024))" ;;
    GB) printf '%s' "$((_sk_n * 1048576))" ;;
    TB) printf '%s' "$((_sk_n * 1073741824))" ;;
  esac
}
# D3: the host side at the lowest priority, for this shell and what it starts
# from now on. The work itself is one connection and one transaction in the
# database server, which the host cannot lower.
restore_test_lower_priority() {
  if command -v renice >/dev/null 2>&1; then renice -n 19 -p "$$" >/dev/null 2>&1 || true; fi
  if command -v ionice >/dev/null 2>&1; then ionice -c 3 -p "$$" >/dev/null 2>&1 || true; fi
}
# Days between the UTC date of the last completed test and today; nothing when none.
restore_test_age_days() {
  _ta_at=$(backup_index_value restore_test_at)
  case "$_ta_at" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*) ;; *) return 0 ;; esac
  awk -v a="$(printf '%s' "$_ta_at" | cut -c1-10 | tr -d -)" -v b="$(date -u '+%Y%m%d')" '
    function days(d,  y, m, n) {
      y = substr(d, 1, 4) + 0; m = substr(d, 5, 2) + 0; n = substr(d, 7, 2) + 0
      if (m <= 2) { y--; m += 12 }
      return 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + n
    }
    BEGIN { print days(b) - days(a) }'
}
# D5: the setting, from the control plane; anything but one exact line is unreadable.
restore_test_setting() {
  _ts_out=$(compose exec -T api backupctl restore-test-setting 2>/dev/null) || _ts_out=
  case "$_ts_out" in
    restore_test=off|restore_test=weekly|restore_test=monthly) printf '%s' "${_ts_out#restore_test=}" ;;
    *) printf unreadable ;;
  esac
}
# The newest verified dump this helper wrote, of any kind.
restore_test_newest_dump() {
  [ -d "$BACKUP_DIR" ] || return 0
  # A dump stamped later than now (a clock that was wrong) is not "newest".
  _nd_now=$(date -u '+%Y%m%dT%H%M%SZ')
  for _nd_file in "$BACKUP_DIR"/tunnex-*.dump; do
    [ -f "$_nd_file" ] && [ ! -L "$_nd_file" ] || continue
    printf '%s\n' "${_nd_file##*/}"
  done | LC_ALL=C sort -r | while IFS= read -r _nd_name; do
    case "$_nd_name" in
      *[!A-Za-z0-9_.-]*) continue ;;
      tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-?*.dump) ;;
      *) continue ;;
    esac
    _nd_stamp=${_nd_name#tunnex-}; _nd_stamp=${_nd_stamp%%-*}
    [ "$(printf '%s\n%s\n' "$_nd_stamp" "$_nd_now" | LC_ALL=C sort | tail -1)" = "$_nd_now" ] || continue
    _nd_manifest="$BACKUP_DIR/${_nd_name%.dump}.manifest.json"
    [ -s "$_nd_manifest" ] && [ ! -L "$_nd_manifest" ] || continue
    printf '%s\n' "$_nd_name"
    break
  done
}
restore_test_mode() {
  [ "${1:-}" != scheduled ] || RT_SCHEDULED=true
  mode_require_install
  backup_dir_ready || {
    echo "error: restore test refused; the backups directory $BACKUP_DIR cannot be created or written. Run this command as the user that owns it (usually root)." >&2
    exit 13
  }
  if ! backup_lock_acquire restore_test; then
    # The daily run tries again tomorrow; the lock's owner is not news. Without
    # the lock nothing is written: the index belongs to whoever holds it.
    [ "$RT_SCHEDULED" = false ] || return 0
    case "$BACKUP_LOCK_OWNER" in
      restore_test) echo 'error: restore test refused; another restore test is running' >&2; exit 13 ;;
      upgrade) _tm_busy=upgrade_running ;;
      restore) _tm_busy=restore_running ;;
      *) _tm_busy=backup_running ;;
    esac
    echo "restore test skipped: $(restore_test_reason_words "$_tm_busy"). Run it again when that has finished."
    exit 13
  fi
  trap restore_test_exit EXIT
  trap 'exit 130' INT TERM
  # D4: only now, holding the lock, is an old request to give way removed; a
  # waiter that is still waiting writes it again.
  rm -f "${RESTORE_TEST_YIELD:?}" 2>/dev/null || true
  # D1.1: BYODB, before anything asks the control plane. The test would have to
  # create a database on the customer's server.
  [ "$(dotenv_value TUNNEX_DATABASE_MODE)" != external ] || restore_test_finish skipped external_database
  if [ "$RT_SCHEDULED" = true ]; then
    # D5: only when it is due. A test that passed less than 7 days ago is not
    # due whatever the setting, so the control plane is not even asked.
    _tm_age=$(restore_test_age_days)
    _tm_passed=false
    if [ -n "$_tm_age" ] && [ "$_tm_age" -ge 0 ] && [ "$(backup_index_value restore_test_result)" = passed ]; then _tm_passed=true; fi
    _tm_due=true
    [ "$_tm_passed" = false ] || [ "$_tm_age" -ge 7 ] || _tm_due=false
    # An unreadable setting (the API is down, an older image) is no test today.
    _tm_setting=off
    [ "$_tm_due" = false ] || _tm_setting=$(restore_test_setting)
    case "$_tm_setting" in weekly) _tm_every=7 ;; monthly) _tm_every=30 ;; *) _tm_due=false ;; esac
    # A failure is tried again at the next daily run.
    [ "$_tm_due" = false ] || [ "$_tm_passed" = false ] || [ "$_tm_age" -ge "$_tm_every" ] || _tm_due=false
    if [ "$_tm_due" = false ]; then
      RT_DONE=true
      backup_lock_release
      return 0
    fi
    echo "running the $_tm_setting restore test"
  fi
  RT_STARTED=$(restore_test_now_seconds)
  # D3: run by hand, this shell is the test; the scheduled run lowered itself
  # before it started the test.
  [ "$RT_SCHEDULED" = true ] || restore_test_lower_priority
  # Only identifiers of letters, digits and underscores are ever written into SQL.
  RESTORE_DB=$(dotenv_value POSTGRES_DB); RESTORE_DB=${RESTORE_DB:-tunnex}
  RESTORE_USER=$(dotenv_value POSTGRES_USER); RESTORE_USER=${RESTORE_USER:-tunnex}
  for _tm_id in "$RESTORE_DB" "$RESTORE_USER"; do
    case "$_tm_id" in ''|*[!A-Za-z0-9_]*) restore_test_finish skipped identifiers_refused ;; esac
    [ "${#_tm_id}" -le 30 ] || restore_test_finish skipped identifiers_refused
  done
  # D1.4: which dump.
  if [ -n "$RESTORE_TEST_DUMP" ]; then
    RT_DUMP_PATH=$RESTORE_TEST_DUMP
    [ -f "$RT_DUMP_PATH" ] && [ ! -L "$RT_DUMP_PATH" ] && [ -r "$RT_DUMP_PATH" ] && [ -s "$RT_DUMP_PATH" ] || {
      echo "error: restore test refused; $RT_DUMP_PATH is missing, empty, not readable or a symbolic link" >&2
      exit 13
    }
    RT_MANIFEST="${RT_DUMP_PATH%.dump}.manifest.json"
    case "$RT_DUMP_PATH" in *.dump) ;; *) RT_MANIFEST= ;; esac
    [ -n "$RT_MANIFEST" ] && [ -s "$RT_MANIFEST" ] && [ ! -L "$RT_MANIFEST" ] || {
      echo "error: restore test refused; the manifest of $RT_DUMP_PATH (the same name ending in .manifest.json) is missing" >&2
      exit 13
    }
  else
    _tm_newest=$(restore_test_newest_dump)
    [ -n "$_tm_newest" ] || restore_test_finish skipped no_backup
    RT_DUMP_PATH="$BACKUP_DIR/$_tm_newest"
    RT_MANIFEST="$BACKUP_DIR/${_tm_newest%.dump}.manifest.json"
  fi
  RT_DUMP_NAME=$(printf '%s' "${RT_DUMP_PATH##*/}" | cut -c1-128)
  case "$RT_DUMP_NAME" in *[!A-Za-z0-9_.-]*|.*) RT_DUMP_NAME= ;; esac
  # D1.3: what a killed run left behind.
  restore_test_sweep
  restore_test_check_yield
  # D1.5: the files.
  RT_SCHEMA=$(sed -n 's/^[[:space:]]*"schema_version":[[:space:]]*\([0-9][0-9]*\),\{0,1\}[[:space:]]*$/\1/p' "$RT_MANIFEST" | head -1)
  [ -n "$RT_SCHEMA" ] || restore_test_finish failed manifest_refused
  _tm_recorded=$(sed -n 's/^[[:space:]]*"dump_sha256":[[:space:]]*"\([0-9a-f]\{64\}\)",\{0,1\}[[:space:]]*$/\1/p' "$RT_MANIFEST" | head -1)
  _tm_sha=$(file_sha256 "$RT_DUMP_PATH")
  if [ -n "$_tm_recorded" ]; then
    [ "$_tm_sha" = "$_tm_recorded" ] || restore_test_finish failed backup_damaged
  fi
  # The fingerprint backupctl prints is never shown or stored; only whether it refused.
  _tm_status=0
  _tm_said=$(compose exec -T api backupctl verify --dump-sha256 "$_tm_sha" <"$RT_MANIFEST" 2>&1 >/dev/null) || _tm_status=$?
  case "$_tm_status" in
    0) ;;
    2) restore_test_finish failed wrong_master_key ;;
    *) case "$_tm_said" in
         *REFUSING*) restore_test_finish failed manifest_refused ;;
         *) restore_test_finish skipped api_unavailable ;;
       esac ;;
  esac
  _tm_said=
  restore_test_check_yield
  # D1.6: free space where the database lives: the larger of twice the dump and
  # the live database (the restored copy), plus max_wal_size (the one
  # transaction's WAL in pg_wal on the same volume), plus 1 GB for index builds
  # that spill to disk. Not knowing the free space or the live size is a skip.
  _tm_free=$(compose exec -T postgres df -Pk /var/lib/postgresql/data 2>/dev/null | awk 'NR == 2 { print $4 }') || _tm_free=
  _tm_live=$(restore_psql -At -c "SELECT pg_database_size('$RESTORE_DB')" 2>/dev/null) || _tm_live=
  _tm_wal=$(restore_psql -At -c "SHOW max_wal_size" 2>/dev/null) || _tm_wal=
  _tm_wal_kb=$(restore_test_size_kb "$_tm_wal")
  [ -n "$_tm_wal_kb" ] || _tm_wal_kb=1048576
  _tm_dump_bytes=$(wc -c <"$RT_DUMP_PATH" | tr -d ' ')
  case "$_tm_free" in ''|*[!0-9]*) restore_test_finish skipped disk_space_low ;; esac
  case "$_tm_live" in ''|*[!0-9]*) restore_test_finish skipped disk_space_low ;; esac
  case "$_tm_dump_bytes" in ''|*[!0-9]*) restore_test_finish skipped disk_space_low ;; esac
  _tm_need=$(((_tm_dump_bytes + 1023) / 1024 * 2))
  [ "$(((_tm_live + 1023) / 1024))" -le "$_tm_need" ] || _tm_need=$(((_tm_live + 1023) / 1024))
  _tm_need=$((_tm_need + _tm_wal_kb + 1048576))
  [ "$_tm_free" -ge "$_tm_need" ] || restore_test_finish skipped disk_space_low
  # D1.7: a new database with the live one's owner, encoding and locale.
  RT_DB="${RESTORE_DB}_drill_$(date -u '+%Y%m%dt%H%M%Sz')"
  restore_test_is_drill_name "$RT_DB" || { echo 'error: restore test refused; the clock gave an unexpected time stamp' >&2; exit 13; }
  RT_STAGE=created
  if ! restore_psql -f - >/dev/null 2>&1 <<SQL
SELECT format('CREATE DATABASE %I OWNER %I TEMPLATE template0 ENCODING %L LC_COLLATE %L LC_CTYPE %L',
              '$RT_DB', pg_get_userbyid(datdba), pg_encoding_to_char(encoding), datcollate, datctype)
  FROM pg_database WHERE datname = '$RESTORE_DB' \gexec
SQL
  then
    if database_reachable; then restore_test_finish failed restore_failed; fi
    restore_test_finish failed database_unreachable
  fi
  restore_test_check_yield
  # D1.8: one connection, one transaction. It runs in the background so that a
  # waiter's request (D4) is seen within two seconds.
  echo "restoring $RT_DUMP_NAME into a temporary database ($RT_DB)"
  # The child closes the lock's descriptor first: a client left running after a
  # yield must not keep the flock (the drop ends its server session).
  ( exec 9>&-
    compose exec -T postgres pg_restore --no-owner --single-transaction --exit-on-error \
      --username "$RESTORE_USER" --dbname "$RT_DB" ) <"$RT_DUMP_PATH" >/dev/null 2>&1 &
  RT_PID=$!
  while kill -0 "$RT_PID" 2>/dev/null; do
    restore_test_check_yield
    sleep 2
  done
  _tm_status=0
  wait "$RT_PID" || _tm_status=$?
  RT_PID=
  [ "$_tm_status" -eq 0 ] || restore_test_finish failed restore_failed
  # D1.9: the schema the manifest recorded, clean, and the core tables readable.
  _tm_schema=$(compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username "$RESTORE_USER" --dbname "$RT_DB" -At \
    -c "SELECT count(*) || '|' || min(version) || '|' || bool_or(dirty) FROM schema_migrations" 2>/dev/null) || _tm_schema=
  [ "$_tm_schema" = "1|$RT_SCHEMA|false" ] || restore_test_finish failed schema_mismatch
  _tm_core=$(compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 --username "$RESTORE_USER" --dbname "$RT_DB" -At \
    -c "SELECT (SELECT count(*) FROM organizations) >= 0 AND (SELECT count(*) FROM users) >= 0 AND (SELECT count(*) FROM memberships) >= 0 AND (SELECT count(*) FROM system_settings) >= 0" 2>/dev/null) || _tm_core=
  [ "$_tm_core" = t ] || restore_test_finish failed sanity_check_failed
  restore_test_finish passed
}
# END BKP-UX-3

# --- backup units: daily timer and the "Back up now" request path (D9, D11) --
# refresh_root_helpers ROOT_UPGRADE_DIR: the units start the root-owned copies
# of this helper and of the runner, so those must be this release's. The
# helper copies itself; the runner comes from the running API image, which
# carries the release's host files.
refresh_root_helpers() {
  _rh_root=$1
  if [ "$(id -u)" = 0 ]; then set -- -o root -g root; else set --; fi
  install -d "$@" -m 0755 "$_rh_root" || return 1
  if ! cmp -s "$SCRIPT_DIR/upgrade.sh" "$_rh_root/upgrade.sh"; then
    install -m 0755 "$@" "$SCRIPT_DIR/upgrade.sh" "$_rh_root/upgrade.sh.next" &&
      mv -f "$_rh_root/upgrade.sh.next" "$_rh_root/upgrade.sh" || return 1
  fi
  # A runner that knows the backup request is current enough.
  if ! grep -Fq 'backup-request' "$_rh_root/upgrade-runner.sh" 2>/dev/null; then
    rm -f "$_rh_root/upgrade-runner.sh.next"
    compose cp "api:/usr/share/tunnex/host/upgrade-runner.sh" "$_rh_root/upgrade-runner.sh.next" >/dev/null 2>&1 &&
      sh -n "$_rh_root/upgrade-runner.sh.next" && grep -Fq 'backup-request' "$_rh_root/upgrade-runner.sh.next" || {
        rm -f "$_rh_root/upgrade-runner.sh.next"
        return 2
      }
    chmod 0755 "$_rh_root/upgrade-runner.sh.next" &&
      { [ "$(id -u)" != 0 ] || chown root:root "$_rh_root/upgrade-runner.sh.next"; } &&
      mv -f "$_rh_root/upgrade-runner.sh.next" "$_rh_root/upgrade-runner.sh" || return 1
  fi
}
# install_backup_units ROOT_UPGRADE_DIR. Run as root by install.sh, by an
# upgrade run as root, and by --install-backup-units. The timer is enabled
# only when it is first installed, so an operator who disabled it stays in charge.
install_backup_units() {
  _iu_root=$1
  command -v systemctl >/dev/null 2>&1 || return 1
  # The request path unit starts the upgrade runner, which must already exist.
  [ -f "$SYSTEMD_UNIT_DIR/tunnex-upgrade-runner.service" ] && [ -d "$DIR/upgrade-state/requests" ] || return 1
  case "$DIR" in *'%'*|*'"'*|*'
'*) return 1 ;; esac
  _iu_first=true
  [ ! -f "$SYSTEMD_UNIT_DIR/tunnex-backup.timer" ] || _iu_first=false
  umask 022
  cat >"$SYSTEMD_UNIT_DIR/tunnex-backup.service.next" <<UNIT || return 1
[Unit]
Description=Tunnex verified control-plane backup
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
WorkingDirectory=${DIR}
Environment="TUNNEX_DIR=${DIR}"
ExecStart=${_iu_root}/upgrade.sh --backup --scheduled
PrivateTmp=true
NoNewPrivileges=true
UNIT
  cat >"$SYSTEMD_UNIT_DIR/tunnex-backup.timer.next" <<UNIT || return 1
[Unit]
Description=Daily Tunnex control-plane backup

[Timer]
OnCalendar=*-*-* 02:00:00
RandomizedDelaySec=3h
Persistent=true
Unit=tunnex-backup.service

[Install]
WantedBy=timers.target
UNIT
  cat >"$SYSTEMD_UNIT_DIR/tunnex-backup-request.path.next" <<UNIT || return 1
[Unit]
Description=Watch for a Tunnex backup requested from the dashboard

[Path]
PathExists=${DIR}/upgrade-state/requests/backup-request
Unit=tunnex-upgrade-runner.service

[Install]
WantedBy=multi-user.target
UNIT
  for _iu_unit in tunnex-backup.service tunnex-backup.timer tunnex-backup-request.path; do
    chmod 0644 "$SYSTEMD_UNIT_DIR/$_iu_unit.next" &&
      mv -f "$SYSTEMD_UNIT_DIR/$_iu_unit.next" "$SYSTEMD_UNIT_DIR/$_iu_unit" || return 1
  done
  systemctl daemon-reload || return 1
  systemctl enable --now tunnex-backup-request.path >/dev/null 2>&1 || return 1
  if [ "$_iu_first" = true ]; then
    systemctl enable --now tunnex-backup.timer >/dev/null 2>&1 || return 1
  fi
}
install_units_mode() {
  # install.sh runs this before it writes .env; only the directory matters.
  [ "$(id -u)" = 0 ] || { echo 'error: --install-backup-units must run as root (sudo ./upgrade.sh --install-backup-units)' >&2; exit 1; }
  _im_root=${TUNNEX_ROOT_UPGRADE_DIR:-/usr/local/lib/tunnex}
  [ -f "$SYSTEMD_UNIT_DIR/tunnex-upgrade-runner.service" ] && [ -d "$DIR/upgrade-state/requests" ] || {
    echo 'error: this server has no dashboard upgrade runner (no systemd, or it was installed without one), so there is nothing to attach the backup timer to. ./upgrade.sh --backup works; run it from your own scheduler.' >&2
    exit 1
  }
  _im_status=0
  refresh_root_helpers "$_im_root" || _im_status=$?
  case "$_im_status" in
    0) ;;
    2) echo "error: the upgrade runner in $_im_root is from an older release and the current one could not be copied out of the running API container. Start the control plane ($(mode_compose_prefix) up -d) and run this again." >&2
       exit 1 ;;
    *) echo "error: the helpers in $_im_root could not be updated" >&2; exit 1 ;;
  esac
  install_backup_units "$_im_root" || {
    echo 'error: the backup timer could not be installed on this host' >&2
    exit 1
  }
  write_backup_index keep
  echo 'backup timer installed: it runs once a day and follows the schedule set in Settings, Backups'
  exit 0
}

# BEGIN BKP-UX-2 CLOUD COPY
# After a verified backup the host asks backupctl, in the API container, to
# copy it to the cloud destination set in Settings, Backups. backupctl
# encrypts each file with a key derived from the master key before it leaves
# the server. A copy never fails the backup and never holds the backup lock:
# an upgrade, a restore and the next backup are never kept waiting for it.
CLOUD_STATE_FILE="$BACKUP_DIR/.cloud-state"
# F4: the copy's state for the control plane is its own file beside the index,
# written only by the holder of the copy lock, never by the index's writers.
CLOUD_STATUS_FILE=${TUNNEX_BACKUP_CLOUD_STATUS_FILE:-${BACKUP_INDEX%/*}/backups-cloud}
# F3: the record keeps one line per backup still on disk (and the scheduled
# copies keep-in-cloud may still delete); this bound is far above any real one
# (90 scheduled kept locally, plus manual and pre-upgrade backups).
CLOUD_STATE_MAX=2000
CLOUD_LOCK="$BACKUP_DIR/.cloud.lock.d"
CLOUD_LOCK_HELD=false
CLOUD_UPLOADING=false
CLOUD_HEARTBEAT_PID=
# At most this many backups are copied in one run, newest first.
CLOUD_PER_RUN=3
CLOUD_REASON=
CLOUD_SENTENCE=
CLOUD_OUT=
# A backup file name this helper writes, and nothing else: the only names that
# may reach backupctl or the cloud.
cloud_name_ok() {
  case "$1" in
    *[!A-Za-z0-9_.-]*|'') return 1 ;;
  esac
  [ "${#1}" -le 128 ] || return 1
  case "$1" in
    tunnex-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z-*) ;;
    *) return 1 ;;
  esac
  _cn_rest=${1#tunnex-????????T??????Z-}
  case "$_cn_rest" in
    *.manifest.json) _cn_rest=${_cn_rest%.manifest.json} ;;
    *.dump) _cn_rest=${_cn_rest%.dump} ;;
    *) return 1 ;;
  esac
  case "$_cn_rest" in
    *-[1-9]|*-[1-9][0-9]|*-[1-9][0-9][0-9]|*-[1-9][0-9][0-9][0-9]) _cn_kind=${_cn_rest%-*} ;;
    *) _cn_kind=$_cn_rest ;;
  esac
  case "$_cn_kind" in
    manual|scheduled|prerestore) return 0 ;;
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
  esac
  return 1
}
cloud_time_ok() {
  case "$1" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) return 0 ;;
  esac
  return 1
}
cloud_reason_ok() {
  case "$1" in
    cloud_denied|cloud_not_found|cloud_unreachable|cloud_too_large|cloud_integrity_failed|cloud_key_mismatch|cloud_failed) return 0 ;;
    cloud_destination_invalid|cloud_too_many_objects|cloud_lock_unavailable|cloud_multipart_denied) return 0 ;;
  esac
  return 1
}
# The record of what this server copied, for one destination:
#   destination|ID            which destination (backupctl destination-id)
#   uploaded|NAME|TIME        dump and manifest confirmed in the cloud
#   removed|NAME|TIME         deleted there by keep-in-cloud: never copied again
#   retained|NAME|TIME        the store refused to delete it
#   skipped|NAME|TIME         cloud_too_large: never tried again
#   fetched|NAME|TIME         fetched from the cloud: never copied, never pruned
#   last_success|TIME
#   last_failure|TIME|REASON
# Mode 0600, written whole, by the holder of the copy lock only.
cloud_state_lines() { # KIND: the NAME|TIME pairs of that kind, valid only
  [ -f "$CLOUD_STATE_FILE" ] || return 0
  awk -F'|' -v k="$1" 'NF == 3 && $1 == k { print $2 "|" $3 }' "$CLOUD_STATE_FILE" | while IFS='|' read -r _sl_name _sl_at; do
    cloud_name_ok "$_sl_name" && cloud_time_ok "$_sl_at" && printf '%s|%s\n' "$_sl_name" "$_sl_at"
  done
}
cloud_state_value() { # last_success | last_failure | destination: the value after the kind
  [ -f "$CLOUD_STATE_FILE" ] || return 0
  awk -F'|' -v k="$1" '$1 == k { sub(/^[^|]*\|/, ""); v = $0 } END { if (v != "") print v }' "$CLOUD_STATE_FILE"
}
cloud_has() { # NAME: copied before, or deliberately not copied
  [ -f "$CLOUD_STATE_FILE" ] || return 1
  awk -F'|' -v n="$1" 'NF == 3 && $2 == n && ($1 == "uploaded" || $1 == "removed" || $1 == "retained" || $1 == "skipped" || $1 == "fetched") { f = 1 } END { exit !f }' "$CLOUD_STATE_FILE"
}
# F3: one line per backup still on disk; an uploaded scheduled copy is kept
# after its file is gone, because keep-in-cloud may still have to delete it.
cloud_state_compact() { # FILE
  grep -E '^(last_success|last_failure|destination)\|' "$1" || true
  awk -F'|' 'NF == 3 && ($1 == "uploaded" || $1 == "removed" || $1 == "retained" || $1 == "skipped" || $1 == "fetched")' "$1" |
    while IFS='|' read -r _sc_kind _sc_name _sc_at; do
      cloud_name_ok "$_sc_name" && cloud_time_ok "$_sc_at" || continue
      if [ -f "$BACKUP_DIR/$_sc_name" ]; then :
      elif [ "$_sc_kind" = uploaded ] && case "$_sc_name" in *-scheduled*) true ;; *) false ;; esac; then :
      else continue
      fi
      printf '%s|%s|%s\n' "$_sc_kind" "$_sc_name" "$_sc_at"
    done | LC_ALL=C sort -t'|' -k2,2r | head -"$CLOUD_STATE_MAX"
}
cloud_state_record() { # KIND NAME|ID|- [REASON]; the time is CLOUD_RECORD_AT or now
  _sr_now=${CLOUD_RECORD_AT:-$(backup_now)}
  _sr_next="$CLOUD_STATE_FILE.next.$$"
  (
    umask 077
    {
      if [ -f "$CLOUD_STATE_FILE" ]; then
        case "$1" in
          last_success|last_failure) awk -F'|' -v k="$1" '$1 != k' "$CLOUD_STATE_FILE" ;;
          destination) ;; # another destination: a fresh record
          adopt) awk -F'|' '$1 != "destination"' "$CLOUD_STATE_FILE" ;;
          *) awk -F'|' -v n="$2" '!(NF == 3 && $2 == n)' "$CLOUD_STATE_FILE" ;;
        esac
      fi
      case "$1" in
        last_success) printf 'last_success|%s\n' "$_sr_now" ;;
        last_failure) printf 'last_failure|%s|%s\n' "$_sr_now" "$3" ;;
        destination|adopt) printf 'destination|%s\n' "$2" ;;
        *) printf '%s|%s|%s\n' "$1" "$2" "$_sr_now" ;;
      esac
    } >"$_sr_next.all" && cloud_state_compact "$_sr_next.all" >"$_sr_next" &&
      chmod 0600 "$_sr_next" && mv -f "$_sr_next" "$CLOUD_STATE_FILE"
    _sr_status=$?
    rm -f "$_sr_next" "$_sr_next.all"
    exit "$_sr_status"
  ) || echo "warning: the record of cloud copies could not be updated ($CLOUD_STATE_FILE)" >&2
}
# F2: the record belongs to one destination. Another destination starts a
# fresh one: the backups on this server are copied to it, and the console
# stops saying "In the cloud" until they are.
cloud_set_destination() { # ID
  _sd_have=$(cloud_state_value destination)
  [ "$_sd_have" != "$1" ] || return 0
  if [ -n "$_sd_have" ]; then
    cloud_state_record destination "$1"
    echo 'cloud copy: the destination changed; the backups on this server are copied to the new one'
  else
    cloud_state_record adopt "$1"
  fi
}
cloud_lock_live() {
  _cl_pid=$(cat "$CLOUD_LOCK/pid" 2>/dev/null || true)
  case "$_cl_pid" in ''|*[!0-9]*) return 1 ;; esac
  _cl_boot=$(cat "$CLOUD_LOCK/boot" 2>/dev/null || true)
  _cl_now=$(backup_boot_id)
  { [ -z "$_cl_now" ] || [ -z "$_cl_boot" ] || [ "$_cl_boot" = "$_cl_now" ]; } && kill -0 "$_cl_pid" 2>/dev/null
}
cloud_status_lines() {
  _ci_state=idle
  # Uploading: this copy says so, or another process holds the copy lock.
  if [ "$CLOUD_UPLOADING" = true ]; then
    _ci_state=uploading
  elif [ "$CLOUD_LOCK_HELD" != true ] && cloud_lock_live; then
    _ci_state=uploading
  fi
  _ci_success=$(cloud_state_value last_success)
  cloud_time_ok "$_ci_success" || _ci_success=
  _ci_failure=$(cloud_state_value last_failure)
  _ci_fail_at=${_ci_failure%%|*}
  _ci_fail_reason=${_ci_failure#*|}
  cloud_time_ok "$_ci_fail_at" && cloud_reason_ok "$_ci_fail_reason" || { _ci_fail_at=; _ci_fail_reason=; }
  printf 'cloud_state=%s\n' "$_ci_state"
  printf 'cloud_updated_at=%s\n' "$(backup_now)"
  printf 'cloud_last_success_at=%s\n' "$_ci_success"
  printf 'cloud_last_failure_at=%s\n' "$_ci_fail_at"
  printf 'cloud_last_failure_reason=%s\n' "$_ci_fail_reason"
  # Only backups still on this server: the list the console shows. A fetched
  # backup came from the cloud, so it is in the cloud too.
  { cloud_state_lines uploaded; cloud_state_lines fetched; } | LC_ALL=C sort -r | while IFS='|' read -r _ci_name _ci_at; do
    case "$_ci_name" in *.dump) ;; *) continue ;; esac
    [ -f "$BACKUP_DIR/$_ci_name" ] || continue
    printf 'cloud_item=%s|%s\n' "$_ci_name" "$_ci_at"
  done | head -20
}
# write_cloud_status [SUFFIX]: the copy's state file for the control plane,
# written atomically, only once this server has a record.
write_cloud_status() {
  [ -d "${CLOUD_STATUS_FILE%/*}" ] && [ -f "$CLOUD_STATE_FILE" ] || return 0
  _ws_next="$CLOUD_STATUS_FILE.next.${1:-$$}"
  if cloud_status_lines >"$_ws_next" 2>/dev/null && chmod 0644 "$_ws_next" && mv -f "$_ws_next" "$CLOUD_STATUS_FILE"; then
    return 0
  fi
  rm -f "$_ws_next" 2>/dev/null || true
  echo "warning: the cloud copy state for the dashboard could not be updated ($CLOUD_STATUS_FILE)" >&2
}
# The process that runs the copy. A scheduled run copies inside a subshell
# (BKP-UX-3 runs the backup and the restore test each in their own), where $$
# is still the parent's pid: an upgrade must stop the copy, not its parent.
# exec makes the child's parent this very (sub)shell in every POSIX shell.
CLOUD_SELF=
cloud_self_pid() {
  CLOUD_SELF=$(exec sh -c 'echo "$PPID"' 2>/dev/null) || CLOUD_SELF=
  case "$CLOUD_SELF" in ''|*[!0-9]*) CLOUD_SELF=$$ ;; esac
}
cloud_lock_acquire() {
  cloud_self_pid
  _ca_try=0
  while [ "$_ca_try" -lt 3 ]; do
    if mkdir "$CLOUD_LOCK" 2>/dev/null; then
      backup_boot_id >"$CLOUD_LOCK/boot"
      printf '%s\n' "$CLOUD_SELF" >"$CLOUD_LOCK/pid"
      CLOUD_LOCK_HELD=true
      return 0
    fi
    cloud_lock_live && return 1
    _ca_stale="$CLOUD_LOCK.stale.$$"
    if mv "$CLOUD_LOCK" "$_ca_stale" 2>/dev/null; then
      rm -rf "${_ca_stale:?}"
    fi
    _ca_try=$((_ca_try + 1))
  done
  return 1
}
cloud_lock_release() {
  [ "$CLOUD_LOCK_HELD" = true ] || return 0
  rm -rf "${CLOUD_LOCK:?}"
  CLOUD_LOCK_HELD=false
}
# While a copy runs its state file is refreshed about once a minute, so the
# control plane can tell a long copy from a dead one. The index is not touched.
cloud_heartbeat_start() {
  [ -d "${CLOUD_STATUS_FILE%/*}" ] && [ -f "$CLOUD_STATE_FILE" ] || return 0
  (
    _ch_sleep=
    trap 'kill "$_ch_sleep" 2>/dev/null; exit 0' TERM INT
    while :; do
      sleep 60 &
      _ch_sleep=$!
      wait "$_ch_sleep" || exit 0
      kill -0 "${CLOUD_SELF:-$$}" 2>/dev/null || exit 0
      write_cloud_status heartbeat
    done
  ) &
  CLOUD_HEARTBEAT_PID=$!
}
cloud_heartbeat_stop() {
  [ -n "$CLOUD_HEARTBEAT_PID" ] || return 0
  kill "$CLOUD_HEARTBEAT_PID" 2>/dev/null || true
  wait "$CLOUD_HEARTBEAT_PID" 2>/dev/null || true
  CLOUD_HEARTBEAT_PID=
}
# cloud_backupctl SUBCOMMAND [ARGS...]: run backupctl in the API container,
# and in a one-off container of its image when the API is not running (a new
# server). Standard input is the caller's. Sets CLOUD_STATUS to backupctl's
# exit code (0, 2, 3, 4, 64) or 1 when it could not run at all, and
# CLOUD_REASON / CLOUD_SENTENCE from its refusal. Its output goes to CLOUD_OUT.
cloud_backupctl() {
  _cb_err="$CLOUD_OUT.err"
  CLOUD_STATUS=0
  if [ -n "$CLOUD_DEST_FILE" ]; then
    compose exec -T api backupctl "$@" --destination-stdin <"$CLOUD_DEST_FILE" >"$CLOUD_OUT" 2>"$_cb_err" || CLOUD_STATUS=$?
  else
    compose exec -T api backupctl "$@" >"$CLOUD_OUT" 2>"$_cb_err" || CLOUD_STATUS=$?
  fi
  case "$CLOUD_STATUS" in
    0|2|3|4|64) ;;
    *) # The API container did not run it: try a one-off container.
       if [ "${CLOUD_ONE_OFF:-false}" = true ]; then
         CLOUD_STATUS=0
         if [ -n "$CLOUD_DEST_FILE" ]; then
           compose run --rm --no-deps --pull never -T --entrypoint backupctl api "$@" --destination-stdin <"$CLOUD_DEST_FILE" >"$CLOUD_OUT" 2>"$_cb_err" || CLOUD_STATUS=$?
         else
           compose run --rm --no-deps --pull never -T --entrypoint backupctl api "$@" >"$CLOUD_OUT" 2>"$_cb_err" || CLOUD_STATUS=$?
         fi
       fi
       case "$CLOUD_STATUS" in 0|2|3|4|64) ;; *) CLOUD_STATUS=1 ;; esac ;;
  esac
  CLOUD_REASON=$(sed -n 's/^reason=\(cloud_[a-z_]*\)$/\1/p' "$_cb_err" | tail -1)
  cloud_reason_ok "$CLOUD_REASON" || CLOUD_REASON=cloud_failed
  # F11: backupctl's own last sentence (fixed text: never a secret or a
  # provider answer), without Docker Compose's progress lines.
  CLOUD_SENTENCE=$(LC_ALL=C tr -d '\000-\010\013-\037\177' <"$_cb_err" |
    grep -v -E '^(reason=|time=|WARN\[|level=)|^[[:space:]]*$| (Container|Network|Volume|Image) ' | tail -1 | cut -c1-400)
  [ -n "$CLOUD_SENTENCE" ] || CLOUD_SENTENCE=$(cloud_reason_sentence "$CLOUD_REASON")
  printf '%s\n' "$CLOUD_REASON" >"$CLOUD_OUT.reason" 2>/dev/null || true
  printf '%s\n' "$CLOUD_SENTENCE" >"$CLOUD_OUT.sentence" 2>/dev/null || true
  rm -f "$_cb_err"
  return "$CLOUD_STATUS"
}
cloud_reason_sentence() {
  case "$1" in
    cloud_denied) echo "The storage service refused the credentials. Check the access key and its permissions in Settings, Backups, Cloud copy." ;;
    cloud_not_found) echo "The bucket or container does not exist, or this backup is not in it. Check the destination; ./upgrade.sh --list-cloud lists the backups in it." ;;
    cloud_unreachable) echo "The storage service could not be reached from this server. Check the endpoint and this server's outbound network." ;;
    cloud_too_large) echo "The backup is larger than a cloud copy can be (156 GiB)." ;;
    cloud_integrity_failed) echo "The cloud copy is damaged or incomplete, or does not match its manifest." ;;
    cloud_key_mismatch) echo "The master key of this server does not open the cloud copy." ;;
    cloud_destination_invalid) echo "The saved cloud copy destination is no longer valid. Open Settings, Backups, Cloud copy and save it again." ;;
    cloud_too_many_objects) echo "There are more objects under the prefix than Tunnex reads. Give the backups a prefix of their own." ;;
    *) echo "The storage service did not accept the request. Check the destination in Settings, Backups, Cloud copy." ;;
  esac
}
# cloud_upload_file NAME: stream one file of the backups directory.
# A request from the console (an upgrade, or another backup) waits for the
# runner that may be running this copy. The copy gives way to it.
cloud_request_pending() {
  [ -e "$DIR/upgrade-state/requests/request" ] || [ -L "$DIR/upgrade-state/requests/request" ] ||
    [ -e "$DIR/upgrade-state/requests/backup-request" ] || [ -L "$DIR/upgrade-state/requests/backup-request" ]
}
# The file reaches backupctl through a FIFO fed by cat. When a request
# arrives, cat is stopped: backupctl sees the stream end early, aborts the
# upload, and exits. Sets CLOUD_INTERRUPTED when that happened.
CLOUD_INTERRUPTED=false
cloud_upload_file() {
  _cu_size=$(wc -c <"$BACKUP_DIR/$1" 2>/dev/null | tr -d ' ')
  case "$_cu_size" in ''|*[!0-9]*) CLOUD_STATUS=4 CLOUD_REASON=cloud_failed CLOUD_SENTENCE="$1 could not be read."; return 0 ;; esac
  _cu_fifo="$CLOUD_OUT.fifo"
  rm -f "$_cu_fifo"
  if ! mkfifo -m 0600 "$_cu_fifo" 2>/dev/null; then
    # No FIFO here: the copy runs to its end.
    CLOUD_ONE_OFF=false cloud_backupctl upload --name "$1" --size "$_cu_size" <"$BACKUP_DIR/$1" || true
    return 0
  fi
  CLOUD_ONE_OFF=false cloud_backupctl upload --name "$1" --size "$_cu_size" <"$_cu_fifo" &
  _cu_up=$!
  cat "$BACKUP_DIR/$1" >"$_cu_fifo" 2>/dev/null &
  _cu_cat=$!
  while kill -0 "$_cu_up" 2>/dev/null; do
    if cloud_request_pending; then
      CLOUD_INTERRUPTED=true
      kill "$_cu_cat" 2>/dev/null || true
      break
    fi
    sleep 5
  done
  wait "$_cu_cat" 2>/dev/null || true
  CLOUD_STATUS=0
  wait "$_cu_up" || CLOUD_STATUS=$?
  rm -f "$_cu_fifo"
  # The upload ran in a background process: its reason is read from its file.
  case "$CLOUD_STATUS" in 0|3|64) ;; *) CLOUD_STATUS=4 ;; esac
  CLOUD_REASON=$(cat "$CLOUD_OUT.reason" 2>/dev/null || true)
  cloud_reason_ok "$CLOUD_REASON" || CLOUD_REASON=cloud_failed
  CLOUD_SENTENCE=$(head -1 "$CLOUD_OUT.sentence" 2>/dev/null || true)
  [ -n "$CLOUD_SENTENCE" ] || CLOUD_SENTENCE=$(cloud_reason_sentence "$CLOUD_REASON")
  rm -f "$CLOUD_OUT.reason" "$CLOUD_OUT.sentence"
}
# The verified backups of this directory, newest first: a dump whose manifest
# is in place (the manifest is moved in only after it verified).
cloud_candidates() {
  for _cc_file in "$BACKUP_DIR"/tunnex-*.dump; do
    [ -f "$_cc_file" ] && [ ! -L "$_cc_file" ] || continue
    _cc_name=${_cc_file##*/}
    cloud_name_ok "$_cc_name" || continue
    _cc_man="${_cc_name%.dump}.manifest.json"
    [ -s "$BACKUP_DIR/$_cc_man" ] && [ ! -L "$BACKUP_DIR/$_cc_man" ] || continue
    printf '%s\n' "$_cc_name"
  done | LC_ALL=C sort -r
}
# D10: keep-in-cloud. backupctl reads the setting and deletes, beyond the
# newest kept, scheduled copies this server made; nothing else is offered.
cloud_prune() {
  _cp_names="$CLOUD_OUT.names"
  cloud_state_lines uploaded | sed 's/|.*//' | grep -- '-scheduled' >"$_cp_names" || true
  [ -s "$_cp_names" ] || { rm -f "$_cp_names"; return 0; }
  CLOUD_ONE_OFF=false cloud_backupctl prune <"$_cp_names" || true
  rm -f "$_cp_names"
  sed -n -e 's/^deleted=\(.*\)$/deleted \1/p' -e 's/^kept=\(.*\)$/kept \1/p' "$CLOUD_OUT" | while read -r _cp_what _cp_name; do
    cloud_name_ok "$_cp_name" || continue
    if [ "$_cp_what" = deleted ]; then
      cloud_state_record removed "$_cp_name"
      echo "cloud copy: $_cp_name was deleted from the cloud (keep in the cloud)"
    else
      cloud_state_record retained "$_cp_name"
    fi
  done
  [ "$CLOUD_STATUS" = 0 ] || [ "$CLOUD_STATUS" = 3 ] ||
    echo "warning: older cloud copies could not be deleted (keep in the cloud): ${CLOUD_SENTENCE:-$CLOUD_REASON}" >&2
}
# D8: copy what is not yet in the cloud. Called after a verified backup, with
# the backup lock released. Prints one line; never fails.
cloud_sync() {
  [ -d "$BACKUP_DIR" ] || return 0
  if ! cloud_lock_acquire; then
    echo 'cloud copy: another copy to the cloud is running; it or the next backup copies this one'
    return 0
  fi
  # Output files and FIFOs of a copy that was interrupted, a day old or more,
  # by this helper's own names only (F12).
  find "$BACKUP_DIR" -maxdepth 1 \( -type f -o -type p \) -name '.cloud-out.*' -mtime +0 2>/dev/null | while IFS= read -r _sy_left; do
    _sy_base=${_sy_left##*/}
    case "$_sy_base" in
      .cloud-out.??????|.cloud-out.??????.fifo|.cloud-out.??????.err|.cloud-out.??????.reason|.cloud-out.??????.sentence|.cloud-out.??????.names) ;;
      *) continue ;;
    esac
    case "${_sy_base#.cloud-out.}" in [A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]*) ;; *) continue ;; esac
    rm -f "${BACKUP_DIR:?}/${_sy_base:?}"
  done
  CLOUD_OUT=$(mktemp "$BACKUP_DIR/.cloud-out.XXXXXX") || { cloud_lock_release; return 0; }
  # F2: which destination? None (3) or an image without cloud copies (64):
  # nothing is written. A saved destination that no longer validates is
  # recorded, so the console says to save it again.
  CLOUD_ONE_OFF=false cloud_backupctl destination-id </dev/null || true
  _sy_id=$(sed -n 's/^id=\([0-9a-f]*\)$/\1/p' "$CLOUD_OUT" | head -1)
  case "$CLOUD_STATUS" in
    0) [ "${#_sy_id}" = 32 ] || CLOUD_STATUS=1 ;;
  esac
  case "$CLOUD_STATUS" in
    0) cloud_set_destination "$_sy_id" ;;
    4) cloud_state_record last_failure - "$CLOUD_REASON"
       write_cloud_status
       echo "warning: the cloud copy did not run: $CLOUD_SENTENCE" >&2
       rm -f "${CLOUD_OUT:?}" "${CLOUD_OUT:?}.reason" "${CLOUD_OUT:?}.sentence"
       cloud_lock_release
       return 0 ;;
    *) rm -f "${CLOUD_OUT:?}" "${CLOUD_OUT:?}.reason" "${CLOUD_OUT:?}.sentence"
       cloud_lock_release
       return 0 ;;
  esac
  # F9: stopped (an upgrade signals the copy before it recreates the API, or
  # an operator's Ctrl-C): recorded as cloud_failed, retried by the next run.
  trap 'cloud_sync_abort' INT TERM
  CLOUD_UPLOADING=true
  write_cloud_status
  cloud_heartbeat_start
  _sy_copied=0 _sy_names= _sy_failed=false
  for _sy_name in $(cloud_candidates); do
    cloud_has "$_sy_name" && continue
    [ "$_sy_copied" -lt "$CLOUD_PER_RUN" ] || break
    _sy_ok=true
    for _sy_file in "$_sy_name" "${_sy_name%.dump}.manifest.json"; do
      if cloud_request_pending; then CLOUD_INTERRUPTED=true; _sy_ok=off; break; fi
      cloud_upload_file "$_sy_file"
      case "$CLOUD_STATUS" in
        0) ;;
        3|64) # No destination, or an image without cloud copies: nothing to do.
           _sy_ok=off; break ;;
        *) _sy_ok=false
           # Stopped for a request from the console: not a failure.
           [ "$CLOUD_INTERRUPTED" != true ] || _sy_ok=off
           break ;;
      esac
    done
    [ "$_sy_ok" != off ] || break
    if [ "$_sy_ok" = false ]; then
      cloud_state_record last_failure - "$CLOUD_REASON"
      # Too large never changes: that backup is not tried again.
      [ "$CLOUD_REASON" != cloud_too_large ] || cloud_state_record skipped "$_sy_name"
      _sy_failed=true
      break
    fi
    CLOUD_RECORD_AT=$(backup_now)
    cloud_state_record uploaded "$_sy_name"
    cloud_state_record last_success -
    CLOUD_RECORD_AT=
    _sy_copied=$((_sy_copied + 1))
    _sy_names="$_sy_names $_sy_name"
  done
  if [ "$_sy_copied" -gt 0 ] && [ "$_sy_failed" = false ]; then
    cloud_prune
  fi
  cloud_heartbeat_stop
  CLOUD_UPLOADING=false
  write_cloud_status
  rm -f "${CLOUD_OUT:?}" "${CLOUD_OUT:?}.reason" "${CLOUD_OUT:?}.sentence"
  cloud_lock_release
  trap 'exit 130' INT TERM
  for _sy_name in $_sy_names; do
    echo "cloud copy: $_sy_name and its manifest are in the cloud, encrypted"
  done
  [ "$CLOUD_INTERRUPTED" != true ] ||
    echo 'cloud copy: an upgrade or a backup was requested from the console, so the copy stopped; the next backup continues it' 
  if [ "$_sy_failed" = true ]; then
    {
      echo "warning: the cloud copy failed: $CLOUD_SENTENCE"
      echo '  The backup on this server is kept; the copy is tried again with the next backup.'
    } >&2
  fi
  return 0
}
cloud_sync_abort() {
  trap - INT TERM
  kill "${_cu_cat:-}" "${_cu_up:-}" 2>/dev/null || true
  cloud_heartbeat_stop
  CLOUD_UPLOADING=false
  cloud_state_record last_failure - cloud_failed
  write_cloud_status
  rm -f "${CLOUD_OUT:?}" "${CLOUD_OUT:?}.fifo" "${CLOUD_OUT:?}.reason" "${CLOUD_OUT:?}.sentence" "${CLOUD_OUT:?}.err" "${CLOUD_OUT:?}.names" 2>/dev/null || true
  cloud_lock_release
  echo 'cloud copy: stopped; recorded as failed (cloud_failed), the next backup tries again' >&2
  exit 130
}
# F9: an upgrade asks a running copy to stop before it recreates the API
# container. The copy records cloud_failed and the next backup retries; parts
# of an interrupted multipart upload are removed by the bucket's lifecycle rule.
cloud_stop_running_copy() {
  cloud_lock_live || return 0
  _sc_pid=$(cat "$CLOUD_LOCK/pid" 2>/dev/null || true)
  case "$_sc_pid" in ''|*[!0-9]*) return 0 ;; esac
  cloud_self_pid
  [ "$_sc_pid" != "$CLOUD_SELF" ] && [ "$_sc_pid" != "$$" ] || return 0
  echo 'a copy of a backup to the cloud is running; it is stopped and the next backup continues it'
  kill -TERM "$_sc_pid" 2>/dev/null || true
}
cloud_after_backup() {
  # The copy never holds up an upgrade, a restore or the next backup.
  backup_lock_release
  cloud_sync || true
}
cloud_destination_file_check() {
  [ -n "$CLOUD_DEST_FILE" ] || return 0
  if [ -L "$CLOUD_DEST_FILE" ] || [ ! -f "$CLOUD_DEST_FILE" ]; then
    echo "error: --destination-file must name a regular file (not a symbolic link): $CLOUD_DEST_FILE" >&2
    exit 1
  fi
  if [ -z "$(find "$CLOUD_DEST_FILE" -prune -user "$(id -u)" -print 2>/dev/null)" ] ||
     [ -n "$(find "$CLOUD_DEST_FILE" -prune \( -perm -0001 -o -perm -0002 -o -perm -0004 -o -perm -0010 -o -perm -0020 -o -perm -0040 \) -print 2>/dev/null)" ]; then
    echo "error: the destination file holds credentials, so it must belong to the user running this command and be readable by nobody else: chmod 600 $CLOUD_DEST_FILE" >&2
    exit 1
  fi
  _df_size=$(wc -c <"$CLOUD_DEST_FILE" | tr -d ' ')
  case "$_df_size" in ''|*[!0-9]*) _df_size=99999 ;; esac
  [ "$_df_size" -le 16384 ] || { echo 'error: the destination file is larger than 16 KiB; it must be the JSON document described in the backup guide' >&2; exit 1; }
}
cloud_mode_failure() { # after a refused list or fetch: say what to do, then exit
  case "$CLOUD_STATUS" in
    2) echo "error: $CLOUD_SENTENCE Nothing was written." >&2
       echo '  Put the master key of the server that made the backup in place first (docs/backup-restore.md, "Restore on a new server from the cloud").' >&2
       exit 2 ;;
    3) echo 'error: no cloud copy destination is set in this control plane. On a new server, give it with --destination-file FILE (docs/backup-restore.md, "Restore on a new server from the cloud").' >&2
       exit 1 ;;
    64) echo "error: ${CLOUD_SENTENCE:-the API image of this installation does not have cloud copies; upgrade it first.}" >&2
       exit 1 ;;
    1) echo "error: backupctl could not run in the API container or in a one-off container of its image. Look at $(mode_compose_prefix) ps and the API log." >&2
       exit 1 ;;
    *) echo "error: $CLOUD_SENTENCE Nothing was written." >&2
       exit 1 ;;
  esac
}

# --- ./upgrade.sh --list-cloud [--destination-file FILE] (D9) --------------
cloud_list_mode() {
  mode_require_install
  cloud_destination_file_check
  CLOUD_OUT=$(mktemp "${TMPDIR:-/tmp}/tunnex-cloud.XXXXXX") || exit 1
  trap 'rm -f "${CLOUD_OUT:?}" "${CLOUD_OUT:?}.err" "${CLOUD_OUT:?}.reason" "${CLOUD_OUT:?}.sentence"' EXIT
  CLOUD_ONE_OFF=true cloud_backupctl list </dev/null || true
  [ "$CLOUD_STATUS" = 0 ] || cloud_mode_failure
  _cl_first=
  while IFS= read -r _cl_name; do
    cloud_name_ok "$_cl_name" || continue
    [ -n "$_cl_first" ] || { echo 'backups in the cloud, newest first:'; _cl_first=$_cl_name; }
    echo "  $_cl_name"
  done <"$CLOUD_OUT"
  if [ -z "$_cl_first" ]; then
    echo 'there is no complete backup in the cloud destination'
    exit 0
  fi
  _cl_dest=
  [ -z "$CLOUD_DEST_FILE" ] || _cl_dest=" --destination-file $(shell_quote "$CLOUD_DEST_FILE")"
  echo 'To fetch one into the backups directory:'
  echo "  ./upgrade.sh --fetch $_cl_first$_cl_dest"
  exit 0
}

# --- ./upgrade.sh --fetch NAME [--destination-file FILE] (D9) --------------
CLOUD_FETCH_DONE=false
cloud_fetch_exit() {
  _cf_status=$?
  trap - EXIT
  if [ "$CLOUD_FETCH_DONE" != true ]; then
    rm -f "${CLOUD_FETCH_DUMP:+${CLOUD_FETCH_DUMP}.next}" "${CLOUD_FETCH_MAN:+${CLOUD_FETCH_MAN}.next}" 2>/dev/null || true
  fi
  rm -f "${CLOUD_OUT:-}" "${CLOUD_OUT:+${CLOUD_OUT}.err}" "${CLOUD_OUT:+${CLOUD_OUT}.reason}" "${CLOUD_OUT:+${CLOUD_OUT}.sentence}" 2>/dev/null || true
  cloud_lock_release
  backup_lock_release
  exit "$_cf_status"
}
cloud_fetch_mode() {
  mode_require_install
  case "$CLOUD_FETCH_NAME" in
    *.dump) cloud_name_ok "$CLOUD_FETCH_NAME" && _cf_ok=true || _cf_ok=false ;;
    *) _cf_ok=false ;;
  esac
  if [ "$_cf_ok" != true ]; then
    echo 'error: --fetch takes the name of a backup dump, as ./upgrade.sh --list-cloud prints it (tunnex-YYYYMMDDTHHMMSSZ-KIND.dump)' >&2
    exit 64
  fi
  cloud_destination_file_check
  _cf_man="${CLOUD_FETCH_NAME%.dump}.manifest.json"
  CLOUD_FETCH_DUMP="$BACKUP_DIR/$CLOUD_FETCH_NAME"
  CLOUD_FETCH_MAN="$BACKUP_DIR/$_cf_man"
  _cf_restore="$(shell_quote "$DIR/upgrade.sh") --restore $(shell_quote "$CLOUD_FETCH_DUMP") --manifest-file $(shell_quote "$CLOUD_FETCH_MAN")"
  if [ -e "$CLOUD_FETCH_DUMP" ] || [ -e "$CLOUD_FETCH_MAN" ] || [ -L "$CLOUD_FETCH_DUMP" ] || [ -L "$CLOUD_FETCH_MAN" ]; then
    {
      echo "error: $CLOUD_FETCH_NAME is already in $BACKUP_DIR; nothing was fetched or replaced. To restore it:"
      echo "  $_cf_restore"
    } >&2
    exit 1
  fi
  backup_dir_ready || { echo "error: the backups directory $BACKUP_DIR cannot be created or written. Run this command as the user that owns it (usually root)." >&2; exit 1; }
  # A restore test holding the lock is asked to stop (BKP-UX-3 D4); it
  # records the fetch as "a backup is running", the nearest of its reasons.
  if ! backup_lock_acquire fetch && ! restore_test_yield_acquire fetch; then
    echo 'error: fetch refused; a backup, an upgrade or a restore is running. Try again when it has finished. Nothing was written.' >&2
    exit 1
  fi
  trap cloud_fetch_exit EXIT
  trap 'exit 130' INT TERM
  umask 077
  CLOUD_OUT=$(mktemp "$BACKUP_DIR/.cloud-out.XXXXXX") || exit 1
  CLOUD_ONE_OFF=true cloud_backupctl destination-id </dev/null || true
  [ "$CLOUD_STATUS" = 0 ] || cloud_mode_failure
  _cf_id=$(sed -n 's/^id=\([0-9a-f]*\)$/\1/p' "$CLOUD_OUT" | head -1)
  echo "fetching $CLOUD_FETCH_NAME and its manifest from the cloud"
  # The manifest first: the dump is then checked against it while it streams.
  for _cf_pair in "$_cf_man:$CLOUD_FETCH_MAN" "$CLOUD_FETCH_NAME:$CLOUD_FETCH_DUMP"; do
    _cf_name=${_cf_pair%%:*}
    _cf_target=${_cf_pair#*:}
    CLOUD_ONE_OFF=true cloud_backupctl fetch --name "$_cf_name" </dev/null || true
    [ "$CLOUD_STATUS" = 0 ] && [ -s "$CLOUD_OUT" ] || cloud_mode_failure
    mv -f "$CLOUD_OUT" "${_cf_target}.next"
    : >"$CLOUD_OUT"
  done
  # Both authenticated and the dump matched its manifest: put them in place,
  # the manifest last, as a backup is written.
  chmod 0600 "${CLOUD_FETCH_DUMP}.next" "${CLOUD_FETCH_MAN}.next"
  mv "${CLOUD_FETCH_DUMP}.next" "$CLOUD_FETCH_DUMP"
  mv "${CLOUD_FETCH_MAN}.next" "$CLOUD_FETCH_MAN"
  CLOUD_FETCH_DONE=true
  write_backup_index keep
  # F12: a fetched backup is never this server's upload: never copied back,
  # never deleted by keep-in-cloud. Recorded under the copy lock.
  if [ "${#_cf_id}" = 32 ] && cloud_lock_acquire; then
    cloud_set_destination "$_cf_id" >/dev/null
    cloud_state_record fetched "$CLOUD_FETCH_NAME"
    write_cloud_status
    cloud_lock_release
  fi
  _cf_bytes=$(wc -c <"$CLOUD_FETCH_DUMP" | tr -d ' ')
  echo 'fetched, decrypted and checked against its manifest'
  echo "  dump:     $CLOUD_FETCH_DUMP ($(backup_human_size "$_cf_bytes"))"
  echo "  manifest: $CLOUD_FETCH_MAN"
  echo 'Check it against this server (a dry run, nothing is changed):'
  echo "  $_cf_restore"
  echo 'Then add --apply to restore. On a new server whose database is empty, add --no-safety-backup as well.'
  case "$CLOUD_FETCH_NAME" in
    *-scheduled*) echo 'Restore it before the next scheduled backup: an older scheduled backup beyond the number kept is pruned then.' ;;
  esac
  exit 0
}
# END BKP-UX-2 CLOUD COPY

case "$MODE" in
  backup)
    if [ "$BACKUP_SCHEDULED" = true ]; then
      # BKP-UX-3 D5: after a scheduled run that ended well, the restore test,
      # if it is due. Each runs in its own subshell with its own lock and
      # traps; nothing the test does changes the backup's exit code.
      set +e
      ( set -e; backup_mode )
      _bk_status=$?
      if [ "$_bk_status" -eq 0 ]; then
        restore_test_lower_priority
        ( set -e; restore_test_mode scheduled )
      fi
      exit "$_bk_status"
    fi
    backup_mode ;;
  restore-test) restore_test_mode ;;
  export-key) export_key_mode ;;
  restore) restore_mode ;;
  install-backup-units) install_units_mode ;;
  list-cloud) cloud_list_mode ;;
  fetch) cloud_fetch_mode ;;
  rotate-database) rotate_database_mode ;;
  move-database) move_database_mode ;;
esac
# A private local bundle keeps this file as tunnex-backup-helper.sh for the
# modes above. It has no update channel, so under that name nothing else runs.
if [ "${0##*/}" = tunnex-backup-helper.sh ]; then
  echo 'This private local bundle has no published update channel. Keep its signed provenance and use a separately reviewed upgrade package.' >&2
  exit 1
fi
# END BKP-UX-1 BACKUP, KEY EXPORT AND RESTORE
[ -n "$PUBLIC_KEY" ] || { echo "error: trusted release public key is not configured in the deployment environment" >&2; exit 1; }
[ -f "$COMPOSE" ] && [ -f "$ENV_FILE" ] || { echo "error: deployment files not found" >&2; exit 1; }
TARGET_SOURCE_SHA=$EXPECTED_SOURCE_SHA
write_status() {
  [ -n "$STATUS_FILE" ] || return 0
  _state=$1 _reason=${2:-} _next="${STATUS_FILE}.next"
  umask 077
  {
    printf 'request_id=%s\n' "$REQUEST_ID"
    printf 'state=%s\n' "$_state"
    printf 'target_source_sha=%s\n' "$TARGET_SOURCE_SHA"
    printf 'target_version=%s\n' "$TARGET_VERSION"
    printf 'backup_dump=%s\n' "${BACKUP_DUMP##*/}"
    printf 'backup_manifest=%s\n' "${BACKUP_MANIFEST##*/}"
    printf 'reason_code=%s\n' "$_reason"
    printf 'updated_at=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  } >"$_next"
  chmod 0644 "$_next"
  mv "$_next" "$STATUS_FILE"
  CURRENT_STAGE=$_state
  case "$_state" in failed|healthy) TERMINAL_STATUS=true ;; esac
}
# BEGIN UPG-2 TARGET HAND-OFF
# The installed helper is only a trampoline: it verifies the signed release
# with the installed key, refuses downgrade/replay against the installed signed
# descriptor, copies the target release's host files out of the digest-pinned
# API image (never running it) and execs the target's upgrade.sh. All admission,
# backup and apply logic belongs to the target, so an old guard can never trap
# a host again (UPG-2, rulings U1-U8). The hand-off interface (ABI 1) is frozen:
#   args: --manifest <handoff>/release.json [--apply] [--expected-source-sha S]
#         [--expected-sequence N] [--accept-installed-unknown]
#   env:  TUNNEX_DIR TUNNEX_ENV_FILE TUNNEX_COMPOSE_FILE TUNNEX_RELEASE_PUBLIC_KEY
#         TUNNEX_UPGRADE_STATUS_FILE TUNNEX_UPGRADE_REQUEST_ID
#         TUNNEX_UPGRADE_PRIVILEGED TUNNEX_UPGRADE_HANDOFF=1
#         TUNNEX_UPGRADE_HANDOFF_ABI=1 TUNNEX_UPGRADE_HANDOFF_DIR
#   dir:  <handoff>/release.json (verified bytes), <handoff>/host/ (image files)
HOST_ABI=1
HOST_IMAGE_DIR=/usr/share/tunnex/host
HOST_FILE_LIST='upgrade.sh upgrade-runner.sh tunnex.yml ai-bootstrap.sh ai-gateway/config-managed.json app-access/compose.yml app-access/restore.py app-access/tunnex-app-access.py beam/compose.yml beam/tunnex-local-sharing.py'
HANDOFF=${TUNNEX_UPGRADE_HANDOFF:-}
HOST_FILES=
handoff_refuse() {
  _ho_reason=$1; shift
  write_status failed "$_ho_reason"
  echo "error: upgrade blocked; $*" >&2
  exit 13
}
# 0 = complete, 2 = unknown hand-off ABI, 1 = incomplete or invalid.
host_files_check() {
  [ "$(cat "$1/HOST_ABI" 2>/dev/null)" = "$HOST_ABI" ] || return 2
  for _ho_file in $HOST_FILE_LIST; do
    [ -f "$1/$_ho_file" ] && [ ! -L "$1/$_ho_file" ] && [ -s "$1/$_ho_file" ] || return 1
  done
  sh -n "$1/upgrade.sh" && sh -n "$1/upgrade-runner.sh" && sh -n "$1/ai-bootstrap.sh" || return 1
}
# Verify FILE with the installed verifier and the installed key; print env.
release_env_of() {
  if [ -n "$VERIFY" ]; then
    "$VERIFY" -manifest "$1" -public-key "$PUBLIC_KEY" -print-env
  elif command -v releaseverify >/dev/null 2>&1; then
    releaseverify -manifest "$1" -public-key "$PUBLIC_KEY" -print-env
  else
    set -- "$1" --env-file "$ENV_FILE" -f "$COMPOSE" exec -T api sh -c \
      'cat > /tmp/tunnex-release.json && releaseverify -manifest /tmp/tunnex-release.json -public-key "$1" -print-env' \
      sh "$PUBLIC_KEY"
    _ho_manifest=$1; shift
    [ -z "$PROJECT" ] || set -- --project-name "$PROJECT" "$@"
    docker compose "$@" <"$_ho_manifest"
  fi
}
env_value_of() { printf '%s\n' "$2" | sed -n "s/^$1=//p" | head -1; }
# U4/U5: only a strictly newer release, or a re-run of the installed one.
check_release_order() {
  _ho_installed="$DIR/release.json"
  _ho_env=
  [ -s "$_ho_installed" ] && _ho_env=$(release_env_of "$_ho_installed" 2>/dev/null) || _ho_env=
  _ho_seq=$(env_value_of TUNNEX_RELEASE_SEQUENCE "$_ho_env")
  _ho_sha=$(env_value_of TUNNEX_RELEASE_SOURCE_SHA "$_ho_env")
  case "$_ho_seq" in ''|*[!0-9]*) _ho_seq= ;; esac
  case "$_ho_sha" in *[!0-9a-f]*) _ho_sha= ;; esac
  if [ -z "$_ho_seq" ] || [ "${#_ho_sha}" -ne 40 ]; then
    if [ "$ACCEPT_INSTALLED_UNKNOWN" = true ]; then
      echo "warning: the installed release could not be verified ($_ho_installed); continuing because --accept-installed-unknown was given. Downgrade protection was skipped for this run." >&2
      return 0
    fi
    handoff_refuse installed_release_unknown "the installed release descriptor $_ho_installed is missing or does not verify with the installed release key, so this upgrade cannot prove it is not a downgrade. Restore that file from the last upgrade (it is also kept in backups), or, after confirming the installed version yourself, re-run ./upgrade.sh on the command line with --accept-installed-unknown. Nothing was changed."
  fi
  if [ "$TARGET_SEQUENCE" -gt "$_ho_seq" ]; then
    return 0
  elif [ "$TARGET_SEQUENCE" -eq "$_ho_seq" ] && [ "$TARGET_SOURCE_SHA" = "$_ho_sha" ]; then
    echo "re-running the installed release $TARGET_VERSION (sequence $TARGET_SEQUENCE); this is the supported forward fix after a failed upgrade"
  elif [ "$TARGET_SEQUENCE" -eq "$_ho_seq" ]; then
    handoff_refuse release_conflict "the signed release has the same sequence as the installed release but a different source ($TARGET_SOURCE_SHA, installed $_ho_sha). Nothing was changed."
  else
    handoff_refuse downgrade_refused "the signed release $TARGET_VERSION (sequence $TARGET_SEQUENCE) is older than the installed release (sequence $_ho_seq). Upgrades only move forward; to return to an earlier release, restore its pre-upgrade backup. Nothing was changed."
  fi
}
if [ "$ACCEPT_INSTALLED_UNKNOWN" = true ] && [ "${TUNNEX_UPGRADE_PRIVILEGED:-}" = 1 ]; then
  echo 'error: --accept-installed-unknown is command line only; the dashboard upgrade cannot skip downgrade protection' >&2
  exit 2
fi
if [ "$HANDOFF" = 1 ]; then
  # Target side: accept only the frozen interface and a complete file set.
  [ "${TUNNEX_UPGRADE_HANDOFF_ABI:-}" = "$HOST_ABI" ] ||
    handoff_refuse handoff_unsupported "the installed upgrade helper used hand-off interface '${TUNNEX_UPGRADE_HANDOFF_ABI:-none}', but this release speaks interface $HOST_ABI. Run the one-time step for older hosts in docs/upgrade.md. Nothing was changed."
  HOST_FILES="${TUNNEX_UPGRADE_HANDOFF_DIR:-}/host"
  [ -n "${TUNNEX_UPGRADE_HANDOFF_DIR:-}" ] && host_files_check "$HOST_FILES" ||
    handoff_refuse handoff_failed 'the hand-off directory is missing or incomplete. Nothing was changed.'
  [ "$MANIFEST_EXPLICIT" = true ] || handoff_refuse handoff_failed 'the hand-off did not include the verified release descriptor. Nothing was changed.'
  trap 'rm -rf "$TUNNEX_UPGRADE_HANDOFF_DIR"' EXIT INT TERM
else
  HO_DIR=
  HO_CID=
  HO_TMPBASE=${TMPDIR:-/tmp}
  HO_UMASK=$(umask)
  ho_finish() {
    _ho_status=$?
    trap - EXIT INT TERM
    [ -z "$HO_CID" ] || docker rm "$HO_CID" >/dev/null 2>&1 || true
    [ -z "$HO_DIR" ] || rm -rf "$HO_DIR"
    if [ "$_ho_status" -ne 0 ] && [ "$APPLY" = true ] && [ "$TERMINAL_STATUS" = false ]; then
      write_status failed handoff_failed
    fi
    exit "$_ho_status"
  }
  trap ho_finish EXIT INT TERM
  umask 077
  HO_DIR=$(mktemp -d "$HO_TMPBASE/tunnex-handoff.XXXXXX")
  mkdir "$HO_DIR/host"
  # The descriptor that is verified is the exact file handed to the target.
  if [ "$MANIFEST_EXPLICIT" = true ]; then
    [ -n "$MANIFEST" ] && [ -r "$MANIFEST" ] || { echo "error: signed manifest is required" >&2; exit 1; }
    cp "$MANIFEST" "$HO_DIR/release.json"
  else
    [ -n "$CATALOG_URL" ] || { echo "error: signed release catalog is not configured; use --manifest for an air-gapped bundle" >&2; exit 1; }
    curl -fsSL "$CATALOG_URL" -o "$HO_DIR/release.json" || { echo "error: could not fetch the signed release catalog" >&2; exit 1; }
  fi
  RELEASE_ENV=$(release_env_of "$HO_DIR/release.json") || {
    echo "error: update blocked; installation verification failed (tampered or incomplete release metadata)" >&2
    exit 13
  }
  TARGET_SOURCE_SHA=$(env_value_of TUNNEX_RELEASE_SOURCE_SHA "$RELEASE_ENV")
  TARGET_VERSION=$(env_value_of TUNNEX_RELEASE_VERSION "$RELEASE_ENV")
  TARGET_SEQUENCE=$(env_value_of TUNNEX_RELEASE_SEQUENCE "$RELEASE_ENV")
  case "$TARGET_SEQUENCE" in ''|*[!0-9]*) echo 'error: signed release verifier omitted TUNNEX_RELEASE_SEQUENCE' >&2; exit 13 ;; esac
  [ "${#TARGET_SOURCE_SHA}" -eq 40 ] || { echo 'error: signed release verifier omitted TUNNEX_RELEASE_SOURCE_SHA' >&2; exit 13; }
  [ -z "$EXPECTED_SOURCE_SHA" ] || [ "$TARGET_SOURCE_SHA" = "$EXPECTED_SOURCE_SHA" ] ||
    handoff_refuse approved_release_changed 'the signed release no longer matches the release approved in the UI'
  [ -z "$EXPECTED_SEQUENCE" ] || [ "$TARGET_SEQUENCE" = "$EXPECTED_SEQUENCE" ] ||
    handoff_refuse approved_release_changed 'the signed release sequence no longer matches the release approved in the UI'
  check_release_order
  HO_IMAGE=$(env_value_of TUNNEX_API_IMAGE "$RELEASE_ENV")
  printf '%s\n' "$HO_IMAGE" | grep -Eqx 'ghcr\.io/tunnexio/tunnex-api@sha256:[0-9a-f]{64}' ||
    handoff_refuse handoff_failed 'the verified release does not pin the API image by digest, so its upgrade helper cannot be trusted. Nothing was changed.'
  if [ -n "$AIRGAP" ]; then
    [ -d "$AIRGAP" ] || { echo "error: air-gap bundle directory not found" >&2; exit 1; }
    for image in "$AIRGAP"/*.tar; do [ -f "$image" ] || continue; docker load -i "$image"; done
  fi
  # A loaded archive may not be addressable by registry digest (classic image
  # store); then the digest is pulled, as the rest of the upgrade does today.
  if [ -z "$AIRGAP" ] || ! docker image inspect "$HO_IMAGE" >/dev/null 2>&1; then
    docker pull "$HO_IMAGE" >/dev/null ||
      handoff_refuse handoff_failed "could not extract the target release's upgrade helper: pulling the verified API image $HO_IMAGE failed. Nothing was changed."
  fi
  # Create (never start) a container from the pinned digest and copy the host
  # files out of it. No code from the target release runs to obtain them.
  HO_CID=$(docker create --pull never --network none "$HO_IMAGE") && [ -n "$HO_CID" ] ||
    handoff_refuse handoff_failed "could not extract the target release's upgrade helper from the verified API image. Nothing was changed."
  docker cp "$HO_CID:$HOST_IMAGE_DIR/." "$HO_DIR/host" ||
    handoff_refuse handoff_failed "could not extract the target release's upgrade helper from the verified API image. Nothing was changed."
  docker rm "$HO_CID" >/dev/null 2>&1 || true
  HO_CID=
  _ho_check=0
  host_files_check "$HO_DIR/host" || _ho_check=$?
  case "$_ho_check" in
    0) ;;
    2) handoff_refuse handoff_unsupported "the target release's upgrade helper uses hand-off interface '$(cat "$HO_DIR/host/HOST_ABI" 2>/dev/null || echo none)', which this installed helper does not support. Upgrade through each intermediate release named in the release notes. Nothing was changed." ;;
    *) handoff_refuse handoff_failed "the target release's host files in the verified API image are incomplete or invalid. Nothing was changed." ;;
  esac
  write_status verifying
  # Hand over: the target owns the status file from here; this process (and its
  # EXIT trap) is replaced, so it can never overwrite the target's result.
  trap - EXIT INT TERM
  set -- --manifest "$HO_DIR/release.json"
  [ "$APPLY" != true ] || set -- "$@" --apply
  [ -z "$EXPECTED_SOURCE_SHA" ] || set -- "$@" --expected-source-sha "$EXPECTED_SOURCE_SHA"
  [ -z "$EXPECTED_SEQUENCE" ] || set -- "$@" --expected-sequence "$EXPECTED_SEQUENCE"
  [ "$ACCEPT_INSTALLED_UNKNOWN" != true ] || set -- "$@" --accept-installed-unknown
  echo "release $TARGET_VERSION verified; handing off to its upgrade helper"
  umask "$HO_UMASK" # the target starts with the caller's file-creation mask
  exec env TMPDIR="$HO_TMPBASE" TUNNEX_DIR="$DIR" TUNNEX_ENV_FILE="$ENV_FILE" TUNNEX_COMPOSE_FILE="$COMPOSE" \
    TUNNEX_RELEASE_PUBLIC_KEY="$PUBLIC_KEY" TUNNEX_UPGRADE_STATUS_FILE="$STATUS_FILE" \
    TUNNEX_UPGRADE_REQUEST_ID="$REQUEST_ID" TUNNEX_UPGRADE_PRIVILEGED="${TUNNEX_UPGRADE_PRIVILEGED:-}" \
    TUNNEX_UPGRADE_HANDOFF=1 TUNNEX_UPGRADE_HANDOFF_ABI="$HOST_ABI" TUNNEX_UPGRADE_HANDOFF_DIR="$HO_DIR" \
    /bin/sh "$HO_DIR/host/upgrade.sh" "$@"
fi
# END UPG-2 TARGET HAND-OFF
# Match Compose's first-file project directory, including an explicit file
# outside the installation directory. Do not guess a top-level project name.
_aa_upgrade_directory=$(CDPATH= cd -- "$(dirname -- "$COMPOSE")" && pwd -P) || exit 13
admit_app_access "$_aa_upgrade_directory"
admit_local_sharing "$_aa_upgrade_directory"
check_edge_subnet
TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/tunnex-upgrade.XXXXXX")
trap 'rm -rf "$TMPDIR"; [ "$HANDOFF" != 1 ] || rm -rf "$TUNNEX_UPGRADE_HANDOFF_DIR"' EXIT INT TERM
finish_upgrade() {
  _status=$?
  trap - EXIT INT TERM
  if [ "$AI_SNAPSHOT_STOPPED" = true ]; then
    compose start bifrost >/dev/null 2>&1 || true
  fi
  if [ "$_status" -ne 0 ] && [ "$LS_MUTATION_STARTED" = true ]; then
    LS_PROFILE_ON=true
    if [ -n "$(dotenv_value TUNNEX_BEAM_EDGE_DEFAULT)" ]; then
      # LS-UX-1 E.1: the proxy also carries public 443 for the console. Keep it
      # serving so the console stays reachable; shares fail closed without
      # current authority.
      compose up -d --no-deps beam-proxy >/dev/null 2>&1 || true
      echo "Local Sharing: the proxy was started again so the console keeps public 443. Fix the reported cause and run this upgrade again. If 443 is not reachable, run: $DIR/tunnex-local-sharing disable --apply" >&2
    else
      # Never serve shares from an unverified stack (LS-UX-1 D.2).
      compose stop beam-proxy >/dev/null 2>&1 || true
      echo 'Local Sharing: the proxy was left stopped. Fix the reported cause and run this upgrade again; shares can be published again once it succeeds.' >&2
    fi
  fi
  if [ "$_status" -ne 0 ] && [ "$AA_MUTATION_STARTED" = true ]; then
    # Never leave the public App Access listener serving on an unverified stack.
    AA_PROFILE_ON=true
    compose stop app-proxy >/dev/null 2>&1 || true
    aa_rollback_guidance
  fi
  rm -rf "$TMPDIR"
  backup_heartbeat_stop
  backup_lock_release
  [ -z "${TUNNEX_UPGRADE_HANDOFF_DIR:-}" ] || rm -rf "$TUNNEX_UPGRADE_HANDOFF_DIR"
  if [ "$_status" -ne 0 ] && [ "$APPLY" = true ] && [ "$TERMINAL_STATUS" = false ]; then
    case "$CURRENT_STAGE" in
      verifying|backing_up|preflight|pulling|restarting|health_check) write_status failed "${CURRENT_STAGE}_failed" ;;
      *) write_status failed upgrade_failed ;;
    esac
  fi
  exit "$_status"
}
aa_rollback_guidance() {
  _aa_compose_files="--compose-file $COMPOSE --compose-file $AA_OVERLAY"
  {
    echo 'App Access: the public app proxy was left stopped. The database may already be migrated forward.'
    if [ "$AA_AUTHORITY_CHANGED" = true ]; then
      echo '  Installation authority changed or a restore marker appeared during the upgrade: a restore or recovery'
      echo '  may have run concurrently. Do not re-run this upgrade or start the proxy. Inspect the restore marker and'
      echo '  complete the App Access restore runbook (fresh proxy credential, logins and republish) first.'
    else
      echo '  Preferred: fix the reported cause and run this upgrade again (it is safe to repeat).'
    fi
    echo '  To return to the previous release instead, restore the verified pre-upgrade backup with the App Access'
    echo '  restore runner. It performs fresh-authority recovery: users sign in again, the proxy credential is'
    echo '  reprovisioned and applications are rechecked and republished. Review the dry run, then add --apply:'
    echo "    python3 $DIR/app-access-restore.py --docker-socket /run/docker.sock --project $AA_PROJECT --directory $DIR $_aa_compose_files --dump $BACKUP_DUMP --manifest $BACKUP_MANIFEST --operator NAME"
    echo '  Do not use raw pg_restore or a down migration for an App Access installation.'
  } >&2
}
trap finish_upgrade EXIT INT TERM
if [ "$MANIFEST_EXPLICIT" = true ]; then
  [ -n "$MANIFEST" ] && [ -r "$MANIFEST" ] || { echo "error: signed manifest is required" >&2; exit 1; }
else
  [ -n "$CATALOG_URL" ] || { echo "error: signed release catalog is not configured; use --manifest for an air-gapped bundle" >&2; exit 1; }
  MANIFEST="$TMPDIR/release.json"
  curl -fsSL "$CATALOG_URL" -o "$MANIFEST" || { echo "error: could not fetch the signed release catalog" >&2; exit 1; }
fi
verify_release() {
  fail_verification() {
    # Keep this deliberately generic: the host log may contain the exact parser
    # or signature reason, while operators and the UI should get one safe action.
    echo "error: update blocked; installation verification failed (tampered or incomplete release metadata)" >&2
    exit 13
  }
  if [ -n "$VERIFY" ]; then
    "$VERIFY" -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" || fail_verification
  elif command -v releaseverify >/dev/null 2>&1; then
    releaseverify -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" || fail_verification
  else
    # releaseverify ships in every API image, so no architecture-specific host
    # binary needs to be downloaded or trusted by the installer.
    # Stream the host manifest into the container because the compose file does
    # not mount the deployment directory into the API service.
    compose exec -T api sh -c \
      'cat > /tmp/tunnex-release.json && releaseverify -manifest /tmp/tunnex-release.json -public-key "$1"' \
      sh "$PUBLIC_KEY" < "$MANIFEST" || fail_verification
  fi
}
verify_release_env() {
  fail_verification() {
    echo "error: update blocked; installation verification failed (tampered or incomplete release metadata)" >&2
    exit 13
  }
  if [ -n "$VERIFY" ]; then
    "$VERIFY" -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -print-env
  elif command -v releaseverify >/dev/null 2>&1; then
    releaseverify -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -print-env
  else
    compose exec -T api sh -c \
      'cat > /tmp/tunnex-release.json && releaseverify -manifest /tmp/tunnex-release.json -public-key "$1" -print-env' \
      sh "$PUBLIC_KEY" < "$MANIFEST"
  fi || fail_verification
}
# Offline, read-only authority admission. backupctl takes the shared restore
# lock in the marker directory, which serving containers mount read-only, so a
# one-off helper gets only that exact named volume writable; ports, other mounts
# and secrets are unchanged and nothing is pulled.
aa_preflight() {
  _aa_helper="$TMPDIR/app-access-preflight.yml"
  [ -f "$_aa_helper" ] || cat >"$_aa_helper" <<'YAML'
services:
  api:
    volumes:
      - type: volume
        source: app_restore
        target: /var/lib/tunnex/app-restore
        read_only: false
YAML
  COMPOSE_PROFILES=$(base_profile)
  export COMPOSE_PROFILES
  set -- --env-file "$ENV_FILE" -f "$COMPOSE" -f "$1" -f "$_aa_helper" \
    run --rm --no-deps --pull never -T --entrypoint backupctl api app-preflight
  [ -z "$PROJECT" ] || set -- --project-name "$PROJECT" "$@"
  TUNNEX_APP_PROXY_IMAGE=$AA_PROXY_PIN docker compose "$@"
}
aa_field() {
  printf '%s\n' "$2" | sed -n "s/.*\"$1\":\"\{0,1\}\([0-9a-f-]*\)\"\{0,1\}[,}].*/\1/p" | head -1
}
# Prints "generation version schema" for a clean, completed authority.
aa_authority() {
  _aa_json=$(aa_preflight "$1" 2>/dev/null) || return 1
  _aa_schema=$(aa_field schema_version "$_aa_json")
  _aa_ceiling=$(aa_field supported_schema_version "$_aa_json")
  _aa_generation=$(aa_field generation "$_aa_json")
  _aa_version=$(aa_field authority_version "$_aa_json")
  case "$_aa_json" in *'"recovery_completed":true'*) ;; *) return 1 ;; esac
  case "$_aa_generation" in ''|00000000-0000-0000-0000-000000000000) return 1 ;; esac
  [ -n "$_aa_schema" ] && [ "$_aa_schema" = "$_aa_ceiling" ] && [ -n "$_aa_version" ] || return 1
  printf '%s %s %s\n' "$_aa_generation" "$_aa_version" "$_aa_schema"
}
[ -z "$COMPOSE_SHA256" ] || {
  [ "$(file_sha256 "$COMPOSE")" = "$COMPOSE_SHA256" ] || {
    echo "error: update blocked; installed deployment files changed after provisioning" >&2
    exit 13
  }
}
verify_release
RELEASE_ENV=$(verify_release_env)
release_value() {
  _key=$1
  _value=$(printf '%s\n' "$RELEASE_ENV" | sed -n "s/^${_key}=//p" | head -1)
  [ -n "$_value" ] || { echo "error: signed release verifier omitted ${_key}" >&2; exit 13; }
  printf '%s' "$_value"
}
TARGET_SOURCE_SHA=$(release_value TUNNEX_RELEASE_SOURCE_SHA)
TARGET_VERSION=$(release_value TUNNEX_RELEASE_VERSION)
TARGET_SEQUENCE=$(release_value TUNNEX_RELEASE_SEQUENCE)
[ -z "$EXPECTED_SOURCE_SHA" ] || [ "$TARGET_SOURCE_SHA" = "$EXPECTED_SOURCE_SHA" ] || {
  write_status failed approved_release_changed
  echo "error: update blocked; the signed release no longer matches the release approved in the UI" >&2
  exit 13
}
[ -z "$EXPECTED_SEQUENCE" ] || [ "$TARGET_SEQUENCE" = "$EXPECTED_SEQUENCE" ] || {
  write_status failed approved_release_changed
  echo "error: update blocked; the signed release sequence no longer matches the release approved in the UI" >&2
  exit 13
}
# The target re-checks downgrade/replay itself; it trusts nothing it was handed.
check_release_order
write_status verifying
# Air-gap archives were loaded by the installed helper before the hand-off.
if [ "$AA_PRESENT" = true ]; then
  # The installed verifier must authenticate the signed proxy image itself; a
  # release without one cannot upgrade an App Access installation.
  _aa_env=$(
    if [ -n "$VERIFY" ]; then
      "$VERIFY" -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -require-app-proxy -print-env
    elif command -v releaseverify >/dev/null 2>&1; then
      releaseverify -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -require-app-proxy -print-env
    else
      compose exec -T api sh -c \
        'cat > /tmp/tunnex-release.json && releaseverify -manifest /tmp/tunnex-release.json -public-key "$1" -require-app-proxy -print-env' \
        sh "$PUBLIC_KEY" < "$MANIFEST"
    fi 2>/dev/null
  ) || _aa_env=
  AA_PROXY_PIN=$(printf '%s\n' "$_aa_env" | sed -n 's/^TUNNEX_APP_PROXY_IMAGE=//p' | head -1)
  [ "$(printf '%s\n' "$_aa_env" | sed -n 's/^TUNNEX_RELEASE_SOURCE_SHA=//p' | head -1)" = "$TARGET_SOURCE_SHA" ] || AA_PROXY_PIN=
  printf '%s\n' "$AA_PROXY_PIN" | grep -Eqx 'ghcr\.io/tunnexio/tunnex-app-proxy@sha256:[0-9a-f]{64}' || {
    write_status failed app_access_admission_failed
    aa_refuse 'requires a target release with a signed App Access proxy image (verified with -require-app-proxy)'
  }
  for _aa_asset in compose.yml restore.py tunnex-app-access.py; do
    cp "$HOST_FILES/app-access/${_aa_asset}" "$TMPDIR/app-access-${_aa_asset}" || {
      write_status failed app_access_admission_failed
      echo 'error: the App Access composition of the signed release is missing from its host files' >&2; exit 13;
    }
  done
  echo "App Access: upgrade will snapshot authority, back up, stop app-proxy, migrate the API, verify unchanged authority, then start the signed proxy $AA_PROXY_PIN"
fi
if [ "$LS_PRESENT" = true ]; then
  _ls_env=$(
    if [ -n "$VERIFY" ]; then
      "$VERIFY" -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -require-beam-proxy -print-env
    elif command -v releaseverify >/dev/null 2>&1; then
      releaseverify -manifest "$MANIFEST" -public-key "$PUBLIC_KEY" -require-beam-proxy -print-env
    else
      compose exec -T api sh -c \
        'cat > /tmp/tunnex-release.json && releaseverify -manifest /tmp/tunnex-release.json -public-key "$1" -require-beam-proxy -print-env' \
        sh "$PUBLIC_KEY" < "$MANIFEST"
    fi 2>/dev/null
  ) || _ls_env=
  LS_PROXY_PIN=$(printf '%s\n' "$_ls_env" | sed -n 's/^TUNNEX_BEAM_PROXY_IMAGE=//p' | head -1)
  [ "$(printf '%s\n' "$_ls_env" | sed -n 's/^TUNNEX_RELEASE_SOURCE_SHA=//p' | head -1)" = "$TARGET_SOURCE_SHA" ] || LS_PROXY_PIN=
  printf '%s\n' "$LS_PROXY_PIN" | grep -Eqx 'ghcr\.io/tunnexio/tunnex-beam-proxy@sha256:[0-9a-f]{64}' ||
    ls_refuse local_sharing_admission_failed 'requires a target release with a signed Local Sharing proxy image (verified with -require-beam-proxy)'
  cp "$HOST_FILES/beam/compose.yml" "$TMPDIR/local-sharing-compose.yml" ||
    ls_refuse local_sharing_admission_failed 'composition of the signed release is missing from its host files'
  echo "Local Sharing: upgrade will back up, stop beam-proxy, migrate and check the API, then start the signed proxy $LS_PROXY_PIN"
fi
echo "release verified; preflight and backup are required before mutation"
compose_prefix="docker compose"
[ -z "$PROJECT" ] || compose_prefix="$compose_prefix --project-name $PROJECT"
echo "  a PostgreSQL dump and matching key-bound manifest will be retained under $DIR/backups"
echo "  $compose_prefix --env-file $ENV_FILE -f $COMPOSE exec -T -e TUNNEX_PREFLIGHT_BACKUP_CONFIRMED=yes api preflight"
[ "$APPLY" = true ] || { echo "dry run: re-run with --apply after reviewing the commands above"; exit 0; }
if [ "$AA_PRESENT" = true ]; then
  AA_BEFORE=$(aa_authority "$TMPDIR/app-access-compose.yml") || {
    write_status failed app_access_admission_failed
    aa_refuse 'authority preflight refused: a restore marker is pending, the schema is dirty or not this release, or installation authority is incomplete. Finish or inspect the restore with the App Access restore runner (deploy/app-access/restore.py of the installed release)'
  }
fi
# BKP-UX-1: the pre-upgrade backup is the same verified backup --backup takes.
# One upgrade, backup or restore at a time; a backup already running is waited for.
backup_dir_ready || {
  write_status failed backup_failed
  echo "error: upgrade blocked; the backups directory $BACKUP_DIR cannot be created or written" >&2
  exit 13
}
_lock_wait=0
until backup_lock_acquire upgrade || restore_test_yield_acquire upgrade nowait; do
  _lock_wait=$((_lock_wait + 1))
  if [ "$BACKUP_LOCK_OWNER" = upgrade ] || [ "$BACKUP_LOCK_OWNER" = restore ] || [ "$_lock_wait" -gt 180 ]; then
    write_status failed backup_failed
    echo "error: upgrade blocked; another upgrade, backup or restore is running on this server. Nothing was changed." >&2
    exit 13
  fi
  [ "$_lock_wait" -gt 1 ] || echo 'a backup is running; the upgrade continues when it has finished'
  sleep 5
done
cloud_stop_running_copy
backup_prepare "$(upgrade_backup_name)"
write_status backing_up
write_backup_index running
if ! backup_run pre-upgrade; then
  write_backup_index failed "$BACKUP_REASON"
  # The upgrade status keeps its existing reason codes.
  case "$BACKUP_REASON" in
    backup_empty|database_unreachable) write_status failed backup_failed ;;
    *) write_status failed "$BACKUP_REASON" ;;
  esac
  echo "error: upgrade blocked; $BACKUP_ERROR" >&2
  exit 13
fi
write_backup_index idle '' success
write_status preflight
compose exec -T -e TUNNEX_PREFLIGHT_BACKUP_CONFIRMED=yes api preflight
set_dotenv() {
  _key=$1 _value=$2 _tmp="$ENV_FILE.next"
  umask 077
  # Values originate in a verified descriptor. Reject newlines anyway: dotenv is
  # operator input on every subsequent run and must never become shell syntax.
  case "$_value" in *'\n'*|*'\r'*) echo "error: invalid verified release value" >&2; exit 13;; esac
  awk -F= -v key="$_key" -v value="$_value" '
    $1 == key { print key "=" value; seen=1; next }
    { print }
    END { if (!seen) print key "=" value }
  ' "$ENV_FILE" > "$_tmp"
  mv "$_tmp" "$ENV_FILE"
}
public_url_scheme() {
  case "$1" in https://*) printf '%s' https ;; http://*) printf '%s' http ;; *) return 1 ;; esac
}
public_url_is_ip() {
  _authority=${1#*://}
  case "$_authority" in
    \[*\]*) _host=${_authority%%]*}; _host="${_host}]" ;;
    *) _host=${_authority%%:*} ;;
  esac
  case "$_host" in
    \[*:*\]) return 0 ;;
    *[!0-9.]* | '') return 1 ;;
    *) return 0 ;;
  esac
  return 1
}
public_ipv4_ok() {
	printf '%s\n' "$1" | awk -F. '
		NF != 4 { exit 1 }
		{
			for (i = 1; i <= 4; i++) {
				if ($i !~ /^[0-9]+$/ || length($i) > 3 || $i ~ /^0[0-9]/ || $i + 0 > 255) exit 1
			}
			a = $1 + 0; b = $2 + 0; c = $3 + 0
			if (a == 0 || a == 10 || a == 127 || a >= 224 ||
			    (a == 100 && b >= 64 && b <= 127) ||
			    (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
			    (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) ||
			    (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
			    (a == 203 && b == 0 && c == 113)) exit 1
		}'
}
# BEGIN EXPLICIT EDGE PROXY VALIDATION
edge_trusted_proxies_ok() {
  printf '%s\n' "$1" | LC_ALL=C awk '
    function ipv4(ip, a,n,i) {
      n=split(ip,a,"."); if(n!=4) return 0
      for(i=1;i<=n;i++) if(a[i]!~/^[0-9]+$/ || length(a[i])>3 || a[i]~/^0[0-9]/ || a[i]+0>255) return 0
      return 1
    }
    function groups(ip, a,n,i) {
      if(ip=="") return 0
      n=split(ip,a,":")
      for(i=1;i<=n;i++) if(a[i]!~/^[0-9a-fA-F]+$/ || length(a[i])>4) return -1
      return n
    }
    function ipv6(ip, a,n,l,r) {
      if(ip!~/^[0-9a-fA-F:]+$/) return 0
      n=split(ip,a,"::")
      if(n==1) return groups(ip)==8
      if(n!=2) return 0
      l=groups(a[1]); r=groups(a[2])
      return l>=0 && r>=0 && l+r<8
    }
    NR!=1 || length($0)>4096 || /[^0-9a-fA-F.:\/ ]/ || NF<1 || NF>64 { exit 1 }
    {
      for(j=1;j<=NF;j++) {
        n=split($j,part,"/"); if(n>2) exit 1
        if(ipv4(part[1])) bits=32
        else if(ipv6(part[1])) bits=128
        else exit 1
        if(n==2 && (part[2]!~/^[1-9][0-9]*$/ || part[2]+0>bits)) exit 1
      }
    }'
}
# END EXPLICIT EDGE PROXY VALIDATION

prepare_edge_config() {
  # Validate the downloaded target before replacing any deployment settings.
  # A legacy target must not silently replace working public-IP ACME with
  # Caddy's default internal certificate issuer.
  EDGE_CONFIG_REQUIRED=false
  EDGE_PUBLIC_IP=
  _base=$(dotenv_value APP_BASE_URL)
  _mode=$(dotenv_value TUNNEX_TLS_MODE)
  if [ "$_mode" = direct ] && [ "${_base#https://}" != "$_base" ] && public_url_is_ip "$_base"; then
    _authority=${_base#https://}
    _host=${_authority%%:*}
    if ! public_ipv4_ok "$_host" || { [ "$_authority" != "$_host" ] && [ "$_authority" != "$_host:443" ]; }; then
      echo 'error: upgrade blocked; direct IP HTTPS requires a public IPv4 address on port 443' >&2
      exit 13
    fi
    EDGE_PUBLIC_IP=$_host
    grep -Fq 'TUNNEX_EDGE_PUBLIC_IP' "$1" && grep -Fq 'TUNNEX_EDGE_LISTEN' "$1" || {
      echo 'error: upgrade blocked; target release does not support the installed public-IP HTTPS endpoint' >&2
      exit 13
    }
  fi
  grep -Fq 'TUNNEX_EDGE_LISTEN' "$1" || return 0
  EDGE_CONFIG_REQUIRED=true
  _scheme=$(public_url_scheme "$_base") || {
    echo "error: upgrade blocked; APP_BASE_URL must be an http:// or https:// URL before the public edge can be configured" >&2
    exit 13
  }
  if [ -z "$_mode" ]; then
    case "$_scheme" in
      http) _mode=http ;;
      https) if public_url_is_ip "$_base"; then _mode=terminated; else _mode=direct; fi ;;
    esac
  fi
  case "$_mode" in
    direct) EDGE_LISTEN=$_base ;;
    terminated|http) EDGE_LISTEN=http://:80 ;;
    *) echo "error: upgrade blocked; TUNNEX_TLS_MODE must be direct, terminated, or http" >&2; exit 13 ;;
  esac
  if grep -Fq 'TUNNEX_EDGE_TRUSTED_PROXIES' "$1" && [ "$_mode" = terminated ]; then
    edge_trusted_proxies_ok "$(dotenv_value TUNNEX_EDGE_TRUSTED_PROXIES)" || {
      echo 'error: upgrade blocked; set TUNNEX_EDGE_TRUSTED_PROXIES in .env to explicit load-balancer IPs/CIDRs (space-separated, no /0) for externally terminated HTTPS' >&2
      exit 13
    }
  fi
  EDGE_MODE=$_mode
  case "$_scheme" in https) EDGE_COOKIE_SECURE=true ;; http) EDGE_COOKIE_SECURE=false ;; esac
}
ensure_edge_config() {
  [ "$EDGE_CONFIG_REQUIRED" = true ] || return 0
  set_dotenv TUNNEX_TLS_MODE "$EDGE_MODE"
  set_dotenv TUNNEX_EDGE_LISTEN "$EDGE_LISTEN"
  set_dotenv TUNNEX_EDGE_PUBLIC_IP "$EDGE_PUBLIC_IP"
  set_dotenv TUNNEX_COOKIE_SECURE "$EDGE_COOKIE_SECURE"
}
SOURCE_SHA=$(release_value TUNNEX_RELEASE_SOURCE_SHA)
VERSION=$(release_value TUNNEX_RELEASE_VERSION)
write_status pulling
# Every host file comes from the verified API image (UPG-2), never from a URL.
cp "$HOST_FILES/tunnex.yml" "$TMPDIR/tunnex.yml" || {
  echo "error: the deployment manifest of the signed release is missing from its host files" >&2; exit 13;
}
grep -q 'TUNNEX_ENV: production' "$TMPDIR/tunnex.yml" && ! grep -qi 'mailpit' "$TMPDIR/tunnex.yml" || {
  echo "error: signed release points to a non-production deployment manifest" >&2; exit 13;
}
if [ "$(dotenv_value TUNNEX_DATABASE_MODE)" = external ]; then
  grep -Fq 'TUNNEX_DATABASE_URL:' "$TMPDIR/tunnex.yml" && grep -Fq 'bundled-db' "$TMPDIR/tunnex.yml" || {
    echo 'error: upgrade blocked; target release does not support the existing external database' >&2; exit 13;
  }
fi
prepare_edge_config "$TMPDIR/tunnex.yml"
AI_BUNDLED=false
if grep -Fq '${TUNNEX_AI_ENGINE_IMAGE:' "$TMPDIR/tunnex.yml"; then
  AI_BUNDLED=true
  AI_IMAGE_PIN=$(printf '%s\n' "$RELEASE_ENV" | sed -n 's/^TUNNEX_AI_ENGINE_IMAGE=//p' | head -1)
  if [ -z "$AI_IMAGE_PIN" ]; then
    # Older installed verifiers authenticate the descriptor's extra images but
    # do not export their pins. Run the already-verified target API by digest;
    # never extract a runnable engine image from unverified JSON.
    _ai_verifier_image=$(release_value TUNNEX_API_IMAGE)
    docker pull "$_ai_verifier_image"
    # The systemd runner has PrivateTmp=true, so its host temporary path is
    # not visible to the Docker daemon. Stream into the verifier container's
    # own temporary file instead of asking the daemon to bind that path.
    RELEASE_ENV=$(docker run --rm -i --network none --entrypoint sh \
      "$_ai_verifier_image" -c \
      'cat > /tmp/tunnex-release.json && exec releaseverify -manifest /tmp/tunnex-release.json -public-key "$1" -expected-source-sha "$2" -print-env' \
      sh "$PUBLIC_KEY" "$SOURCE_SHA" < "$MANIFEST") || {
      echo 'error: update blocked; target release verification failed' >&2
      exit 13
    }
    [ "$(release_value TUNNEX_API_IMAGE)" = "$_ai_verifier_image" ] || {
      echo 'error: update blocked; target verifier image did not match the verified release' >&2
      exit 13
    }
    AI_IMAGE_PIN=$(release_value TUNNEX_AI_ENGINE_IMAGE)
  fi
  cp "$HOST_FILES/ai-bootstrap.sh" "$TMPDIR/ai-bootstrap.sh" || {
    echo 'error: the AI bootstrap helper of the signed release is missing from its host files' >&2; exit 13;
  }
  sh -n "$TMPDIR/ai-bootstrap.sh"
  cp "$HOST_FILES/ai-gateway/config-managed.json" "$TMPDIR/ai-engine.json" || {
    echo 'error: the managed AI configuration of the signed release is missing from its host files' >&2; exit 13;
  }
  AI_ENV_FILE=$ENV_FILE
  AI_COMPOSE_PROJECT=${PROJECT:-tunnex}
  ai_fail() { echo "error: update blocked; $*" >&2; exit 13; }
  ai_docker() { docker "$@"; }
  . "$TMPDIR/ai-bootstrap.sh"
  ai_validate_existing
  if [ -f "$DIR/ai-engine.json" ] && grep -Eq '"providers"[[:space:]]*:' "$DIR/ai-engine.json"; then
    ai_fail 'Existing file-managed AI configuration requires a reviewed migration; it was preserved.'
  fi
  if [ "$(dotenv_value TUNNEX_AI_BOOTSTRAP_VERSION)" = 1 ]; then
    # SQLite config/log volumes need a consistent snapshot, together with the
    # matching durable key. Preserve the old engine image for immediate restart.
    _ai_backup_image=$(dotenv_value TUNNEX_AI_ENGINE_IMAGE)
    [ -n "$_ai_backup_image" ] || ai_fail 'Existing AI storage has no recorded engine image.'
    for _ai_volume in ai_engine_config ai_engine_logs; do
      docker volume inspect "${AI_COMPOSE_PROJECT}_${_ai_volume}" >/dev/null || ai_fail 'Recorded AI storage is missing; restore it before upgrading.'
    done
    compose stop bifrost
    AI_SNAPSHOT_STOPPED=true
    _ai_snapshot="$BACKUP_DIR/${BACKUP_BASE}.ai.tar.gz"
    _ai_policy_backup="$BACKUP_DIR/${BACKUP_BASE}.ai-egress-policy.json"
    if ! docker run --rm --network none --user 0 --entrypoint sh \
      -v "${AI_COMPOSE_PROJECT}_ai_engine_config:/snapshot/config:ro" \
      -v "${AI_COMPOSE_PROJECT}_ai_engine_logs:/snapshot/logs:ro" \
      "$_ai_backup_image" -c 'tar -czf - -C /snapshot config logs' >"$_ai_snapshot" ||
      [ ! -s "$_ai_snapshot" ] ||
      ! cp "$ENV_FILE" "$BACKUP_DIR/${BACKUP_BASE}.ai.env" ||
      ! cp "$DIR/ai-engine.json" "$BACKUP_DIR/${BACKUP_BASE}.ai-engine.json" ||
      { [ -f "$_ai_policy_file" ] && ! cp "$_ai_policy_file" "$_ai_policy_backup"; }; then
      compose start bifrost
      AI_SNAPSHOT_STOPPED=false
      ai_fail 'AI storage snapshot failed; the original engine was restarted.'
    fi
    chmod 0600 "$_ai_snapshot" "$BACKUP_DIR/${BACKUP_BASE}.ai.env" "$BACKUP_DIR/${BACKUP_BASE}.ai-engine.json"
    [ ! -f "$_ai_policy_backup" ] || chmod 0600 "$_ai_policy_backup"
    compose start bifrost
    AI_SNAPSHOT_STOPPED=false
  fi
fi
# Online catalog downloads already land at this destination. Avoid copying a
# file onto itself; GNU cp exits non-zero for that case and would abort the
# upgrade after the preflight/backup gate has passed.
if [ "$MANIFEST" != "$TMPDIR/release.json" ]; then
  cp "$MANIFEST" "$TMPDIR/release.json"
fi
for key in TUNNEX_API_IMAGE TUNNEX_WEB_IMAGE TUNNEX_NGINX_IMAGE TUNNEX_NODE_AGENT_IMAGE TUNNEX_MIGRATE_IMAGE TUNNEX_RELEASE_SEQUENCE; do
  set_dotenv "$key" "$(release_value "$key")"
done
set_dotenv TUNNEX_RELEASE_VERSION "$VERSION"
set_dotenv TUNNEX_RELEASE_SOURCE_SHA "$SOURCE_SHA"
set_dotenv TUNNEX_VERSION "$VERSION"
set_dotenv TUNNEX_SOURCE_REF "$SOURCE_SHA"
case "$(dotenv_value TUNNEX_DATABASE_MODE)" in
  external) set_dotenv COMPOSE_PROFILES external-db ;;
  *) set_dotenv COMPOSE_PROFILES bundled-db ;;
esac
_profiles=$(base_profile)
if [ "$AA_PRESENT" = true ]; then
  set_dotenv TUNNEX_APP_PROXY_IMAGE "$AA_PROXY_PIN"
  [ "$AA_PROXY" != true ] || _profiles="$_profiles,app-access"
fi
if [ "$LS_PRESENT" = true ]; then
  set_dotenv TUNNEX_BEAM_PROXY_IMAGE "$LS_PROXY_PIN"
  [ "$LS_PROXY" != true ] || _profiles="$_profiles,beam"
fi
set_dotenv COMPOSE_PROFILES "$_profiles"
set_dotenv TUNNEX_RELEASE_MANIFEST_PATH /var/lib/tunnex/release.json
mv "$TMPDIR/tunnex.yml" "$COMPOSE"
mv "$TMPDIR/release.json" "$DIR/release.json"
# The descriptor is public signed metadata, not a credential. Curl/mktemp commonly
# leave it at 0600, but the API runs as an unprivileged container user and must be
# able to verify this read-only bind mount at every boot.
chmod 0644 "$DIR/release.json"
ensure_edge_config
if [ "$AI_BUNDLED" = true ]; then
  mv "$TMPDIR/ai-bootstrap.sh" "$DIR/ai-bootstrap.sh"
  ai_refresh_engine_config "$DIR/ai-engine.json" "$TMPDIR/ai-engine.json"
  chmod 0644 "$DIR/ai-engine.json" "$DIR/ai-bootstrap.sh"
  ai_set_env() { set_dotenv "$@"; }
  ai_prepare_config
  if [ "${AI_HTTP_UI_POLICY:-false}" = true ]; then
    echo 'Private AI backend ready; saved HTTP policy is retained in Settings > AI Gateway transport. HTTPS remains available.'
  elif [ -z "$(ai_env_value TUNNEX_AI_GATEWAY_URL)" ]; then
    echo 'Private AI backend installed; AI configuration and access remain off until a real HTTPS public URL is configured.'
  elif [ "$(ai_env_value TUNNEX_AI_ALLOW_PRIVATE_HTTP)" = true ]; then
    echo 'Private HTTP AI is enabled by operator policy; keep the real control-plane endpoint private/VPN-only and network restrictions verified.'
  fi
fi
set_dotenv TUNNEX_COMPOSE_SHA256 "$(file_sha256 "$COMPOSE")"
if [ "$AA_PRESENT" = true ]; then
  # Signed-source overlay replaces any operator overlay (left on disk untouched);
  # identity (barrier volume, secrets, port, project) was verified above.
  mv "$TMPDIR/app-access-compose.yml" "$AA_OVERLAY"
  mv "$TMPDIR/app-access-restore.py" "$DIR/app-access-restore.py"
  # AA-EN-1: the host command (renew; adopt is run from the extracted release).
  mv "$TMPDIR/app-access-tunnex-app-access.py" "$DIR/tunnex-app-access"
  chmod 0644 "$AA_OVERLAY" "$DIR/app-access-restore.py"
  chmod 0755 "$DIR/tunnex-app-access"
  set_dotenv TUNNEX_APP_ACCESS_COMPOSE_SHA256 "$(file_sha256 "$AA_OVERLAY")"
  AA_COMPOSE_ACTIVE=true
  AA_PROFILE_ON=$AA_PROXY
fi
if [ "$LS_PRESENT" = true ]; then
  # The signed release's overlay replaces the installed copy (identity verified above).
  mv "$TMPDIR/local-sharing-compose.yml" "$LS_OVERLAY"
  chmod 0644 "$LS_OVERLAY"
  set_dotenv TUNNEX_LOCAL_SHARING_COMPOSE_SHA256 "$(file_sha256 "$LS_OVERLAY")"
  LS_COMPOSE_ACTIVE=true
  LS_PROFILE_ON=$LS_PROXY
fi
compose pull
write_status restarting
if [ "$LS_PRESENT" = true ]; then
  LS_MUTATION_STARTED=true
  # The old Local Sharing proxy must never talk to the new API either.
  [ "$LS_PROXY" != true ] || compose stop beam-proxy
  LS_PROFILE_ON=false
fi
if [ "$AA_PRESENT" = true ]; then
  AA_MUTATION_STARTED=true
  # The old proxy must never talk to the new API; stop it before replacement.
  [ "$AA_PROXY" != true ] || compose stop app-proxy
  AA_PROFILE_ON=false
fi
compose_up -d --wait --wait-timeout 900
if [ "${AI_ENGINE_CONFIG_UPDATED:-false}" = true ]; then
  # The engine reads ai-engine.json only at start; Compose does not recreate it
  # for a changed bind-mounted file when its image is unchanged.
  compose up -d --wait --wait-timeout 300 --no-deps --force-recreate bifrost
fi
compose ps --all
if [ "$AA_PRESENT" = true ]; then
  # The API checked the barrier before migrating. Readback with the target
  # binary: clean schema at its ceiling and the very same completed authority.
  AA_AFTER=$(aa_authority "$AA_OVERLAY") || AA_AFTER=
  if [ -z "$AA_AFTER" ] || [ "${AA_AFTER% *}" != "${AA_BEFORE% *}" ]; then
    AA_AUTHORITY_CHANGED=true
    write_status failed app_access_authority_changed
    echo 'error: upgrade stopped; App Access authority readback after migration did not match the pre-upgrade authority (or a restore marker appeared).' >&2
    exit 13
  fi
  if [ "$AA_PROXY" = true ]; then
    AA_PROFILE_ON=true
    compose up -d --wait --wait-timeout 300 --no-deps app-proxy
  fi
  echo "App Access authority unchanged (generation ${AA_AFTER%% *}); schema ${AA_BEFORE##* } -> ${AA_AFTER##* }"
fi
write_status health_check
if ! healthcheck; then
  write_status failed health_check_failed
  if [ "$AA_PRESENT" = true ]; then
    echo "error: upgrade health check failed" >&2
  else
    echo "error: upgrade health check failed; restore the verified pre-upgrade backup before retrying" >&2
  fi
  exit 14
fi
if [ "$LS_PRESENT" = true ] && [ "$LS_PROXY" = true ]; then
  # Liveness only: serving readiness depends on the installation's DNS/TLS
  # checks, which the console reports; it must not fail a platform upgrade.
  LS_PROFILE_ON=true
  compose up -d --wait --wait-timeout 300 --no-deps beam-proxy || {
    write_status failed local_sharing_start_failed
    echo 'error: upgrade stopped; the signed Local Sharing proxy did not become healthy. The control plane is upgraded and healthy.' >&2
    [ -z "$(dotenv_value TUNNEX_BEAM_EDGE_DEFAULT)" ] ||
      echo "  The Local Sharing proxy also carries public 443 (single-IP edge). To give 443 back to the console now, run: $DIR/tunnex-local-sharing disable --apply" >&2
    exit 14
  }
  echo "Local Sharing proxy started from $LS_PROXY_PIN"
fi
write_status healthy
if [ "$AA_PRESENT" = true ] && [ -n "$(dotenv_value TUNNEX_APP_ACCESS_ADOPTED_CONFIG_FILES)" ]; then
  # The adopted layout now runs from the managed files; the record has done its job.
  awk -F= '$1 != "TUNNEX_APP_ACCESS_ADOPTED_CONFIG_FILES" && $1 != "TUNNEX_APP_ACCESS_ADOPTED_OVERLAYS_SHA256"' \
    "$ENV_FILE" >"$ENV_FILE.next" && mv "$ENV_FILE.next" "$ENV_FILE" ||
    echo 'warning: the App Access adoption record could not be removed from .env; it is harmless' >&2
fi
# U3: adopt this release's helper only now that it has completed an upgrade on
# this host. A failure here leaves the previous trampoline, which still hands off.
install_host_copies() {
  install -m 0755 "$HOST_FILES/upgrade.sh" "$DIR/upgrade.sh.next" &&
    mv -f "$DIR/upgrade.sh.next" "$DIR/upgrade.sh" || return 1
  ROOT_UPGRADE_DIR=${TUNNEX_ROOT_UPGRADE_DIR:-/usr/local/lib/tunnex}
  # The dashboard runner is privileged. A command-line upgrade run as root on a
  # host that has the runner refreshes the same root copies (BKP-UX-1 H7):
  # the units start those, not the copy in the installation directory.
  [ "${TUNNEX_UPGRADE_PRIVILEGED:-}" = 1 ] || { [ "$(id -u)" = 0 ] && [ -d "$ROOT_UPGRADE_DIR" ]; } || return 0
  if [ "$(id -u)" = 0 ]; then set -- -o root -g root; else set --; fi
  install -d "$@" -m 0755 "$ROOT_UPGRADE_DIR" || return 1
  for _copy in upgrade.sh upgrade-runner.sh; do
    install -m 0755 "$@" "$HOST_FILES/$_copy" "$ROOT_UPGRADE_DIR/$_copy.next" &&
      mv -f "$ROOT_UPGRADE_DIR/$_copy.next" "$ROOT_UPGRADE_DIR/$_copy" || return 1
  done
  # BKP-UX-1 D9: an existing install gains the daily backup timer and the
  # "Back up now" path unit here. Only the real root helper directory installs
  # into the real unit directory.
  if [ -n "${TUNNEX_SYSTEMD_DIR:-}" ] || { [ -z "${TUNNEX_ROOT_UPGRADE_DIR:-}" ] && [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ]; }; then
    if install_backup_units "$ROOT_UPGRADE_DIR"; then
      write_backup_index keep
    else
      echo 'warning: the upgrade succeeded, but the daily backup timer could not be installed; ./upgrade.sh --backup still works' >&2
    fi
  fi
}
# LS-UX-1 E.2: the one-step Local Sharing command is always available on the host.
if install -m 0755 "$HOST_FILES/beam/tunnex-local-sharing.py" "$DIR/tunnex-local-sharing.next" 2>/dev/null; then
  mv -f "$DIR/tunnex-local-sharing.next" "$DIR/tunnex-local-sharing"
else
  echo 'warning: the tunnex-local-sharing command could not be installed; the upgrade itself succeeded' >&2
fi
if ! install_host_copies; then
  echo "warning: the upgrade succeeded, but the installed upgrade helper could not be updated; the next upgrade still works through the current helper" >&2
fi
echo "upgrade health check passed"
echo "upgrade applied; retain the backup manifest and dump for forward-only rollback"
