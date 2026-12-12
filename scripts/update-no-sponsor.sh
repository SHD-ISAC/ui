#!/usr/bin/env bash
# SHA256-verified updater for SHD-ISAC/ui immutable no-sponsor releases and sidecars.
# Supports Linux amd64/arm64 systemd installations without touching Xray core or user data.
set -Eeuo pipefail
umask 077

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '%s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: update-no-sponsor.sh [options]
  --tag <tag>              Install or roll back to a specific no-sponsor-<40-hex-sha> release
  --with-he-ipv6-pool      Install or update the he-ipv6-pool sidecar binary
  --with-usque             Install or update the usque sidecar binary
  --with-sidecars          Install or update both he-ipv6-pool and usque
  --usque-tag <tag>        Pin a specific release tag from SHD-ISAC/usque
  -h, --help               Show this help
EOF
}

tag="${XUI_NO_SPONSOR_TAG:-}"
usque_tag="${XUI_USQUE_TAG:-}"
want_he=0
want_usque=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      [[ $# -ge 2 ]] || die "Missing value for --tag"
      tag="$2"
      shift 2
      ;;
    --usque-tag)
      [[ $# -ge 2 ]] || die "Missing value for --usque-tag"
      usque_tag="$2"
      shift 2
      ;;
    --with-he-ipv6-pool)
      want_he=1
      shift
      ;;
    --with-usque)
      want_usque=1
      shift
      ;;
    --with-sidecars)
      want_he=1
      want_usque=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown argument: $1"
      ;;
  esac
done

[[ "$EUID" -eq 0 ]] || die "Run as root"
for cmd in curl sha256sum tar awk install systemctl python3; do
  command -v "$cmd" >/dev/null 2>&1 || die "Missing command: $cmd"
done

case "$(uname -m)" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) die "Unsupported architecture: $(uname -m) (supported: x86_64/amd64, aarch64/arm64)" ;;
esac

systemctl cat x-ui.service >/dev/null 2>&1 || die "x-ui systemd service not found (Docker unsupported)"

main_dir="${XUI_MAIN_FOLDER:-/usr/local/x-ui}"
bin_dir="${XUI_BIN_FOLDER:-${main_dir}/bin}"
db_dir="${XUI_DB_FOLDER:-/etc/x-ui}"
target="${main_dir}/x-ui"
[[ -f "$target" && ! -L "$target" ]] || die "Existing panel binary not found: $target"
[[ -d "$db_dir" ]] || die "Expected ${db_dir}; check XUI_DB_FOLDER"

if [[ -f "${bin_dir}/he-ipv6-pool-linux-${arch}" || -f "${bin_dir}/he-ipv6-pool" ]]; then
  want_he=1
fi
if [[ -f "${bin_dir}/usque-linux-${arch}" || -f "${bin_dir}/usque" ]]; then
  want_usque=1
fi

temp="$(mktemp -d /var/tmp/xui-no-sponsor.XXXXXXXX)"
backup=""
restart_on_failure=0
finish() {
  rc=$?
  if [[ "$rc" -ne 0 && "$restart_on_failure" -eq 1 ]]; then
    log "Restoring previous binary and restarting service"
    [[ -z "$backup" ]] || cp -p "$backup" "$target" || true
    systemctl daemon-reload || true
    systemctl restart x-ui.service || true
  fi
  rm -rf "$temp"
}
trap finish EXIT

verify_and_extract_single() {
  local base_url="$1"
  local asset="$2"
  local expected_entry="$3"
  local out_file="$4"
  local pinned_sha="${5:-}"

  curl -fL --retry 4 --connect-timeout 20 --max-time 300 -o "$temp/$asset" "$base_url/$asset"
  curl -fL --retry 4 --connect-timeout 20 --max-time 60 -o "$temp/$asset.sha256" "$base_url/$asset.sha256"

  local expected
  expected="$(awk -v f="$asset" '($2==f || $2=="./"f || NF==1){print $1; exit}' "$temp/$asset.sha256")"
  [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || die "Invalid SHA256 file for $asset"
  if [[ -n "$pinned_sha" ]]; then
    local expected_lower
    expected_lower="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
    [[ "$expected_lower" == "$pinned_sha" ]] ||
      die "Pinned SHA256 mismatch for $asset.sha256 (got $expected_lower, want $pinned_sha); aborting cleanly"
    (cd "$temp" && printf '%s  %s\n' "$pinned_sha" "$asset" | sha256sum --check --status -) ||
      die "Pinned SHA256 mismatch for $asset; aborting cleanly"
  else
    (cd "$temp" && printf '%s  %s\n' "$expected" "$asset" | sha256sum --check --status -) ||
      die "SHA256 mismatch for $asset; aborting cleanly"
  fi

  local entries
  entries="$(tar -tzf "$temp/$asset")"
  [[ "$entries" == "$expected_entry" || "$entries" == "./$expected_entry" ]] ||
    die "Unexpected archive layout in $asset: $entries"
  tar -xzf "$temp/$asset" -C "$temp" "${entries%%$'\n'*}"
  mv -f "$temp/${entries#./}" "$out_file"
  [[ -s "$out_file" && ! -L "$out_file" ]] || die "Invalid extracted binary for $asset"
}

asset="x-ui-linux-${arch}.tar.gz"
if [[ -z "$tag" ]]; then
  api="https://api.github.com/repos/SHD-ISAC/ui/releases?per_page=100"
  curl -fsSL --retry 4 --connect-timeout 20 --max-time 60 -o "$temp/releases.json" "$api"
  tag="$(python3 - "$temp/releases.json" "$asset" <<'PY'
import json
import re
import sys
from pathlib import Path

releases = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
asset = sys.argv[2]
required = {asset, f"{asset}.sha256"}
eligible = [
    r for r in releases
    if re.fullmatch(r"no-sponsor-[0-9a-f]{40}", r.get("tag_name", ""))
    and not r.get("draft")
    and r.get("published_at")
    and required.issubset({a.get("name") for a in r.get("assets", [])})
]
eligible.sort(key=lambda r: r["published_at"], reverse=True)
if eligible:
    print(eligible[0]["tag_name"])
PY
)"
  [[ -n "$tag" ]] || die "No verified no-sponsor release with ${asset} found"
fi
[[ "$tag" =~ ^no-sponsor-[0-9a-f]{40}$ ]] || die "Invalid release tag: $tag"

base_url="https://github.com/SHD-ISAC/ui/releases/download/$tag"
log "Downloading verified release $tag ($arch)"
verify_and_extract_single "$base_url" "$asset" "x-ui" "$temp/x-ui.new"

he_asset="he-ipv6-pool-linux-${arch}.tar.gz"
he_bin_name="he-ipv6-pool-linux-${arch}"
if [[ "$want_he" -eq 1 ]]; then
  log "Downloading verified sidecar $he_bin_name from $tag"
  verify_and_extract_single "$base_url" "$he_asset" "$he_bin_name" "$temp/$he_bin_name.new"
fi

default_usque_tag="sidecar-v4.2.1-1"
default_usque_sha256_amd64="0f3c9849d1cbef35a62fffb983951b132520bbb6d76664f62570f7634c015532"
default_usque_sha256_arm64="1c5bb1c350275e2deaa52bc33274bc0f83f9700d94984b5621de981a4aa4e20b"
usque_asset="usque-linux-${arch}.tar.gz"
usque_bin_name="usque-linux-${arch}"
if [[ "$want_usque" -eq 1 ]]; then
  pinned_usque_sha=""
  if [[ -z "$usque_tag" ]]; then
    usque_tag="$default_usque_tag"
  fi
  [[ "$usque_tag" =~ ^[A-Za-z0-9._+-]+$ ]] || die "Invalid usque release tag: $usque_tag"
  if [[ "$usque_tag" == "$default_usque_tag" ]]; then
    case "$arch" in
      amd64) pinned_usque_sha="$default_usque_sha256_amd64" ;;
      arm64) pinned_usque_sha="$default_usque_sha256_arm64" ;;
    esac
  fi
  log "Downloading verified sidecar $usque_bin_name from SHD-ISAC/usque@$usque_tag"
  verify_and_extract_single "https://github.com/SHD-ISAC/usque/releases/download/${usque_tag}" "$usque_asset" "usque" "$temp/$usque_bin_name.new" "$pinned_usque_sha"
fi

scripts_asset="no-sponsor-scripts.tar.gz"
have_scripts_bundle=0
if curl -fsSL --retry 2 --connect-timeout 15 --max-time 60 -o "$temp/$scripts_asset" "$base_url/$scripts_asset" && \
   curl -fsSL --retry 2 --connect-timeout 15 --max-time 30 -o "$temp/$scripts_asset.sha256" "$base_url/$scripts_asset.sha256"; then
  expected_scripts="$(awk -v f="$scripts_asset" '($2==f || NF==1){print $1; exit}' "$temp/$scripts_asset.sha256")"
  [[ "$expected_scripts" =~ ^[a-fA-F0-9]{64}$ ]] || die "Invalid SHA256 file for $scripts_asset"
  (cd "$temp" && printf '%s  %s\n' "$expected_scripts" "$scripts_asset" | sha256sum --check --status -) ||
    die "SHA256 mismatch for $scripts_asset"
  mkdir -p "$temp/scripts"
  tar -xzf "$temp/$scripts_asset" -C "$temp/scripts" x-ui.sh scripts/update-no-sponsor.sh
  have_scripts_bundle=1
else
  log "Fetching immutable commit scripts directly from SHD-ISAC/ui@$tag"
  mkdir -p "$temp/scripts/scripts"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 \
    -o "$temp/scripts/x-ui.sh" "https://raw.githubusercontent.com/SHD-ISAC/ui/${tag}/x-ui.sh"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 \
    -o "$temp/scripts/scripts/update-no-sponsor.sh" "https://raw.githubusercontent.com/SHD-ISAC/ui/${tag}/scripts/update-no-sponsor.sh"
  have_scripts_bundle=1
fi

backup_dir=/root/x-ui-no-sponsor-backups
install -d -m 0700 "$backup_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="$backup_dir/x-ui.$stamp.bak"
cp -p "$target" "$backup"

stage="$target.new.$$"
install -m 0755 "$temp/x-ui.new" "$stage"

log "Stopping x-ui and backing up ${db_dir}"
systemctl stop x-ui.service || true
restart_on_failure=1
tar -C "$(dirname "$db_dir")" -czf "$backup_dir/etc-x-ui.$stamp.tar.gz" "$(basename "$db_dir")"
mv -f "$stage" "$target"

install -d -m 0755 "$bin_dir"
if [[ "$want_he" -eq 1 ]]; then
  install -m 0755 "$temp/$he_bin_name.new" "${bin_dir}/${he_bin_name}"
  if command -v setcap >/dev/null 2>&1; then
    if ! setcap cap_net_raw+ep "${bin_dir}/${he_bin_name}"; then
      log "WARNING: setcap cap_net_raw+ep failed on ${bin_dir}/${he_bin_name}; non-root execution may require AmbientCapabilities=CAP_NET_RAW"
    fi
  else
    log "WARNING: setcap not found (libcap2-bin); run setcap cap_net_raw+ep ${bin_dir}/${he_bin_name} if running non-root"
  fi
fi

if [[ "$want_usque" -eq 1 ]]; then
  install -m 0755 "$temp/$usque_bin_name.new" "${bin_dir}/${usque_bin_name}"
fi

if [[ "$have_scripts_bundle" -eq 1 ]]; then
  install -m 0755 "$temp/scripts/x-ui.sh" /usr/bin/x-ui
  install -m 0755 "$temp/scripts/scripts/update-no-sponsor.sh" "${main_dir}/update-no-sponsor.sh"
fi

if [[ -d "${db_dir}/sidecars" ]]; then
  chmod 0700 "${db_dir}/sidecars"
fi

install -d -m 0755 /etc/systemd/system/x-ui.service.d
printf '[Service]\nEnvironment="XUI_DISABLE_SPONSOR=true"\n' > "$temp/20-no-sponsor.conf"
install -m 0644 "$temp/20-no-sponsor.conf" /etc/systemd/system/x-ui.service.d/20-no-sponsor.conf
systemctl daemon-reload
systemctl restart x-ui.service
systemctl is-active --quiet x-ui.service || die "New x-ui failed to start"
restart_on_failure=0

log "Success. Release: $tag ($arch)"
log "Previous panel binary backup: $backup"
log "Config/DB snapshot (includes sidecar secrets): $backup_dir/etc-x-ui.$stamp.tar.gz"
