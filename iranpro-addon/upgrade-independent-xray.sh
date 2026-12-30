#!/usr/bin/env bash
# Upgrade only the independent Xray binary. Never start, stop, or reload a service.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo 'Run as root'; exit 1; }

version=26.11.9
release="v$version"
dest=/usr/local/libexec/iranpro-xray
unit=iranpro-xray.service
cfg=/etc/iranpro-xray/config.json

case "$(uname -m)" in
  aarch64|arm64) asset=Xray-linux-arm64-v8a.zip ;;
  x86_64|amd64) asset=Xray-linux-64.zip ;;
  *) echo 'Unsupported architecture'; exit 1 ;;
esac
test -x "$dest/xray"
test "$(systemctl show "$unit" -p LoadState --value)" = loaded
test "$(systemctl show "$unit" -p ActiveState --value)" = inactive || {
  echo 'Independent core is not inactive. No changes made.'; exit 1;
}

for command in curl jq python3 sha256sum flock systemd-run runuser; do
  command -v "$command" >/dev/null
done

# Stage on the same filesystem so final replacement is atomic.
tmp=$(mktemp -d "$dest/.upgrade.XXXXXX")
backup=""
replaced=0
cleanup() {
  local rc=$?
  trap - EXIT
  if (( rc != 0 && replaced == 1 )); then
    echo 'Rolling back independent binary...'
    install -o root -g root -m 755 "$backup/xray" "$tmp/rollback"
    mv -f "$tmp/rollback" "$dest/xray"
  fi
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT
chmod 755 "$tmp"

url="https://github.com/XTLS/Xray-core/releases/download/$release/$asset"
curl_flags=(--proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 15 --max-time 180)
curl "${curl_flags[@]}" "https://api.github.com/repos/XTLS/Xray-core/releases/tags/$release" > "$tmp/release.json"
digest=$(jq -er --arg tag "$release" --arg asset "$asset" --arg url "$url" '
  select(.tag_name == $tag) |
  [.assets[] | select(.name == $asset and .browser_download_url == $url)] |
  if length == 1 then .[0].digest else error("Missing or duplicate asset") end |
  select(type == "string" and test("^sha256:[0-9a-f]{64}$"))
' "$tmp/release.json")
curl "${curl_flags[@]}" "$url" > "$tmp/archive.zip"
printf '%s  %s\n' "${digest#sha256:}" "$tmp/archive.zip" | sha256sum -c -

# Extract only the expected binary; never unpack arbitrary archive paths.
python3 - "$tmp/archive.zip" "$tmp/xray" <<'PY'
import shutil
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    member = archive.getinfo("xray")
    if member.is_dir() or not 1_000_000 <= member.file_size <= 200_000_000:
        raise SystemExit("Unexpected Xray binary")
    with archive.open(member) as source, open(sys.argv[2], "xb") as target:
        shutil.copyfileobj(source, target)
PY
chmod 755 "$tmp/xray"
candidate=$(runuser -u iranpro-xray -- "$tmp/xray" version)
[[ "$candidate" == "Xray $version "* ]]
printf '%s\n' "$candidate" | sed -n '1p'

# Serialize with the existing panel helper. Check state again after downloading.
exec 9>/etc/iranpro-xray/control.lock
flock -n 9 || { echo 'Independent Xray operation already in progress'; exit 1; }
test "$(systemctl show "$unit" -p ActiveState --value)" = inactive || {
  echo 'Independent core became active. No changes made.'; exit 1;
}

# Validate existing config using candidate binary with networking disabled.
# If no saved config exists, validate a harmless default.
if [[ ! -f "$cfg" ]]; then
  cfg="$tmp/default.json"
  printf '%s\n' '{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"tag":"blocked","protocol":"blackhole"}]}' > "$cfg"
fi
job="iranpro-xray-upgrade-check-$(date +%s)-$$"
systemd-run --quiet --wait --pipe --collect --unit="$job" \
  --property=User=iranpro-xray --property=Group=iranpro-xray \
  --property=PrivateNetwork=yes --property=PrivateTmp=yes \
  --property=ProtectSystem=strict --property=ProtectHome=yes \
  --property=PrivateDevices=yes --property=NoNewPrivileges=yes \
  --property=CapabilityBoundingSet= --property=RestrictNamespaces=yes \
  --property='InaccessiblePaths=-/opt -/var/lib -/var/log -/etc/iranpro-xray' \
  --property=MemoryMax=256M --property=CPUQuota=50% --property=TasksMax=64 \
  --property=RuntimeMaxSec=15 --property="LoadCredential=config.json:$cfg" \
  --setenv=XRAY_LOCATION_ASSET="$dest" \
  "$tmp/xray" run -test -c "/run/credentials/$job.service/config.json" \
  > "$tmp/config-test.log" 2>&1 || {
    echo 'Candidate did not pass sandbox configuration validation. Old binary retained.'
    exit 1
  }

backup=$(mktemp -d /root/iranpro-xray-core-backup.XXXXXX)
cp -a "$dest/xray" "$backup/xray"
runuser -u iranpro-xray -- "$dest/xray" version > "$backup/version.txt"
test "$(systemctl show "$unit" -p ActiveState --value)" = inactive
mv -f "$tmp/xray" "$dest/xray"
replaced=1
installed=$(runuser -u iranpro-xray -- "$dest/xray" version)
[[ "$installed" == "Xray $version "* ]]

echo 'INDEPENDENT XRAY UPGRADED'
printf '%s\n' "$installed" | sed -n '1p'
echo "Backup: $backup"
echo 'No service was started, stopped, or reloaded.'
