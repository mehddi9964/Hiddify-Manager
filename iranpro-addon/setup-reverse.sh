#!/usr/bin/env bash
# Install or update the standalone bridge; never restarts Hiddify or starts the bridge.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Run as root";exit 1; }
[[ $# -ge 3 ]] || { echo "Usage: $0 IRAN_DOMAIN PORT PATH [ws|xhttp] [PUBLIC_IP_TO_BLOCK ...]";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
xray=/opt/hiddify-manager/services/xray/bin/xray
config=/etc/iranpro-reverse
[[ -x "$xray" && -r "$(dirname "$xray")/geoip.dat" ]] || { echo "Current Hiddify Xray and geoip.dat required";exit 1; }
if systemctl is-active --quiet iranpro-reverse; then echo "Stop only iranpro-reverse before updating its configuration.";exit 1;fi
# The known supported minimum release uses native VLESS reverse and finalRules.
version="$("$xray" version | head -n 1 | awk '{print $2}')"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || ! dpkg --compare-versions "$version" ge 26.10.31; then
  echo "Xray 26.10.31 or newer is required (installed: $version)";exit 1
fi
read -rsp 'Dedicated reverse-client UUID from 3x-ui: ' uuid
echo
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
local_ips="$(ip -j address show | python3 -c 'import json,sys; print("\n".join(a["local"] for i in json.load(sys.stdin) for a in i.get("addr_info",[]) if "local" in a))')"
blocked=()
while read -r ip;do [[ -z "$ip" ]] || blocked+=(--blocked "$ip");done <<< "$local_ips"
for ip in "${@:5}";do blocked+=(--blocked "$ip");done
printf '%s\n' "$uuid" | python3 "$src/reverse/config.py" "$1" "$2" "$3" --transport "${4:-ws}" "${blocked[@]}" > "$tmp/xray.json"
unset uuid
XRAY_LOCATION_ASSET="$(dirname "$xray")" "$xray" run -test -c "$tmp/xray.json"
install -d -m 700 "$config"
if [[ -f "$config/xray.json" ]]; then cp -p "$config/xray.json" "$config/xray.json.bak"; fi
install -m 600 "$tmp/xray.json" "$config/xray.json.new"
mv "$config/xray.json.new" "$config/xray.json"
install -m 644 "$src/reverse/iranpro-reverse.service" /etc/systemd/system/iranpro-reverse.service
systemctl daemon-reload
echo "Prepared. Existing Hiddify services unchanged."
echo "After the Iran portal is configured: systemctl enable --now iranpro-reverse"
