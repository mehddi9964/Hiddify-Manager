#!/usr/bin/env bash
# Standalone origin behind the existing Hiddify HAProxy. No generated config edits.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Run as root";exit 1; }
[[ $# -ge 2 && "${1:-}" == "--client-path" ]] || { echo "Usage: $0 --client-path HIDDIFY_CLIENT_PATH PUBLIC_IP [OTHER_SERVER_IP ...]";exit 1; }
client_path="$2";shift 2
[[ "$client_path" =~ ^[A-Za-z0-9_-]{1,128}$ && $# -ge 1 ]] || { echo "Invalid client path or missing public IP";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
blocked=()
for ip in "$@"; do
  canonical="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]))' "$ip")"
  blocked+=(--blocked "$canonical")
done
# Also reject all addresses assigned to this machine.
local_ips="$(ip -j address show | python3 -c 'import json,sys; print("\n".join(a["local"] for i in json.load(sys.stdin) for a in i.get("addr_info",[]) if "local" in a))')"
while read -r ip; do
  [[ -n "$ip" ]] && blocked+=(--blocked "$ip")
done <<< "$local_ips"
unit=/etc/systemd/system/iranpro-bonding.service
if [[ -f "$unit" ]] || ss -H -ltn 'sport = :18443' | grep -q .; then
  echo "Existing relay/service or occupied port; stop and migrate explicitly; no changes made." >&2;exit 1
fi
if ! /usr/bin/python3 -c 'from websockets.legacy.server import serve' >/dev/null 2>&1; then
  apt-get update; apt-get install -y python3-websockets
fi
/usr/bin/python3 -c 'from websockets.legacy.server import serve'
install -d -m 755 /opt/iranpro-bonding
install -m 644 "$src"/{relay.py,ws_transport.py,check.py} /opt/iranpro-bonding/
cmd=""; for arg in "${blocked[@]}";do cmd+=" $arg";done
cat > "$unit" <<UNIT
[Unit]
Description=IranPro private two-lane bonding WSS origin
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/bin/python3 -s -B /opt/iranpro-bonding/relay.py --listen 127.0.0.1 --port 18443 --client-path $client_path --max-flows 16$cmd
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=220M
CPUQuota=65%
LimitNOFILE=256
TasksMax=48
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
ok=0
if ! systemctl start iranpro-bonding; then
  rm -f "$unit";systemctl daemon-reload;echo "Relay startup failed" >&2;exit 1
fi
for i in {1..20};do
  if /usr/bin/python3 /opt/iranpro-bonding/check.py >/dev/null 2>&1; then ok=1;break;fi
  sleep 1
done
if [[ $ok != 1 ]] || ! systemctl is-active --quiet iranpro-bonding; then
  systemctl stop iranpro-bonding || true
  rm -f "$unit";systemctl daemon-reload
  echo "Relay health failed; unit removed, existing account data retained." >&2;exit 1
fi
systemctl enable iranpro-bonding
echo 'Bond origin verified by local WebSocket upgrade. Configure HAProxy template separately; verify public WSS before app testing. UUID authentication enabled; validate a real account after panel overlay and restart.'
