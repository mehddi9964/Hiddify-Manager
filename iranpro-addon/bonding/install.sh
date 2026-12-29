#!/usr/bin/env bash
# Standalone origin behind the existing Hiddify HAProxy. No generated config edits.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Run as root";exit 1; }
upgrade=0
if [[ "${1:-}" == "--upgrade" ]];then upgrade=1;shift;fi
[[ $# -ge 2 && "${1:-}" == "--client-path" ]] || { echo "Usage: $0 [--upgrade] --client-path HIDDIFY_CLIENT_PATH PUBLIC_IP [OTHER_SERVER_IP ...]";exit 1; }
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
key=/etc/iranpro-bonding/meter-key
[[ -f "$key" ]] && python3 -c 'import re,sys; assert re.fullmatch(r"[a-f0-9]{64}",open(sys.argv[1]).read().strip())' "$key" || { echo "Run configure-metering.sh first";exit 1; }
if [[ -f "$unit" ]];then
  [[ $upgrade == 1 ]] && grep -Fq '/opt/iranpro-bonding/relay.py' "$unit" || { echo "Existing relay; use --upgrade only for the IranPro relay";exit 1; }
elif ss -H -ltn 'sport = :18443' | grep -q .;then
  echo "Unrelated service is using port 18443";exit 1
fi
if ! /usr/bin/python3 -c 'from websockets.legacy.server import serve' >/dev/null 2>&1; then
  apt-get update; apt-get install -y python3-websockets
fi
/usr/bin/python3 -c 'from websockets.legacy.server import serve'
if [[ -f "$unit" ]];then
  install -d -m 700 /root/iranpro-metering-backups
  backup="$(mktemp -d /root/iranpro-metering-backups/relay.XXXXXX)"
  install -m 600 "$unit" "$backup/iranpro-bonding.service"
  for f in relay.py ws_transport.py check.py;do [[ ! -f "/opt/iranpro-bonding/$f" ]] || install -m 600 "/opt/iranpro-bonding/$f" "$backup/$f";done
  systemctl stop iranpro-bonding
  echo "Prior relay backed up to $backup; on failure leave relay stopped (no unmetered fallback)."
fi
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
LoadCredential=meter-key:/etc/iranpro-bonding/meter-key
ExecStart=/usr/bin/python3 -s -B /opt/iranpro-bonding/relay.py --listen 127.0.0.1 --port 18443 --client-path $client_path --meter-key-file %d/meter-key --max-flows 16$cmd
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
  if /usr/bin/python3 /opt/iranpro-bonding/check.py --meter-key-file "$key" >/dev/null 2>&1; then ok=1;break;fi
  sleep 1
done
if [[ $ok != 1 ]] || ! systemctl is-active --quiet iranpro-bonding; then
  systemctl stop iranpro-bonding || true
  rm -f "$unit";systemctl daemon-reload
  echo "Relay health failed; unit removed, existing account data retained." >&2;exit 1
fi
systemctl enable iranpro-bonding
echo 'Bond origin verified by local WebSocket upgrade. Apply Configs to activate the private TLS metering route. UUID authentication enabled, no unmetered public access.'
