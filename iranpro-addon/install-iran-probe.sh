#!/usr/bin/env bash
# Install an outbound-only monitoring client; 3x-ui routing remains unchanged.
set -euo pipefail
umask 077
[[ $EUID -eq 0 && $# -eq 1 ]] || { echo "Run as root: $0 PRIVATE_PEER_JSON";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
python3 - "$1" <<'PY'
import json,ssl,sys
c=json.load(open(sys.argv[1]))
assert len(bytes.fromhex(c["token"]))==32
ssl.create_default_context(cadata=c["certificate"])
PY
[[ -n "$(ss -H -ltn 'sport = :18450' | grep -F '127.0.0.1:18450')" ]] || { echo "Create the 3x-ui loopback SOCKS inbound 127.0.0.1:18450 first";exit 1; }
install -d -m 755 /usr/local/libexec/iranpro-iran-probe
install -m 644 "$src/reverse/monitor.py" /usr/local/libexec/iranpro-iran-probe/
install -d -m 700 /etc/iranpro-iran-probe
install -m 600 "$1" /etc/iranpro-iran-probe/peer.json
install -m 644 "$src/reverse/iranpro-iran-probe.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now iranpro-iran-probe
systemctl restart iranpro-iran-probe
systemctl is-active iranpro-iran-probe
