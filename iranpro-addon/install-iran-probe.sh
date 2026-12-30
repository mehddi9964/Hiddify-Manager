#!/usr/bin/env bash
# Install an outbound-only monitoring client; 3x-ui routing remains unchanged.
set -euo pipefail
umask 077
role=iran
if [[ ${1:-} == --candidate ]]; then role=candidate;shift;fi
[[ $EUID -eq 0 && $# -eq 1 ]] || { echo "Run as root: $0 [--candidate] PRIVATE_PEER_JSON";exit 1; }
port=18450
unit=iranpro-iran-probe
if [[ $role == candidate ]]; then port=18453;unit=iranpro-iran-candidate-probe;fi
src="$(cd "$(dirname "$0")" && pwd)"
python3 - "$1" <<'PY'
import json,ssl,sys
c=json.load(open(sys.argv[1]))
assert len(bytes.fromhex(c["token"]))==32
ssl.create_default_context(cadata=c["certificate"])
PY
[[ -n "$(ss -H -ltn "sport = :$port" | grep -F "127.0.0.1:$port")" ]] || { echo "Create the 3x-ui loopback SOCKS inbound 127.0.0.1:$port first";exit 1; }
install -d -m 755 /usr/local/libexec/iranpro-iran-probe
install -m 644 "$src/reverse/monitor.py" /usr/local/libexec/iranpro-iran-probe/
install -d -m 700 "/etc/$unit"
install -m 600 "$1" "/etc/$unit"/peer.json
install -m 644 "$src/reverse/$unit.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "$unit"
systemctl restart "$unit"
systemctl is-active "$unit"
