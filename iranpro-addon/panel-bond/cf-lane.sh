#!/usr/bin/env bash
set -euo pipefail
[[ "$1" = 0 || "$1" = 1 ]] || exit 1
C=$2
HOST=$(python3 - "$C/peer.json" <<'PY'
import json,re,sys
h=json.load(open(sys.argv[1]))["cf_domain"]
if not re.fullmatch(r"[a-z0-9.-]{3,253}",h):raise SystemExit("invalid hostname")
print(h)
PY
)
exec /usr/bin/ssh -F /dev/null -N -T \
 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
 -o "UserKnownHostsFile=$C/known_hosts" -o GlobalKnownHostsFile=/dev/null \
 -o UpdateHostKeys=no -o HostKeyAlgorithms=ssh-ed25519 \
 -o CheckHostIP=no -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
 -o ExitOnForwardFailure=yes -o Compression=no \
 -o "ProxyCommand=/usr/bin/python3 /usr/local/libexec/iranpro-panel-bond/cf_ws.py client $C" \
 -i "$C/ssh_key" \
 -R "127.0.0.1:$((19447+$1)):127.0.0.1:$((19445+$1))" \
 "iranpro-bond@$HOST"
