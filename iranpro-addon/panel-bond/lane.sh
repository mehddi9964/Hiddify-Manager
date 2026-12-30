#!/usr/bin/env bash
set -euo pipefail
[[ "$1" = 0 || "$1" = 1 ]] || exit 1
C=$2
read -r IP PORT < <(python3 - "$C/peer.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]));print(c["iran_ip"],c["ssh_port"])
PY
)
exec /usr/bin/ssh -F /dev/null -N -T -p "$PORT" \
 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
 -o "UserKnownHostsFile=$C/known_hosts" -o GlobalKnownHostsFile=/dev/null \
 -o UpdateHostKeys=no -o HostKeyAlgorithms=ssh-ed25519 \
 -o ConnectTimeout=8 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
 -o ExitOnForwardFailure=yes -o Compression=no \
 -i "$C/ssh_key" \
 -R "127.0.0.1:$((19447+$1)):127.0.0.1:$((19445+$1))" \
 "iranpro-bond@$IP"
