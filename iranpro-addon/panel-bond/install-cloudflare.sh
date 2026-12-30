#!/usr/bin/env bash
# Cloudflare HTTP port 80 -> dedicated origin HTTP 2082.
# Existing Hiddify, Xray, 3x-ui and primary SSH services are never modified.
set -euo pipefail
umask 077
[[ $EUID = 0 ]] || { echo "Run as root"; exit 1; }
S=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BASE=/etc/iranpro-panel-bond
BIN=/usr/local/libexec/iranpro-panel-bond
BUNDLE=/root/iranpro-panel-bond-peer
KNOWN=/root/iranpro-panel-bond-known_hosts
USER=iranpro-bond
U=/etc/systemd/system
die() { echo "$*" >&2; exit 1; }
checkdeps() {
  python3 -c 'from websockets.legacy.server import serve; from websockets.legacy.client import connect' >/dev/null 2>&1 ||
    die "Install python3-websockets from the Ubuntu repository first."
}
ports_free() {
  local p
  for p in "$@"; do
    if ss -H -ltn | awk '{print $4}' | grep -Eq ":$p$"; then die "Port $p occupied; no deployment"; fi
  done
}
case "${1:-}" in
 prepare-foreign)
  [[ $# = 4 ]] || die "Usage: $0 prepare-foreign FOREIGN_IPV4 IRAN_IPV4 CF_HOSTNAME"
  checkdeps
  PYTHONPATH="$S" python3 - "$4" <<'PY'
import sys
from cf_ws import domain
domain(sys.argv[1])
PY
  bash "$S/install.sh" prepare-foreign "$2" "$3" 22
  python3 - "$BASE/peer.json" "$4" <<'PY'
import json,secrets,sys
p=sys.argv[1]
c=json.load(open(p))
c.update(cf_domain=sys.argv[2],cf_key=secrets.token_hex(32))
with open(p,"w") as f:json.dump(c,f)
PY
  install -m 600 "$BASE/peer.json" "$BUNDLE/peer.json"
  install -m 644 "$S/cf_ws.py" "$BIN/"
  install -m 755 "$S/cf-lane.sh" "$BIN/"
  sed -i "s|ExecStart=$BIN/lane.sh|ExecStart=$BIN/cf-lane.sh|" "$U/iranpro-panel-bond-lane@.service"
  grep -Fq "ExecStart=$BIN/cf-lane.sh" "$U/iranpro-panel-bond-lane@.service"
  systemctl daemon-reload
  echo "Cloudflare mode prepared. No services started. Securely transfer $BUNDLE."
  ;;
 install-iran)
  [[ $# = 2 ]] || die "Usage: $0 install-iran /root/iranpro-panel-bond-peer"
  checkdeps
  [[ ! -e $BASE && ! -e $BIN && ! -e $KNOWN ]] || die "Previous installation detected; stop."
  getent passwd "$USER" >/dev/null && die "Dedicated account already exists; stop."
  ports_free 2082 19447 19448 19449 19450
  command -v sshd >/dev/null
  bundle=$2
  for f in peer.json relay.crt ssh_key.pub; do [[ -f "$bundle/$f" && ! -L "$bundle/$f" ]] || die "Invalid peer bundle"; done
  PYTHONPATH="$S" python3 - "$bundle/peer.json" "$bundle/ssh_key.pub" <<'PY'
import ipaddress,json,sys,re
from cf_ws import domain
c=json.load(open(sys.argv[1]));domain(c["cf_domain"])
for k in ("cf_key","token"):
    if len(bytes.fromhex(c[k]))!=32:raise SystemExit("Invalid key")
if len(c["blocked"])!=2 or c["iran_ip"] not in c["blocked"] or not all(ipaddress.IPv4Address(x).is_global for x in c["blocked"]):raise SystemExit("Invalid peers")
k=open(sys.argv[2]).read().splitlines()
if len(k)!=1 or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?",k[0]):raise SystemExit("Invalid SSH key")
PY
  openssl x509 -in "$bundle/relay.crt" -noout -checkend 86400
  ssh-keygen -lf "$bundle/ssh_key.pub" >/dev/null
  install -d -m 700 "$BASE"
  install -m 600 "$bundle/peer.json" "$bundle/relay.crt" "$BASE/"
  install -d -m 755 "$BIN"
  install -m 644 "$S/peer.py" "$S/stream.py" "$S/cf_ws.py" "$BIN/"
  useradd --system --create-home --home-dir /var/lib/iranpro-panel-bond-ssh --shell /usr/sbin/nologin "$USER"
  install -d -o "$USER" -g "$(id -gn "$USER")" -m 700 /var/lib/iranpro-panel-bond-ssh/.ssh
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:19447",permitlisten="127.0.0.1:19448" %s\n' "$(cat "$bundle/ssh_key.pub")" > "$BASE/authorized_keys"
  install -o "$USER" -g "$(id -gn "$USER")" -m 600 "$BASE/authorized_keys" /var/lib/iranpro-panel-bond-ssh/.ssh/authorized_keys
  ssh-keygen -q -t ed25519 -N '' -f "$BASE/ssh_host_ed25519_key"
  cat > "$BASE/sshd_config" <<EOF
Port 19450
ListenAddress 127.0.0.1
HostKey $BASE/ssh_host_ed25519_key
PidFile /run/iranpro-panel-bond-sshd.pid
UsePAM yes
AllowUsers $USER
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding remote
PermitOpen none
PermitListen 127.0.0.1:19447 127.0.0.1:19448
MaxSessions 0
AllowStreamLocalForwarding no
GatewayPorts no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
PermitTunnel no
ForceCommand /bin/false
AuthorizedKeysFile /var/lib/iranpro-panel-bond-ssh/.ssh/authorized_keys
EOF
  install -d -m 755 /run/sshd
  /usr/sbin/sshd -t -f "$BASE/sshd_config"
  python3 - "$BASE" "$KNOWN" <<'PY'
import json,sys,pathlib
base=pathlib.Path(sys.argv[1]);c=json.loads((base/"peer.json").read_text())
k=(base/"ssh_host_ed25519_key.pub").read_text().split()
with open(sys.argv[2],"x") as f:f.write(f"{c['cf_domain']} {k[0]} {k[1]}\n")
PY
  cat > "$U/iranpro-panel-bond-sshd.service" <<EOF
[Unit]
Description=IranPro panel bond private SSH listener
After=network.target
[Service]
Type=simple
ExecStartPre=/usr/bin/install -d -m 755 /run/sshd
ExecStartPre=/usr/sbin/sshd -t -f $BASE/sshd_config
ExecStart=/usr/sbin/sshd -D -e -f $BASE/sshd_config
Restart=on-failure
MemoryMax=128M
TasksMax=64
[Install]
WantedBy=multi-user.target
EOF
  cat > "$U/iranpro-panel-bond-connector.service" <<EOF
[Unit]
Description=IranPro panel bond local SOCKS connector
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
LoadCredential=peer.json:$BASE/peer.json
LoadCredential=relay.crt:$BASE/relay.crt
ExecStart=/usr/bin/python3 $BIN/peer.py iran %d
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=768M
TasksMax=256
LimitNOFILE=8192
[Install]
WantedBy=multi-user.target
EOF
  cat > "$U/iranpro-panel-bond-cf-gateway.service" <<EOF
[Unit]
Description=IranPro panel bond Cloudflare WS carrier
Requires=iranpro-panel-bond-sshd.service
After=network-online.target iranpro-panel-bond-sshd.service
[Service]
Type=simple
DynamicUser=yes
LoadCredential=peer.json:$BASE/peer.json
ExecStart=/usr/bin/python3 $BIN/cf_ws.py gateway %d
Restart=on-failure
RestartSec=3
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=192M
TasksMax=64
LimitNOFILE=1024
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now iranpro-panel-bond-sshd iranpro-panel-bond-cf-gateway iranpro-panel-bond-connector
  echo "Iran gateway installed on :2082. Primary SSH and 3x-ui unchanged."
  echo "Transfer $KNOWN securely to foreign."
  ;;
 start-foreign)
  [[ $# = 2 ]] || die "Usage: $0 start-foreign /root/iranpro-panel-bond-known_hosts"
  checkdeps
  grep -Fq "ExecStart=$BIN/cf-lane.sh" "$U/iranpro-panel-bond-lane@.service" || die "Not a Cloudflare install."
  host=$(PYTHONPATH="$S" python3 - "$BASE/peer.json" <<'PY'
import json,sys
from cf_ws import domain
print(domain(json.load(open(sys.argv[1]))["cf_domain"]))
PY
)
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  curl -4 --noproxy '*' -fsS --max-time 12 -D "$tmp/headers" \
      "http://$host:80/iranpro-panel-bond/health" -o "$tmp/body" || die "Cloudflare health probe failed."
  grep -iq '^cf-ray:' "$tmp/headers" || die "Response not confirmed from Cloudflare."
  grep -qx 'ok' "$tmp/body" || die "Incorrect origin or redirect."
  bash "$S/install.sh" start-foreign "$2"
  echo "Cloudflare HTTP port 80 verified for health; test actual SOCKS traffic separately."
  ;;
 *) die "Use prepare-foreign, install-iran, or start-foreign" ;;
esac
