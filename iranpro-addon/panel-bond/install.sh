#!/usr/bin/env bash
# Independent reverse bond; never modifies Hiddify or 3x-ui configs.
set -euo pipefail
umask 077
[[ $EUID = 0 ]] || { echo "Run as root"; exit 1; }
S=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BASE=/etc/iranpro-panel-bond
BIN=/usr/local/libexec/iranpro-panel-bond
USER=iranpro-bond
BUNDLE=/root/iranpro-panel-bond-peer
KNOWN=/root/iranpro-panel-bond-known_hosts
die() { echo "$*" >&2; exit 1; }
ports_free() {
  local p
  for p in "$@"; do
    if ss -H -ltn | awk '{print $4}' | grep -Eq ":$p$"; then die "Port $p already listening"; fi
  done
}
fresh() {
  [[ ! -e $BASE && ! -e $BIN ]] || die "Panel bond already installed; no changes made."
  for f in peer.py stream.py lane.sh; do test -f "$S/$f"; done
}
code() {
  install -d -m 755 "$BIN"
  install -m 644 "$S/peer.py" "$S/stream.py" "$BIN/"
  install -m 755 "$S/lane.sh" "$BIN/"
}
unit() {
  local role=$1 service=$2
  cat > "/etc/systemd/system/$service.service" <<EOF
[Unit]
Description=IranPro panel bond ($role)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
LoadCredential=peer.json:$BASE/peer.json
LoadCredential=relay.crt:$BASE/relay.crt
$([[ "$role" = foreign ]] && echo "LoadCredential=relay.key:$BASE/relay.key" || true)
ExecStart=/usr/bin/python3 $BIN/peer.py $role %d
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=768M
TasksMax=256
LimitNOFILE=8192

[Install]
WantedBy=multi-user.target
EOF
}
case "${1:-}" in
 prepare-foreign)
  [[ $# = 3 || $# = 4 ]] || die "Usage: $0 prepare-foreign FOREIGN_PUBLIC_IPV4 IRAN_PUBLIC_IPV4 [SSH_PORT]"
  fresh
  test ! -e "$BUNDLE"
  ports_free 19445 19446
  command -v ssh-keygen >/dev/null
  command -v openssl >/dev/null
  python3 - "$2" "$3" "${4:-22}" <<'PY'
import ipaddress,sys
for x in sys.argv[1:3]:
    a=ipaddress.IPv4Address(x)
    if not a.is_global or a.is_multicast or a.is_reserved:raise SystemExit("Require public IPv4")
if sys.argv[1]==sys.argv[2] or not 1<=int(sys.argv[3])<=65535:raise SystemExit("Invalid peer")
PY
  install -d -m 700 "$BASE" "$BUNDLE"
  python3 - "$BASE/peer.json" "$2" "$3" "${4:-22}" <<'PY'
import json,secrets,sys
with open(sys.argv[1],"x") as f:json.dump({"token":secrets.token_hex(32),"blocked":sys.argv[2:4],"iran_ip":sys.argv[3],"ssh_port":int(sys.argv[4])},f)
PY
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes     -days 365 -subj /CN=iranpro-bond.internal     -addext subjectAltName=DNS:iranpro-bond.internal     -keyout "$BASE/relay.key" -out "$BASE/relay.crt" >/dev/null 2>&1
  ssh-keygen -q -t ed25519 -N '' -f "$BASE/ssh_key"
  install -m 600 "$BASE/peer.json" "$BASE/relay.crt" "$BUNDLE/"
  install -m 600 "$BASE/ssh_key.pub" "$BUNDLE/"
  code
  unit foreign iranpro-panel-bond-relay
  cat > /etc/systemd/system/iranpro-panel-bond-lane@.service <<EOF
[Unit]
Description=IranPro panel bond reverse SSH lane %i
After=network-online.target iranpro-panel-bond-relay.service
Wants=network-online.target
Requires=iranpro-panel-bond-relay.service

[Service]
Type=simple
DynamicUser=yes
LoadCredential=peer.json:$BASE/peer.json
LoadCredential=ssh_key:$BASE/ssh_key
LoadCredential=known_hosts:$BASE/known_hosts
ExecStart=$BIN/lane.sh %i %d
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=128M
TasksMax=32

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  echo "Foreign prepared. Transfer $BUNDLE securely to Iran. No services started."
  ;;
 install-iran)
  [[ $# = 2 ]] || die "Usage: $0 install-iran /root/iranpro-panel-bond-peer"
  fresh
  ports_free 19447 19448 19449
  getent passwd "$USER" >/dev/null && die "Dedicated SSH account already exists"
  test ! -e /etc/ssh/sshd_config.d/91-iranpro-panel-bond.conf
  test ! -e "$KNOWN"
  command -v sshd >/dev/null
  command -v ssh-keygen >/dev/null
  systemctl is-active --quiet ssh.service || die "Expected active Ubuntu ssh.service"
  sshd -t
  bundle=$2
  for f in peer.json relay.crt ssh_key.pub; do [[ -f "$bundle/$f" && ! -L "$bundle/$f" ]] || die "Missing or invalid peer file"; done
  python3 - "$bundle/peer.json" "$bundle/ssh_key.pub" <<'PY'
import sys,json,ipaddress,base64,re
c=json.load(open(sys.argv[1]));assert len(bytes.fromhex(c["token"]))==32
assert len(c["blocked"])==2 and all(ipaddress.IPv4Address(x).is_global for x in c["blocked"])
assert c["iran_ip"] in c["blocked"] and 1<=c["ssh_port"]<=65535
k=open(sys.argv[2]).read().splitlines();assert len(k)==1
assert re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?",k[0])
PY
  openssl x509 -in "$bundle/relay.crt" -noout -checkend 86400
  ssh-keygen -lf "$bundle/ssh_key.pub" >/dev/null
  install -d -m 700 "$BASE"
  install -m 600 "$bundle/peer.json" "$bundle/relay.crt" "$BASE/"
  code
  useradd --system --create-home --home-dir /var/lib/iranpro-panel-bond-ssh --shell /usr/sbin/nologin "$USER"
  install -d -o "$USER" -g "$(id -gn "$USER")" -m 700 /var/lib/iranpro-panel-bond-ssh/.ssh
  printf 'restrict,port-forwarding,permitlisten="127.0.0.1:19447",permitlisten="127.0.0.1:19448" %s\n' "$(cat "$bundle/ssh_key.pub")" > "$BASE/authorized_keys"
  install -o "$USER" -g "$(id -gn "$USER")" -m 600 "$BASE/authorized_keys" /var/lib/iranpro-panel-bond-ssh/.ssh/authorized_keys
  conf=/etc/ssh/sshd_config.d/91-iranpro-panel-bond.conf
  cat > "$conf" <<'EOF'
Match User iranpro-bond
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding remote
    PermitOpen none
    MaxSessions 0
    PermitListen 127.0.0.1:19447 127.0.0.1:19448
    AllowStreamLocalForwarding no
    GatewayPorts no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    ForceCommand /bin/false
    AuthorizedKeysFile /var/lib/iranpro-panel-bond-ssh/.ssh/authorized_keys
Match all
EOF
  if ! sshd -t || ! sshd -T -C "user=$USER,host=localhost,addr=127.0.0.1" | grep -qx 'allowtcpforwarding remote'; then
    rm -f "$conf"; die "SSH validation failed; original SSH configuration restored."
  fi
  if ! systemctl reload ssh.service; then
    rm -f "$conf"; sshd -t && systemctl reload ssh.service; die "Failed to reload SSH."
  fi
  python3 - "$BASE/peer.json" "$KNOWN" <<'PY'
import json,sys,pathlib
c=json.load(open(sys.argv[1]));h=c["iran_ip"];p=c["ssh_port"]
pub=pathlib.Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
if pub[0]!="ssh-ed25519":raise SystemExit("Missing Ed25519 host key")
with open(sys.argv[2],"x") as f:f.write(f"{h if p==22 else f'[{h}]:{p}'} {pub[0]} {pub[1]}\n")
PY
  unit iran iranpro-panel-bond-connector
  systemctl daemon-reload
  systemctl enable --now iranpro-panel-bond-connector
  echo "Iran connector installed: 127.0.0.1:19449. Transfer $KNOWN securely to foreign."
  ;;
 start-foreign)
  [[ $# = 2 ]] || die "Usage: $0 start-foreign /root/iranpro-panel-bond-known_hosts"
  test -f "$BASE/ssh_key"
  test ! -L "$2"
  ssh-keygen -lf "$2" >/dev/null
  install -m 600 "$2" "$BASE/known_hosts"
  systemctl enable --now iranpro-panel-bond-relay
  systemctl enable --now iranpro-panel-bond-lane@0 iranpro-panel-bond-lane@1
  echo "Reverse lanes requested. Check Iran listeners and end-to-end traffic."
  ;;
 *) die "Use prepare-foreign, install-iran, or start-foreign" ;;
esac
