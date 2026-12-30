#!/usr/bin/env bash
# Native VLESS Reverse only: no SSH, no new public listeners outside.
set -euo pipefail
umask 077
[[ $EUID = 0 ]] || { echo "Run as root"; exit 1; }
S=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
BASE=/etc/iranpro-native-bond
BIN=/usr/local/libexec/iranpro-native-bond
BUNDLE=/root/iranpro-native-bond-peer
U=/etc/systemd/system
die() { echo "$*" >&2; exit 1; }
fresh() {
    [[ ! -e $BASE && ! -e $BIN ]] || die "Already installed; no changes made."
}
ports_free() {
    for p in "$@"; do
        if ss -H -ltn | awk '{print $4}' | grep -Eq ":$p$"; then die "Port $p occupied"; fi
    done
}
copy_code() {
    install -d -m 755 "$BIN"
    install -m 644 "$S/peer.py" "$S/stream.py" "$BIN/"
}
unit() {
    local role=$1 service=$2
    cat > "$U/$service.service" <<EOF
[Unit]
Description=IranPro native VLESS reverse bond ($role)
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
}
case "${1:-}" in
 prepare-foreign)
    [[ $# = 3 ]] || die "Usage: $0 prepare-foreign FOREIGN_PUBLIC_IPV4 IRAN_PUBLIC_IPV4"
    fresh
    test ! -e "$BUNDLE"
    ports_free 19545 19546
    XRAY=/usr/local/libexec/iranpro-xray/xray
    [[ -x "$XRAY" ]] || XRAY=/opt/hiddify-manager/services/xray/bin/xray
    [[ -x "$XRAY" ]] || die "Compatible Xray binary not found"
    # Protect links/config from argv, shell history, and output.
    T=$(mktemp -d)
    trap 'rm -rf "$T"' EXIT
    python3 "$S/lanes.py" foreign > "$T/config.json"
    XRAY_LOCATION_ASSET="$(dirname "$XRAY")" "$XRAY" run -test -c "$T/config.json" >"$T/test.log" 2>&1 ||
        die "Xray rejected config; nothing installed. Review binary compatibility locally."
    python3 - "$T/peer.json" "$2" "$3" <<'PY'
import ipaddress,json,secrets,sys
ips=[ipaddress.IPv4Address(x) for x in sys.argv[2:]]
if len(set(ips))!=2 or any(not x.is_global or x.is_multicast or x.is_reserved for x in ips):raise SystemExit("Require two public IPv4 addresses")
with open(sys.argv[1],"x") as f:json.dump({"token":secrets.token_hex(32),"blocked":[str(x) for x in ips]},f)
PY
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes         -days 365 -subj /CN=iranpro-bond.internal         -addext subjectAltName=DNS:iranpro-bond.internal         -keyout "$T/relay.key" -out "$T/relay.crt" >/dev/null 2>&1
    install -d -m 700 "$BASE" "$BUNDLE"
    install -m 600 "$T/config.json" "$T/peer.json" "$T/relay.key" "$T/relay.crt" "$BASE/"
    install -m 600 "$T/peer.json" "$T/relay.crt" "$BUNDLE/"
    copy_code
    unit foreign iranpro-native-bond-relay
    cat > "$U/iranpro-native-bond-xray.service" <<EOF
[Unit]
Description=IranPro native reverse VLESS two lanes (independent Xray)
Requires=iranpro-native-bond-relay.service
After=network-online.target iranpro-native-bond-relay.service
[Service]
Type=simple
DynamicUser=yes
LoadCredential=config.json:$BASE/config.json
Environment=XRAY_LOCATION_ASSET=$(dirname "$XRAY")
ExecStartPre=$XRAY run -test -c %d/config.json
ExecStart=$XRAY run -c %d/config.json
Restart=on-failure
RestartSec=4
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=512M
TasksMax=128
LimitNOFILE=8192
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    echo "Foreign prepared. Xray config validated. Securely transfer $BUNDLE to Iran. No services started."
    ;;
 install-iran)
    [[ $# = 2 ]] || die "Usage: $0 install-iran /root/iranpro-native-bond-peer"
    fresh
    ports_free 19549
    for f in peer.json relay.crt; do [[ -f "$2/$f" && ! -L "$2/$f" ]] || die "Invalid bundle"; done
    python3 - "$2/peer.json" <<'PY'
import json,sys,ipaddress
c=json.load(open(sys.argv[1]))
if len(bytes.fromhex(c["token"]))!=32 or len(c["blocked"])!=2 or not all(ipaddress.IPv4Address(x).is_global for x in c["blocked"]):raise SystemExit("Invalid peer")
PY
    openssl x509 -in "$2/relay.crt" -noout -checkend 86400
    install -d -m 700 "$BASE"
    install -m 600 "$2/peer.json" "$2/relay.crt" "$BASE/"
    copy_code
    unit iran iranpro-native-bond-connector
    systemctl daemon-reload
    systemctl enable --now iranpro-native-bond-connector
    echo "Connector running on loopback 19549. Configure panel SOCKS lanes 19547 and 19548 separately."
    ;;
 start-foreign)
    test -f "$BASE/config.json"
    systemctl enable --now iranpro-native-bond-relay iranpro-native-bond-xray
    echo "Reverse lanes requested. Test real SOCKS traffic in Iran."
    ;;
 *) die "Use prepare-foreign, install-iran or start-foreign" ;;
esac
