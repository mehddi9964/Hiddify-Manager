#!/usr/bin/env bash
# Separate deployment. Never touch the existing x-ui/Hiddify reverse service.
set -euo pipefail
umask 022
[[ $(id -u) = 0 ]] || { echo "Run as root"; exit 1; }
MODE=${1:-}
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LIB=/usr/local/libexec/iranpro-tunnel-v2
case "$MODE" in
  foreign|iran) ;;
  *) echo "Usage: bash install.sh foreign [Xray binary] [assets directory] | iran"; exit 2;;
esac
install -d -m 755 "$LIB"
install -m 644 "$HERE"/{monitor,health_v2,check_portal,peer_router,network_v3}.py "$LIB/"
if [[ $MODE = foreign ]]; then
  CORE=${2:-/usr/local/libexec/iranpro-xray/26.12.22/xray}
  ASSETS=${3:-/opt/hiddify-manager/services/xray/bin}
  test -x "$CORE"
  "$CORE" version | grep -F 'Xray 26.12.22' >/dev/null
  test -s "$ASSETS/geoip.dat"
  install -m 755 "$CORE" "$LIB/xray"
  for f in geoip.dat geosite.dat; do
    [[ ! -f "$ASSETS/$f" ]] || install -m 644 "$ASSETS/$f" "$LIB/$f"
  done
  install -m 644 "$HERE"/{config,link,psiphon_egress,manager,panel_api,pair_api}.py "$LIB/"
  install -d -m 700 /etc/iranpro-tunnel-v2 /etc/iranpro-tunnel-v2/profiles
  install -m 644 "$HERE"/iranpro-tunnel-v2@.service "$HERE"/iranpro-tunnel-health@.service "$HERE"/iranpro-tunnel-v2-reconcile.{service,timer} /etc/systemd/system/
  systemctl daemon-reload
  echo "Installed independent V2 files. To activate reconciliation: systemctl enable --now iranpro-tunnel-v2-reconcile.timer"
  echo "Manage: python3 $LIB/manager.py --help"
else
  install -d -m 700 /etc/iranpro-tunnel-peer
  install -m 644 "$HERE"/iranpro-tunnel-peer@.service /etc/systemd/system/
  systemctl daemon-reload
  echo "Installed Iran-side health probe files only; no x-ui configuration changed."
fi

