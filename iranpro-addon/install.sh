#!/usr/bin/env bash
# Explicitly install add-on only after Hiddify itself is working.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
cd "$(dirname "$0")"
[[ -d /opt/hiddify-manager ]] && systemctl is-active --quiet hiddify-panel || { echo "Healthy Hiddify installation required"; exit 1; }
case "${1:-}" in
  panel)
    [[ ! -e /etc/systemd/system/iranpro-panel.service ]] || { echo "Existing sales service: use documented migration/upgrade; no changes made";exit 1; }
    if [[ -f /opt/iranpro-panel/.env ]] && ! grep -Fxq 'PORT="8081"' /opt/iranpro-panel/.env; then
      echo "Embedded admin requires sales loopback port 8081; review restored env first";exit 1
    fi
    if ss -H -ltn 'sport = :8081' | grep -q .; then echo "Local port 8081 is occupied";exit 1;fi
    IRANPRO_EMBEDDED=1 bash panel/install.sh
    ;;
  bonding)
    shift
    bash bonding/install.sh "$@"
    ;;
  *) echo "Usage: sudo bash install.sh panel | bonding PUBLIC_IP [OTHER_SERVER_IP ...]";exit 1;;
esac
