#!/usr/bin/env bash
# Explicitly install add-on only after Hiddify itself is working.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
cd "$(dirname "$0")"
[[ -d /opt/hiddify-manager ]] && systemctl is-active --quiet hiddify-panel || { echo "Healthy Hiddify installation required"; exit 1; }
case "${1:-}" in
  panel)
    [[ ! -e /etc/systemd/system/iranpro-panel.service ]] || { echo "Existing sales service: use documented migration/upgrade; no changes made";exit 1; }
    bash panel/install.sh
    ;;
  bonding)
    shift
    bash bonding/install.sh "$@"
    ;;
  *) echo "Usage: sudo bash install.sh panel | bonding PUBLIC_IP [OTHER_SERVER_IP ...]";exit 1;;
esac
