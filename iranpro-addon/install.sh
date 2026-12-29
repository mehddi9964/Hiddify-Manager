#!/usr/bin/env bash
# Explicitly install the independent bonding relay only after Hiddify is working.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
cd "$(dirname "$0")"
[[ -d /opt/hiddify-manager ]] && systemctl is-active --quiet hiddify-panel || { echo "Healthy Hiddify installation required"; exit 1; }
case "${1:-}" in
  bonding) shift; bash bonding/install.sh "$@" ;;
  *) echo "Usage: sudo bash install.sh bonding [--upgrade] --client-path HIDDIFY_CLIENT_PATH PUBLIC_IP [OTHER_SERVER_IP ...]"; exit 1 ;;
esac
