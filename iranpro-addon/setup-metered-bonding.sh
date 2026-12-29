#!/usr/bin/env bash
# Installation/update for the compatible Hiddify fork after panel source install.
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo "Run as root";exit 1; }
[[ $# -ge 3 ]] || { echo "Usage: $0 DOMAIN[,DOMAIN] CONFIG_PORT[,PORT] PUBLIC_SERVER_IP [OTHER_SERVER_IP ...]";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
cd /opt/hiddify-manager
domains="$1";ports="$2";shift 2
[[ -x .venv313/bin/python ]] && systemctl is-active --quiet hiddify-panel || { echo "Healthy compatible Hiddify panel required";exit 1; }
# Refuse to configure a relay with missing/old UUID-auth source.
[[ -f services/panel/src/hiddifypanel/panel/commercial/restapi/v2/user/bonding_auth_api.py ]] || { echo "Apply IranPro admin overlay and install/restart panel first";exit 1; }
client_path="$(runuser -u hiddify-panel -- env HIDDIFY_CFG_PATH=/opt/hiddify-manager/data/hiddify-panel/app.cfg /opt/hiddify-manager/.venv313/bin/python -m hiddifypanel get-setting proxy_path_client)"
[[ "$client_path" =~ ^[A-Za-z0-9_-]{1,128}$ ]] || { echo "Could not read Hiddify's client proxy path";exit 1; }
# Stop old unmetered relay before template migration. The existing VPN remains online.
if [[ -f /etc/systemd/system/iranpro-bonding.service ]] && grep -Fq '/opt/iranpro-bonding/relay.py' /etc/systemd/system/iranpro-bonding.service;then systemctl stop iranpro-bonding;fi
bash "$src/configure-metering.sh" "$domains" "$ports"
bash "$src/install.sh" bonding --upgrade --client-path "$client_path" "$@"
echo "Now use Hiddify Apply Configs; verify private TLS route, public denial, and real per-account usage before enabling for users."
