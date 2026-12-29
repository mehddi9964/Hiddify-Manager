#!/usr/bin/env bash
# Save approved template overrides via the panel model, not generated files.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Run as root";exit 1; }
[[ $# == 2 ]] || { echo "Usage: $0 SUBSCRIPTION_DOMAIN[,DOMAIN] HTTPS_CONFIG_PORT[,PORT]";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
panel=/opt/hiddify-manager
[[ -x "$panel/.venv313/bin/python" ]] && systemctl is-active --quiet hiddify-panel || { echo "Healthy compatible Hiddify panel required";exit 1; }
# Validate before touching anything. The app still uses the actual public domain/port.
python3 - "$src" "$1" "$2" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
from metering import settings
settings(sys.argv[2].split(','),sys.argv[3].split(','),'0'*64)
PY
install -d -m 700 /etc/iranpro-bonding /root/iranpro-metering-backups
key=/etc/iranpro-bonding/meter-key
if [[ ! -s "$key" ]];then (umask 077;openssl rand -hex 32 >"$key");fi
chmod 600 "$key"
staging="$(mktemp -d /var/tmp/iranpro-meter.XXXXXX)"
backup="$(mktemp -d /root/iranpro-metering-backups/config.XXXXXX)"
chown hiddify-panel:hiddify-panel "$staging"
trap 'rm -rf -- "$staging"' EXIT
# Pass the key via stdin, not command line, terminal, or environment.
set +e
python3 - "$1" "$2" "$key" "$staging/templates.json" <<'PY' | runuser -u hiddify-panel -- env HIDDIFY_CFG_PATH="$panel/data/hiddify-panel/app.cfg" "$panel/.venv313/bin/python" "$src/metering.py"
import json,sys,pathlib
print(json.dumps(dict(domains=sys.argv[1].split(','),ports=sys.argv[2].split(','),key=pathlib.Path(sys.argv[3]).read_text().strip(),backup_path=sys.argv[4])))
PY
rc=$?
set -e
if [[ -f "$staging/templates.json" ]];then install -m 600 "$staging/templates.json" "$backup/templates.json";fi
if [[ $rc != 0 ]];then echo "Metering setup failed; see prior error and private backup $backup";exit "$rc";fi
echo "Template backup: $backup/templates.json (keep private)"
echo "Apply Configs in Hiddify before using Bonding. No core restarted by this command."
