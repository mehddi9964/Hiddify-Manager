#!/usr/bin/env bash
# Install only the restricted root helper; no Hiddify or Reverse service restart.
set -euo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo "Run as root";exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
helper=/usr/local/libexec/iranpro-reverse
xray=/opt/hiddify-manager/services/xray/bin/xray
[[ -x "$xray" && -r "$(dirname "$xray")/geoip.dat" ]] || { echo "Current Hiddify Xray and geoip.dat required";exit 1; }
version="$("$xray" version | head -n 1 | awk '{print $2}')"
dpkg --compare-versions "$version" ge 26.10.31 || { echo "Xray 26.10.31 or newer needed";exit 1; }
command -v sudo >/dev/null && command -v visudo >/dev/null
id hiddify-panel >/dev/null
install -d -o root -g root -m 755 "$helper"
install -o root -g root -m 644 "$src/reverse/config.py" "$src/reverse/link.py" "$src/reverse/monitor.py" "$src/reverse/candidate.py" "$src/reverse/ping.py" "$src/reverse/connection.py" "$helper/"
install -o root -g root -m 755 "$src/reverse/control.py" "$helper/control.py"
install -d -o root -g root -m 700 /etc/iranpro-reverse
install -o root -g root -m 644 "$src/reverse/iranpro-reverse.service" /etc/systemd/system/iranpro-reverse.service
install -o root -g root -m 644 "$src/reverse/iranpro-reverse-monitor.service" /etc/systemd/system/iranpro-reverse-monitor.service
install -o root -g root -m 644 "$src/reverse/iranpro-reverse-candidate.service" /etc/systemd/system/iranpro-reverse-candidate.service
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
printf 'hiddify-panel ALL=(root) NOPASSWD: %s/control.py ""\n' "$helper" > "$tmp"
visudo -cf "$tmp"
install -o root -g root -m 440 "$tmp" /etc/sudoers.d/iranpro-reverse
systemctl daemon-reload
printf '{"action":"status"}' | runuser -u hiddify-panel -- sudo -n "$helper/control.py"
echo "Reverse UI helper installed; no services started or restarted."
