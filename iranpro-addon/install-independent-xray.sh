#!/usr/bin/env bash
# Install an independent binary snapshot + helper only. Never start or restart a service.
set -euo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo 'Run as root'; exit 1; }
src="$(cd "$(dirname "$0")" && pwd)/xray-independent"
dest=/usr/local/libexec/iranpro-xray
bin=/opt/hiddify-manager/services/xray/bin
test -x "$bin/xray"
id hiddify-panel >/dev/null
command -v visudo >/dev/null
command -v sudo >/dev/null
if systemctl is-active --quiet iranpro-xray.service; then
  echo 'Independent core is active. Stop it explicitly before upgrading its binary.'; exit 1
fi
id iranpro-xray >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin iranpro-xray
install -d -o root -g root -m 755 "$dest"
install -d -o root -g root -m 700 /etc/iranpro-xray
# Preserve independently upgraded binaries on subsequent helper installs.
if [[ ! -x "$dest/xray" ]]; then
  install -o root -g root -m 755 "$bin/xray" "$dest/xray"
fi
for file in geoip.dat geosite.dat; do
  test -f "$dest/$file" || test ! -f "$bin/$file" || install -o root -g root -m 644 "$bin/$file" "$dest/$file"
done
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$dest/resolv.conf"
chmod 644 "$dest/resolv.conf"
install -o root -g root -m 755 "$src/control.py" "$dest/control.py"
install -o root -g root -m 644 "$src/probe.py" "$dest/probe.py"
install -o root -g root -m 644 "$src/iranpro-xray.service" /etc/systemd/system/iranpro-xray.service
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
printf 'hiddify-panel ALL=(root) NOPASSWD: %s/control.py ""\n' "$dest" > "$tmp"
visudo -cf "$tmp"
install -o root -g root -m 440 "$tmp" /etc/sudoers.d/iranpro-xray
systemctl daemon-reload
printf '{"action":"status"}' | runuser -u hiddify-panel -- sudo -n "$dest/control.py"
echo 'Independent Xray installed; no services started or restarted.'
