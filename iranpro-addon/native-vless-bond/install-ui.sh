#!/bin/bash
set -euo pipefail
umask 022
[[ $EUID = 0 && $# = 1 ]] || { echo "Run as root: install-ui.sh foreign|iran"; exit 1; }
case "$1" in foreign|iran) ;; *) exit 1;; esac
S=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
D=/usr/local/libexec/iranpro-native-bond-ui
install -d -o root -g root -m 755 "$D"
for f in control.py install.sh lanes.py peer.py stream.py; do
  install -o root -g root -m 644 "$S/$f" "$D/$f"
done
chmod 755 "$D/control.py"
if [[ $1 = foreign ]]; then
  id hiddify-panel >/dev/null
  T=$(mktemp)
  trap 'rm -f "$T"' EXIT
  printf 'hiddify-panel ALL=(root) NOPASSWD: %s/control.py foreign\n' "$D" > "$T"
  visudo -cf "$T" >/dev/null
  install -o root -g root -m 440 "$T" /etc/sudoers.d/iranpro-native-bond-ui
fi
echo "Panel helper installed. No tunnel or user service restarted."
