#!/usr/bin/env bash
set -euo pipefail
umask 077
test "$(id -u)" = 0 || { echo "Run as root"; exit 1; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEST=/usr/local/libexec/iranpro-reverse/control.py
test -f "$DEST" || { echo "Install the existing legacy Reverse UI helper first"; exit 1; }
test -f /usr/local/libexec/iranpro-tunnel-v2/panel_api.py
test -f "$HERE/../reverse/control.py"
# Do not replace an unknown locally modified helper. Match the previously
# published control.py or an already updated adapter; otherwise stop.
python3 - "$DEST" "$HERE/../reverse/control.py" <<'PY'
import hashlib,sys,pathlib
old,new=map(pathlib.Path,sys.argv[1:])
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
allowed={digest(new),"2b12619dd18bff75f41726ab9264258b8f374ca6c27918d9932ef2631bd4d65d"}
if digest(old) not in allowed:raise SystemExit("Existing helper differs from the supported version; not overwritten. Use CLI or review the diff.")
PY
BACK=$(mktemp -d /root/iranpro-v2-api-backup-XXXXXX)
cp -a "$DEST" "$BACK/control.py"
python3 - "$HERE/../reverse/control.py" <<'PY'
import sys,pathlib
compile(pathlib.Path(sys.argv[1]).read_text(),sys.argv[1],"exec")
PY
install -m 755 "$HERE/../reverse/control.py" "$DEST.new"
mv -f "$DEST.new" "$DEST"
echo "Installed optional panel adapter. Existing Reverse service/config unchanged. Backup: $BACK"
