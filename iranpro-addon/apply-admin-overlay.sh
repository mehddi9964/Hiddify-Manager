#!/usr/bin/env bash
# Clean pinned UI overlay for ordinary Reverse and Psiphon only; no service restart.
set -euo pipefail
umask 022
dir="$(cd "$(dirname "$0")" && pwd)"
panel="${1:-$dir/../services/panel/src}"
[[ "$(git -C "$panel" rev-parse HEAD)" == "1b5e7263d8dfc36f2177adb2b3b8dc579858483b" ]] || { echo "Unsupported submodule revision"; exit 1; }
patch="$dir/admin-reverse-psiphon.patch"
if git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
    echo "Clean Reverse and Psiphon overlay already applied."
else
    if ! git -C "$panel" apply --check "$patch"; then
        echo "Existing modifications detected. Back up and use a fresh pinned panel checkout; not overwriting changes."
        exit 1
    fi
    git -C "$panel" apply "$patch"
    echo "Clean Reverse and Psiphon overlay applied; no services restarted."
fi
