#!/usr/bin/env bash
# Apply only to the compatible pinned Hiddify Panel submodule. No service is restarted.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
panel="${1:-$dir/../services/panel/src}"
[[ -d "$panel" ]] || { echo "Initialize the pinned Hiddify Panel submodule first";exit 1; }
[[ "$(git -C "$panel" rev-parse HEAD)" == "1b5e7263d8dfc36f2177adb2b3b8dc579858483b" ]] || { echo "Unsupported submodule revision: update/review IranPro overlay first";exit 1; }
for patch in "$dir/admin-overlay.patch" "$dir/admin-outbound-overlay.patch"; do
  if git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
    echo "$(basename "$patch") already applied"; continue
  fi
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
done
echo "IranPro admin overlays applied. Build Admin V2 before restarting the panel; no services restarted."
