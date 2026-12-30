#!/usr/bin/env bash
# Apply only to the compatible pinned Hiddify Panel submodule. No service is restarted.
set -euo pipefail
# Source files are read by the unprivileged panel user.
umask 022
dir="$(cd "$(dirname "$0")" && pwd)"
panel="${1:-$dir/../services/panel/src}"
[[ -d "$panel" ]] || { echo "Initialize the pinned Hiddify Panel submodule first";exit 1; }
[[ "$(git -C "$panel" rev-parse HEAD)" == "1b5e7263d8dfc36f2177adb2b3b8dc579858483b" ]] || { echo "Unsupported submodule revision: update/review IranPro overlay first";exit 1; }
# Apply the UI-only simplification after the original native bond overlay.
simple_patch="$dir/admin-native-bond-simple.patch"
apply_simple_bond() {
  if ! git -C "$panel" apply --reverse --check "$simple_patch" >/dev/null 2>&1; then
    git -C "$panel" apply --check "$simple_patch"
    git -C "$panel" apply "$simple_patch"
  fi
}
if git -C "$panel" apply --reverse --check "$simple_patch" >/dev/null 2>&1; then
  echo "Simple native bond UI already applied"
  exit 0
fi
# The final overlay modifies the menu context used by earlier patches.
if git -C "$panel" apply --reverse --check "$dir/admin-native-bond.patch" >/dev/null 2>&1; then
  apply_simple_bond
  echo "IranPro native bond overlay already applied"
  exit 0
fi
if git -C "$panel" apply --reverse --check "$dir/admin-independent-xray.patch" >/dev/null 2>&1; then
  echo "IranPro independent Xray overlay already applied"
  patch="$dir/admin-native-bond.patch"
  if ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
    git -C "$panel" apply --check "$patch"
    git -C "$panel" apply "$patch"
  fi
  apply_simple_bond
  echo "Native dual VLESS bond admin overlay applied; no services restarted."
  exit 0
fi
full="$dir/admin-bonding-overlay.patch"
upgrade="$dir/admin-bonding-upgrade.patch"
if git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel-encryption.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-tunnel.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-reverse.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-metering-overlay.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$dir/admin-subscription-bonding.patch" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$full" >/dev/null 2>&1; then
  echo "Bonding-only admin overlay already applied"
elif git -C "$panel" apply --check "$upgrade" >/dev/null 2>&1; then
  git -C "$panel" apply "$upgrade"
  echo "Migrated legacy integrated sales UI to Bonding-only"
else
  git -C "$panel" apply --check "$full"
  git -C "$panel" apply "$full"
fi
patch="$dir/admin-outbound-overlay.patch"
fix="$dir/admin-outbound-fixes.patch"
regions="$dir/admin-psiphon-regions.patch"
if git -C "$panel" apply --reverse --check "$regions" >/dev/null 2>&1 || git -C "$panel" apply --reverse --check "$fix" >/dev/null 2>&1; then
  echo "Outbound safety fixes already applied"
else
  if ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
    git -C "$panel" apply --check "$patch"
    git -C "$panel" apply "$patch"
  fi
  git -C "$panel" apply --check "$fix"
  git -C "$panel" apply "$fix"
fi
echo "IranPro Bonding and Outbounds overlays applied. Build Admin V2 before restarting the panel; no services restarted."
patch="$dir/admin-subscription-bonding.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-encryption.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-reverse.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-metering-overlay.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Subscription UUID authentication overlay applied."
patch="$dir/admin-metering-overlay.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-encryption.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-reverse.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Metered Bonding health overlay applied."

# The region UI extends the earlier outbound overlay; do not reapply those hunks.
if ! git -C "$panel" apply --reverse --check "$regions" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$regions"
  git -C "$panel" apply "$regions"
fi
echo "Psiphon region catalog overlay applied."

# Ordinary native VLESS reverse, independent of app Bonding.
patch="$dir/admin-reverse.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-encryption.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Ordinary Reverse setup/status overlay applied."

patch="$dir/admin-tunnel.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-encryption.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Standalone Tunnel management overlay applied."

patch="$dir/admin-tunnel-encryption.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-monitor.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Native encrypted VLESS link import UI overlay applied."

patch="$dir/admin-tunnel-monitor.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-candidate.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Authenticated reverse monitoring overlay applied."

patch="$dir/admin-tunnel-candidate.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-ping.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Isolated candidate reverse test overlay applied."

patch="$dir/admin-tunnel-ping.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-connection.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Manual TCP ping UI overlay applied."

patch="$dir/admin-tunnel-connection.patch"
if ! git -C "$panel" apply --reverse --check "$dir/admin-tunnel-3xui.patch" >/dev/null 2>&1 && ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "Manual Reverse connection test overlay applied."

patch="$dir/admin-tunnel-3xui.patch"
if ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
echo "3x-ui native outbound import overlay applied."

patch="$dir/admin-independent-xray.patch"
git -C "$panel" apply --check "$patch"
git -C "$panel" apply "$patch"
echo "Independent Xray settings overlay applied; no services restarted."

patch="$dir/admin-native-bond.patch"
if ! git -C "$panel" apply --reverse --check "$patch" >/dev/null 2>&1; then
  git -C "$panel" apply --check "$patch"
  git -C "$panel" apply "$patch"
fi
apply_simple_bond
  echo "Native dual VLESS bond admin overlay applied; no services restarted."
