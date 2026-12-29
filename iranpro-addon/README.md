# IranPro Bonding + Outbounds for Hiddify Manager

This fork is a VPN-management extension only. The IranPro sales dashboard, sales reverse proxy and Telegram sales bot are no longer integrated, and the add-on installer no longer offers the sales service. The old independent Python sales source under `panel/` and old overlay are kept as historical source for recovery, not installed or exposed. No sales or Hiddify database is deleted on upgrade.

## Admin V2
The fork applies a checked overlay to pinned Hiddify Panel submodule commit `1b5e7263d8dfc36f2177adb2b3b8dc579858483b`. Both a fresh install and migration from the old IranPro integration are supported, and the script is idempotent.
```bash
bash iranpro-addon/apply-admin-overlay.sh services/panel/src
make ui
```
The owner-only IranPro Bonding page checks whether the private metered origin is running (not proof of actual billing). The old sales URLs are not served. The Outbounds page keeps Hiddify's native rule order and default selection, includes latency/speed/egress testing, and requires Apply Configs after save. See [OUTBOUND-LOCATIONS.md](OUTBOUND-LOCATIONS.md). No apply or restart is performed by the overlay script. Before deploying to a production panel take a backup, test the build and schedule the normal Hiddify restart separately.

## Metered Bonding (Beta 22.4)

Both lanes are opened using the authenticated profiles of the same Hiddify subscription UUID.
Xray and hiddify-core already count both upload and download per authenticated proxy user;
the existing Hiddify usage scheduler records this in the user's `current_usage`, daily chart
and admin usage. **Do not add the relay counters again**: that would double-charge the same
traffic. Protocol/TLS overhead is included according to each core's normal counting rules;
Bonding does not debit a separate wallet. The relay rechecks the account every 30 seconds.

To prevent a public direct WSS connection from escaping those counters, the four template
overrides route only the configured subscription hostname(s) and TCP port(s) internally to
a TLS listener at **127.0.0.1:18444**. HAProxy answers the exact Bonding path only on that
listener and replaces the metering header with a server-only secret. Relay origin
127.0.0.1:18443 rejects missing/wrong/duplicate secret headers before session authentication.
Public Bonding URL is denied; the client still dials the subscription domain and config port
through its existing proxy lanes (normal TLS verification). No port is opened publicly.
The trusted relay host and local Hiddify cores form the metering boundary. The official
Beta 22.4 app filters out profiles whose credentials are not the subscription UUID;
traffic from any nonstandard client is billed by the actual authenticated upstream proxy
account, not by an untrusted claimed UUID. Do not mix different accounts in a custom client.
Any unconfigured node/domain/port fails pairing and uses ordinary Eco; this setup is for a
standalone/parent server's own profiles, not automatic cross-node deployment.
The local origin must have a publicly trusted certificate for the subscription hostname,
including where the outer proxy transport uses Cloudflare. Only selected HTTPS ports are
redirected; normal HTTP paths retain existing HAProxy routing. Use the actual config port(s)
(e.g. 443,8443); port 80 is intentionally excluded.
The relay's final destination uses direct egress, not the configured Tor/WARP/Psiphon outbound.
Private/loopback/known server destinations remain blocked, destination TCP 80/443 only.
UDP/DNS and fallback are unchanged. No guaranteed speed increase.

## New install (Ubuntu 22.04/24.04, empty server)

As root, on a server with no existing Hiddify install:
```bash
git clone --recurse-submodules -b iranpro-integration https://github.com/mehddi9964/Hiddify-Manager.git /opt/hiddify-manager
cd /opt/hiddify-manager
bash iranpro-addon/apply-admin-overlay.sh services/panel/src
make build
```
Complete normal Hiddify domain/TLS and user setup. Then use the exact domain from the
user subscription, HTTPS config ports, and public server IP(s):
```bash
cd /opt/hiddify-manager
bash iranpro-addon/setup-metered-bonding.sh sub.example.com 443,8443 YOUR_PUBLIC_IPV4
```
The setup reads the client proxy path privately, makes protected backups of the four
effective templates and creates the internal routes + metering key, then installs (or
upgrades) the relay. Give comma-separated hostnames if several subscription domains are used;
include all public server IPs as separate arguments (IPv4 and IPv6, including NAT).
Use only ports actually used by your configurations. Then use **Apply Configs** in Hiddify.
Do not enable a public reverse proxy to the relay, edit generated config, or publish metering
secrets, subscription URLs, or backup files.

## Update an existing compatible editable checkout

First export a full Hiddify backup and securely copy it off the server. Schedule a
maintenance window; a panel restart may migrate the DB. Do not use this command on
an unrelated release install, non-git directory, or incompatible submodule.
```bash
cd /opt/hiddify-manager
git fetch https://github.com/mehddi9964/Hiddify-Manager.git iranpro-integration
git merge --ff-only FETCH_HEAD
git submodule update --init --recursive
bash iranpro-addon/apply-admin-overlay.sh services/panel/src
make ui
systemctl restart hiddify-panel
systemctl is-active hiddify-panel
bash iranpro-addon/setup-metered-bonding.sh sub.example.com 443,8443 YOUR_PUBLIC_IPV4
```
Use **Apply Configs**. If the merge or compatibility check fails, stop rather than force
checkout or reset. Migrate a non-git/older incompatible installation using a full Hiddify
backup restored on a separate fresh server; switch only after checking users, domains and
traffic usage. The script does not delete users or DBs, and backs up the old relay unit/source
as well. It intentionally stops an old unmetered relay rather than restarting it on failure.
If configuration validation fails, restore the saved template overrides via the admin UI
and keep Bonding disabled while fixing them. `route-template.py` is historical; do not use
its old public route for a new installation.

## Verify the installed service and quota

```bash
systemctl is-active iranpro-bonding
python3 iranpro-addon/bonding/check.py --meter-key-file /etc/iranpro-bonding/meter-key
python3 iranpro-addon/bonding/check.py --private-domain sub.example.com --port 443
```
The local checks must pass. A public-domain probe must **not** upgrade (403/denied):
```bash
python3 iranpro-addon/bonding/check.py --public-domain sub.example.com --port 443
```
Use Beta 22.4, one temporary Eco user and two working profiles belonging to that UUID.
Compare the user's usage before/after a known upload and download with both lanes active.
Allow the normal Hiddify usage scheduler to run (or invoke its update-usage command).
Check the quota change is for this user, not another user or a separate relay quota,
and that a depleted/disabled account cannot pair. Wire bytes can exceed payload bytes by
normal transport overhead. The local fixture tests the guard and two-lane transport,
not the live VPS's actual quota delta; verify this before public rollout.

## Tests (no public destination calls)
```bash
python3 -m pip install 'flask>=3,<4' 'websockets>=12,<17'
python3 -m unittest discover -s iranpro-addon/tests -p test_routes.py -v
python3 -m unittest discover -s iranpro-addon/tests -p test_bridge.py -v
python3 -m unittest discover -s iranpro-addon/tests -p test_metering.py -v
python3 -m unittest discover -s iranpro-addon/tests -p 'test*probe*.py' -v
python3 iranpro-addon/bonding/test_relay.py
```
The native Android source is in the separate Iranpro-one repository. The native integration test there can run against this fork's TLS reverse proxy fixture (see native-bonding/README.md in that repo). Local tests do not establish that production Cloudflare, every provider country, an actual handset, or the user's VPS is reachable. GPL-3.0-or-later.
