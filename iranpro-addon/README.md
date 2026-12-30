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

## Ordinary panel-to-panel Reverse (Iran 3x-ui portal → foreign Hiddify)

This is native Xray VLESS Reverse, not IPB2, not Bonding, and not a sales
feature. The foreign bridge initiates an outbound connection to the Iranian
portal; users connect to the normal inbound on 3x-ui. Their selected traffic
then exits directly through the foreign host. Hiddify's existing users,
accounting, inbounds and generated configuration remain unchanged. The Iranian
portal must handle its own user accounting. No additional public port on the
foreign server is needed.

1. In Cloudflare, create a dedicated DNS A record pointing to the Iranian
   server, and configure its HTTPS origin/certificate. If using the proxied
   record, use a supported HTTPS port and a compatible WS or XHTTP origin.
   Use Full (strict) TLS, and do not disable certificate validation.
2. On current 3x-ui with native VLESS Reverse (not the removed legacy
   portals/bridges object), create a dedicated VLESS inbound using either
   WS/TLS or XHTTP/TLS. Add one dedicated reverse client UUID and set that
   client's Reverse tag, e.g. `iranpro-reverse-out`.
   In JSON the client looks like this (the UUID is generated in 3x-ui):
   ```json
   {"id":"REPLACE_WITH_DEDICATED_UUID","reverse":{"tag":"iranpro-reverse-out"}}
   ```
   Add a routing rule on 3x-ui for only the user inbound(s) intended to use
   this tunnel, pointing at `iranpro-reverse-out`. For example:
   ```json
   {"type":"field","inboundTag":["YOUR_USER_INBOUND_TAG"],"outboundTag":"iranpro-reverse-out"}
   ```
   Do not route the callback inbound or existing unrelated users to that tag.
   Keep the existing default outbound. Check and apply the Iranian config.
3. On Hiddify outside, with Xray 26.10.31 or newer and geoip.dat installed:
   ```bash
   cd /opt/hiddify-manager
   bash iranpro-addon/setup-reverse.sh iran.example.com 443 /reverse ws
   # Or use xhttp in place of ws, matching the Iranian inbound exactly.
   # The script asks for the dedicated UUID without echoing it.
   systemctl enable --now iranpro-reverse
   systemctl is-active iranpro-reverse
   journalctl -u iranpro-reverse -n 40 --no-pager
   ```
   The setup only creates a root-only config and a standalone systemd service.
   It does not start/restart Hiddify, edit its DB, or apply its configs.
   To change reverse settings, stop only `iranpro-reverse`, rerun the script,
   then start only that service. The previous config is saved root-only.
   To disable: `systemctl disable --now iranpro-reverse`.
4. Test with one temporary Iranian user, check the observed public egress IP
   is the foreign server, and test that the user's quota changes on Iran.
   A running service by itself proves neither. Never share the callback UUID.
   The bridge denies private/reserved destinations, local interface IPs and
   SMTP TCP ports; for a NAT host also block its public NAT address before
   using this deployment. The isolated Xray process has no listening inbound.
   The supported tested core uses `finalRules`, with the equivalent
   `firewall` included for newer core parsers. WS is deprecated in current
   Xray; prefer XHTTP when the Iranian origin supports it. The local
   integration test validates both transports without Cloudflare/TLS on a
   loopback fixture; both production TLS configurations pass Xray validation.
   Production Cloudflare routing, quota, and throughput require a real test.
5. The owner-only IranPro page shows local service status after the normal
   Admin V2 overlay/build. Installation is via SSH; no privileged web API.

Test locally with:
```bash
XRAY_BIN=/path/to/xray python3 iranpro-addon/reverse/test_reverse.py
```

## Tunnel administration in Admin V2

The owner-only **IranPro Tunnel** menu is independent of the existing Bonding
page. Install its fixed root-owned control helper once after updating the addon:
```bash
bash /opt/hiddify-manager/iranpro-addon/install-reverse-ui.sh
```
The installer grants the panel account permission to run exactly one root-owned
script with no command-line arguments. Only the standalone reverse unit may be
started/stopped by this script. No arbitrary shell command, paths, or JSON Xray
config may be supplied. The UI accepts a single dedicated 3x-ui `vless://` link
(plain VLESS, WS/XHTTP, verified TLS; address/host/SNI must match) and configures
the outbound automatically. It validates with the installed Xray before replacing
the existing config. The UUID is never returned in status or passed on argv.
The link is not saved in browser storage. HTTPS is required for mutations.
The Portal tab generates the Iranian client's tag, matching VLESS link and routing
rule for manual application in 3x-ui; it does not remotely modify 3x-ui or open a
new inbound on Hiddify. The operator must supply a valid origin certificate and
test a dedicated user before changing production routing.

Run the UI build using `umask 022` (not 077); make sure the unprivileged panel
account can read the changed Python sources and compiled UI before restarting.
A running reverse unit is not proof of Iran-side connectivity or user quota.
No actual production service, sudoers installation or TLS connection was tested
in the development environment. The root helper tests use mocked systemctl.

### Native encrypted VLESS links (including port 80)

The importer also recognizes Xray's native `mlkem768x25519plus` encryption
on WS/XHTTP, including `security=none` on Cloudflare HTTP ports. The Xray
encryption field is preserved exactly and validated by the installed core.
This encrypts the VLESS payload but not the outer HTTP/WebSocket metadata;
ordinary plaintext VLESS without TLS or native encryption is still rejected.
Use the matching decryption setting on the Iranian VLESS inbound and dedicated
Reverse client UUID. A helper-only update can be installed without restarting
the panel or any existing tunnel: run `install-reverse-ui.sh` from the updated
addon and paste the link in the existing Tunnel form. The UI text is updated
on the next Admin V2 build.

### Real Reverse health, latency, throughput and traffic

Install the updated root helper and rebuild the Admin V2 overlay. In **Tunnel >
Bridge > Real tunnel monitoring**, explicitly enable monitoring after importing
the reverse link. Only the standalone Reverse unit is restarted if its config
changes; users currently using that reverse can briefly disconnect. No main
Hiddify service or database is modified by monitoring.

On the Iranian 3x-ui server, create a dedicated SOCKS5 inbound bound **only** to
127.0.0.1:18450, with its own tag. Route that inbound to the actual reverse
outbound tag of the dedicated Reverse client (not direct egress). For example:

```json
{"type":"field","inboundTag":["inbound-18450"],"outboundTag":"iranpro-reverse-out"}
```

Use the actual tags in your 3x-ui configuration. Do not change production
routing. Download the private peer JSON in the Hiddify admin, transfer it to
Iran securely, then run from the updated Manager checkout in Iran:

```bash
bash iranpro-addon/install-iran-probe.sh /root/iranpro-reverse-peer.json
```

The probe performs pinned TLS and token authentication through the actual
reverse. Heartbeats normally occur every 10 seconds, with a 35-second stale
threshold; the counter represents observed outages, not every brief packet
loss. Latency is application RTT (not ICMP). The manual speed test transfers
2 MiB each direction, rate-limited to once a minute; results are indicative,
not a maximum bandwidth guarantee. Counters report ordinary reverse egress
bytes since the isolated Xray process starts, excluding the private test
outbound. The monitor never automatically restarts user-facing services.
The origin monitor and stats listener are loopback-only.

Local integration test:
```bash
XRAY_BIN=/path/to/xray python3 iranpro-addon/reverse/test_monitor.py
```

### Test a candidate before replacing the active Reverse

The Bridge form has a separate **Test configuration before saving** action.
It checks the parsed configuration with Xray, checks DNS, TCP and verified TLS
(if enabled), then starts an independent bounded Xray process. All ordinary
payload routes in that process are denied. Only an authenticated probe through
the dedicated candidate reverse can report real RTT and upload/download speed.
A failed peer heartbeat does not distinguish an invalid UUID, transport failure,
or missing route/probe; the UI reports that ambiguity rather than inventing a
successful health result. The test stops automatically (90-second hard cap).
Candidate link credentials stay in a root-only temporary directory under /run.

**Do not reuse the production UUID, Reverse tag or routing rule.** Reuse of the
saved UUID is rejected by the helper. In Iran, configure a distinct Reverse
client/tag and a loopback-only SOCKS5 inbound 127.0.0.1:18453 whose routing
targets only that candidate tag. Do not route active users to it. Adding an
inbound or modifying the Iranian live Xray config can itself cause a reload;
schedule that preparation separately. Download the distinct candidate peer JSON
from the Hiddify UI, transfer privately, then install the isolated probe:

```bash
bash iranpro-addon/install-iran-probe.sh --candidate /root/iranpro-candidate-peer.json
```

The test uses the new candidate only, never writes the saved Reverse config or
restarts production units, and transfers at most one 2 MiB sample per direction.
The probe must be prepared before starting the test. Saving the candidate after
testing is a separate action and may restart the active reverse. The live
monitor remains independent.

Native parallel fixture:
```bash
XRAY_BIN=/path/to/xray python3 iranpro-addon/reverse/test_candidate.py
```

### Manual ping-only interface (current default)

The Tunnel page now offers one-click **Ping configuration** before saving and
**Ping** on the stored Reverse configuration. No monitoring agent or background
test is needed; no production service is restarted. The reported milliseconds
are the TCP connection time from Hiddify to the specified domain and port
(excluding DNS time). A private/local address is rejected, and the complete
test is bounded by an eight-second subprocess timeout. This is endpoint
reachability, not VLESS authentication or end-to-end Reverse RTT, especially
when the destination is proxied through Cloudflare.

The previous optional monitoring/test-agent UI has been retired. Updating the
helper does not stop any existing service: if the previous optional agents were
explicitly installed, administrators can disable just those units without
restarting the live Reverse. New link saves no longer enable the old monitor
configuration automatically.

### Manual connection test (no monitoring agent)

The standalone Tunnel page now has **Test configuration connection** before
saving, and **Test active connection** for the saved link. The root helper
uses Xray's configuration validator and a bounded DNS/TCP/TLS/WebSocket
upgrade probe with the link's exact host and path. HTTP 101 is accepted only
with a correct WebSocket accept header. The probe never sends the UUID or
ML-KEM key, never registers a second Reverse bridge, and never saves or
restarts anything. XHTTP is reported as transport-unverified, not successful.

New saves enable only native Xray outbound traffic counters on a loopback-only
StatsService. A manual test of a matching running config samples the actual
Reverse public egress counters over three seconds; two-way traffic is reported
only when both counters increase under the same service invocation. Use a
client on Iran's Reverse route during the test. This is observation of live
traffic, not a dedicated latency or throughput measurement. An idle tunnel or
an unsaved configuration cannot be authenticated by this probe alone. Older
running configs need a deliberate save (which may briefly interrupt their own
Reverse traffic) to enable counters. Updating the helper does not change them.

Tests: `XRAY_BIN=/path/to/xray python3 -m unittest test_connection test_ping test_reverse`
from `iranpro-addon/reverse`. The native fixture checks WS, XHTTP, and encrypted
VLESS over WS plus genuine bidirectional bytes through Xray.

### 3x-ui native outbound compatibility

The normal Reverse importer follows the current 3x-ui VLESS link serializer:
flat address/port/id/flow/encryption, explicit Reverse sniffing defaults,
WS path/host/headers/heartbeat defaults and XHTTP mode/padding defaults.
Empty Host and SNI are retained (the Xray dialer derives them from the address).
The Tunnel form also accepts a single compatible VLESS Outbound JSON object
copied from 3x-ui's Xray settings. Import only the dedicated Reverse outbound,
not the full Xray config. The local outbound/Reverse tags and guarded public
egress are intentionally retained. Non-default custom headers, sniffing,
multiplex, TLS overrides and unrelated settings are rejected, not silently
discarded. This does not change the main Hiddify Xray/hiddify-core outbounds,
Psiphon/WARP/Tor, database or subscription configuration. An existing Reverse
is not changed until an explicit save. The normalized shape alone does not
resolve external network, DNS, HTTP redirect or Portal routing failures.
