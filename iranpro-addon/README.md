# IranPro Bonding + Outbounds for Hiddify Manager

This fork is a VPN-management extension only. The IranPro sales dashboard, sales reverse proxy and Telegram sales bot are no longer integrated, and the add-on installer no longer offers the sales service. The old independent Python sales source under `panel/` and old overlay are kept as historical source for recovery, not installed or exposed. No sales or Hiddify database is deleted on upgrade.

## Admin V2
The fork applies a checked overlay to pinned Hiddify Panel submodule commit `1b5e7263d8dfc36f2177adb2b3b8dc579858483b`. Both a fresh install and migration from the old IranPro integration are supported, and the script is idempotent.
```bash
bash iranpro-addon/apply-admin-overlay.sh services/panel/src
make ui
```
The owner-only IranPro Bonding page checks the actual localhost WebSocket upgrade (not just TCP). The old sales URLs are not served. The Outbounds page keeps Hiddify's native rule order and default selection, includes latency/speed/egress testing, and requires Apply Configs after save. See [OUTBOUND-LOCATIONS.md](OUTBOUND-LOCATIONS.md). No apply or restart is performed by the overlay script. Before deploying to a production panel take a backup, test the build and schedule the normal Hiddify restart separately.

## Relay and app
The relay remains wire-compatible with IranPro One's native IPB2 protocol on WSS `/iranpro-bonding/v2`, TLS on the public port of the Eco configurations, Hiddify subscription UUID credential (16-byte marker + 16 UUID bytes), two distinct same-port Eco configurations, and TCP destination ports 80/443. Two lanes share a single ordered TCP byte stream. No direct internet fallback is added to the app; when pairing fails its existing first-Eco-profile fallback remains. UDP/DNS are unchanged; established streams cannot migrate if a lane disconnects. The relay connects directly to the final public destination, **independently of Hiddify's ordinary Outbounds**. Hiddify Outbounds can still route traffic to the relay; the relay's final destination is not routed through the selected Outbound. UUIDs are validated on both lanes against active Hiddify users, then rechecked every 30 seconds; each user is limited to four simultaneous relay streams. The relay does not itself account traffic against Hiddify quotas: do not expose it to unrestricted production users until accounting is verified. No guaranteed speed increase.

### Staging on Ubuntu 22.04/24.04
Keep the existing panel, users and certificates. For a fresh relay:
```bash
sudo bash iranpro-addon/install.sh bonding --client-path HIDDIFY_CLIENT_PATH YOUR_PUBLIC_IPV4 YOUR_PUBLIC_IPV6
```
Omit IPv6 if absent. Include all public server addresses (including NAT), which are blocked as relay destinations. This starts the service on loopback only, verifies the local WebSocket upgrade, uses the local panel API to authenticate active subscription UUIDs, and does not open a public port. Existing relay/service or occupied port is detected; migrate an existing relay in a scheduled maintenance window and keep its old unit/token for rollback. The new installer uses UUID-only auth; old manual-token apps will need updating. HIDDIFY_CLIENT_PATH is the private client proxy path segment before the UUID in the subscription URL; apply the overlay and restart the panel first. Do not copy subscription links or UUIDs to public GitHub or logs.

Use the exact HTTPS subscription host with DNS and valid TLS in Hiddify; Cloudflare if used should have Full (strict), enabled WebSockets and no challenge on the exact bonding path. The path must be reachable over WSS on each config port you plan to use; raw TLS/Reality-only ports may not support it. If replacing a prior dedicated-host override, export the original unmodified template from backup and generate a new override for the subscription hostname. Export and back up the effective `haproxy/server/fronts/in_httpmode` Jinja template. Generate a new override:
```bash
python3 iranpro-addon/route-template.py in_httpmode.j2 SUBSCRIPTION_DOMAIN --output in_httpmode.bonding.j2
```
If the exported template contains the **old marked IranPro sales+bonding override on the same host**, add `--replace-legacy` to remove those marked sections and replace them with Bonding-only routing. This intentionally removes the old public sales API route on that host; if an independent sales service is still required, migrate its route to a separate host first. Other Hiddify paths retain their original routing. The old independent sales systemd service (if previously installed) is not stopped or deleted automatically; handle it separately when ready. Review the diff, validate HAProxy config on staging, save via Proxy Templates and apply with a rollback copy; do not edit generated config or bind another listener on public 443.

Run the relay check after applying:
```bash
python3 iranpro-addon/bonding/check.py
python3 iranpro-addon/bonding/check.py --public-domain SUBSCRIPTION_DOMAIN --port CONFIG_PORT
```
The second command verifies TLS and exact WSS handshake, not authenticated pairing. Pilot with the existing Android app: use Beta 22.3 or later, import the normal Hiddify HTTPS subscription and enable automatic Bonding. The app extracts the UUID and hostname from that account’s subscription and selects same-port configurations; manual mode uses the selected profile port, auto mode the largest same-port group. Open an HTTPS site, check both lanes show WSS connected and both byte counters move. Compare an individual profile against Bonding, then verify the app fallback with one lane unavailable. Test each real Tor/Psiphon/WARP/custom Outbound after applying configurations; selected country is only the observed egress.

## Tests (no public destination calls)
```bash
python3 -m pip install 'flask>=3,<4' 'websockets>=12,<17'
python3 -m unittest discover -s iranpro-addon/tests -p test_routes.py -v
python3 -m unittest discover -s iranpro-addon/tests -p test_bridge.py -v
python3 -m unittest discover -s iranpro-addon/tests -p 'test*probe*.py' -v
python3 iranpro-addon/bonding/test_relay.py
```
The native Android source is in the separate Iranpro-one repository. The native integration test there can run against this fork's TLS reverse proxy fixture (see native-bonding/README.md in that repo). Local tests do not establish that production Cloudflare, every provider country, an actual handset, or the user's VPS is reachable. GPL-3.0-or-later.
