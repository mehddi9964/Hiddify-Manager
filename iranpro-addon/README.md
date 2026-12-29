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
The relay remains wire-compatible with IranPro One's native IPB2 protocol on WSS `/iranpro-bonding/v2`, TLS on public port 443, private token (32 bytes, 64 hex digits), two distinct Eco configurations, and TCP destination ports 80/443. Two lanes share a single ordered TCP byte stream. No direct internet fallback is added to the app; when pairing fails its existing first-Eco-profile fallback remains. UDP/DNS are unchanged; established streams cannot migrate if a lane disconnects. The relay connects directly to the final public destination, **independently of Hiddify's ordinary Outbounds**. Hiddify Outbounds can still route traffic to the relay; the relay's final destination is not routed through the selected Outbound. No quota enforcement on the shared-token relay, no public distribution, no guaranteed speed increase.

### Staging on Ubuntu 22.04/24.04
Keep the existing panel, users and certificates. For a fresh relay:
```bash
sudo bash iranpro-addon/install.sh bonding YOUR_PUBLIC_IPV4 YOUR_PUBLIC_IPV6
```
Omit IPv6 if absent. Include all public server addresses (including NAT), which are blocked as relay destinations. This starts the service on loopback only, verifies the local WebSocket upgrade, retains a private token in `/etc/iranpro-bonding/token`, and does not open a public port. Existing relay/service or occupied port is detected; migrate an existing relay in a scheduled maintenance window and retain its token. Do not copy tokens to public GitHub or logs.

Use a dedicated bonding HTTPS host with DNS and valid TLS in Hiddify, not the existing admin/subscription host; Cloudflare if used should have Full (strict), enabled WebSockets and no challenge on the exact bonding path. Export and back up the effective `haproxy/server/fronts/in_httpmode` Jinja template. Generate a new override:
```bash
python3 iranpro-addon/route-template.py in_httpmode.j2 BOND_DOMAIN --output in_httpmode.bonding.j2
```
If the exported template contains the **old marked IranPro sales+bonding override on the same host**, add `--replace-legacy` to remove those marked sections and replace them with Bonding-only routing. This intentionally removes the old public sales API route on that host; if an independent sales service is still required, migrate its route to a separate host first. Other Hiddify paths retain their original routing. The old independent sales systemd service (if previously installed) is not stopped or deleted automatically; handle it separately when ready. Review the diff, validate HAProxy config on staging, save via Proxy Templates and apply with a rollback copy; do not edit generated config or bind another listener on public 443.

Run the relay check after applying:
```bash
python3 iranpro-addon/bonding/check.py
python3 iranpro-addon/bonding/check.py --public-domain BOND_DOMAIN
```
The second command verifies TLS and exact WSS handshake, not authenticated pairing. Pilot with the existing Android app: choose Eco, enter the dedicated hostname, port 443 and private token in Bonding settings, select two different working profiles. Open an HTTPS site, check both lanes show WSS connected and both byte counters move. Compare an individual profile against Bonding, then verify the app fallback with one lane unavailable. Test each real Tor/Psiphon/WARP/custom Outbound after applying configurations; selected country is only the observed egress.

## Tests (no public destination calls)
```bash
python3 -m pip install 'flask>=3,<4' 'websockets>=12,<17'
python3 -m unittest discover -s iranpro-addon/tests -p test_routes.py -v
python3 -m unittest discover -s iranpro-addon/tests -p test_bridge.py -v
python3 -m unittest discover -s iranpro-addon/tests -p 'test*probe*.py' -v
python3 iranpro-addon/bonding/test_relay.py
```
The native Android source is in the separate Iranpro-one repository. The native integration test there can run against this fork's TLS reverse proxy fixture (see native-bonding/README.md in that repo). Local tests do not establish that production Cloudflare, every provider country, an actual handset, or the user's VPS is reachable. GPL-3.0-or-later.
