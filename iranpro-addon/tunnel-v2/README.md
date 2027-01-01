# IranPro independent Reverse V2 — opt-in release candidate

This directory is standalone. Installing it does not patch the Hiddify
application or alter the working legacy reverse service, x-ui, its database,
user routes, or existing authentication. The optional Admin V2 overlay provides
owner-only profile controls through the existing root helper. CLI remains available.
The native Reverse client supports WS, XHTTP (TLS ALPN h2) and XHTTP
(TLS ALPN h3 / QUIC). H3 requires a directly UDP-reachable Xray origin;
ordinary Cloudflare proxied HTTP/3 does not prove H3 transport to origin.
Do not migrate all live subscribers before real network tests.

## Foreign (Hiddify)

Run as root from this directory:

```sh
bash install.sh foreign
systemctl enable --now iranpro-tunnel-v2-reconcile.timer
T=/usr/local/libexec/iranpro-tunnel-v2
python3 "$T/psiphon_egress.py" --list
python3 "$T/manager.py" save iran-1 --name "Iran 1" --egress default
python3 "$T/manager.py" start iran-1
python3 "$T/manager.py" list
```

Paste a current dedicated reverse VLESS link at the hidden prompt. Use a
unique client UUID on every primary and backup, distinct from the legacy
reverse. Explicit `--egress core-outbound-psiphon-de` (example: verify with
the list command) pins exactly that outbound; `default` follows Hiddify's
generated default only when it is a verified Psiphon local SOCKS. No fallback
to Direct, WARP, another Psiphon tag or an arbitrary remote proxy. Explicit
`--egress direct` is separately available; it keeps private/reserved IP and SMTP
guards and permits TCP and UDP over the same server exit. If selected
Psiphon is unavailable, the affected profile is stopped and retried on the
next reconcile. Changing the saved selection changes that profile only.
The reconciliation timer checks every 15 seconds after the previous run,
including after an Apply; a regeneration may still cause a brief outage.
Actual Psiphon public IP changes are controlled by Psiphon, not this manager.

Add more panels with their own unique names and links:
```sh
python3 "$T/manager.py" save iran-2 --name "Iran 2" --egress default --backup
python3 "$T/manager.py" start iran-2
python3 "$T/manager.py" list
```
Up to 32 independent profiles (not a load-tested capacity promise). At the
hidden prompt import the primary link, then a backup link when requested.
The link itself defines the transport; use `type=xhttp&security=tls&alpn=h2&mode=stream-one`
or `alpn=h3` when the origin supports the transport. Match the settings on
the Iranian side. The legacy service is unaffected. New profiles start only
after the explicit start command.

## Iran (3x-ui)

For each portal configure a dedicated native VLESS reverse client with its
own reverse tag and encryption key pair, then route only the desired
client inbound(s) to that tag. Do not reuse or change the existing production
inbound rules. Configure an unauthenticated **loopback-only** SOCKS inbound
for each profile's test probe (e.g. distinct 127.0.0.1 ports) and route that
inbound to the same reverse tag. Never expose it on a public address.
For automatic cold-standby switching **on the same Iran host**, configure
two unique native Reverse tags (primary and backup), with separate loopback
SOCKS inbounds routed to the corresponding tags. The optional peer selector
offers a stable loopback SOCKS port. Route only the intended test/user ingress
to a SOCKS outbound targeting that selector. The selector probes each lane
using the same authenticated health package and sends new TCP sessions to
the currently verified lane. It never dials a destination directly. If both
lanes are down, it fails closed. It does not migrate open TCP sessions, switch
users between distinct Iran hosts, or relay general user UDP. For DNS use
client DoH/TCP or an independently verified DNS route during this test.

Check key pair on the Iran server against the current portal:
```sh
python3 check_portal.py /usr/local/x-ui/bin/config.json
```
For single X25519 key pairs, the tool verifies mathematically that both
keys match without printing the UUID or key. For other key formats the
result is not_checked, not an assertion of matching. If mismatch, export
the current link from the corrected 3x-ui build; never disable encryption
to hide a mismatch. On start or manual save the V2 manager checks recent
new service handshake errors and rolls back the previous config if detected.
A healthy service alone is not a verified connection.

## Health and measured throughput

On foreign, as root (private file, transfer only to the paired Iran host):
```sh
umask 077
python3 "$T/manager.py" peer-package iran-1 > /root/peer.json
```
On Iran run `bash install.sh iran` from this directory. Transfer the
`peer.json` privately into `/etc/iranpro-tunnel-peer/iran-1/peer.json`.
Set ownership root and mode 0600. Example for the dedicated local SOCKS
port 18450, replace it with the actual correctly routed port:
```sh
install -d -m 700 /etc/iranpro-tunnel-peer/iran-1
printf 'SOCKS_PORT=18450\n' > /etc/iranpro-tunnel-peer/iran-1/socks.conf
chmod 600 /etc/iranpro-tunnel-peer/iran-1/{peer.json,socks.conf}
systemctl enable --now iranpro-tunnel-peer@iran-1.service
```
For the optional same-host two-lane selector, the example file is:

```sh
printf 'SOCKS_PORT=18450\nBACKUP_SOCKS_PORT=18451\nRELAY_PORT=18452\n' > /etc/iranpro-tunnel-peer/iran-1/socks.conf
systemctl restart iranpro-tunnel-peer@iran-1.service
```

All three ports must be distinct and unused except the two dedicated
loopback SOCKS inbounds configured in x-ui. Create a separate SOCKS outbound
with `address=127.0.0.1, port=18452` and route only the desired new test
inbound to it. Do not route the primary/backup probe inbounds to the selector.
The example ports are illustrative; check live port assignments first.
After a previously verified probe becomes stale, the foreign manager tries
a restart, then the backup following its 60-second cooldown. The Iran selector
detects the authenticated backup without modifying x-ui or its database.
This is cold standby, not bonding or seamless handover.

On foreign after the health probe arrives:
```sh
python3 "$T/manager.py" list
python3 "$T/manager.py" speed iran-1
# wait for next successful probe and read status
python3 "$T/manager.py" list
python3 "$T/manager.py" switch iran-2  # only with a configured backup
python3 "$T/manager.py" stop iran-2
```
Health uses a pinned certificate/token, real tunnel round-trip, 10-second
interval and 35-second staleness. Without an installed Iran-side probe,
automatic health-based failover is not activated. After a stale verified
probe, restart and then attempt a configured backup, with 60-second
cooldown. Speed tests send 8 MiB each way and are rate-limited. They use
the private health endpoint (tunnel capacity, not Psiphon's Internet
capacity); application egress health separately needs a real user-path
HTTPS check. Real production speed, packet loss and 24-hour uptime need
measurements on your two servers. The manager does not change the
existing users' routes or 3x-ui databases.

DNS A/AAAA handling routes DoH through the selected egress with IPv4 query
strategy, no plaintext direct fallback. User UDP is allowed with explicit Direct,
and remains blocked for Psiphon because that SOCKS egress is TCP-only. XHTTP/3 outer UDP transport and
user UDP are different.

## Verification

```sh
XRAY_BIN=/path/to/xray python3 -m unittest discover -s . -v
python3 benchmark.py --xray /path/to/xray --mib 8 --rounds 3 --concurrency 32 --probes 40 --xhttp-mode stream-one --output results.json
```
Requires exact Xray 26.12.22, OpenSSL and geoip assets adjacent to binary.
Included benchmark JSONs are **local loopback** real-core measurements
using encrypted VLESS and verified TLS, 40 RTT samples, 3 rounds of 8 MiB
each way, 32 concurrent connection attempts, and restart recovery.
No ISP, real CDN, actual Psiphon or packet loss; the two runs varied in
host performance. The tests verify actual three independent bridge processes
with a shared SOCKS fixture and isolation after stopping one, and certificate-
verified DoH through the SOCKS fixture. They do not establish Internet
quality or production readiness. The real-core cold failover test also passes
traffic through a stable selector after stopping WS and starting XHTTP/2,
and confirms no route is accepted when both paths are unavailable.

## Rollback
Stop V2 profiles individually and disable the V2 timer. The original
reverse service and databases are unchanged. Do not remove the root-only
profile/peer directories before making a secure backup.


## Optional Admin V2 panel integration

Use the verified branch `iranpro-tunnel-v2`, not the live manager checkout.
The overlay modifies only the existing Reverse and Psiphon UI route and
adds the multi-profile dashboard. Apply it to a fresh copy of the exact
pinned Hiddify panel source, build the Admin V2 assets, and deploy only the
overlay paths and those assets after backing up the current files.
Never use a forced git reset on a production checkout.

On the Hiddify server, after installing the V2 runtime with `install.sh foreign`,
run `bash install-panel-api.sh` from this directory. The script requires the
existing supported root-owned Reverse helper (verified by SHA-256);
it backs it up and installs only the updated, narrow adapter. It does **not**
create or modify sudoers, users, permissions of unrelated services, or the
legacy Reverse config. If the hash does not match, use the existing CLI until
the installed helper has been reviewed. The new API uses the existing
superadmin, owner-only HTTPS/same-origin authorization. API status omits
VLESS links and private keys; peer package download is an explicit POST.
The V2 tab supports create/edit/start/stop, egress pinning, switch, speed
test, private probe download and archival of stopped profiles. Archival
keeps the original private configuration under the root-only archive.
Enable the reconcile timer for periodic status.

## Reverse Auto pairing (candidate)
In the Hiddify V2 panel, issue a one-time dedicated Reverse API pairing for a
public Iran hostname, different high WS/TLS ports and the desired existing
Psiphon tag. The dedicated HTTPS endpoint is separate from the existing
owner-only/same-origin admin API. It accepts only scoped info, register, status,
speed and stop operations for the pairing's own lanes; status describes no keys.
Use the matching 3x-ui Reverse Auto candidate. A 256-bit secret is generated locally in the owner browser, only its SHA-256 hash
is registered, and no API response returns the pairing secret; revoke the pairing if leaked. Do not use a broad
admin API key or turn off existing origin/auth protections. No production
deployment or inter-server benchmark is implied by CI.

## Reverse Auto: consistent exit and native UDP

Choose `direct` explicitly or a specific available Psiphon tag. The owner
may change the exit on any registered pairing lane: the server validates all
registered lane configurations, stops the old lanes, deploys the new configurations,
and updates pairing metadata under the same ordered locks. If deployment fails,
it attempts to restore the previous configs; an unsuccessful restoration stops
the affected lane. During an exit change traffic can briefly stop. The scoped
peer API cannot change the approved exit, and lane identity/encryption is unchanged.
No automatic Direct/Psiphon mixing or failover between exit tags is performed.

Existing manually modified pairings must be reviewed and backed up before upgrade.
If pairing egress differs from local lane profiles, use the authorized owner egress
change to select the intended exit consistently. Do not rotate existing keys
or recreate users to fix routing. After the matching 3x-ui upgrade, test real
HTTPS and UDP via a user inbound and verify public exit IP before moving traffic.
Psiphon UDP was not demonstrated by the live SOCKS tests; do not claim support
or promise a fixed Psiphon IP. Native H2/H3 tests require actual reachability.
