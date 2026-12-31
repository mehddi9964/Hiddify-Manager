# IranPro independent Reverse V2 — opt-in preview

This directory is standalone. Installing it does not patch the Hiddify
application or alter the working legacy reverse service, x-ui, its database,
user routes, or existing authentication. Manage it as root via the CLI.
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
to Direct, WARP, another Psiphon tag or an arbitrary remote proxy. If selected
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
For backup, both portal clients must route to the same intended user ingress
via a deliberate, tested routing switch; the bridge backup alone can't
change the Iranian panel's routing automatically. Prefer a backup portal
on the same panel with a matching reverse tag only if supported and tested
in the running core; otherwise configure and test the complementary route
on Iran separately.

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

DNS A/AAAA handling routes DoH through selected Psiphon with IPv4 query
strategy, no plaintext direct fallback. Other UDP payload remains blocked
because Psiphon SOCKS egress is TCP-only. XHTTP/3 outer UDP transport and
user UDP are different.

## Verification

```sh
XRAY_BIN=/path/to/xray python3 -m unittest -v test_manager test_dns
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
quality or production readiness.

## Rollback
Stop V2 profiles individually and disable the V2 timer. The original
reverse service and databases are unchanged. Do not remove the root-only
profile/peer directories before making a secure backup.
