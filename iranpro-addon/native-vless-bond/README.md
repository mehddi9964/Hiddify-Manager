# IranPro native dual VLESS reverse bond

This is the **native Xray VLESS** variant, independent of the old SSH
experiment and app-side Bonding. No SSH tunnel, Cloudflare Origin Rule or
new public port on the foreign server is used. It accepts exactly two
3x-ui VLESS client links using distinct UUIDs and distinct Cloudflare
HTTP ports (80, 8080, 8880, 2052, 2082, 2086, 2095), WS transport,
security=none and **native VLESS encryption enabled**. A clear VLESS UUID
on HTTP without encryption is rejected. Inner TLS is pinned and each
flow authenticates using a shared secret. Cloudflare sees metadata and
may reset the connections; same ISP/zone does not guarantee independent
physical paths or faster bandwidth. TCP only.

## Iran 3x-ui configuration

Create two dedicated VLESS inbounds, suggested 8080 and 2082 if free.
Use WebSocket with separate paths (e.g. /bond-a, /bond-b), no TLS,
generate VLESS encryption/decryption with Xray, and one dedicated client
per inbound. Give these two clients **native Reverse tags** respectively
`iranpro-bond-lane-0` and `iranpro-bond-lane-1`. Copy the two VLESS
share links (no subscription URL). Both use the orange-cloud dedicated
DNS hostname for the Iran server. Enable WebSockets and ensure there is
no HTTP->HTTPS redirect on that hostname, without disabling redirects
on unrelated websites. The Iran host/provider firewall must permit the
two selected public HTTP ports. Do not edit the existing user inbounds.

Create two **loopback-only** SOCKS inbounds named/tagged
`bond-socks-0` (127.0.0.1:19547) and `bond-socks-1`
(127.0.0.1:19548). No auth, UDP off. Set native routing rules so only
the exact internal domain iranpro-bond.internal, TCP port 443, from
each SOCKS inbound is routed to its matching reverse tag. Reject all
other traffic from those two local inbounds. Add a blackhole outbound
`bond-deny`. To inspect the exact JSON snippets:

`python3 lanes.py iran-snippet`

Merge the snippets into native 3x-ui settings/inbounds; do not overwrite
the full production config. If 3x-ui assigns its own inbound tags, use
the actual generated tags in the matching rules. Applying changes to
the Iran panel may reload Xray. Use a maintenance window, and initially
route only one new test user inbound, not existing users.

## Outside Hiddify

`bash install.sh prepare-foreign FOREIGN_PUBLIC_IPV4 IRAN_PUBLIC_IPV4`

Paste the two links into the private prompts. The installer uses the
existing independent Xray binary if present, or the Hiddify binary
read-only, and validates the candidate before writing any service.
It generates a dedicated TLS cert and shared key, then creates the
root-only /root/iranpro-native-bond-peer directory. No services started.
Transfer that directory privately to Iran (never via public GitHub/chat).

Iran: `bash install.sh install-iran /root/iranpro-native-bond-peer`.
This starts only the new loopback SOCKS connector on 19549.

Outside: `bash install.sh start-foreign`.
Only two standalone service units start:
iranpro-native-bond-relay and iranpro-native-bond-xray.
The 3x-ui user Xray and Hiddify cores are not modified by the installer.

Iran test:
`curl -fsS --socks5-hostname 127.0.0.1:19549 --max-time 25 https://api.ipify.org`.
Expected foreign egress IP. Inspect logs of the connector and relay for
bytes on BOTH lanes, then add a native SOCKS outbound to 127.0.0.1:19549
tagged iranpro-native-bond, and route only the new test user inbound
(TCP) to it. Do not expose loopback SOCKS ports publicly. Current
capacity is a trial (16–128 simultaneous flows), not verified for all
production users. For public TCP destinations, private/reserved IPs,
SMTP ports and the two server IPs are denied by the relay. Additional
local/NAT public IPs must be added before production rollout.

## Tests

`python3 -m unittest -v test_bond test_lanes test_native_xray`

The local fixture tests the IPB3 TLS byte stream through two loopback
SOCKS relays and loss of one lane, plus config validation. Set XRAY_BIN
to a compatible actual Xray binary for the optional two-core encrypted
VLESS reverse loopback test. None of these substitutes for a real WAN
Cloudflare connection or production accounting test.

## Panel UI integration

The foreign Hiddify admin menu now contains **ریورس باندینگ** (super admin only).
Install the fixed helper once as root using `bash iranpro-addon/native-vless-bond/install-ui.sh foreign`, apply the admin overlay on a staging copy and build the Admin V2 UI before deploying it. Do not run a full manager install merely to enable this page. The UI validates the two links using Xray, prepares the independent services, exports the private peer bundle and starts/stops only the bond services.

Iran 3x-ui: build the corresponding `iranpro-integration` branch (Go + React), then install its helper with `bash tools/iranpro/native-vless-bond/install-ui.sh iran`. The native panel session and CSRF protection are required, and the x-ui process must run as root for the fixed helper. Both pages require HTTPS. The Iran page guides creation of two dedicated native inbounds, outputs the local SOCKS/routing snippet, imports the private JSON bundle, starts/stops its standalone connector and tests both TLS paths and the real egress IP. Native inbounds and routing are still edited manually in the panel; no automatic changes to the production Xray configuration are made. Applying native Xray settings may briefly interrupt 3x-ui users. Do not route active users through the bond until the isolated test succeeds.

Never share the bundle or links. This initial UI refuses to overwrite an existing standalone installation. The existing app bonding, Psiphon and legacy tunnel services are not changed. Real WAN validation and a production 3x-ui build are still required.

### Simplified setup

1. Iran: create two dedicated encrypted VLESS WS reverse inbounds and merge the supplied routing snippet into the native configuration (never replace existing rules). Use free, distinct HTTP ports.
2. Foreign: paste the two links and both public IPv4 addresses, then click setup. It validates, prepares, starts and exports the private peer bundle. If starting fails after preparation, retry Start without overwriting existing files.
3. Iran: paste the bundle or select the downloaded JSON file and click Connect and test. The connector starts and the real traffic test runs. A green local service is not proof of WAN connectivity. Existing users are not automatically routed through the tunnel.
