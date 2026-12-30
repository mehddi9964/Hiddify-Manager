# Cloudflare variant: public HTTP port 80

This is the Cloudflare proxied alternative to the direct SSH variant. It uses
a normal orange-cloud A record and WebSocket on **public port 80**, not a
Cloudflare Tunnel account or Spectrum. Because the existing 3x-ui Xray
listener already uses port 80 on Iran, the Cloudflare Origin Rule maps only
the dedicated bonding hostname to origin HTTP **2082**. A separate local
SSH daemon listens on 127.0.0.1:19450; existing SSH port 22, Xray, Hiddify
and the 3x-ui database/config are not touched. The two outer WebSocket
connections carry independently authenticated SSH reverse streams.

Port 80 has **no HTTPS/TLS protection at the Cloudflare edge**. The carrier
uses a random server challenge and HMAC-SHA256 response, never a reusable
bearer token in HTTP. SSH uses a pinned dedicated host key and separate
client key; the inner SSH and IPB3 TLS encrypt the forwarded data. Passive
observers can see WebSocket metadata, and active interference can disrupt
the connection. Two lanes over one Cloudflare hostname are not necessarily
independent physical network paths; no speed or uptime guarantee. The
Cloudflare connection can be closed/reset; existing flows survive one lane
loss, not both; reconnected lanes serve new flows. TCP only.

## Cloudflare DNS and rule

Use a new hostname, for example bond.iranpro3.ir. Create proxied (orange)
A record to the Iranian VPS IPv4. Network > WebSockets: enabled.

Rules > Origin Rules > new rule matching only the new hostname
(`http.host eq "bond.iranpro3.ir"`), destination port override **2082**.
Do not modify other hostnames or the existing 3x-ui listener.
Ensure HTTP reaches the new hostname without HTTP-to-HTTPS redirects:
if Always Use HTTPS is on for the entire zone, preserve redirects for all
other hostnames with a selective redirect rule before changing the zone-wide
setting, or use a separate zone. Do not change global SSL mode.
The Iran provider/network firewall must allow Cloudflare edge connections
to 2082. Do not open the private SSH/SOCKS/lane ports externally.

Local probe on Iran:
`curl -fsS -H 'Host: bond.iranpro3.ir' http://127.0.0.1:2082/iranpro-panel-bond/health`.
Outside probe:
`curl -4 --noproxy '*' -i http://bond.iranpro3.ir:80/iranpro-panel-bond/health`.
Expected HTTP 200, body ok and a CF-Ray header. A 301 or 302 is not accepted.

## Two-server install

Requires Ubuntu's python3-websockets with websockets.legacy API, Python 3,
OpenSSH, openssl, curl. If missing, install only the OS package:
`apt-get install --no-install-recommends python3-websockets`.

Outside:
`bash install-cloudflare.sh prepare-foreign FOREIGN_IPV4 IRAN_IPV4 bond.iranpro3.ir`.
Securely transfer the generated /root/iranpro-panel-bond-peer directory to Iran
using an already authenticated transfer; it contains private shared keys.
Do not share it or upload it to GitHub. No new services start in this step.

Iran:
`bash install-cloudflare.sh install-iran /root/iranpro-panel-bond-peer`.
This creates three new services (gateway, private sshd and SOCKS connector).
It does not reload primary sshd. Securely transfer the generated
/root/iranpro-panel-bond-known_hosts file back to the outside VPS.

Outside:
`bash install-cloudflare.sh start-foreign /root/iranpro-panel-bond-known_hosts`.
This refuses an incorrect origin/redirect or missing Cloudflare response
header before starting the relay and two lane services.
The foreign ProxyCommand rejects redirects and uses port 80 only.

Iran:
`curl -fsS --socks5-hostname 127.0.0.1:19449 --max-time 25 https://api.ipify.org`.
The actual returned address should be the outside egress IP.
Inspect logs and counters for both lanes before routing a test inbound.
For native 3x-ui integration see README.md; no changes to current users
are performed by the installer. Apply a new test-only route in a maintenance
window because 3x-ui may reload its Xray.

## Validation

`python3 -m unittest -v test_bond test_cf_ws` includes local byte-stream TLS
bond, path-loss, one-lane startup, authentication, WS bridge, invalid auth
and replay rejection tests. Local fixtures do not establish Cloudflare
reachability, SSH service startup or live WAN performance.
