# IranPro panel-to-panel reverse bond (isolated trial)

A new standalone reverse transport, **not** the metered Android-app Bonding
and not the old Xray WS Reverse. Iran 3x-ui routes one new test inbound to a
local SOCKS5 (TCP CONNECT only) connector. Two separately supervised SSH
reverse forwards connect to the outside Hiddify VPS. Each flow is split into
sequenced chunks and reassembled, with cumulative ACKs and retransmission over
the surviving lane. Inner TLS is pinned to a dedicated certificate; a random
shared 256-bit token authenticates each flow. The outside relay only dials
public TCP destinations, rejects SMTP ports and both server public IPv4s.
Block any additional local/NAT public IPs before production use.

This version requires the outside server to connect to the Iran server's
SSH port directly (DNS-only / IP, not a proxied Cloudflare HTTP record).
Two SSH connections over one physical Internet circuit are not two physical
ISPs and do not guarantee higher speed or fault independence. If both lanes
fail, existing flows fail; SSH reconnects for new flows. TCP only; no UDP.
The default bounded concurrency (16–128 flows depending on CPU and available
RAM) is for a trial, not a proven 149-user production capacity.

## Install on the two Ubuntu VPSs

Do not change existing Xray routing. Do not apply Hiddify configs.
Keep the transferred peer files private and verify the host key independently.

1. Outside: from the add-on directory run
   `bash install.sh prepare-foreign FOREIGN_IPV4 IRAN_IPV4 22`.
   No service is started; a dedicated private SSH key, certificate and shared
   secret are generated. Transfer only /root/iranpro-panel-bond-peer to Iran
   over an independently authenticated secure transfer. It contains the
   secret, public SSH key and public certificate, not the private keys.
2. Iran: `bash install.sh install-iran /root/iranpro-panel-bond-peer`.
   Creates a dedicated SSH forwarding-only account and a Match drop-in.
   The installer validates sshd configuration before reloading only SSH.
   No existing VPN service is reloaded. If site's SSH restrictions block the
   account, stop; do not loosen unrelated settings. Copy the generated
   /root/iranpro-panel-bond-known_hosts back to the outside machine securely.
   It contains the actual Iran SSH host key, not an unverified keyscan.
3. Outside: `bash install.sh start-foreign /root/iranpro-panel-bond-known_hosts`.
   The two reverse SSH sessions expose 127.0.0.1:19447 and :19448 on Iran,
   mapping to TLS listeners 127.0.0.1:19445 and :19446 on the outside server.
4. Iran: test with `curl --socks5-hostname 127.0.0.1:19449 --max-time 25 https://api.ipify.org`.
   It should return the outside server's egress IP. Check journal counters on
   Iran and outside; bytes on both lanes are required to establish striping.
   To test failover during an ongoing bounded download, stop one **new** lane
   service on the outside, then start it again. The test should not touch old
   users. Reconnect affects new flows only; a disconnected lane is not rejoined
   to an existing flow.
5. Iran 3x-ui: add SOCKS outbound tag `iranpro-panel-bond`, address
   127.0.0.1, port 19449, no credentials. Route only a newly created test
   VLESS inbound to it. Do not route other inbounds. Native Xray on Iran
   continues to count the client traffic. Actual quota accounting, live
   connectivity, throughput and resource limits need validation on the VPS.
   Applying 3x-ui routing may reload its Xray and briefly disrupt existing
   clients; use a maintenance window, not an automatic modification.
6. Disable the experiment: remove/disable the dedicated test routing rule
   first, then stop only the three new outside units and the new Iran connector.

## Local tests
`python3 -m unittest -v test_bond` exercises real TLS loopback streams with
byte-for-byte echo, both lanes used, mid-transfer lane loss, a single lane
at startup and authentication/private-address rejection. It does not start
sshd, systemd, Hiddify or 3x-ui, and is not a real WAN benchmark. 
