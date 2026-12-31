# IranPro: clean Reverse + Psiphon

This branch contains only the ordinary, native VLESS Reverse Tunnel overlay and
the Psiphon region UI/probe overlay on the pinned Hiddify Panel. Upstream
Hiddify functionality is unchanged. App Bonding, reverse bonding, independent
Xray UI, metering and legacy sales/migration additions are not included.

Use a fresh checkout of the branch, with the pinned panel submodule initialized.
`bash iranpro-addon/apply-admin-overlay.sh services/panel/src` checks and applies
the UI overlay without restarting services. Build Admin V2 as usual. Existing
modified panel submodules are deliberately not overwritten; back up any live
configuration before upgrading. This candidate does not uninstall running
services on a production host.

On the Iran portal, `python3 check_portal.py /usr/local/x-ui/bin/config.json`
accepts the dedicated link at a masked prompt and checks port, UUID, transport,
WS path, encryption mode and, for the 32-byte X25519 form, the key pair. It
prints only comparison results. The actual handshake still needs live testing.

`python3 -m unittest discover -s iranpro-addon/reverse -v` runs offline tests.
With XRAY_BIN pointing to the pinned Xray binary and its geoip.dat beside it,
the suite also tests real ordinary Reverse using disposable keys and two
loopback Xray processes with bidirectional byte comparison. No live
subscription or server credentials belong in the repository or Actions logs.

## Route ordinary Reverse through an existing Psiphon

Once the ordinary tunnel passes traffic, install the updated control.py and optional psiphon_egress.py as root into
`/usr/local/libexec/iranpro-reverse/` (no new sudoers policy or service required), then
run `python3 /usr/local/libexec/iranpro-reverse/psiphon_egress.py --list`.
Select an exact returned tag with `--tag core-outbound-psiphon-de` (example,
not a hardcoded port). The helper verifies the two generated core configs,
probes the selected SOCKS listener with HTTPS, validates the candidate with
its running Xray binary, backs up the current config and restarts only
iranpro-reverse. The choice survives future link imports; rerun the helper if
the selected Psiphon outbound is deleted or its listener changes.

TCP tunnel payload is routed to that Psiphon SOCKS listener. UDP is blocked
rather than silently falling back to direct; DNS resolution may use the
local resolver. The original private-network and SMTP blocks remain in the
reverse routing. Stats keep their previous tag. Test an actual Iran user
through the tunnel after applying; the local HTTPS check alone is not proof
of full reverse traffic. The save helper rolls back on an observed initial
ML-KEM handshake error, but absence of that error does not prove connectivity.
