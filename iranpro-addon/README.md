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
