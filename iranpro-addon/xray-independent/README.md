# Independent Xray workspace

This is a new optional service, not a replacement for Hiddify Xray.
It does not modify Hiddify generated configuration, users, routing, firewall,
HAProxy, Bonding, Psiphon or the existing Reverse service.

Install the overlay, build Admin V2 and install the helper, then schedule a
panel-only restart after preflight. The helper does not start any unit; in the
new IranPro Xray page, save a candidate and explicitly click Start.

```sh
bash iranpro-addon/install-independent-xray.sh
```

On first install, the installer snapshots the existing Xray binary and geodata into
/usr/local/libexec/iranpro-xray. It refuses to overwrite an active independent
core and preserves an already installed binary on future helper installs.

To upgrade only the independent Xray to the pinned 26.11.9 release:

```sh
bash iranpro-addon/upgrade-independent-xray.sh
```

This requires the independent unit to be inactive. It checks the SHA-256
digest published by the official release API, verifies the version, tests
the saved configuration in an unprivileged network-disabled sandbox and
backs up the previous binary. Geodata, configuration and every service
remain unchanged; the upgrade never starts or restarts a unit.

Its root-owned config and previous version live in /etc/iranpro-xray.
The runtime runs as iranpro-xray, never root, with resource and filesystem
restrictions. Native validation runs without networking. Ordinary outbound
HTTPS tests run as an unprivileged transient service with a private Unix
SOCKS socket; they do not prove Reverse peer authentication. A stopped service
stays stopped on save. An active independent service is restarted on apply,
with attempted rollback if startup fails. Existing main Hiddify users are not
migrated or attached to this service.

JSON editors expose inbounds, outbounds (including transport, Mux and native
VLESS reverse), routing and balancers, legacy reverse, DNS, policy, stats,
logs, observatory, burst observatory, FakeDNS, transport and geodata options
supported by the installed version. Full configuration import/export, single outbound JSON import, ordinary
VLESS link import (including native encryption and optional Reverse tag), and
last-50-lines log viewing are available. Editing via JSON is not full 3x-ui
GUI parity: live API stats/route test, online user management, subscription
catalog, key generation, geodata downloads, Lua, arbitrary file paths and
privileged host integration are not implemented. Only authenticated public
proxy inbounds on ports 20000–20999 are allowed. Firewall is not changed;
opening an individual port remains an administrator decision. Local and private
network destinations are blocked by the systemd IP filters, subject to kernel
support. Only trusted owner-admins should have access. Imported JSON may
contain passwords; never share its contents.

Tested locally: Python unit checks, overlay repeat check, Vite build.
The actual production systemd / Xray network smoke test must be done on the
target server; this workspace does not have the deployed Xray binary or systemd.
