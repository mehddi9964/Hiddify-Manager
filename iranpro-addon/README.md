# IranPro add-on for Hiddify Manager
Same-server integration for existing Hiddify (Eco), external 3x-ui (Elite), IranPro One sales web panel, full private Telegram admin bot and the IPB2 two-lane WSS bonding relay. The Hiddify user DB, proxy core, certificate management and subscription URLs continue to be handled by Hiddify; this add-on does not replace or migrate those accounts. The copied IranPro V3.2.5 web/bot source is Python to retain all existing tested features; a complete Rust port is a separate project, not part of this integration.

## What is included
- Full existing sales and admin bot (panel connections, plan CRUD, user listing/usage, extension, deletion, manual config, receipt upload/preview, inline approval and rejection, app orders, order notifications and audit, Android API v1).
- Single host installation via an independent local systemd service. Eco connects to the same Hiddify server using its existing HTTPS admin API v2; Elite connects to the existing external 3x-ui API. No new Hiddify accounts are automatically created during installation.
- Private bonding 0.2 WSS origin with the same IPB2 wire protocol as Android native Beta 22. Uses two TCP lanes, supports 80/443 traffic only; UDP/DNS unaffected. Not per-user quota-integrated; shared private token, bounded flows, no public distribution. No guaranteed speed increase. No existing Nginx assumptions.


## Integrated Hiddify Admin V2 menu
The manager fork carries a checked patch for the pinned panel submodule (commit 1b5e7263d8dfc36f2177adb2b3b8dc579858483b). No write access to the upstream Hiddify-Panel repository is required. The local build hook applies it only to the manager checkout before the admin UI build. It aborts on incompatible revisions instead of overwriting upstream changes.

On a test checkout initialize the pinned submodule (recursive), then:
```bash
bash iranpro-addon/apply-admin-overlay.sh services/panel/src
make ui
```
For a production server, schedule the normal Hiddify panel restart with a backup and explicit approval (its restart can migrate the DB). Do not use the full installer just to apply this overlay. After the new Admin V2 build and restart the main manager sidebar shows IranPro → dashboard, Eco/Elite, plans, configs, users, receipts, app orders, services and audit. Only super admins on a standalone/parent panel can open these routes. The sales user interface is embedded in the same Hiddify viewport through an authenticated, fixed-loopback proxy; all existing forms/receipt handling stay functional. The original sales password remains required for defense in depth; the separate cookie is restricted to that subpath. No SSO or Rust port is claimed. Public sales API is still served on the dedicated domain, not the private admin bridge. The native services view checks local sales HTTP and bonding TCP availability; this does not prove Telegram or public WSS health. Test the actual server before deploying.

## Staged installation (Ubuntu 22.04/24.04)
1. Keep the existing Hiddify installation and backups intact. Do not run `make build` on a production server just for this add-on. Obtain a copy of the fork at this branch on the host. The Hiddify DB and services do not need reinstalling.
2. Run `sudo bash iranpro-addon/install.sh panel`; enter admin password, optional Telegram bot token, numeric admins (port 8081 is fixed for embedded Admin V2). Web binds only 127.0.0.1. From a management workstation use SSH tunnel: `ssh -L 8081:127.0.0.1:8081 root@SERVER`. Existing service names are detected and protected.
3. In sales web panel, define Eco with the existing Hiddify HTTPS admin proxy base path, administrator API key and a real existing subscription URL template with `{uuid}`. Run Test and list existing users before writing anything. Copy actual template from existing installation; do not guess. Elite uses 3x-ui credentials/admin base URL and real `{sub_id}` subscription template. Both retain native Hiddify and 3x-ui usage accounting and lifecycle functions.
4. To retain old IranPro sales data, first stop only the **old sales service** on the old host during a scheduled transition (not Hiddify). Back up its private `/opt/iranpro-panel/.env` and SQLite database using SQLite online backup or a consistent stopped copy. Restore both on the new host **before** running the sales installer, keeping DATA_KEY to decrypt panel credentials and links; directory mode 0700 owned by iranpro-panel, DB mode 0600, env root-owned 0600. Set DB path to the restored file. Do not copy data via public GitHub or Telegram. Never run two pollers using the same bot token. Don't stop the old service until planned and verified. For a live migration, document rollback and check order status before approval.
5. For bonding, explicitly pass the public server address(es), including NAT and any public IPv6, e.g. `sudo bash iranpro-addon/install.sh bonding YOUR_PUBLIC_IPV4 YOUR_PUBLIC_IPV6` (omit IPv6 if none). It starts an authenticated local relay on 127.0.0.1:18443 only. It also blocks local machine addresses. Credential is in /etc/iranpro-bonding/token. Keep it private; migrate old token using secure root-only transfer before installation if needed. No firewall opening for 8081/18443.

## Existing HAProxy integration (review before applying)
Use a **dedicated** sales/bonding HTTPS domain, not currently used for Hiddify admin or user subscriptions. Add/configure that domain in Hiddify with valid certificate and ordinary HTTP-mode routing; ensure DNS works. For existing CDN settings use Full (strict) and enable WebSockets. Do not use Flexible. Do not bind a second Nginx/HAProxy to port 443.
- In Hiddify's Proxy Templates editor, export the current effective `haproxy/server/fronts/in_httpmode` Jinja template as a private local file. Keep a backup of the current override and Hiddify data. The helper is compatible with the source template in this dev revision; it deliberately refuses unknown layouts.
- Generate a new file (offline): `python3 iranpro-addon/route-template.py in_httpmode.j2 SALES_DOMAIN --output in_httpmode.iranpro.j2`. Review diff. Set the corresponding builtin override in Hiddify using its Proxy Templates editor. Existing frontend can handle all other requests as before: only the exact dedicated host is routed to sales API /api/v1/ and health; exact /iranpro-bonding/v2 goes to the relay. The public domain blocks standalone admin pages; they live inside Hiddify's admin shell.
- Before enabling public sales traffic, set `SECURE_COOKIE="1"` in the root-managed sales env and schedule a restart of the **sales** service. Keep the old override available for rollback. Hiddify Apply/reload is a separate operator-approved action; no software here changes generated files or restarts Hiddify. Validate actual HAProxy configuration and certificate before accepting users; restore the old template via the editor and Apply if validation fails. Public `https://SALES_DOMAIN/healthz` must return `iranpro-panel-v3.2.5`; the bonding route must perform a valid TLS WebSocket upgrade (HTTP 101). Test with a pilot app and two distinct Eco outbounds. Configure the Android API base URL on the dedicated domain; the app already supports private bonding host/port/token configuration.
- Live Hiddify HAProxy rendering, API actions and Telegram delivery require the target server and credentials; not simulated as successful. The old Nginx-specific installer in Iranpro-one is intentionally not used.

## Tests
`python3 -m pip install -r panel/requirements.txt 'websockets>=12,<16'`
`(cd panel && python3 -m unittest discover -s tests -v)`
`python3 -m unittest discover -s tests -v`
`(cd bonding && python3 test_relay.py)`
No production keys or public destinations used by the tests. GPL-3.0-or-later copied from Iranpro-one.
