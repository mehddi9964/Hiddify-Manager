# IranPro location manager
The native Admin V2 Outbounds page has an owner-only live checker. The checker uses
a fixed HTTPS trace request through each configured outbound, then reports elapsed
request time (not ICMP RTT), observed country and exit IP, and an optional 256 KiB
download check. It never uses the browser's network. No routing changes are made
by testing. The manual selection uses Hiddify's existing default-outbound API:
apply configurations to activate. Existing per-user/admin routing and exceptions
take precedence over the global default.

- WARP is tested using the existing `warp` interface and verified against the trace.
  Normal WARP does not provide free country selection. Accept terms and enable/apply first.
- Native Tor and Psiphon use Hiddify's existing local SOCKS bridges. They must be
  enabled/applied. Native routes do not enumerate all countries.
- The Psiphon tab lists 31 candidate regions from the [Hiddify app country selector](https://github.com/hiddify/hiddify-app/blob/main/assets/translations/en.i18n.json). Create a region as a disabled custom core outbound with its own `egress_region` and data directory. Enable only the countries needed, apply configurations, then test. The existing core validator rejects an unsupported configuration; a country is selectable as default only after the actual observed country matches. Region availability depends on Psiphon and the installed core version. Do not enable every tunnel on a low-memory production VPS at once.
- For other country-specific exits, provision the provider's country-specific SOCKS service on the server/authorized exit, then add it via Add outbound. Name it `Tor DE`, etc.; the name is just a label, and the UI will not select it if the observed country differs.
- Custom core/Xray JSON outbounds can use their existing local SOCKS bridge after
  enabling and applying. Direct and regular SOCKS are also supported.
- Fastest is a recommendation, not automatic failover. Each probe is a snapshot;
  rotating exits may change. No automatic provider discovery, all-country tunnel startup,
  country pinning for the built-in Tor/Psiphon rows, automatic failover or sales-tier mapping
  is supplied by this overlay. Users may set their preferred outbound in Hiddify.
- Run the overlay installer against the pinned submodule and rebuild Admin V2.
  Live provider connectivity, permissions for WARP interface binding, and the
  actual routing change must be tested on a staging VPS before production.

For saved changes, run Apply Configs before measuring or selecting an exit; the
UI disables tests while an apply notice is pending. A missing Tor installation
cannot be made the global default. The integration test exercises actual curl
TLS and SOCKS5 authentication using only a local fixture. No live provider is
considered verified merely because the fixture passes.
