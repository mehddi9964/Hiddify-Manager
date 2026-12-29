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
- To test country-specific exits, provision the provider's country-specific SOCKS
  service on the server/authorized exit, then add it via Add outbound. Name it
  `Tor DE`, `Psiphon US`, etc.; the UI won't select a named country if observed
  country differs. The name is a label, not a way to provision a provider.
- Custom core/Xray JSON outbounds can use their existing local SOCKS bridge after
  enabling and applying. Direct and regular SOCKS are also supported.
- Fastest is a recommendation, not automatic failover. Each probe is a snapshot;
  rotating exits may change. No automatic provider discovery or installation,
  country pinning for native Tor/Psiphon, automatic failover or sales-tier mapping
  is supplied by this overlay. Users may set their preferred outbound in Hiddify.
- Run the overlay installer against the pinned submodule and rebuild Admin V2.
  Live provider connectivity, permissions for WARP interface binding, and the
  actual routing change must be tested on a staging VPS before production.

For saved changes, run Apply Configs before measuring or selecting an exit; the
UI disables tests while an apply notice is pending. A missing Tor installation
cannot be made the global default. The integration test exercises actual curl
TLS and SOCKS5 authentication using only a local fixture. No live provider is
considered verified merely because the fixture passes.
