"""Generate an isolated, ordinary native VLESS reverse bridge for 3x-ui."""
import argparse
import ipaddress
import json
import re
import sys
import uuid

TAG = "iranpro-reverse-in"
PORTS = (443, 2053, 2083, 2087, 2096, 8443)

def config(domain, port, user_id, path, transport="ws", blocked=()):
    domain = domain.strip().lower().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", domain):
        raise ValueError("Use the Iranian TLS hostname, not a URL")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("Use a DNS hostname")
    if port not in PORTS:
        raise ValueError("Choose a Cloudflare-compatible HTTPS port")
    user_id = str(uuid.UUID(user_id.strip()))
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]{1,250}", path):
        raise ValueError("Use the exact WebSocket or XHTTP path from 3x-ui")
    if transport not in ("ws", "xhttp"):
        raise ValueError("Unsupported transport")
    # Default reverse policy denies all. Explicitly allow public egress only,
    # after blocking private/reserved destinations and this host's addresses.
    deny = ["geoip:private", "0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
            "224.0.0.0/3", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]
    deny += [str(ipaddress.ip_address(x)) for x in blocked]
    rules = [{"action": "block", "ip": deny},
             {"action": "block", "network": "tcp", "port": "25,465,587"},
             {"action": "allow", "network": "tcp,udp"}]
    stream = {"network": transport, "security": "tls",
              "tlsSettings": {"serverName": domain},
              transport + "Settings": {"host": domain, "path": path}}
    if transport == "xhttp":
        stream["xhttpSettings"]["mode"] = "auto"
    return {"log": {"loglevel": "warning"}, "inbounds": [],
            "outbounds": [{"tag": "deny", "protocol": "blackhole"},
                          {"tag": "reverse-public-egress", "protocol": "freedom",
                           "streamSettings": {"sockopt": {"domainStrategy": "ForceIP"}},
                           "settings": {"finalRules": rules,
                                        "firewall": rules}},
                          {"tag": "iran-portal", "protocol": "vless", "settings": {
                              "address": domain, "port": port, "id": user_id, "encryption": "none",
                              "reverse": {"tag": TAG}}, "streamSettings": stream}],
            "routing": {"domainStrategy": "AsIs", "rules": [
                {"type": "field", "inboundTag": [TAG], "network": "tcp,udp",
                 "outboundTag": "reverse-public-egress"}]}}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("domain")
    parser.add_argument("port", type=int)
    parser.add_argument("path")
    parser.add_argument("--transport", choices=("ws", "xhttp"), default="ws")
    parser.add_argument("--blocked", action="append", default=[])
    args = parser.parse_args()
    try:
        uid = sys.stdin.readline().strip()
        print(json.dumps(config(args.domain,args.port,uid,args.path,args.transport,args.blocked), indent=2))
    except ValueError as e:
        parser.exit(1, str(e)+"\n")

if __name__ == "__main__":
    main()
