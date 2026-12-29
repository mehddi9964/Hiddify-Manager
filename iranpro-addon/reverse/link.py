"""Strict import of a dedicated 3x-ui VLESS reverse client link."""
from urllib.parse import urlsplit, parse_qsl, unquote
from config import config

def parse_link(raw, blocked=()):
    if not isinstance(raw, str) or len(raw)>4096 or not raw.strip().startswith("vless://"):
        raise ValueError("Paste one vless:// client link (not a subscription)")
    try:
        u=urlsplit(raw.strip())
        if not u.username or u.password or not u.hostname or not u.port or u.path not in ("","/"):
            raise ValueError
        pairs=parse_qsl(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=40)
        q=dict(pairs)
        if len(pairs)!=len(q):raise ValueError
    except (ValueError,TypeError):
        raise ValueError("Malformed VLESS link") from None
    typ=q.get("type","tcp")
    security=q.get("security","none");encryption=q.get("encryption","none")
    if typ not in ("ws","xhttp") or security not in ("tls","none"):
        raise ValueError("Only WebSocket or XHTTP with TLS or VLESS encryption is supported")
    if q.get("flow",""):
        raise ValueError("VLESS flow must be empty")
    if any(q.get(k,"0").lower() not in ("0","false","") for k in ("allowInsecure","insecure")):
        raise ValueError("Insecure TLS is not supported")
    for k in ("host","sni"):
        if q.get(k) and q[k].lower().rstrip(".")!=u.hostname.lower().rstrip("."):
            raise ValueError("Use the Iranian TLS domain as address, host and SNI")
    if q.get("headerType","none") not in ("none",""):
        raise ValueError("Unsupported transport header")
    unsupported=set(q)-{"type","security","encryption","flow","host","sni","allowInsecure","insecure","headerType","path","fp","alpn","mode"}
    if unsupported:raise ValueError("This link has unsupported parameters; export an ordinary VLESS link")
    c=config(u.hostname,u.port,unquote(u.username),q.get("path","/"),typ,blocked,security=security,encryption=encryption)
    stream=c["outbounds"][2]["streamSettings"]
    if q.get("fp") not in (None,"","chrome","firefox","safari","edge","ios","android","random","randomized"):
        raise ValueError("Unsupported TLS fingerprint")
    if q.get("fp") and security=="tls":stream["tlsSettings"]["fingerprint"]=q["fp"]
    if q.get("alpn") and security=="tls":
        a=q["alpn"].split(",")
        if not a or any(x not in ("h2","http/1.1") for x in a):raise ValueError("Unsupported ALPN")
        stream["tlsSettings"]["alpn"]=a
    if typ=="xhttp":
        if q.get("mode","auto") not in ("auto","packet-up","stream-up","stream-one"):
            raise ValueError("Unsupported XHTTP mode")
        stream["xhttpSettings"]["mode"]=q.get("mode","auto")
    elif q.get("mode"):raise ValueError("Unknown WS mode")
    return c
