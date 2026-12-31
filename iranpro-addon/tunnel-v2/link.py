"""Strict import of a dedicated 3x-ui VLESS reverse client link."""
import json
from urllib.parse import urlsplit, parse_qsl, unquote, urlencode
from config import config

def parse_link(raw, blocked=()):
    if isinstance(raw,str) and raw.lstrip().startswith("{"):
        return parse_outbound(raw,blocked)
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
    c=config(u.hostname,u.port,unquote(u.username),(q.get("path") or "/"),typ,blocked,security=security,encryption=encryption)
    stream=c["outbounds"][2]["streamSettings"]
    stream[typ+"Settings"]["host"]=q.get("host") or u.hostname
    if security=="tls":stream["tlsSettings"]["serverName"]=q.get("sni","")
    if q.get("fp") not in (None,"","chrome","firefox","safari","edge","ios","android","random","randomized"):
        raise ValueError("Unsupported TLS fingerprint")
    if q.get("fp") and security=="tls":stream["tlsSettings"]["fingerprint"]=q["fp"]
    if q.get("alpn") and security!="tls":raise ValueError("ALPN requires TLS")
    if q.get("alpn") and security=="tls":
        a=q["alpn"].split(",")
        if not a or any(x not in ("h2","http/1.1","h3") for x in a):raise ValueError("Unsupported ALPN")
        if "h3" in a and (typ!="xhttp" or a!=["h3"]):raise ValueError("HTTP/3 requires XHTTP with exactly h3 ALPN")
        stream["tlsSettings"]["alpn"]=a
    if typ=="xhttp":
        if q.get("mode","auto") not in ("auto","packet-up","stream-up","stream-one"):
            raise ValueError("Unsupported XHTTP mode")
        stream["xhttpSettings"]["mode"]=q.get("mode","auto")
    elif q.get("mode"):raise ValueError("Unknown WS mode")
    return c

def parse_outbound(raw, blocked=()):
    """3x-ui single VLESS Outbound export, not arbitrary Xray configuration.
    Keep the isolated local tag and guarded egress policy. Reject unsupported
    options instead of silently altering security-sensitive settings.
    """
    def obj(value, allowed):
        if not isinstance(value,dict) or set(value)-set(allowed):
            raise ValueError("Unsupported outbound JSON fields")
        return value
    def empty(value):
        return value in (None,"",{},[],False,0)
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("Malformed outbound JSON")
            result[k]=v
        return result
    try:
        if len(raw)>6000:raise ValueError("Invalid outbound JSON size")
        o=obj(json.loads(raw,object_pairs_hook=unique),("protocol","tag","settings","streamSettings","targetStrategy","sendThrough","mux"))
        if o.get("protocol")!="vless":raise ValueError("Only VLESS reverse outbound JSON is supported")
        if o.get("targetStrategy","AsIs") not in ("","AsIs") or not empty(o.get("sendThrough")):
            raise ValueError("Unsupported outbound target strategy or source address")
        if o.get("mux") not in (None,{},{"enabled":False}):raise ValueError("Unsupported outbound mux")
        s=obj(o.get("settings"),("address","port","id","flow","encryption","reverse","multiplex"))
        if s.get("multiplex") not in (None,{},{"enabled":False}):raise ValueError("Unsupported outbound multiplex")
        reverse=obj(s.get("reverse"),("tag","sniffing"))
        if not isinstance(reverse.get("tag"),str) or not reverse["tag"].strip():
            raise ValueError("Use a VLESS outbound with a Reverse Tag")
        if reverse.get("sniffing") not in (None,{},{"enabled":False}):
            raise ValueError("Unsupported reverse sniffing options")
        t=obj(o.get("streamSettings"),("network","security","wsSettings","xhttpSettings","tlsSettings"))
        typ=t.get("network")
        if typ not in ("ws","xhttp"):raise ValueError("Only WebSocket or XHTTP is supported")
        sec=t.get("security","none")
        if sec not in ("none","tls"):raise ValueError("Unsupported transport security")
        if set(t)-{"network","security",typ+"Settings",*({"tlsSettings"} if sec=="tls" else set())}:
            raise ValueError("Unsupported inactive transport settings")
        ws=obj(t.get(typ+"Settings",{}),("host","path","headers","heartbeatPeriod") if typ=="ws" else ("host","path","headers","mode","xPaddingBytes"))
        if ws.get("headers") not in (None,{}) or ws.get("heartbeatPeriod",0)!=0 or ws.get("xPaddingBytes","100-1000")!="100-1000":
            raise ValueError("Unsupported custom transport settings")
        tls=obj(t.get("tlsSettings",{}),("serverName","fingerprint","alpn","allowInsecure","echConfigList","verifyPeerCertByName","pinnedPeerCertSha256"))
        for k in ("allowInsecure","echConfigList","verifyPeerCertByName","pinnedPeerCertSha256"):
            if not empty(tls.get(k)):raise ValueError("Unsupported custom TLS settings")
        alpn=tls.get("alpn",[])
        if not isinstance(alpn,list) or any(not isinstance(x,str) for x in alpn):raise ValueError("Unsupported ALPN")
        params={"type":typ,"security":sec,"encryption":s.get("encryption","none"),"flow":s.get("flow",""),"host":ws.get("host",""),"path":ws.get("path","/"),"sni":tls.get("serverName",""),"fp":tls.get("fingerprint",""),"alpn":",".join(alpn)}
        if typ=="xhttp":params["mode"]=ws.get("mode","auto")
        if any(not isinstance(v,str) for v in params.values()):raise ValueError("Malformed outbound string fields")
        address=s["address"];port=s["port"];uid=s["id"]
        if not isinstance(address,str) or not isinstance(uid,str) or type(port)!=int:raise ValueError("Malformed outbound address, port or UUID")
        # Validate before interpolation; do not allow URL syntax in address or id.
        config(address,port,uid,params["path"] or "/",typ,blocked,security=sec,encryption=params["encryption"])
        return parse_link("vless://"+uid+"@"+address+":"+str(port)+"?"+urlencode(params),blocked)
    except (KeyError,TypeError,AttributeError,json.JSONDecodeError,RecursionError):
        raise ValueError("Malformed VLESS outbound JSON") from None
