"""Generate two independent native encrypted VLESS Reverse WS lanes."""
import argparse
import base64
import getpass
import ipaddress
import json
import re
import sys
import uuid
from urllib.parse import urlsplit, parse_qsl, unquote

HTTP_PORTS = {80,8080,8880,2052,2082,2086,2095}
INNER = "iranpro-bond.internal"
LOCAL_PORTS = (19545,19546)
SOCKS_PORTS = (19547,19548)
ALLOWED = {"type","security","encryption","host","path","flow","headerType","sni","fp","alpn","allowInsecure","insecure"}

def parse(raw):
    try:
        if not isinstance(raw,str) or len(raw)>6000 or not raw.startswith("vless://"):
            raise ValueError
        u=urlsplit(raw.strip())
        if u.scheme!="vless" or u.password is not None or not u.username or u.path not in ("","/"):
            raise ValueError
        host=u.hostname
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",host or ""):
            raise ValueError
        try:ipaddress.ip_address(host)
        except ValueError:pass
        else:raise ValueError
        port=u.port
        uid=str(uuid.UUID(unquote(u.username)))
        if port not in HTTP_PORTS:raise ValueError
        pairs=parse_qsl(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=40)
        q=dict(pairs)
        if len(q)!=len(pairs) or set(q)-ALLOWED or q.get("type")!="ws" or q.get("security","none")!="none":
            raise ValueError
        if q.get("flow","") or q.get("host","").lower() not in ("",host) or q.get("sni","") or q.get("fp","") or q.get("alpn",""):
            raise ValueError
        if q.get("headerType","none") not in ("","none") or any(q.get(k,"0").lower() not in ("0","false","") for k in ("allowInsecure","insecure")):
            raise ValueError
        path=q.get("path") or "/"
        if not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,250}",path):raise ValueError
        enc=q.get("encryption","none")
        if not re.fullmatch(r"mlkem768x25519plus\.(native|xorpub|random)\.(0rtt|1rtt)(?:\.[A-Za-z0-9_-]+)+",enc):
            raise ValueError
        last=enc.rsplit(".",1)[1]
        if len(base64.urlsafe_b64decode(last+"="*(-len(last)%4))) not in (32,1184):raise ValueError
        return dict(host=host,port=port,id=uid,path=path,encryption=enc,ws_host=q.get("host","") or host)
    except (ValueError,TypeError,AttributeError):
        raise ValueError("Invalid link: encrypted VLESS WS, DNS hostname and Cloudflare HTTP port required") from None

def foreign(links):
    a,b=map(parse,links)
    if a["id"]==b["id"] or a["port"]==b["port"]:
        raise ValueError("Use two distinct UUIDs and two different HTTP ports")
    out=[{"tag":"bond-deny","protocol":"blackhole"}]
    rules=[]
    for i,c in enumerate((a,b)):
        inbound=f"bond-return-{i}"
        relay=f"bond-relay-{i}"
        allow=[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":LOCAL_PORTS[i]},
               {"action":"block","network":"tcp,udp"}]
        out.append({"tag":relay,"protocol":"freedom","settings":{"redirect":f"127.0.0.1:{LOCAL_PORTS[i]}","firewall":allow}})
        out.append({"tag":f"bond-vless-{i}","protocol":"vless","settings":{
            "address":c["host"],"port":c["port"],"id":c["id"],"encryption":c["encryption"],
            "flow":"","reverse":{"tag":inbound,"sniffing":{}}},
            "streamSettings":{"network":"ws","security":"none","wsSettings":{"host":c["ws_host"],"path":c["path"],"heartbeatPeriod":0}}})
        rules.append({"type":"field","inboundTag":[inbound],"domain":["full:"+INNER],"port":"443","network":"tcp","outboundTag":relay})
    return {"log":{"loglevel":"warning"},"inbounds":[],"outbounds":out,"routing":{"domainStrategy":"AsIs","rules":rules}}

def iran_snippet():
    ins=[]; rules=[]
    for i,p in enumerate(SOCKS_PORTS):
        tag=f"bond-socks-{i}"
        ins.append({"tag":tag,"listen":"127.0.0.1","port":p,"protocol":"socks","settings":{"auth":"noauth","udp":False}})
        rules.extend([{"type":"field","inboundTag":[tag],"domain":["full:"+INNER],"network":"tcp","port":"443","outboundTag":f"iranpro-bond-lane-{i}"},
                      {"type":"field","inboundTag":[tag],"outboundTag":"bond-deny"}])
    return {"inbounds":ins,"outbounds":[{"tag":"bond-deny","protocol":"blackhole"},
                    {"tag":"iranpro-native-bond","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":19549}]}}],
            "routing":{"rules":rules}}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("foreign","iran-snippet"))
    a=p.parse_args()
    try:
        if a.action=="iran-snippet":result=iran_snippet()
        else:
            if not sys.stdin.isatty():
                # Only a private file or pipe with exactly two links.
                lines=sys.stdin.read(12002).splitlines()
            else:lines=[getpass.getpass("VLESS lane 1: "),getpass.getpass("VLESS lane 2: ")]
            if len(lines)!=2:raise ValueError("Supply exactly two links")
            result=foreign(lines)
        print(json.dumps(result,indent=2))
    except ValueError as e:
        print(str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
