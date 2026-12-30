"""One-shot TCP latency to the configured Portal, without starting Xray."""
import ipaddress
import json
import socket
import sys
import time

def probe_endpoint(host, port, blocked=()):
    try:
        addresses=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    except OSError:
        return {"ok":False,"reason":"dns"}
    if not addresses:
        return {"ok":False,"reason":"dns"}
    forbidden={ipaddress.ip_address(x) for x in blocked}
    # Resolve once; don't connect to private/local destinations or re-resolve
    # a hostname after validation. The actual TCP connect is to a verified IP.
    for row in addresses:
        addr=ipaddress.ip_address(row[4][0])
        if not addr.is_global or addr in forbidden:
            return {"ok":False,"reason":"address"}
    deadline=time.monotonic()+4
    seen=set()
    for family,kind,proto,_,address in addresses:
        if address in seen:continue
        seen.add(address)
        remaining=deadline-time.monotonic()
        if remaining<=0:break
        try:
            with socket.socket(family,kind,proto) as sock:
                sock.settimeout(min(2,remaining))
                start=time.monotonic()
                sock.connect(address)
                return {"ok":True,"ms":max(1,round((time.monotonic()-start)*1000))}
        except OSError:
            continue
    return {"ok":False,"reason":"connect"}

if __name__=="__main__":
    req=json.load(sys.stdin)
    print(json.dumps(probe_endpoint(req["host"],int(req["port"]),req.get("blocked",[]))))
