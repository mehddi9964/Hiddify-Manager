"""Bounded, credential-free transport probe; never registers a Reverse worker."""
import base64
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import sys
import time

def ws_upgrade(sock, host, port, path, deadline):
    key=base64.b64encode(os.urandom(16)).decode()
    authority=host if port in (80,443) else f"{host}:{port}"
    request=(f"GET {path} HTTP/1.1\r\nHost: {authority}\r\n"
             f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
             f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n")
    sock.settimeout(max(.01,deadline-time.monotonic()))
    sock.sendall(request.encode("ascii"))
    data=b""
    while b"\r\n\r\n" not in data:
        if len(data)>=16384:return {"ok":False,"reason":"response"}
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError
        sock.settimeout(remaining)
        chunk=sock.recv(4096)
        if not chunk:return {"ok":False,"reason":"response"}
        data+=chunk
    lines=data.split(b"\r\n\r\n",1)[0].decode("iso-8859-1").split("\r\n")
    try:
        version,code,*_=lines[0].split()
        code=int(code)
        if version!="HTTP/1.1":raise ValueError
        headers={}
        for line in lines[1:]:
            name,value=line.split(":",1)
            name=name.lower()
            headers[name]=headers.get(name,"")+("," if name in headers else "")+value.strip()
    except ValueError:return {"ok":False,"reason":"response"}
    expected=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    ok=(code==101 and headers.get("upgrade","").lower()=="websocket" and
        "upgrade" in [v.strip().lower() for v in headers.get("connection","").split(",")] and
        headers.get("sec-websocket-accept")==expected)
    return {"ok":ok,"http_status":code,"reason":None if ok else "upgrade"}

def probe(p):
    host,port=p["host"],p["port"]
    result={"ok":False,"transport":p["transport"]}
    try: rows=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    except OSError:return {**result,"reason":"dns"}
    if not rows:return {**result,"reason":"dns"}
    blocked={ipaddress.ip_address(x) for x in p["blocked"]}
    for row in rows:
        addr=ipaddress.ip_address(row[4][0])
        if not addr.is_global or addr in blocked or getattr(addr,"ipv4_mapped",None):
            return {**result,"reason":"address"}
    deadline=time.monotonic()+7
    seen=set()
    for family,kind,proto,_,addr in rows:
        if addr in seen:continue
        seen.add(addr)
        if time.monotonic()>=deadline:break
        phase="connect"
        try:
            with socket.socket(family,kind,proto) as raw:
                raw.settimeout(min(2,deadline-time.monotonic()))
                start=time.monotonic()
                raw.connect(addr)
                result["tcp_ms"]=max(1,round((time.monotonic()-start)*1000))
                sock=raw
                if p["security"]=="tls":
                    phase="tls"
                    ctx=ssl.create_default_context()
                    if p["transport"]=="ws":
                        if p.get("alpn") and "http/1.1" not in p["alpn"]:
                            return {**result,"reason":"alpn"}
                        ctx.set_alpn_protocols(["http/1.1"])
                    raw.settimeout(max(.01,deadline-time.monotonic()))
                    sock=ctx.wrap_socket(raw,server_hostname=host)
                    result["tls"]=True
                try:
                    if p["transport"]!="ws":return {**result,"reason":"xhttp-unverified"}
                    phase="websocket"
                    start=time.monotonic()
                    ws=ws_upgrade(sock,host,port,p["path"],deadline)
                    return {**result,**ws,"ws_ms":max(1,round((time.monotonic()-start)*1000))}
                finally:
                    if sock is not raw:sock.close()
        except (OSError,ValueError):
            if phase!="connect":return {**result,"reason":phase}
    return {**result,"reason":"connect"}

if __name__=="__main__":
    print(json.dumps(probe(json.load(sys.stdin))))
