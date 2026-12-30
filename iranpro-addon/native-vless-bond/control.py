#!/usr/bin/python3
"""Root-only, fixed-action control for the two-link native bond."""
import asyncio
import ssl
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from lanes import foreign, iran_snippet
from peer import socks_connect, close

BASE=Path("/etc/iranpro-native-bond")
BUNDLE=Path("/root/iranpro-native-bond-peer")
HERE=Path(__file__).resolve().parent
UNITS={"foreign": ("iranpro-native-bond-relay","iranpro-native-bond-xray"),
       "iran": ("iranpro-native-bond-connector",)}

def run(args, data=None, timeout=60):
    return subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout,check=True)

def public_ip(value):
    p=ipaddress.IPv4Address(value)
    if not p.is_global or p.is_multicast or p.is_reserved:
        raise ValueError("Public IPv4 required")
    return str(p)

def bundle_valid(data):
    if not isinstance(data,dict) or set(data)!={"peer","certificate"}:
        raise ValueError("Invalid bundle")
    peer=data["peer"]
    if not isinstance(peer,dict) or set(peer)!={"token","blocked"} or not isinstance(peer["token"],str):
        raise ValueError("Invalid peer")
    if len(peer["token"])!=64 or len(bytes.fromhex(peer["token"]))!=32:
        raise ValueError("Invalid token")
    ips=peer["blocked"]
    if not isinstance(ips,list) or len(ips)!=2 or len(set(map(public_ip,ips)))!=2:
        raise ValueError("Invalid peer addresses")
    cert=data["certificate"]
    if not isinstance(cert,str) or len(cert)>8192 or not cert.startswith("-----BEGIN CERTIFICATE-----\n") or cert.count("-----BEGIN CERTIFICATE-----")!=1 or not cert.strip().endswith("-----END CERTIFICATE-----"):
        raise ValueError("Invalid certificate")
    return peer,cert

def status(role):
    return {"ok":True,"configured":(BASE/"peer.json").is_file(),
            "services":{u:subprocess.run(["/usr/bin/systemctl","is-active",u],capture_output=True,text=True,timeout=5).stdout.strip() for u in UNITS[role]}}

async def probe_lanes():
    ctx=ssl.create_default_context(cafile=str(BASE/"relay.crt"))
    async def probe(port):
        t=time.monotonic()
        try:
            _,w=await asyncio.wait_for(socks_connect(port,ctx),8)
            await asyncio.wait_for(close(w),2)
            return {"tls_verified":True,"elapsed_ms":round((time.monotonic()-t)*1000)}
        except (OSError,ValueError,TimeoutError,asyncio.IncompleteReadError):
            return {"tls_verified":False}
    return await asyncio.gather(*(probe(p) for p in (19547,19548)))

def dispatch(role, body):
    if not isinstance(body,dict):raise ValueError("Invalid request")
    a=body.get("action")
    if a=="status":return status(role)
    if a=="snippet" and role=="iran":return {"ok":True,"snippet":iran_snippet()}
    if a in {"start","stop"}:
        if not (BASE/"peer.json").is_file():raise ValueError("Prepare the bond first")
        units=UNITS[role] if a=="start" else tuple(reversed(UNITS[role]))
        run(["/usr/bin/systemctl",a,*units])
        return status(role)
    if role=="foreign" and a in {"validate","prepare"}:
        links=body.get("links")
        if not isinstance(links,list) or len(links)!=2:raise ValueError("Supply two links")
        c=foreign(links)
        if a=="validate":
            x=Path("/usr/local/libexec/iranpro-xray/xray")
            if not x.is_file():x=Path("/opt/hiddify-manager/services/xray/bin/xray")
            with tempfile.TemporaryDirectory() as d:
                f=Path(d)/"config.json";f.write_text(json.dumps(c))
                run([str(x),"run","-test","-c",str(f)])
            return {"ok":True,"validated":True}
        ip1=public_ip(body.get("foreign_ip"));ip2=public_ip(body.get("iran_ip"))
        if ip1==ip2:raise ValueError("Addresses must differ")
        run(["/bin/bash",str(HERE/"install.sh"),"prepare-foreign",ip1,ip2],"\n".join(links)+"\n")
        return status(role)
    if role=="foreign" and a=="export":
        data={"peer":json.loads((BUNDLE/"peer.json").read_text()),"certificate":(BUNDLE/"relay.crt").read_text()}
        bundle_valid(data)
        return {"ok":True,"bundle":data}
    if role=="iran" and a=="import":
        peer,cert=bundle_valid(body.get("bundle"))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"peer.json").write_text(json.dumps(peer));(p/"relay.crt").write_text(cert)
            run(["/bin/bash",str(HERE/"install.sh"),"install-iran",str(p)])
        return status(role)
    if role=="iran" and a=="test":
        expected=json.loads((BASE/"peer.json").read_text())["blocked"][0]
        lanes=asyncio.run(probe_lanes())
        t=time.monotonic()
        try:
            result=run(["/usr/bin/curl","-q","--noproxy","","--socks5-hostname","127.0.0.1:19549","--connect-timeout","8","--max-time","18","--fail","--silent","https://api.ipify.org"],timeout=22)
            ip=public_ip(result.stdout.strip())
        except (ValueError,subprocess.SubprocessError,OSError):
            ip=None
        return {"ok":True,"lanes":lanes,"egress_ip":ip,"expected_ip":expected,"verified":ip==expected,"elapsed_ms":round((time.monotonic()-t)*1000)}
    raise ValueError("Unsupported action")

def main():
    os.umask(0o077)
    try:
        if os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in UNITS:raise ValueError("Root helper unavailable")
        role=sys.argv[1]
        with open("/run/lock/iranpro-native-bond-ui.lock","a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            raw=sys.stdin.buffer.read(32769)
            if len(raw)>32768:raise ValueError("Request too large")
            result=dispatch(role,json.loads(raw))
    except (ValueError,TypeError,KeyError,AttributeError,FileNotFoundError,PermissionError,BlockingIOError,subprocess.SubprocessError,OSError):
        # Never surface subprocess output, config, or tokens in API/logs.
        result={"ok":False,"error":"Operation rejected or failed; check the two links, existing installation, ports and Xray version."}
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":main()
