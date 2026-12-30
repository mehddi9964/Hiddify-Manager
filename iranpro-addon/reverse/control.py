#!/usr/bin/python3 -Es
"""Root-only fixed reverse control endpoint. No shell, arbitrary paths or options."""
import fcntl
import socket
import secrets
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from link import parse_link
from monitor import augment, CONTROL, STATS_PORT, HOST

BASE=Path("/etc/iranpro-reverse")
MON=Path("/etc/iranpro-reverse-monitor")
MON_UNIT="iranpro-reverse-monitor.service"
FILE=BASE/"xray.json"
XRAY="/opt/hiddify-manager/services/xray/bin/xray"
UNIT="iranpro-reverse.service"
SYSTEMCTL="/usr/bin/systemctl"
ENV={"PATH":"/usr/bin:/bin","XRAY_LOCATION_ASSET":str(Path(XRAY).parent)}
def system(*args,check=True):
    return subprocess.run([SYSTEMCTL,*args,UNIT],env=ENV,timeout=12,check=check,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
def active():
    return system("is-active",check=False).stdout.strip() or "unknown"
def monitor_call(command):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(2);conn.connect(CONTROL);conn.sendall(command)
            parts=[]
            while True:
                b=conn.recv(4096)
                if not b:break
                parts.append(b)
                if sum(map(len,parts))>16384:raise ValueError("invalid stats")
        return json.loads(b"".join(parts))
    except (OSError,ValueError):return {"probe_installed":False,"connected":False}

def traffic():
    try:
        p=subprocess.run([XRAY,"api","statsquery",f"--server=127.0.0.1:{STATS_PORT}","-pattern","outbound>>>reverse-public-egress>>>traffic>>>"],env=ENV,timeout=2,capture_output=True,text=True,check=True)
        a=json.loads(p.stdout)
        out={}
        for row in a.get("stat",[]):
            name=row.get("name","")
            if name in ("outbound>>>reverse-public-egress>>>traffic>>>uplink","outbound>>>reverse-public-egress>>>traffic>>>downlink"):
                out[name.rsplit(">>>",1)[1]+"_bytes"]=int(row.get("value",0))
        return out
    except (OSError,ValueError,subprocess.SubprocessError):return {}

def create_monitor_package():
    MON.mkdir(mode=0o700,exist_ok=True)
    package=MON/"peer.json"
    if not package.exists():
        subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","825","-subj","/CN="+HOST,"-addext","subjectAltName=DNS:"+HOST,"-addext","extendedKeyUsage=serverAuth","-keyout",str(MON/"relay.key"),"-out",str(MON/"relay.crt")],check=True,capture_output=True,timeout=20)
        (MON/"relay.key").chmod(0o600)
        package.write_text(json.dumps({"token":secrets.token_hex(32),"certificate":(MON/"relay.crt").read_text()}))
        package.chmod(0o600)
    return json.loads(package.read_text())

def enable_monitor():
    if not FILE.is_file():raise ValueError("Import a link first")
    before=FILE.read_bytes();c=augment(json.loads(before));validate(c)
    create_monitor_package()
    subprocess.run([SYSTEMCTL,"enable","--now",MON_UNIT],env=ENV,timeout=15,check=True,capture_output=True)
    if json.loads(before)!=c:
        was_active=active()=="active"
        try:
            if was_active:system("stop")
            atomic(json.dumps(c,indent=2).encode()+b"\n")
            if was_active:stable_start()
        except Exception:
            atomic(before)
            if was_active:stable_start()
            raise
    return summary()

def summary():
    result={"configured":False,"state":active(),"installed":True,"peer_verified":False}
    if FILE.is_file():
        try:
            c=json.loads(FILE.read_text());o=c["outbounds"][2]
            s=o["settings"];stream=o["streamSettings"]
            result.update(configured=True,domain=s["address"],port=s["port"],transport=stream["network"])
            if c.get("api"):
                result["monitor"]=monitor_call(b"G")
                result["peer_verified"]=result["state"]=="active" and bool(result["monitor"].get("connected"))
                result["traffic"]=traffic()
        except (ValueError,KeyError,IndexError,TypeError):pass
    return result
def atomic(data):
    with tempfile.NamedTemporaryFile(dir=BASE,delete=False) as t:
        temp=Path(t.name);t.write(data)
    try:os.chmod(temp,0o600);os.replace(temp,FILE)
    finally:temp.unlink(missing_ok=True)
def blocked():
    p=subprocess.run(["/usr/sbin/ip","-j","address","show"],check=True,capture_output=True,timeout=5,text=True)
    return [a["local"] for i in json.loads(p.stdout) for a in i.get("addr_info",[]) if "local" in a]
def validate(c):
    with tempfile.NamedTemporaryFile(dir=BASE,suffix=".json") as t:
        t.write(json.dumps(c).encode());t.flush()
        p=subprocess.run([XRAY,"run","-test","-c",t.name],env=ENV,timeout=15,
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if p.returncode:raise ValueError("Xray rejected the imported configuration")
def stable_start():
    system("enable","--now")
    time.sleep(2)
    if active()!="active":raise RuntimeError("Reverse service failed to start")
def handle(req):
    if not isinstance(req,dict) or set(req)-{"action","link"}:raise ValueError("Invalid request")
    a=req.get("action")
    if a=="status":return summary()
    if a=="monitor-enable":return enable_monitor()
    if a=="monitor-package":
        if not (MON/"peer.json").is_file():raise ValueError("Import and enable monitoring first")
        return {"peer_package":json.loads((MON/"peer.json").read_text())}
    if a=="speed-test":
        if not summary().get("peer_verified"):raise ValueError("Wait for a verified Iran probe connection first")
        m=monitor_call(b"S")
        if m.get("error"):raise ValueError("Wait at least 60 seconds between speed tests")
        if not m.get("probe_installed"):raise ValueError("Enable monitoring first")
        return summary()
    if a=="stop":system("disable","--now");return summary()
    if a=="start":
        if not FILE.is_file():raise ValueError("Import a link first")
        stable_start();return summary()
    if a!="save":raise ValueError("Unknown action")
    c=parse_link(req.get("link"),blocked())
    if (MON/"peer.json").is_file():c=augment(c)
    validate(c)
    old=FILE.read_bytes() if FILE.is_file() else None
    prior=active()
    if prior in ("activating","deactivating"):raise ValueError("Invalid service transition; retry shortly")
    was_active=prior=="active"
    # Preserve the prior working connection on invalid config or failed start.
    if was_active:system("stop")
    try:
        atomic(json.dumps(c,indent=2).encode()+b"\n")
        stable_start()
    except Exception:
        system("disable","--now",check=False)
        if old is not None:atomic(old)
        else:FILE.unlink(missing_ok=True)
        if was_active:stable_start()
        raise
    return summary()

def main():
    os.umask(0o077)
    try:
        if len(sys.argv)!=1 or os.geteuid()!=0:raise ValueError("Invalid invocation")
        data=sys.stdin.buffer.read(8193)
        if len(data)>8192:raise ValueError("Request too large")
        with open(BASE/"control.lock","a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            result=handle(json.loads(data))
        print(json.dumps({"ok":True,**result}))
    except ValueError as e:
        # Never echo credential-bearing input or parser text.
        msg=str(e)
        if not msg.startswith(("Paste","Malformed","Only","VLESS","Insecure","Use","This","Unsupported","Unknown","Invalid","Request","Xray","Import","Choose","Wait","Enable")):
            msg="Invalid VLESS link or request"
        print(json.dumps({"ok":False,"error":msg}))
    except Exception:
        print(json.dumps({"ok":False,"error":"Reverse service operation failed; check its local journal"}))
if __name__=="__main__":main()
