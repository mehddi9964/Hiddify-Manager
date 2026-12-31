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
from candidate import candidate_config, distinct_uuid, UNIT as CANDIDATE_UNIT, STATE as CANDIDATE_STATE
CANDIDATE=Path("/etc/iranpro-reverse-candidate")
CANDIDATE_CONFIG=Path("/run/iranpro-reverse-candidate-config")

BASE=Path("/etc/iranpro-reverse")
MON=Path("/etc/iranpro-reverse-monitor")
MON_UNIT="iranpro-reverse-monitor.service"
FILE=BASE/"xray.json"
SELECTION=BASE/"egress.json"
XRAY="/opt/hiddify-manager/services/xray/bin/xray"
UNIT="iranpro-reverse.service"
SYSTEMCTL="/usr/bin/systemctl"
ENV={"PATH":"/usr/bin:/bin","XRAY_LOCATION_ASSET":str(Path(XRAY).parent)}
def system(*args,check=True):
    return subprocess.run([SYSTEMCTL,*args,UNIT],env=ENV,timeout=12,check=check,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
def apply_saved(c):
    # The optional root-installed egress helper is not a prerequisite for the
    # original reverse installation; a configured Psiphon selection must never
    # silently fall back to direct if its module has been removed.
    if not SELECTION.is_file():return c
    try:from psiphon_egress import apply_saved as apply_psiphon
    except ModuleNotFoundError:raise ValueError("Install the root Psiphon egress helper before saving") from None
    return apply_psiphon(c)
def check_handshake():
    invocation=system("show","-p","InvocationID","--value").stdout.strip()
    if not invocation or invocation=="0"*32:return
    p=subprocess.run(["/usr/bin/journalctl","-u",UNIT,"_SYSTEMD_INVOCATION_ID="+invocation,"--no-pager","-o","cat"],
                     env=ENV,timeout=5,capture_output=True,text=True)
    if "ML-KEM-768 handshake failed" in p.stdout:
        raise ValueError("VLESS encryption handshake failed; check the current portal link")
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

def traffic(strict=False):
    try:
        p=subprocess.run([XRAY,"api","statsquery",f"--server=127.0.0.1:{STATS_PORT}","-pattern","outbound>>>reverse-public-egress>>>traffic>>>"],env=ENV,timeout=2,capture_output=True,text=True,check=True)
        a=json.loads(p.stdout)
        out={}
        for row in a.get("stat",[]):
            name=row.get("name","")
            if name in ("outbound>>>reverse-public-egress>>>traffic>>>uplink","outbound>>>reverse-public-egress>>>traffic>>>downlink"):
                out[name.rsplit(">>>",1)[1]+"_bytes"]=int(row.get("value",0))
        return out
    except (OSError,ValueError,subprocess.SubprocessError):return None if strict else {}

def create_monitor_package(directory=MON):
    directory.mkdir(mode=0o700,exist_ok=True)
    package=directory/"peer.json"
    if not package.exists():
        subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-days","825","-subj","/CN="+HOST,"-addext","subjectAltName=DNS:"+HOST,"-addext","extendedKeyUsage=serverAuth","-keyout",str(directory/"relay.key"),"-out",str(directory/"relay.crt")],check=True,capture_output=True,timeout=20)
        (directory/"relay.key").chmod(0o600)
        package.write_text(json.dumps({"token":secrets.token_hex(32),"certificate":(directory/"relay.crt").read_text()}))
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

def candidate_active():
    p=subprocess.run([SYSTEMCTL,"is-active",CANDIDATE_UNIT],env=ENV,timeout=3,capture_output=True,text=True)
    return p.stdout.strip() in ("active","activating","deactivating")

def candidate_status():
    result={"phase":"idle"}
    try:
        result=json.loads(CANDIDATE_STATE.read_text())
    except (OSError,ValueError):pass
    running=candidate_active()
    if not running:(CANDIDATE_CONFIG/"xray.json").unlink(missing_ok=True)
    if running and result["phase"]=="idle":result={"phase":"starting"}
    if not running and result["phase"] in ("starting","dns","tcp","tls","waiting-peer","speed"):
        result.update(phase="failed",error="test-stopped")
    return {**result,"running":running}

def start_candidate(link):
    if candidate_active():raise ValueError("Wait for the current candidate test to finish")
    previous=candidate_status()
    if time.time()-previous.get("started_at",0)<60:raise ValueError("Wait at least 60 seconds between candidate tests")
    c=parse_link(link,blocked())
    existing=json.loads(FILE.read_text()) if FILE.is_file() else None
    if not distinct_uuid(c,existing):raise ValueError("Use a separate test UUID; active Reverse identity cannot be tested in parallel")
    c=candidate_config(c);validate(c)
    if not (CANDIDATE/"peer.json").is_file():raise ValueError("Import the private candidate peer package on Iran first")
    CANDIDATE_CONFIG.mkdir(mode=0o700,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=CANDIDATE_CONFIG,delete=False) as t:
        temp=Path(t.name);t.write(json.dumps(c).encode())
    try:os.replace(temp,CANDIDATE_CONFIG/"xray.json")
    finally:temp.unlink(missing_ok=True)
    CANDIDATE_STATE.unlink(missing_ok=True)
    subprocess.run([SYSTEMCTL,"start",CANDIDATE_UNIT],env=ENV,timeout=8,check=True,capture_output=True)
    return {"candidate":{"phase":"starting","running":True,"config_valid":True}}

def ping_link(raw=None):
    local=blocked()
    if raw is not None:
        c=parse_link(raw,local)
    elif FILE.is_file():
        c=json.loads(FILE.read_text())
    else:
        raise ValueError("Import a link first")
    settings=c["outbounds"][2]["settings"]
    # No UUID or encryption key is sent to the tester. Hard timeout includes DNS.
    payload={"host":settings["address"],"port":settings["port"],"blocked":local}
    try:
        p=subprocess.run([sys.executable,"-Es",str(Path(__file__).with_name("ping.py"))],
            input=json.dumps(payload),capture_output=True,text=True,env=ENV,timeout=8,check=True)
        return {"ping":json.loads(p.stdout)}
    except subprocess.TimeoutExpired:
        return {"ping":{"ok":False,"reason":"timeout"}}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {"ping":{"ok":False,"reason":"unavailable"}}

def stats_config(c,stats_port=STATS_PORT):
    # Counters are native Xray; no monitor or extra service is started.
    c["stats"]={}
    c["policy"]={"system":{"statsOutboundUplink":True,"statsOutboundDownlink":True}}
    c["api"]={"tag":"reverse-stats-api","services":["StatsService"]}
    c["inbounds"].append({"tag":"reverse-stats-in","listen":"127.0.0.1","port":stats_port,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}})
    c["routing"]["rules"].insert(0,{"type":"field","inboundTag":["reverse-stats-in"],"outboundTag":"reverse-stats-api"})
    return c

def flow_test(c):
    # Only use the actual running config, not a candidate or stale saved file.
    if active()!="active":return {"state":"not-active"}
    try:
        running=json.loads(Path("/run/credentials/iranpro-reverse.service/xray.json").read_text())
        if running["outbounds"][2]!=c["outbounds"][2]:return {"state":"different"}
        if running.get("api",{}).get("services")!=["StatsService"]:return {"state":"not-enabled"}
        identity=system("show","-p","InvocationID","--value").stdout.strip()
        before=traffic(strict=True)
        time.sleep(3)
        after=traffic(strict=True)
        if after is None or before is None:return {"state":"no-data"}
        if any(after.get(k,0)<v for k,v in before.items()):return {"state":"changed"}
        up=after.get("uplink_bytes",0)-before.get("uplink_bytes",0)
        down=after.get("downlink_bytes",0)-before.get("downlink_bytes",0)
        # Re-read credentials and service identity to prevent reporting stale counters.
        if active()!="active" or not identity or system("show","-p","InvocationID","--value").stdout.strip()!=identity or json.loads(Path("/run/credentials/iranpro-reverse.service/xray.json").read_text())!=running:
            return {"state":"changed"}
        return {"state":"observed" if up and down else "partial" if up or down else "no-traffic","up":up,"down":down}
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError):return {"state":"not-enabled"}

def test_link(raw=None):
    local=blocked()
    if raw is not None:c=apply_saved(parse_link(raw,local))
    elif FILE.is_file():c=json.loads(FILE.read_text())
    else:raise ValueError("Import a link first")
    validate(c)
    o=c["outbounds"][2];s=o["settings"];stream=o["streamSettings"]
    payload={"host":s["address"],"port":s["port"],"blocked":local,
             "transport":stream["network"],"security":stream["security"],
             "path":stream[stream["network"]+"Settings"]["path"],
             "ws_host":stream[stream["network"]+"Settings"].get("host") or s["address"],
             "alpn":stream.get("tlsSettings",{}).get("alpn",[])}
    try:
        p=subprocess.run([sys.executable,"-Es",str(Path(__file__).with_name("connection.py"))],
            input=json.dumps(payload),capture_output=True,text=True,env=ENV,timeout=10,check=True)
        result=json.loads(p.stdout)
    except subprocess.TimeoutExpired:result={"ok":False,"reason":"timeout"}
    except (OSError,ValueError,subprocess.SubprocessError):result={"ok":False,"reason":"unavailable"}
    result["config_valid"]=True
    result["flow"]=flow_test(c)
    return {"connection":result}

def summary():
    result={"configured":False,"state":active(),"installed":True,"peer_verified":False}
    if FILE.is_file():
        try:
            c=json.loads(FILE.read_text());o=c["outbounds"][2]
            s=o["settings"];stream=o["streamSettings"]
            result.update(configured=True,domain=s["address"],port=s["port"],transport=stream["network"])
            if SELECTION.is_file():
                result["egress"]={"type":"psiphon","tag":json.loads(SELECTION.read_text())["tag"]}
            if any(o.get("tag")=="reverse-health" for o in c["outbounds"]):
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
        pid=system("show","-p","MainPID","--value").stdout.strip()
        binary=f"/proc/{pid}/exe" if pid.isdigit() and int(pid)>0 and Path(f"/proc/{pid}/exe").exists() else XRAY
        p=subprocess.run([binary,"run","-test","-c",t.name],env=ENV,timeout=15,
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
    if a=="ping":return ping_link(req.get("link"))
    if a=="test":return test_link(req.get("link"))
    if a=="candidate-status":return {"candidate":candidate_status()}
    if a=="candidate-package":return {"peer_package":create_monitor_package(CANDIDATE)}
    if a=="candidate-start":return start_candidate(req.get("link"))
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
    if candidate_active():raise ValueError("Wait for candidate test to finish before saving")
    c=stats_config(apply_saved(parse_link(req.get("link"),blocked())))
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
        time.sleep(5)
        check_handshake()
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
        data=sys.stdin.buffer.read(16385)
        if len(data)>16384:raise ValueError("Request too large")
        request=json.loads(data)
        if isinstance(request,dict) and isinstance(request.get("action"),str) and request["action"].startswith("v2-"):
            adapter=Path("/usr/local/libexec/iranpro-tunnel-v2/panel_api.py")
            if not adapter.is_file():
                print(json.dumps({"ok":False,"installed":False,"error":"Install the optional V2 components as root first"}));return
            # Fixed root-installed implementation with its own separate lock.
            child=subprocess.run(["/usr/bin/python3","-Es",str(adapter)],
                                 input=json.dumps(request),text=True,capture_output=True,env=ENV,timeout=150)
            if child.returncode:raise RuntimeError("V2 operation failed")
            result=json.loads(child.stdout)
            print(json.dumps(result));return
        if len(data)>8192:raise ValueError("Request too large")
        with open(BASE/"control.lock","a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            result=handle(request)
        print(json.dumps({"ok":True,**result}))
    except ValueError as e:
        # Never echo credential-bearing input or parser text.
        msg=str(e)
        if not msg.startswith(("Paste","Malformed","Only","VLESS","Insecure","Use","This","Unsupported","Unknown","Invalid","Request","Xray","Import","Choose","Wait","Enable","Install")):
            msg="Invalid VLESS link or request"
        print(json.dumps({"ok":False,"error":msg}))
    except Exception:
        print(json.dumps({"ok":False,"error":"Reverse service operation failed; check its local journal"}))
if __name__=="__main__":main()

