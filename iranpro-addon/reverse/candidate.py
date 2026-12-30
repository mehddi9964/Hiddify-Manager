"""One isolated, time-limited reverse trial. No production config/service writes."""
import asyncio
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

from monitor import HOST, Monitor

PORT = 18454
SOCKS_PORT = 18453
UNIT = "iranpro-reverse-candidate.service"
STATE = Path("/var/lib/iranpro-reverse-candidate/result.json")


def candidate_config(c):
    """Only allow the authenticated test protocol; never route user payload."""
    import copy
    c = copy.deepcopy(c)
    c["outbounds"] = [c["outbounds"][0], c["outbounds"][2],
        {"tag":"candidate-health","protocol":"freedom","settings":{
            "redirect":f"127.0.0.1:{PORT}",
            "finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":PORT}],
            "firewall":[{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":PORT}]}}]
    c["routing"]["rules"] = [
        {"type":"field","inboundTag":["iranpro-reverse-in"],"domain":["full:"+HOST],
         "network":"tcp","port":"443","outboundTag":"candidate-health"},
        {"type":"field","inboundTag":["iranpro-reverse-in"],"outboundTag":"deny"}]
    return c


def distinct_uuid(candidate, existing):
    if existing is None:
        return True
    # Compare regardless of hostname/path: reusing the same identity could
    # attach a parallel bridge to the live Iranian user's reverse pool.
    return candidate["outbounds"][2]["settings"]["id"] != existing["outbounds"][2]["settings"]["id"]


async def run(base, state=STATE, xray="/opt/hiddify-manager/services/xray/bin/xray"):
    result = {"phase":"starting","config_valid":True,"verified":False,"started_at":time.time()}
    def save(**fields):
        result.update(fields)
        temp=state.with_suffix(".tmp")
        temp.write_text(json.dumps(result));os.replace(temp,state)
    proc=None; server=None
    try:
        save(phase="dns")
        c=json.loads((base/"xray.json").read_text())
        portal=c["outbounds"][1]
        host=portal["settings"]["address"];port=portal["settings"]["port"]
        begin=time.monotonic()
        addresses=await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host,port,type=socket.SOCK_STREAM),7)
        ips=list(dict.fromkeys(row[4][0] for row in addresses))
        if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
            raise OSError("non-public endpoint")
        save(dns_ms=round((time.monotonic()-begin)*1000),phase="tcp")
        begin=time.monotonic()
        r,w=await asyncio.wait_for(asyncio.open_connection(host,port),8)
        save(tcp_ms=round((time.monotonic()-begin)*1000))
        try:
            if portal["streamSettings"]["security"]=="tls":
                save(phase="tls");begin=time.monotonic()
                await w.start_tls(ssl.create_default_context(),server_hostname=host,ssl_handshake_timeout=7)
                save(tls_ms=round((time.monotonic()-begin)*1000))
        finally:
            w.close()
            with contextlib.suppress(Exception):await asyncio.wait_for(w.wait_closed(),1)
        save(phase="waiting-peer",transport=portal["streamSettings"]["network"])
        cfg=json.loads((base/"peer.json").read_text())
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(base/"relay.crt",base/"relay.key")
        monitor=Monitor(bytes.fromhex(cfg["token"]))
        monitor.pending=True;monitor.requested=time.time()
        server=await asyncio.start_server(monitor.handle,"127.0.0.1",PORT,ssl=ctx,ssl_handshake_timeout=5)
        proc=subprocess.Popen([xray,"run","-c",str(base/"xray.json")],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+52
        while time.monotonic()<deadline:
            if proc.poll() is not None:
                save(phase="failed",error="xray-start");return
            snap=monitor.snapshot()
            if snap["connected"]:
                save(phase="speed",verified=True,rtt_ms=snap["rtt_ms"],connect_ms=snap["connect_ms"])
            if snap["speed"]:
                save(phase="success",verified=True,speed=snap["speed"]);return
            await asyncio.sleep(.5)
        save(phase="partial" if result["verified"] else "failed",
             error="speed-timeout" if result["verified"] else "peer-timeout")
    except (OSError,ValueError,KeyError,asyncio.TimeoutError):
        save(error=result["phase"],phase="failed")
    finally:
        if server:
            server.close();await server.wait_closed()
        if proc and proc.poll() is None:
            proc.terminate()
            try:await asyncio.to_thread(proc.wait,3)
            except subprocess.TimeoutExpired:proc.kill();await asyncio.to_thread(proc.wait)
        save(finished_at=time.time())


if __name__=="__main__":
    asyncio.run(run(Path(sys.argv[1])))
