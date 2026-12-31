"""Two real Xray processes, no public network or production credentials."""
import asyncio
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
import uuid
from config import config, TAG
from link import parse_link
from urllib.parse import urlencode
from control import stats_config
from psiphon_egress import configure

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

async def echo(reader,writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()

async def through_socks(proxy,target,payload,host="127.0.0.1"):
    reader,writer=await asyncio.open_connection("127.0.0.1",proxy)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        assert await reader.readexactly(2)==b"\x05\x00"
        writer.write(b"\x05\x01\x00\x01"+socket.inet_aton(host)+target.to_bytes(2,"big"))
        await writer.drain()
        reply=await reader.readexactly(10)
        assert reply[:2]==b"\x05\x00", reply
        writer.write(payload)
        await writer.drain()
        return await reader.readexactly(len(payload))
    finally:
        writer.close()
        await writer.wait_closed()

class TestReverse(unittest.IsolatedAsyncioTestCase):
    def test_validation(self):
        uid=str(uuid.uuid4())
        c=config("iran.example.com",443,uid,"/reverse",blocked=["203.0.113.1"])
        self.assertEqual(c["inbounds"],[])
        self.assertEqual(c["outbounds"][0]["protocol"],"blackhole")
        self.assertEqual(c["outbounds"][2]["settings"]["reverse"]["tag"],TAG)
        self.assertIn("203.0.113.1",c["outbounds"][1]["settings"]["finalRules"][0]["ip"])
        self.assertNotIn("allowInsecure",str(c))
        for domain,p,identifier,path in [("127.0.0.1",443,uid,"/r"),("a.example",22,uid,"/r"),("a.example",443,"bad","/r"),("a.example",443,uid,"/r;bad")]:
            with self.assertRaises(ValueError):config(domain,p,identifier,path)
    @unittest.skipUnless(os.environ.get("XRAY_BIN"),"Set XRAY_BIN to test real Xray")
    async def test_native_reverse(self):
        binary=Path(os.environ["XRAY_BIN"]).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        uid=str(uuid.uuid4())
        target=await asyncio.start_server(echo,"127.0.0.1",0)
        dest=target.sockets[0].getsockname()[1]
        portal,proxy=port(),port()
        def iran(transport,decryption='none'):
            return {"log":{"loglevel":"warning"},"inbounds":[
                {"tag":"callback","listen":"127.0.0.1","port":portal,"protocol":"vless",
                 "settings":{"clients":[{"id":uid,"reverse":{"tag":"reverse-out"}}],"decryption":decryption},
                 "streamSettings":{"network":transport,"security":"none",transport+"Settings":{"path":"/reverse"}}},
                {"tag":"users","listen":"127.0.0.1","port":proxy,"protocol":"socks","settings":{"auth":"noauth"}}],
                "outbounds":[{"tag":"deny","protocol":"blackhole"}],"routing":{"rules":[
                {"type":"field","inboundTag":["users"],"outboundTag":"reverse-out"}]}}
        seen=[]
        async def psiphon_fixture(reader,writer):
            try:
                greeting=await reader.readexactly(2)
                assert greeting[0]==5
                methods=await reader.readexactly(greeting[1]);assert 0 in methods
                writer.write(b"\x05\x00");await writer.drain()
                header=await reader.readexactly(4)
                assert header==b"\x05\x01\x00\x01",header
                ip=socket.inet_ntoa(await reader.readexactly(4))
                remote=int.from_bytes(await reader.readexactly(2),"big")
                seen.append((ip,remote))
                assert ip=="8.8.8.8" and remote==443
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00");await writer.drain()
                await echo(reader,writer)
            finally:
                writer.close();await writer.wait_closed()
        fixture=await asyncio.start_server(psiphon_fixture,"127.0.0.1",0)
        fixture_port=fixture.sockets[0].getsockname()[1]
        try:
            for transport, encrypted, socks_egress in (("ws",False,False),("xhttp",False,False),("ws",True,False),("ws",True,True)):
                decryption=encryption="none"
                if encrypted:
                    generated=subprocess.check_output([binary,"vlessenc"],text=True)
                    decryption=re.search(r'"decryption": "([^"]+)"',generated).group(1)
                    encryption=re.search(r'"encryption": "([^"]+)"',generated).group(1)
                with self.subTest(transport=transport, socks_egress=socks_egress),tempfile.TemporaryDirectory() as d:
                    base=Path(d)
                    c=parse_link(f"vless://{uid}@iran.example.com:{80 if encrypted else 443}?"+urlencode({"type":transport,"security":"none" if encrypted else "tls","encryption":encryption,"path":"/reverse"}))
                    stats=port(); c=stats_config(c,stats)
                    if socks_egress:c=configure(c,fixture_port)
                    prod=base/"production.json";prod.write_text(json.dumps(c))
                    subprocess.run([binary,"run","-test","-c",prod],env=env,check=True,capture_output=True,timeout=10)
                    o=c["outbounds"][2]
                    o["settings"].update(address="127.0.0.1",port=portal)
                    o["streamSettings"]["security"]="none"
                    o["streamSettings"].pop("tlsSettings",None)
                    self.assertEqual(o["streamSettings"][transport+"Settings"]["host"],"iran.example.com")
                    # ONLY in this local test: allow one echo service. Production blocks it.
                    if not socks_egress:
                        for k in ("finalRules","firewall"):
                            c["outbounds"][1]["settings"][k].insert(0,{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":dest})
                    procs=[]
                    try:
                        for name, cfg in [("iran",iran(transport,decryption)),("outside",c)]:
                            p=base/(name+".json");p.write_text(json.dumps(cfg))
                            subprocess.run([binary,"run","-test","-c",p],env=env,check=True,capture_output=True,timeout=10)
                            procs.append(subprocess.Popen([binary,"run","-c",p],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
                            await asyncio.sleep(.8)
                        payload=os.urandom(256*1024)
                        for attempt in range(8):
                            try:
                                got=await asyncio.wait_for(through_socks(proxy,443,payload,"8.8.8.8") if socks_egress else through_socks(proxy,dest,payload),3)
                                if socks_egress:self.assertIn(("8.8.8.8",443),seen)
                                self.assertEqual(got,payload)
                                q=subprocess.check_output([binary,"api","statsquery",f"--server=127.0.0.1:{stats}","-pattern","outbound>>>reverse-public-egress>>>traffic>>>"],env=env,text=True,timeout=4)
                                counters={r["name"]:int(r["value"]) for r in json.loads(q)["stat"]}
                                for direction in ("uplink","downlink"):
                                    self.assertGreaterEqual(counters["outbound>>>reverse-public-egress>>>traffic>>>"+direction],len(payload))
                                print("PASS native reverse",transport,"encrypted" if encrypted else "fixture","SOCKS egress" if socks_egress else "direct fixture",len(got),"bytes")
                                break
                            except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,AssertionError):
                                if attempt==7:raise
                                await asyncio.sleep(.8)
                    finally:
                        for p in procs:
                            p.terminate()
                            try:p.wait(5)
                            except subprocess.TimeoutExpired:p.kill();p.wait()
        finally:
            target.close();await target.wait_closed()
            fixture.close();await fixture.wait_closed()

if __name__=="__main__":unittest.main()
