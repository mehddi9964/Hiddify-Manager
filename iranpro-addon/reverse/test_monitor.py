"""Loopback integration: real native Xray -> actual Iran SOCKS -> pinned TLS."""
import asyncio, json, os, re, ssl, subprocess, tempfile, time, unittest, uuid
from pathlib import Path
from config import config
from monitor import Monitor, augment, probe, HOST, SPEED_BYTES
from test_reverse import port, echo, through_socks

class TestMonitor(unittest.IsolatedAsyncioTestCase):
    def test_disconnect_counter(self):
        m=Monitor(b"x"*32)
        m.data.update(last_seen=time.time()-60,connected_since=time.time()-120)
        self.assertFalse(m.snapshot()["connected"])
        self.assertEqual(m.snapshot()["disconnects"],1)
        self.assertEqual(m.snapshot()["disconnects"],1)
    @unittest.skipUnless(os.environ.get("XRAY_BIN"),"Set XRAY_BIN")
    async def test_native_monitor(self):
        binary=Path(os.environ["XRAY_BIN"]).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        uid=str(uuid.uuid4());token=os.urandom(32)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);cert=base/"relay.crt";key=base/"relay.key"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+HOST,"-addext","subjectAltName=DNS:"+HOST,"-keyout",key,"-out",cert],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            client=ssl.create_default_context(cafile=str(cert))
            m=Monitor(token);server=await asyncio.start_server(m.handle,"127.0.0.1",0,ssl=ctx)
            health=server.sockets[0].getsockname()[1]
            target=await asyncio.start_server(echo,"127.0.0.1",0);dest=target.sockets[0].getsockname()[1]
            portal,proxy,stats=port(),port(),port()
            outside=augment(config("iran.example.com",443,uid,"/reverse"),health,stats)
            o=outside["outbounds"][2]
            o["settings"].update(address="127.0.0.1",port=portal)
            o["streamSettings"]["security"]="none";o["streamSettings"].pop("tlsSettings")
            o["streamSettings"]["wsSettings"].pop("host")
            for k in ("finalRules","firewall"):outside["outbounds"][1]["settings"][k].insert(0,{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":dest})
            iran={"log":{"loglevel":"warning"},"inbounds":[{"tag":"callback","listen":"127.0.0.1","port":portal,"protocol":"vless","settings":{"clients":[{"id":uid,"reverse":{"tag":"reverse-out"}}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/reverse"}}},{"tag":"probe","listen":"127.0.0.1","port":proxy,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"deny","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","inboundTag":["probe"],"outboundTag":"reverse-out"}]}}
            procs=[]
            try:
                for name,c in [("iran",iran),("outside",outside)]:
                    p=base/(name+".json");p.write_text(json.dumps(c))
                    subprocess.run([binary,"run","-test","-c",p],env=env,check=True,timeout=10)
                    procs.append(subprocess.Popen([binary,"run","-c",p],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
                    await asyncio.sleep(.8)
                for attempt in range(6):
                    try:await asyncio.wait_for(probe(token,client,proxy),5);break
                    except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError):
                        if attempt==5:raise
                        await asyncio.sleep(.6)
                await asyncio.sleep(.1)
                self.assertTrue(m.snapshot()["connected"]);self.assertGreater(m.snapshot()["rtt_ms"],0)
                bad=os.urandom(32)
                with self.assertRaises((OSError,asyncio.IncompleteReadError)):await probe(bad,client,proxy)
                m.pending=True
                await probe(token,client,proxy)
                await asyncio.sleep(.2)
                self.assertEqual(m.snapshot()["speed"]["bytes_each"],SPEED_BYTES)
                payload=os.urandom(128*1024)
                self.assertEqual(await asyncio.wait_for(through_socks(proxy,dest,payload),5),payload)
                q=subprocess.check_output([binary,"api","statsquery",f"--server=127.0.0.1:{stats}","-pattern","outbound>>>reverse-public-egress>>>traffic>>>"],env=env,text=True,timeout=4)
                data=json.loads(q);rows={r["name"]:int(r["value"]) for r in data["stat"]}
                self.assertGreaterEqual(rows["outbound>>>reverse-public-egress>>>traffic>>>uplink"],len(payload))
                self.assertGreaterEqual(rows["outbound>>>reverse-public-egress>>>traffic>>>downlink"],len(payload))
                self.assertLess(rows["outbound>>>reverse-public-egress>>>traffic>>>uplink"],SPEED_BYTES)
                print("PASS real reverse RTT, 2 MiB each direction, private authenticated probe, separate user counters")
            finally:
                for p in procs:
                    p.terminate()
                    try:p.wait(5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                for s in (server,target):s.close();await s.wait_closed()
if __name__=="__main__":unittest.main()
