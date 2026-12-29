"""Optional actual Xray quota-counter integration; entirely on localhost."""
import json, os, pathlib, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time, unittest, uuid
from jinja2 import Environment
from types import SimpleNamespace as NS
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import metering as m
XRAY=os.environ.get("XRAY_BIN") or shutil.which("xray")
def available_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]
def receive(s,n):
    out=bytearray()
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:raise EOFError("short stream")
        out.extend(b)
    return bytes(out)
@unittest.skipUnless(XRAY,"set XRAY_BIN to validate real core counters")
class XrayMetering(unittest.TestCase):
    def test_two_lanes_same_user_counters(self):
        src=pathlib.Path(os.environ.get("HIDDIFY_PANEL_SRC",ROOT.parent/"services/panel/src"))/"hiddifypanel/proxy_v3/proxy_templates"
        orig={k:(src/(k+".j2")).read_text().strip() for k in m.SLUGS}
        p=m.patch_templates(orig,["meter.example.test"],[443],"a"*64)
        out=NS(xray_bridged=[],user_routes=[],allow_sites=[],allow_ips=[],items=[],default_xray_tag="blackhole",
               xray_socks=[],xray_raw_outbounds=[])
        ctx=NS(outbounds=out,hconfig=NS(torrent_block=False))
        env=Environment()
        routing=json.loads(re.sub(r"//[^\n]*","",env.from_string(p[m.SLUGS[1]]).render(ctx=ctx)))
        rule=next(r for r in routing["rules"] if r.get("outboundTag")=="iranpro-metered-bond")
        outs=json.loads("["+env.from_string(p[m.SLUGS[2]]).render(ctx=ctx)+"]")
        meter=next(o for o in outs if o["tag"]=="iranpro-metered-bond")
        user,other=str(uuid.uuid4()),str(uuid.uuid4())
        proxy,api=available_port(),available_port()
        with socket.socket() as echo:
            echo.bind(("127.0.0.1",0));echo.listen();echo.settimeout(15);echo_port=echo.getsockname()[1]
            # Same generated outbound, alternate ephemeral local port to avoid collisions in CI.
            meter["settings"]["redirect"]=f"127.0.0.1:{echo_port}"
            meter["settings"]["firewall"][0]["port"]=str(echo_port)
            payloads=[b"a"*262144,b"b"*524288]
            errors=[]
            def run_echo():
                try:
                    for payload in payloads:
                        with echo.accept()[0] as c:
                            c.settimeout(10);data=receive(c,len(payload));self.assertEqual(data,payload);c.sendall(data)
                except BaseException as e:errors.append(e)
            thread=threading.Thread(target=run_echo,daemon=True);thread.start()
            config={"log":{"loglevel":"warning"},"api":{"tag":"api","listen":f"127.0.0.1:{api}","services":["StatsService"]},
                    "inbounds":[{"tag":"test-vless","listen":"127.0.0.1","port":proxy,"protocol":"vless",
                                 "settings":{"clients":[{"id":u,"email":u} for u in (user,other)],"decryption":"none"}}],
                    "outbounds":[{"tag":"blackhole","protocol":"blackhole"},meter],
                    "routing":{"domainStrategy":"AsIs","rules":[rule]},
                    "policy":{"levels":{"0":{"statsUserUplink":True,"statsUserDownlink":True}}},"stats":{}}
            with tempfile.TemporaryDirectory() as d:
                path=pathlib.Path(d)/"xray.json";path.write_text(json.dumps(config))
                subprocess.run([XRAY,"run","-test","-config",str(path)],check=True,capture_output=True,timeout=15)
                proc=subprocess.Popen([XRAY,"run","-config",str(path)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
                try:
                    for _ in range(50):
                        if proc.poll() is not None:raise AssertionError(proc.stdout.read().decode())
                        try:
                            with socket.create_connection(("127.0.0.1",api),timeout=.2):break
                        except OSError:time.sleep(.1)
                    for payload in payloads:
                        with socket.create_connection(("127.0.0.1",proxy),timeout=10) as c:
                            host=b"meter.example.test"
                            # Standard authenticated VLESS TCP request to exact hostname/port.
                            c.sendall(b"\x00"+uuid.UUID(user).bytes+b"\x00\x01"+struct.pack("!H",443)+b"\x02"+bytes([len(host)])+host+payload)
                            self.assertEqual(receive(c,2),b"\x00\x00")
                            self.assertEqual(receive(c,len(payload)),payload)
                    thread.join(12);self.assertFalse(thread.is_alive());self.assertFalse(errors,errors)
                    raw=subprocess.check_output([XRAY,"api","statsquery",f"--server=127.0.0.1:{api}","-pattern","user>>>"],timeout=10)
                    stats={x["name"]:int(x.get("value",0)) for x in json.loads(raw)["stat"]}
                    total=sum(map(len,payloads))
                    for direction in ("uplink","downlink"):
                        charged=stats.get(f"user>>>{user}>>>traffic>>>{direction}",0)
                        self.assertGreaterEqual(charged,total)
                        self.assertLess(charged,total+65536,"payload counted twice")
                        self.assertEqual(stats.get(f"user>>>{other}>>>traffic>>>{direction}",0),0)
                    print("PASS actual Xray UUID counters: both authenticated lanes, upload and download once, other account unchanged")
                finally:
                    proc.terminate()
                    try:proc.wait(5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
                    proc.stdout.close()
if __name__=="__main__":unittest.main()
