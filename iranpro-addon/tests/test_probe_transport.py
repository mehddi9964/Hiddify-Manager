"""Actual curl TLS requests through local SOCKS5 fixture, no external traffic."""
import contextlib, http.server, importlib.util, os, pathlib, select, socket, socketserver, ssl, struct, subprocess, sys, tempfile, threading, unittest
from unittest.mock import patch
src=pathlib.Path(os.environ.get("IRANPRO_PANEL_SRC","services/panel/src"))/"hiddifypanel/proxy_v3/iranpro_probe.py"
spec=importlib.util.spec_from_file_location("iranpro_probe_real",src)
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)

class HTTP(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=(b"ip=203.0.113.8\nloc=DE\nwarp=off\n" if self.path=="/trace" else b"x"*262144)
        self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*a):pass

def exact(sock,n):
    data=b""
    while len(data)<n:
        b=sock.recv(n-len(data))
        if not b:raise EOFError()
        data+=b
    return data

class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request;s.settimeout(4)
        try:
            v,n=exact(s,2);methods=exact(s,n)
            assert v==5 and 2 in methods
            s.sendall(b"\x05\x02")
            v,n=exact(s,2);user=exact(s,n);password=exact(s,exact(s,1)[0])
            if v!=1 or user!=b"fixture" or password!=b"secret":
                s.sendall(b"\x01\x01");return
            s.sendall(b"\x01\x00")
            assert exact(s,4)==b"\x05\x01\x00\x03"
            host=exact(s,exact(s,1)[0]);port=struct.unpack("!H",exact(s,2))[0]
            assert host==b"probe.test" and port==self.server.target
            self.server.calls+=1
            with socket.create_connection(("127.0.0.1",port),timeout=4) as upstream:
                s.sendall(b"\x05\x00\x00\x01"+bytes(6))
                while True:
                    readable,_,_=select.select([s,upstream],[],[],5)
                    if not readable:return
                    for a in readable:
                        data=a.recv(65536)
                        if not data:return
                        (upstream if a is s else s).sendall(data)
        except (OSError, EOFError, AssertionError):return

class SocksServer(socketserver.ThreadingTCPServer):
    daemon_threads=True

@contextlib.contextmanager
def started(server):
    t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    try:yield server
    finally:server.shutdown();server.server_close();t.join(2)

class Transport(unittest.TestCase):
    def test_socks_probe_and_speed(self):
        with tempfile.TemporaryDirectory() as d:
            cert=d+"/cert.pem";key=d+"/key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN=probe.test","-addext","subjectAltName=DNS:probe.test"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            httpd=http.server.ThreadingHTTPServer(("127.0.0.1",0),HTTP)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);httpd.socket=ctx.wrap_socket(httpd.socket,server_side=True)
            proxy=SocksServer(("127.0.0.1",0),Socks);proxy.target=httpd.server_port;proxy.calls=0
            base="https://probe.test:"+str(httpd.server_port)
            with started(httpd), started(proxy), patch.object(m,"TRACE",base+"/trace"),patch.object(m,"SPEED",base+"/speed"),patch.dict(os.environ,{"CURL_CA_BUNDLE":cert,"HTTPS_PROXY":"http://127.0.0.1:1","NO_PROXY":"*"}):
                result=m.probe(m.Target("socks","127.0.0.1",proxy.server_address[1],"fixture","secret"),True)
                self.assertEqual(result["status"],"ok")
                self.assertEqual(result["country"],"DE")
                self.assertIsNotNone(result["speed_mbps"])
                self.assertEqual(proxy.calls,2)
                bad=m.probe(m.Target("socks","127.0.0.1",proxy.server_address[1],"fixture","bad"))
                self.assertEqual(bad["status"],"unreachable")
                self.assertEqual(proxy.calls,2)
if __name__=="__main__":unittest.main()
