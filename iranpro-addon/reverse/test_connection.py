import base64, hashlib, socket, threading, time, unittest, json
from unittest.mock import patch
from connection import ws_upgrade, probe
import control

class TestConnection(unittest.TestCase):
    def exchange(self,mode):
        client,server=socket.socketpair()
        received=[]
        def respond():
            with server:
                data=b""
                while b"\r\n\r\n" not in data:
                    data+=server.recv(4096)
                received.append(data)
                key=[x.split(b":",1)[1].strip() for x in data.split(b"\r\n") if x.startswith(b"Sec-WebSocket-Key:")][0]
                accept=base64.b64encode(hashlib.sha1(key+b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                if mode=="bad":accept=b"invalid"
                if mode=="403":server.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                else:server.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+b"\r\n\r\n")
        thread=threading.Thread(target=respond);thread.start()
        with client:result=ws_upgrade(client,"example.com",80,"/reverse",time.monotonic()+2)
        thread.join()
        self.assertIn(b"GET /reverse HTTP/1.1\r\nHost: example.com\r\n",received[0])
        return result

    def test_real_ws(self):
        self.assertTrue(self.exchange("ok")["ok"])
        self.assertFalse(self.exchange("bad")["ok"])
        self.assertEqual(self.exchange("403")["http_status"],403)
    def test_blocks_local(self):
        with patch("connection.socket.getaddrinfo",return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",80))]),patch("connection.socket.socket") as sock:
            self.assertEqual(probe({"host":"example.com","port":80,"transport":"ws","blocked":[]})["reason"],"address")
            sock.assert_not_called()
    def test_read_only_candidate(self):
        link="vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=ws"
        with patch("control.blocked",return_value=[]),patch("control.validate") as validate,patch("control.subprocess.run") as run,patch("control.active",return_value="inactive"),patch("control.system") as system,patch("control.atomic") as atomic:
            run.return_value.stdout='{"ok":true,"http_status":101}'
            r=control.handle({"action":"test","link":link})["connection"]
            self.assertTrue(r["config_valid"])
            self.assertEqual(r["flow"]["state"],"not-active")
            validate.assert_called_once();system.assert_not_called();atomic.assert_not_called()
            self.assertNotIn("11111111",run.call_args.kwargs["input"])
    def test_stats_only(self):
        c=control.stats_config(control.parse_link("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=ws"))
        self.assertEqual(c["inbounds"][0]["listen"],"127.0.0.1")
        self.assertEqual(c["api"]["services"],["StatsService"])
        self.assertNotIn("reverse-health",str(c))
    def test_traffic_detection(self):
        c=control.stats_config(control.parse_link("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=ws"))
        with patch("control.active",return_value="active"),patch("control.Path.read_text",return_value=json.dumps(c)),patch("control.system") as system,patch("control.time.sleep"),patch("control.traffic",side_effect=[{"uplink_bytes":100,"downlink_bytes":100},{"uplink_bytes":110,"downlink_bytes":120}]):
            system.return_value.stdout="test-invocation"
            self.assertEqual(control.flow_test(c),{"state":"observed","up":10,"down":20})
if __name__=="__main__":unittest.main()
