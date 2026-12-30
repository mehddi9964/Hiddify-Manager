import os
import socket
import threading
import unittest
from unittest.mock import patch
from ping import probe_endpoint
import control

class TestPing(unittest.TestCase):
    def test_denies_private(self):
        for addr in ("127.0.0.1","10.0.0.2","::1","169.254.169.254"):
            family=socket.AF_INET6 if ":" in addr else socket.AF_INET
            with patch("ping.socket.getaddrinfo",return_value=[(family,socket.SOCK_STREAM,6,"",(addr,443))]),patch("ping.socket.socket") as sock:
                self.assertEqual(probe_endpoint("private.example",443),{"ok":False,"reason":"address"})
                sock.assert_not_called()

    def test_success_and_timeout(self):
        public=(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))
        with patch("ping.socket.getaddrinfo",return_value=[public]),patch("ping.socket.socket") as sock:
            self.assertTrue(probe_endpoint("example.com",443)["ok"])
            sock.return_value.__enter__.return_value.connect.assert_called_once_with(("8.8.8.8",443))
            sock.return_value.__enter__.return_value.connect.side_effect=TimeoutError
            self.assertEqual(probe_endpoint("example.com",443)["reason"],"connect")
    def test_ping_does_not_change_live(self):
        link="vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=ws"
        with patch("control.blocked",return_value=[]),patch("control.subprocess.run") as run,patch("control.system") as system,patch("control.atomic") as atomic,patch("control.FILE") as config:
            run.return_value.stdout='{"ok":true,"ms":12}'
            self.assertEqual(control.handle({"action":"ping","link":link}),{"ping":{"ok":True,"ms":12}})
            system.assert_not_called();atomic.assert_not_called();config.assert_not_called()
            self.assertNotIn("11111111",run.call_args.kwargs["input"])
if __name__=="__main__":unittest.main()
