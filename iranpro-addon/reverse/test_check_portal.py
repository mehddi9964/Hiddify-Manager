import base64
import os
import re
import subprocess
import unittest
import uuid
from check_portal import check,public_x25519

class PortalCheckTest(unittest.TestCase):
    def test_x25519_pair(self):
        private=bytes(range(32))
        b64=lambda x:base64.urlsafe_b64encode(x).decode().rstrip("=")
        uid=str(uuid.uuid4())
        cfg={"inbounds":[{"port":80,"protocol":"vless","settings":{"decryption":"mlkem768x25519plus.native.600s."+b64(private),"clients":[{"id":uid,"reverse":{"tag":"portal"}}]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/"}}}]}
        link=f"vless://{uid}@fixture.example:80?type=ws&security=none&path=%2F&encryption=mlkem768x25519plus.native.0rtt."
        self.assertEqual(check(cfg,link+b64(public_x25519(private)))["key_pair"],"matches")
        self.assertEqual(check(cfg,link+b64(bytes(32)))["key_pair"],"mismatch")

    @unittest.skipUnless(os.environ.get("XRAY_BIN"),"Set XRAY_BIN")
    def test_xray_generated_pair(self):
        generated=subprocess.check_output([os.environ["XRAY_BIN"],"vlessenc"],text=True,timeout=10)
        d=re.search(r'"decryption"\s*:\s*"([^"]+)"',generated).group(1)
        e=re.search(r'"encryption"\s*:\s*"([^"]+)"',generated).group(1)
        uid=str(uuid.uuid4())
        cfg={"inbounds":[{"port":80,"protocol":"vless","settings":{"decryption":d,"clients":[{"id":uid,"reverse":{"tag":"portal"}}]},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/"}}}]}
        result=check(cfg,f"vless://{uid}@fixture.example:80?type=ws&security=none&encryption={e}")
        if result["key_pair"]=="not_checked":
            self.skipTest("Xray emitted a key form outside the 32-byte diagnostic")
        self.assertEqual(result["key_pair"],"matches")
