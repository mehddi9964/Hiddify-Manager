import json
import base64
import re
import os
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch
import uuid
from link import parse_link
import control

class TestLink(unittest.TestCase):
    def setUp(self):
        self.uid=str(uuid.uuid4())
        self.base=f"vless://{self.uid}@iran.example.com:8443?encryption=none&security=tls"
    def test_import(self):
        for kind in ("ws","xhttp"):
            c=parse_link(self.base+f"&type={kind}&path=%2F&host=iran.example.com&sni=iran.example.com&fp=chrome#reverse")
            out=c["outbounds"][2]
            self.assertEqual(out["settings"]["id"],self.uid)
            self.assertEqual(out["settings"]["reverse"]["tag"],"iranpro-reverse-in")
            self.assertEqual(out["streamSettings"][kind+"Settings"]["path"],"/")
            self.assertEqual(out["streamSettings"]["security"],"tls")
            self.assertEqual(c["inbounds"],[])
            if os.environ.get("XRAY_BIN"):
                binary=Path(os.environ["XRAY_BIN"]).resolve()
                with tempfile.NamedTemporaryFile(suffix=".json") as f:
                    f.write(json.dumps(c).encode());f.flush()
                    subprocess.run([binary,"run","-test","-c",f.name],env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent)),check=True,capture_output=True,timeout=10)
    def test_native_encrypted_http(self):
        uid=str(uuid.uuid4())
        key=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        enc="mlkem768x25519plus.native.0rtt."+key
        c=parse_link(f"vless://{uid}@iran.example.com:80?path=%2F&security=none&encryption={enc}&type=ws")
        out=c["outbounds"][2]
        self.assertEqual(out["settings"]["encryption"],enc)
        self.assertEqual(out["settings"]["port"],80)
        self.assertEqual(out["streamSettings"]["security"],"none")
        self.assertEqual(out["streamSettings"]["wsSettings"]["host"],"iran.example.com")
        self.assertNotIn("tlsSettings",out["streamSettings"])
        with self.assertRaises(ValueError):parse_link(f"vless://{uid}@iran.example.com:80?security=none&encryption=none&type=ws")
        with self.assertRaises(ValueError):parse_link(f"vless://{uid}@iran.example.com:80?security=none&encryption=mlkem768x25519plus.native.0rtt.invalid&type=ws")
        if os.environ.get("XRAY_BIN"):
            binary=Path(os.environ["XRAY_BIN"]).resolve()
            generated=subprocess.check_output([binary,"vlessenc"],text=True)
            enc=re.search(r'"encryption": "([^"]+)"',generated).group(1)
            c=parse_link(f"vless://{uid}@iran.example.com:80?path=%2F&security=none&encryption={enc}&type=ws")
            with tempfile.NamedTemporaryFile(suffix=".json") as f:
                f.write(json.dumps(c).encode());f.flush()
                subprocess.run([binary,"run","-test","-c",f.name],env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent)),check=True,capture_output=True,timeout=10)
    def test_reject(self):
        for suffix in ("&type=tcp","&type=ws&allowInsecure=1","&type=ws&security=none","&type=ws&sni=other.example.com","&type=xhttp&extra=%7B%7D","&type=ws&path=%2Fbad%3Bcmd"):
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):parse_link(self.base+suffix)
        with self.assertRaises(ValueError):parse_link("https://example.com/sub")
    def test_3xui_native_outbound(self):
        key=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        enc="mlkem768x25519plus.native.0rtt."+key
        raw={"protocol":"vless","tag":"external-tag","settings":{"address":"iran.example.com","port":80,"id":self.uid,"flow":"","encryption":enc,"reverse":{"tag":"foreign-tag","sniffing":{}}},"streamSettings":{"network":"ws","security":"none","wsSettings":{"host":"","path":"/","headers":{},"heartbeatPeriod":0}}}
        imported=parse_link(json.dumps(raw))
        link=parse_link(f"vless://{self.uid}@iran.example.com:80?type=ws&security=none&host=&encryption={enc}")
        self.assertEqual(imported,link)
        self.assertEqual(imported["outbounds"][2]["settings"]["reverse"],{"tag":"iranpro-reverse-in","sniffing":{}})
        self.assertEqual(imported["outbounds"][2]["streamSettings"]["wsSettings"]["host"],"iran.example.com")
        self.assertEqual(imported["outbounds"][2]["streamSettings"]["wsSettings"]["path"],raw["streamSettings"]["wsSettings"]["path"])
        for extra in ({"routing":{}},{"sendThrough":"127.0.0.1"},{"protocol":"freedom"}):
            with self.assertRaises(ValueError):parse_link(json.dumps({**raw,**extra}))
        raw["streamSettings"]["wsSettings"]["headers"]={"Host":"other.example.com"}
        with self.assertRaises(ValueError):parse_link(json.dumps(raw))
    def test_control_save_and_restore(self):
        cfg=control.stats_config(parse_link(self.base+"&type=ws"))
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);file=base/"xray.json";file.write_text("OLD")
            with patch.object(control,"candidate_active",return_value=False),patch.object(control,"BASE",base),patch.object(control,"FILE",file),patch.object(control,"active",return_value="active"),patch.object(control,"system"),patch.object(control,"blocked",return_value=[]),patch.object(control,"validate"),patch.object(control,"stable_start",side_effect=[RuntimeError("new failed"),None]):
                with self.assertRaises(RuntimeError):control.handle({"action":"save","link":self.base+"&type=ws"})
                self.assertEqual(file.read_text(),"OLD")
            with patch.object(control,"candidate_active",return_value=False),patch.object(control,"BASE",base),patch.object(control,"FILE",file),patch.object(control,"active",return_value="active"),patch.object(control,"system"),patch.object(control,"blocked",return_value=[]),patch.object(control,"validate"),patch.object(control,"stable_start"),patch.object(control,"check_handshake"),patch.object(control.time,"sleep"):
                res=control.handle({"action":"save","link":self.base+"&type=ws"})
                self.assertEqual(json.loads(file.read_text()),cfg)
                self.assertTrue(res["configured"])
                self.assertNotIn(self.uid,json.dumps(res))
                self.assertFalse(res["peer_verified"])
            old=file.read_bytes()
            with patch.object(control,"candidate_active",return_value=False),patch.object(control,"BASE",base),patch.object(control,"FILE",file),patch.object(control,"active",return_value="active"),patch.object(control,"system"),patch.object(control,"blocked",return_value=[]),patch.object(control,"validate"),patch.object(control,"stable_start"),patch.object(control,"check_handshake",side_effect=ValueError("VLESS encryption handshake failed")),patch.object(control.time,"sleep"):
                with self.assertRaises(ValueError):control.handle({"action":"save","link":self.base+"&type=ws"})
                self.assertEqual(file.read_bytes(),old)
if __name__=="__main__":unittest.main()
