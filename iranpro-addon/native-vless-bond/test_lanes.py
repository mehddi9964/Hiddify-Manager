import base64
import unittest
import uuid
from lanes import foreign, iran_snippet, parse, HTTP_PORTS
from urllib.parse import urlencode

def link(port=80, uid=None, **changes):
    enc="mlkem768x25519plus.native.0rtt."+base64.urlsafe_b64encode(b"a"*32).decode().rstrip("=")
    q={"type":"ws","security":"none","encryption":enc,"path":"/bond"}
    q.update(changes)
    return "vless://"+str(uid or uuid.uuid4())+"@bond.example.com:"+str(port)+"?"+urlencode(q)

class TestLanes(unittest.TestCase):
    def test_strict_ports_and_security(self):
        for port in HTTP_PORTS:
            self.assertEqual(parse(link(port))["port"],port)
        for raw in (link(443),link(type="xhttp"),link(encryption="none"),link(host="wrong.example.com"),link(allowInsecure="1")):
            with self.assertRaises(ValueError):parse(raw)
    def test_distinct_lanes(self):
        u=uuid.uuid4()
        for links in ((link(80,u),link(8080,u)),(link(80),link(80))):
            with self.assertRaises(ValueError):foreign(links)
    def test_routing_isolated(self):
        c=foreign((link(80),link(8080)))
        self.assertEqual(c["inbounds"],[])
        self.assertEqual(c["outbounds"][0]["protocol"],"blackhole")
        for i,r in enumerate(c["routing"]["rules"]):
            self.assertEqual(r["inboundTag"],[f"bond-return-{i}"])
            self.assertEqual(r["domain"],["full:iranpro-bond.internal"])
            o=c["outbounds"][1+2*i]
            self.assertEqual(o["settings"]["redirect"],f"127.0.0.1:{19545+i}")
        q=iran_snippet()
        for i,o in enumerate(q["inbounds"]):
            self.assertEqual(o["listen"],"127.0.0.1")
            self.assertEqual(q["routing"]["rules"][2*i]["outboundTag"],f"iranpro-bond-lane-{i}")
            self.assertEqual(q["routing"]["rules"][2*i+1]["outboundTag"],"bond-deny")

if __name__=="__main__":unittest.main()
