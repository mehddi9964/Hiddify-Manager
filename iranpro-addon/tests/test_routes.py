import importlib.util
import pathlib
import unittest
HERE=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("route_template",HERE/"route-template.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
FIXTURE="""frontend in-httpmode
  acl client_clear so_name hop_clear
  http-request set-var(txn.backend) str(default_decoy)
  # Nothing above took the request: the decoy.
  acl to_decoy var(txn.backend) -m str default_decoy
  use_backend %[var(txn.backend)]
  default_backend default_decoy
"""
class Routes(unittest.TestCase):
    def test_patch(self):
        p=m.patch(FIXTURE,"sales.example.com")
        self.assertIn("acl iranpro_host req.hdr(host),field(1,:) -i sales.example.com",p)
        self.assertIn("if iranpro_host iranpro_bond_path !client_clear",p)
        self.assertLess(p.index("str(iranpro_bonding)"),p.index("acl to_decoy"))
        self.assertIn("127.0.0.1:8081",p)
        self.assertIn("127.0.0.1:18443",p)
        self.assertIn("default_backend default_decoy",p)
        self.assertIn("http-request redirect scheme https code 301 if iranpro_host client_clear",p)
    def test_reject(self):
        for bad in ["bad domain","sales.example.com\nbackend evil","localhost","*.example.com","x..com"]:
            with self.assertRaises(ValueError):m.patch(FIXTURE,bad)
        with self.assertRaises(ValueError):m.patch(m.patch(FIXTURE,"sales.example.com"),"sales.example.com")
        with self.assertRaises(ValueError):m.patch("different template","sales.example.com")
if __name__=="__main__":unittest.main()
