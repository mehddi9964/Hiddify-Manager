"""Verify actual pinned fragments and no public bypass; no production DB."""
import json, os, pathlib, re, sys, unittest
from types import SimpleNamespace as NS
from jinja2 import Environment
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import metering as m
KEY="be"*32
class Metering(unittest.TestCase):
    def setUp(self):
        src=pathlib.Path(os.environ.get("HIDDIFY_PANEL_SRC",ROOT.parent/"services/panel/src"))/"hiddifypanel/proxy_v3/proxy_templates"
        self.original={k:(src/(k+".j2")).read_text().strip() for k in m.SLUGS}
    def test_patch_render_and_preserve(self):
        p=m.patch_templates(self.original,["sub.example.com","sub2.example.com"],[443,8443],KEY)
        self.assertEqual(p,m.patch_templates(p,["sub.example.com","sub2.example.com"],[443,8443],KEY))
        h=p[m.SLUGS[0]]
        self.assertIn("bind 127.0.0.1:18444 ssl crt",h)
        self.assertIn("deny deny_status 403 if iranpro_bond_path !iranpro_private",h)
        self.assertIn("str(iranpro_bonding) if iranpro_bond_path iranpro_private iranpro_host",h)
        self.assertIn("set-header X-IranPro-Metered "+KEY,h)
        self.assertNotIn("bind :18444",h)
        self.assertIn("default_backend default_decoy",h)
        self.assertEqual(m.strip_marked(h,m.MARK,m.END,3).strip(),self.original[m.SLUGS[0]])
        # Render the two routing fragments with representative enabled outbounds.
        out=NS(xray_bridged=[],user_routes=[],allow_sites=[],allow_ips=[],items=[],default_xray_tag="WARP",
               xray_socks=[],xray_raw_outbounds=[],rule_sets=[],default_singbox_tag="WARP",
               singbox_bridged=[],allow_ip_cidrs=[])
        ctx=NS(outbounds=out,platform=NS(hiddifycore_version="5.1.0"),hconfig=NS(torrent_block=False,ipv6_enabled=False))
        env=Environment()
        xr=env.from_string(p[m.SLUGS[1]]).render(ctx=ctx)
        xr=json.loads(re.sub(r"//[^\n]*","",xr))
        rules=xr["rules"]
        self.assertEqual(rules[0]["outboundTag"],"api")
        self.assertEqual(rules[1],{"type":"field","network":"tcp","domain":["full:sub.example.com","full:sub2.example.com"],"port":"443,8443","outboundTag":"iranpro-metered-bond"})
        self.assertEqual(rules[-1]["outboundTag"],"WARP")
        xo=json.loads("["+env.from_string(p[m.SLUGS[2]]).render(ctx=ctx)+"]")
        self.assertEqual(xo[0]["tag"],"freedom")
        self.assertEqual(xo[1]["settings"]["redirect"],"127.0.0.1:18444")
        so=json.loads("{"+env.from_string(p[m.SLUGS[3]]).render(ctx=ctx)+"}")["route"]
        self.assertEqual(so["final"],"WARP")
        self.assertEqual(so["rules"][1]["domain"],["sub.example.com","sub2.example.com"])
        self.assertEqual(so["rules"][1]["override_address"],"127.0.0.1")
        self.assertEqual(so["rules"][1]["override_port"],18444)
        self.assertEqual(so["rules"][1]["port"],[443,8443])
        self.assertTrue(so["rules"][-1]["ip_is_private"])
        for k in m.SLUGS[1:]:
            self.assertEqual(m.strip_marked(p[k],m.JMARK,m.JEND,1).strip(),self.original[k])
    def test_private_guard_and_validation(self):
        for d in ["bad domain","sub.example.com\nacl bad","localhost","*.example.com"]:
            with self.assertRaises(ValueError):m.patch_templates(self.original,[d],[443],KEY)
        for port in [0,80,65536,18443,18444]:
            with self.assertRaises(ValueError):m.patch_templates(self.original,["sub.example.com"],[port],KEY)
        with self.assertRaises(ValueError):m.patch_templates(self.original,["sub.example.com"],[443],"bad")
        bad=dict(self.original);bad[m.SLUGS[1]]="moved template"
        with self.assertRaises(ValueError):m.patch_templates(bad,["sub.example.com"],[443],KEY)
    def test_migrate_old_public_route(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("old",ROOT/"route-template.py")
        old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
        previous=dict(self.original)
        previous[m.SLUGS[0]]=old.patch(previous[m.SLUGS[0]],"sub.example.com")
        p=m.patch_templates(previous,["sub.example.com"],[443],KEY)
        self.assertNotIn("# BEGIN IRANPRO ADDON",p[m.SLUGS[0]])
        self.assertEqual(p[m.SLUGS[0]].count("backend iranpro_bonding\n"),1)
if __name__=="__main__":unittest.main()
