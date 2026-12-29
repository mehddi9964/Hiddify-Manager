"""Owner-only status API, protected local WSS origin, sales routes absent."""
import asyncio, functools, importlib.util, os, pathlib, sys, threading, types, unittest
from flask import Flask, Blueprint, g, request, abort
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bonding"))
from relay import Server
from ws_transport import serve_bond
from check import check

class BondingHealth(unittest.IsolatedAsyncioTestCase):
    async def test_health_and_role(self):
        src=pathlib.Path(os.environ.get("HIDDIFY_PANEL_SRC",ROOT.parent/"services/panel/src"))
        status_file=src/"hiddifypanel/panel/admin/iranpro_view.py"
        role=types.SimpleNamespace(super_admin="owner")
        def login_required(roles):
            def decorator(fn):
                @functools.wraps(fn)
                def protected(*a,**kw):
                    if request.headers.get("X-Test-Role") not in roles:abort(403)
                    return fn(*a,**kw)
                return protected
            return decorator
        node=types.SimpleNamespace(is_child=lambda:False)
        modules={"hiddifypanel":types.SimpleNamespace(g=g,hutils=types.SimpleNamespace(node=node)),
                 "hiddifypanel.auth":types.SimpleNamespace(login_required=login_required),
                 "hiddifypanel.models":types.SimpleNamespace(Role=role)}
        saved={k:sys.modules.get(k) for k in modules}
        sys.modules.update(modules)
        try:
            spec=importlib.util.spec_from_file_location("iranpro_test_status",status_file)
            m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        finally:
            for k,v in saved.items():
                if v is None:sys.modules.pop(k,None)
                else:sys.modules[k]=v
        listener=await serve_bond(Server(meter_key="ab"*32),"127.0.0.1",0)
        m.PORT=listener.sockets[0].getsockname()[1]
        host=Flask(__name__)
        @host.before_request
        def before():g.child=types.SimpleNamespace(id=0)
        bp=Blueprint("admin",__name__,url_prefix="/test-admin/admin")
        m.register_iranpro_routes(bp);host.register_blueprint(bp)
        owner={"X-Test-Role":"owner"}
        def query(path,headers=None):
            with host.test_client() as c:return c.get(path,headers=headers)
        path="/test-admin/admin/iranpro-status/"
        try:
            self.assertEqual((await asyncio.to_thread(query,path)).status_code,403)
            r=await asyncio.to_thread(query,path,owner)
            self.assertEqual(r.status_code,200)
            self.assertTrue(r.json["bonding_tcp_ready"])
            self.assertFalse(r.json["bonding_ws_ready"])
            self.assertTrue(r.json["metering_required"])
            self.assertFalse(await asyncio.to_thread(check,"127.0.0.1",m.PORT))
            self.assertTrue(await asyncio.to_thread(check,"127.0.0.1",m.PORT,False,"ab"*32))
            self.assertFalse(r.json["public_wss_verified"])
            self.assertFalse(r.json["app_pair_verified"])
            self.assertEqual(r.json["protocol"],"IPB2")
            self.assertEqual(r.headers["Cache-Control"],"no-store")
            self.assertEqual((await asyncio.to_thread(query,"/test-admin/admin/iranpro-sales/",owner)).status_code,404)
            node.is_child=lambda:True
            self.assertEqual((await asyncio.to_thread(query,path,owner)).status_code,403)
            node.is_child=lambda:False
            listener.close();await listener.wait_closed()
            r=await asyncio.to_thread(query,path,owner)
            self.assertFalse(r.json["bonding_tcp_ready"]);self.assertFalse(r.json["metering_required"])
        finally:
            listener.close();await listener.wait_closed()
if __name__=="__main__":unittest.main()
