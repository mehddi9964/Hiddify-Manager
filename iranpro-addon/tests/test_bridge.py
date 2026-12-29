"""Isolated bridge tests using real sales Flask app and stub Hiddify role decorator."""
import functools,importlib.util,os,pathlib,re,sys,tempfile,threading,types,unittest
from flask import Flask,Blueprint,g,request,abort
from werkzeug.serving import make_server
from werkzeug.security import generate_password_hash
from cryptography.fernet import Fernet
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"panel"))
from app import create_app
from store import Store

class Bridge(unittest.TestCase):
    def test_owner_bridge_login_and_isolation(self):
        src=pathlib.Path(os.environ.get("HIDDIFY_PANEL_SRC",ROOT.parent/"services/panel/src"))
        bridge_file=src/"hiddifypanel/panel/admin/iranpro_view.py"
        self.assertTrue(bridge_file.is_file(),"Apply admin overlay first")
        role=types.SimpleNamespace(super_admin="owner")
        def login_required(roles):
            def decorator(fn):
                @functools.wraps(fn)
                def protected(*a,**kw):
                    if request.headers.get("X-Test-Role") not in roles: abort(403)
                    return fn(*a,**kw)
                return protected
            return decorator
        modules={"hiddifypanel":types.SimpleNamespace(g=g,hutils=types.SimpleNamespace(node=types.SimpleNamespace(is_child=lambda:False))),"hiddifypanel.auth":types.SimpleNamespace(login_required=login_required),"hiddifypanel.models":types.SimpleNamespace(Role=role)}
        saved={k:sys.modules.get(k) for k in modules}
        sys.modules.update(modules)
        try:
            spec=importlib.util.spec_from_file_location("iranpro_test_bridge",bridge_file)
            m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        finally:
            for k,v in saved.items():
                if v is None:sys.modules.pop(k,None)
                else:sys.modules[k]=v
        prefix="/test-admin/admin/iranpro-sales"
        owner={"X-Test-Role":"owner"}
        with tempfile.TemporaryDirectory() as tmp:
            sale=create_app(Store(tmp+"/test.db",Fernet.generate_key()),generate_password_hash("test-password"),"secret")
            upstream=make_server("127.0.0.1",0,sale,threaded=True)
            t=threading.Thread(target=upstream.serve_forever,daemon=True);t.start()
            m.SALES=f"http://127.0.0.1:{upstream.server_port}"
            try:
                host=Flask(__name__)
                @host.before_request
                def before():g.proxy_path="test-admin";g.child=types.SimpleNamespace(id=0)
                bp=Blueprint("admin",__name__,url_prefix="/test-admin/admin")
                m.register_iranpro_routes(bp);host.register_blueprint(bp)
                c=host.test_client()
                self.assertEqual(c.get(prefix+"/").status_code,403)
                self.assertEqual(c.get(prefix+"/api/v1/plans",headers=owner).status_code,404)
                self.assertEqual(c.get(prefix+"/",headers=owner).headers["Location"],prefix+"/login")
                r=c.get(prefix+"/login",headers=owner,base_url="https://example.test")
                self.assertEqual(r.status_code,200);self.assertEqual(r.headers["X-Frame-Options"],"SAMEORIGIN")
                self.assertIn("Path="+prefix+"/",r.headers["Set-Cookie"])
                csrf=re.search(rb'name="csrf" value="([^"]+)"',r.data).group(1).decode()
                r=c.post(prefix+"/login",headers=owner,base_url="https://example.test",data={"password":"test-password","csrf":csrf})
                self.assertEqual(r.status_code,302);self.assertEqual(r.headers["Location"],prefix+"/")
                r=c.get(prefix+"/?page=plans",headers=owner,base_url="https://example.test")
                self.assertEqual(r.status_code,200);self.assertIn((prefix+"/action").encode(),r.data)
                self.assertEqual(c.post(prefix+"/action",headers=owner,base_url="https://example.test",data={"op":"plan.save"}).status_code,403)
                self.assertEqual(c.get("/test-admin/admin/iranpro-status/",headers=owner).json["sales_http_ready"],True)
            finally:upstream.shutdown();t.join(3)
if __name__=="__main__":unittest.main()
