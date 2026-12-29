import pathlib,sys,tempfile,unittest
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"panel"))
from app import create_app
from store import Store
class Embedded(unittest.TestCase):
    def test_prefixed_login_and_forms(self):
        prefix="/test-admin/admin/iranpro-sales"
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Store(tmp+"/test.db",Fernet.generate_key()),generate_password_hash("test-password"),"secret")
            client=app.test_client()
            r=client.get("/",headers={"X-IranPro-Prefix":prefix})
            self.assertEqual(r.status_code,302)
            self.assertEqual(r.headers["Location"],prefix+"/login")
            r=client.get("/login",headers={"X-IranPro-Prefix":prefix})
            self.assertIn("iranpro_sales_session",r.headers["Set-Cookie"])
            with client.session_transaction() as session: csrf=session["csrf"]
            r=client.post("/login",headers={"X-IranPro-Prefix":prefix},data={"password":"test-password","csrf":csrf})
            self.assertEqual(r.status_code,302)
            self.assertEqual(r.headers["Location"],prefix+"/")
            r=client.get("/",headers={"X-IranPro-Prefix":prefix})
            self.assertEqual(r.status_code,200)
            self.assertIn((prefix+"/action").encode(),client.get("/?page=plans",headers={"X-IranPro-Prefix":prefix}).data)
            self.assertIn((prefix+"/static/style.css").encode(),r.data)
            self.assertNotIn(b"PLACEHOLDER",r.data)
            self.assertEqual(r.headers["X-Frame-Options"],"DENY") # only Hiddify bridge permits same-origin framing
if __name__=="__main__":unittest.main()
