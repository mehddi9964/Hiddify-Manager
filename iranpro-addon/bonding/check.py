#!/usr/bin/env python3
"""WSS upgrade check, with normal public TLS verification. No token needed."""
import argparse, base64, hashlib, http.client, re, secrets, socket, ssl, sys

PATH="/iranpro-bonding/v2"

class PrivateTLS(http.client.HTTPSConnection):
    def connect(self):
        raw=socket.create_connection(("127.0.0.1",18444),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception:raw.close();raise

def check(host, port, public=False, meter_key=None, private=False):
    key=base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    expected=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
    conn=(http.client.HTTPSConnection(host,port,timeout=8,context=ssl.create_default_context()) if public
          else http.client.HTTPConnection(host,port,timeout=2))
    if private:conn=PrivateTLS(host,port,timeout=8,context=ssl.create_default_context())
    try:
        headers={"Upgrade":"websocket","Connection":"Upgrade","Sec-WebSocket-Key":key,"Sec-WebSocket-Version":"13"}
        if meter_key:headers["X-IranPro-Metered"]=meter_key
        conn.request("GET",PATH,headers=headers)
        r=conn.getresponse()
        return r.status==101 and r.getheader("Upgrade","").lower()=="websocket" and "upgrade" in [x.strip().lower() for x in r.getheader("Connection","").split(",")] and r.getheader("Sec-WebSocket-Accept")==expected
    except (OSError,http.client.HTTPException):
        return False
    finally:
        conn.close()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--public-domain",help="subscription HTTPS bonding domain")
    p.add_argument("--private-domain",help="verify the private TLS route on localhost:18444 with real domain certificate")
    p.add_argument("--meter-key-file",help="root-only local origin check")
    p.add_argument("--port",type=int,default=443,help="public WSS port from configuration")
    args=p.parse_args()
    if args.public_domain and args.private_domain:p.error("choose public OR private")
    if args.meter_key_file and (args.public_domain or args.private_domain):p.error("private key never sent to any TLS endpoint")
    domain=args.private_domain or args.public_domain
    if domain and not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",domain):
        p.error("Use a fully qualified domain, no URL or path")
    key=open(args.meter_key_file).read().strip() if args.meter_key_file else None
    ok=check(domain or "127.0.0.1",args.port if domain else 18443,bool(domain),key,bool(args.private_domain))
    print("WebSocket upgrade verified; authenticated pairing not tested." if ok else "WebSocket upgrade failed.")
    sys.exit(0 if ok else 1)
