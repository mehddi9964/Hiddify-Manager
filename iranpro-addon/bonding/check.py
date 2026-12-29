#!/usr/bin/env python3
"""WSS upgrade check, with normal public TLS verification. No token needed."""
import argparse, base64, hashlib, http.client, re, secrets, ssl, sys

PATH="/iranpro-bonding/v2"

def check(host, port, public=False):
    key=base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    expected=base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
    conn=(http.client.HTTPSConnection(host,port,timeout=8,context=ssl.create_default_context()) if public
          else http.client.HTTPConnection(host,port,timeout=2))
    try:
        conn.request("GET",PATH,headers={"Upgrade":"websocket","Connection":"Upgrade","Sec-WebSocket-Key":key,"Sec-WebSocket-Version":"13"})
        r=conn.getresponse()
        return r.status==101 and r.getheader("Upgrade","").lower()=="websocket" and "upgrade" in [x.strip().lower() for x in r.getheader("Connection","").split(",")] and r.getheader("Sec-WebSocket-Accept")==expected
    except (OSError,http.client.HTTPException):
        return False
    finally:
        conn.close()

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--public-domain",help="subscription HTTPS bonding domain")
    p.add_argument("--port",type=int,default=443,help="public WSS port from configuration")
    args=p.parse_args()
    if args.public_domain and not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",args.public_domain):
        p.error("Use a fully qualified domain, no URL or path")
    ok=check(args.public_domain or "127.0.0.1",args.port if args.public_domain else 18443,bool(args.public_domain))
    print("WebSocket upgrade verified; authenticated pairing not tested." if ok else "WebSocket upgrade failed.")
    sys.exit(0 if ok else 1)
