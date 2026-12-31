"""Read-only check of a dedicated Xray VLESS WS/XHTTP portal against its exported link.

Run on the portal host; inputs and secret keys are not printed or persisted.
For the 32-byte X25519 form only, verify the key pair mathematically.
"""
import argparse
import base64
import getpass
import hmac
import json
import subprocess
from urllib.parse import urlsplit, parse_qs
from uuid import UUID

def raw_key(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def public_x25519(private):
    if len(private) != 32:
        raise ValueError("not X25519")
    # RFC 8410 PKCS#8 containing the raw X25519 private seed.
    der = bytes.fromhex("302e020100300506032b656e04220420") + private
    pub = subprocess.run(["openssl","pkey","-inform","DER","-pubout","-outform","DER"],
                         input=der,check=True,capture_output=True,timeout=5).stdout
    prefix = bytes.fromhex("302a300506032b656e032100")
    if not pub.startswith(prefix) or len(pub) != len(prefix) + 32:
        raise ValueError("unexpected public key format")
    return pub[len(prefix):]

def check(cfg, link):
    u=urlsplit(link.strip())
    if u.scheme!="vless" or not u.port or not u.username:
        raise ValueError("expected one VLESS link")
    q=parse_qs(u.query,keep_blank_values=True)
    def value(k, default=""):
        return q.get(k,[default])[0]
    candidates=[i for i in cfg.get("inbounds",[]) if i.get("protocol")=="vless" and i.get("port")==u.port]
    result={"matching_port":bool(candidates)}
    if len(candidates)!=1:
        result["unique_inbound"]=False
        return result
    i=candidates[0];s=i.get("settings",{});t=i.get("streamSettings",{})
    clients=[c for c in s.get("clients",[]) if str(c.get("id","")).lower()==str(UUID(u.username))]
    result.update(unique_inbound=True, uuid_matches=len(clients)==1,
                  reverse_client=bool(len(clients)==1 and clients[0].get("reverse",{}).get("tag")),
                  transport_matches=t.get("network")==value("type","tcp"),
                  security_matches=t.get("security","none")==value("security","none"),
                  path_matches=t.get(t.get("network","")+"Settings",{}).get("path","/")==value("path","/"))
    d=str(s.get("decryption","none")).split(".")
    e=value("encryption","none").split(".")
    result["encryption_mode_matches"]=d[:2]==e[:2]
    result["key_pair"]="not_checked"
    if len(d)==len(e)==4 and d[0]==e[0]=="mlkem768x25519plus":
        try:
            private,public=raw_key(d[-1]),raw_key(e[-1])
            if len(private)==len(public)==32:
                result["key_pair"]="matches" if hmac.compare_digest(public_x25519(private),public) else "mismatch"
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument("config");a=p.parse_args()
    try:
        with open(a.config) as f: cfg=json.load(f)
        result=check(cfg,getpass.getpass("Paste dedicated VLESS link (hidden): "))
        print(json.dumps(result,indent=2))
    except (ValueError,OSError):
        p.exit(1,"Could not check configuration or link; no secrets printed.\n")
if __name__=="__main__":main()
