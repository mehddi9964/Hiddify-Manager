#!/usr/bin/env python3
"""Offline, reversible patch for the official Hiddify HAProxy template.
No requests, no secret handling, no edits to generated/ or running services.
"""
import argparse
import pathlib
import re
import sys

MARK = "# BEGIN IRANPRO ADDON"
END = "# END IRANPRO ADDON"
ANCHOR = "  # Nothing above took the request: the decoy."
END_FRONT = "  default_backend default_decoy"
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)

def patch(source: str, domain: str, sales_port: int = 8081, bond_port: int = 18443) -> str:
    domain = domain.lower().rstrip(".")
    if not DOMAIN.fullmatch(domain):
        raise ValueError("Fully qualified dedicated sales domain required")
    if not (1024<=sales_port<=65535 and 1024<=bond_port<=65535 and sales_port!=bond_port):
        raise ValueError("Invalid local ports")
    if MARK in source or END in source or "backend iranpro_sales" in source or "backend iranpro_bonding" in source:
        raise ValueError("Existing IranPro template override; restore original before re-patching")
    if source.count(ANCHOR)!=1 or source.count(END_FRONT)!=1 or source.count("frontend in-httpmode\n")!=1:
        raise ValueError("Unsupported HAProxy template version; no patch produced")
    rule = f"""  {MARK}
  # Match one dedicated host only, leave all other Hiddify domains unchanged.
  acl iranpro_host req.hdr(host),field(1,:) -i {domain}
  acl iranpro_bond_path path -m str /iranpro-bonding/v2
  http-request redirect scheme https code 301 if iranpro_host client_clear
  http-request set-var(txn.backend) str(iranpro_sales) if iranpro_host !client_clear
  http-request set-var(txn.backend) str(iranpro_bonding) if iranpro_host iranpro_bond_path !client_clear
  {END}

"""
    backends=f"""
{MARK} BACKENDS
backend iranpro_sales
  mode http
  http-request del-header X-IranPro-Prefix
  acl iranpro_public_api path_beg /api/v1/
  acl iranpro_health path -m str /healthz
  http-request deny deny_status 404 unless iranpro_public_api or iranpro_health
  http-request set-header X-Forwarded-Proto https
  http-request set-header X-Forwarded-For %[src]
  http-response set-header Strict-Transport-Security max-age=31536000
  http-response set-header X-Robots-Tag noindex
  timeout server 60s
  server iranpro_sales_origin 127.0.0.1:{sales_port}

backend iranpro_bonding
  mode http
  http-request deny deny_status 403 unless {{ method GET }} {{ req.hdr(upgrade) -i websocket }}
  timeout tunnel 180s
  timeout server 180s
  server iranpro_bonding_origin 127.0.0.1:{bond_port}
{END} BACKENDS
"""
    # Append only after the final frontend; the upstream file contains only frontends.
    if source.index(END_FRONT)<source.index(ANCHOR) or re.search(r"^backend\s",source,re.M):
        raise ValueError("Incompatible template layout")
    return source.replace(ANCHOR,rule+ANCHOR,1).rstrip()+"\n"+backends

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("template",type=pathlib.Path,help="exported live effective haproxy/server/fronts/in_httpmode template")
    parser.add_argument("domain")
    parser.add_argument("--sales-port",type=int,default=8081)
    parser.add_argument("--bond-port",type=int,default=18443)
    parser.add_argument("--output",type=pathlib.Path,required=True)
    args=parser.parse_args()
    if args.template.resolve()==args.output.resolve() or args.output.exists():
        parser.error("output must be a new file, preserving original")
    try:
        result=patch(args.template.read_text(),args.domain,args.sales_port,args.bond_port)
        with args.output.open("x",encoding="utf-8") as f:f.write(result)
    except (OSError,ValueError) as e:
        print(str(e),file=sys.stderr);return 1
    print("Patch written; review and save as a Hiddify builtin template override. No services changed.")
    return 0
if __name__=="__main__":sys.exit(main())
