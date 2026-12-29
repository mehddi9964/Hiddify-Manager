#!/usr/bin/env python3
"""Offline, reversible patch for the official Hiddify HAProxy template.
Only the dedicated host and exact WSS path are changed; no service restarts.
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

def strip_legacy(source, domain):
    """Remove only the marked legacy add-on sections, and explicitly require the same host."""
    frontend = re.compile(r"^  "+re.escape(MARK)+r"\n[\s\S]*?^  "+re.escape(END)+r"\n", re.M)
    backend = re.compile(r"^"+re.escape(MARK)+r" BACKENDS\n[\s\S]*?^"+re.escape(END)+r" BACKENDS\n?", re.M)
    fs, bs = frontend.findall(source), backend.findall(source)
    if len(fs)!=1 or len(bs)!=1 or source.count(MARK)!=2 or source.count(END)!=2:
        raise ValueError("Unrecognized legacy override; restore the original template manually")
    if ("acl iranpro_host req.hdr(host),field(1,:) -i "+domain+"\n") not in fs[0] or "str(iranpro_sales)" not in fs[0] or "backend iranpro_sales\n" not in bs[0] or "backend iranpro_bonding\n" not in bs[0]:
        raise ValueError("Legacy host or layout mismatch; no output produced")
    return backend.sub("",frontend.sub("",source))

def patch(source: str, domain: str, bond_port: int = 18443, replace_legacy: bool = False) -> str:
    domain = domain.lower().rstrip(".")
    if not DOMAIN.fullmatch(domain):
        raise ValueError("Fully qualified dedicated bonding domain required")
    if not 1024<=bond_port<=65535:
        raise ValueError("Invalid local port")
    if replace_legacy:
        source=strip_legacy(source,domain)
    if MARK in source or END in source or "backend iranpro_sales" in source or "backend iranpro_bonding" in source:
        raise ValueError("Existing IranPro template override; restore original or use explicit legacy replacement")
    if source.count(ANCHOR)!=1 or source.count(END_FRONT)!=1 or source.count("frontend in-httpmode\n")!=1:
        raise ValueError("Unsupported HAProxy template version; no patch produced")
    rule = f"""  {MARK}
  # Match one dedicated host plus the exact bonding path only.
  acl iranpro_host req.hdr(host),field(1,:) -i {domain}
  acl iranpro_bond_path path -m str /iranpro-bonding/v2
  http-request redirect scheme https code 301 if iranpro_host iranpro_bond_path client_clear
  http-request set-var(txn.backend) str(iranpro_bonding) if iranpro_host iranpro_bond_path !client_clear
  {END}

"""
    backends=f"""
{MARK} BACKENDS
backend iranpro_bonding
  mode http
  http-request deny deny_status 403 unless {{ method GET }} {{ req.hdr(upgrade) -i websocket }}
  timeout tunnel 180s
  timeout server 180s
  server iranpro_bonding_origin 127.0.0.1:{bond_port}
{END} BACKENDS
"""
    if source.index(END_FRONT)<source.index(ANCHOR) or re.search(r"^backend\s",source,re.M):
        raise ValueError("Incompatible template layout")
    return source.replace(ANCHOR,rule+ANCHOR,1).rstrip()+"\n"+backends

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("template",type=pathlib.Path,help="exported effective haproxy/server/fronts/in_httpmode template")
    parser.add_argument("domain")
    parser.add_argument("--bond-port",type=int,default=18443)
    parser.add_argument("--replace-legacy",action="store_true",help="remove the old marked sales+bonding override for the same host")
    parser.add_argument("--output",type=pathlib.Path,required=True)
    args=parser.parse_args()
    if args.template.resolve()==args.output.resolve() or args.output.exists():
        parser.error("output must be a new file, preserving original")
    try:
        result=patch(args.template.read_text(),args.domain,args.bond_port,args.replace_legacy)
        with args.output.open("x",encoding="utf-8") as f:f.write(result)
    except (OSError,ValueError) as e:
        print(str(e),file=sys.stderr);return 1
    print("Patch written; review, validate and save as a Hiddify builtin template override. No services changed.")
    return 0
if __name__=="__main__":sys.exit(main())
