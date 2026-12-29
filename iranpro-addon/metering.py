#!/usr/bin/env python3
"""Private, quota-accounted Bonding routing for the pinned Hiddify templates.
No usage is added here: Hiddify's authenticated xray / hiddify-core lanes already
charge upload+download. A second relay counter would charge the same bytes twice.
"""
import os
import json
import pathlib
import re
import sys

SLUGS=("haproxy/server/fronts/in_httpmode", "xray/server/base/route", "xray/server/base/outbounds", "hiddify-core/server/base/route")
MARK="# BEGIN IRANPRO METERED BONDING"
END="# END IRANPRO METERED BONDING"
JMARK="{# BEGIN IRANPRO METERED BONDING #}"
JEND="{# END IRANPRO METERED BONDING #}"
DOMAIN=re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",re.ASCII)
LOCAL_TLS=18444
ORIGIN=18443

def settings(domains,ports,key):
    ds=tuple(dict.fromkeys(d.strip().lower().rstrip('.') for d in domains))
    ps=tuple(sorted(set(int(p) for p in ports)))
    if not ds or len(ds)>32 or any(not DOMAIN.fullmatch(d) for d in ds):raise ValueError("Invalid subscription domains")
    if not ps or len(ps)>32 or any(not 1<=p<=65535 or p in (80,53,LOCAL_TLS,ORIGIN) for p in ps):raise ValueError("Invalid HTTPS config ports")
    if not re.fullmatch(r"[a-f0-9]{64}",key):raise ValueError("Invalid private metering key")
    return ds,ps,key

def insert(source,anchor,fragment):
    if source.count(anchor)!=1:raise ValueError("Unsupported template anchor; no changes saved")
    return source.replace(anchor,fragment+anchor,1)

def strip_marked(src,begin,end,expected):
    if src.count(begin)!=src.count(end) or src.count(begin) not in (0,expected):
        raise ValueError("Inconsistent IranPro template markers; restore backup")
    if begin not in src:return src
    return re.sub(r"^[ \t]*"+re.escape(begin)+r"[^\n]*\n[\s\S]*?^[ \t]*"+re.escape(end)+r"[^\n]*\n", "",src,flags=re.M)

def strip_old_haproxy(src):
    # The previous Bonding-only override is recognized exactly by its marked blocks.
    b,e="# BEGIN IRANPRO ADDON","# END IRANPRO ADDON"
    if b not in src and e not in src:return src
    if "backend iranpro_sales" in src or "str(iranpro_sales)" in src:
        raise ValueError("Legacy sales route still present; migrate it separately before applying metering")
    if src.count(b)!=2 or src.count(e)!=2 or "backend iranpro_bonding\n" not in src or "/iranpro-bonding/v2" not in src:
        raise ValueError("Unrecognized previous Bonding override")
    return strip_marked(src,b,e,2)

def wrap(fragment,indent="  ",jinja=False):
    b,e=(JMARK,JEND) if jinja else (MARK,END)
    return indent+b+"\n"+fragment+indent+e+"\n"

def patch_templates(templates,domains,ports,key):
    ds,ps,key=settings(domains,ports,key)
    if set(templates)!=set(SLUGS):raise ValueError("Required templates missing")
    result={}
    h=strip_old_haproxy(strip_marked(templates[SLUGS[0]],MARK,END,3))
    if any(x in h for x in ("backend iranpro_bonding\n","name iranpro_metered", "X-IranPro-Metered")):
        raise ValueError("Unexpected Bonding routing in HAProxy template")
    if h.count("frontend in-httpmode\n")!=1:raise ValueError("Unsupported HAProxy frontend")
    # Bind separately on loopback; TLS is still verified against the real subscription hostname.
    bind=f"  bind 127.0.0.1:{LOCAL_TLS} ssl crt {{{{ haproxy_cert_dir }}}} alpn http/1.1 name iranpro_metered\n"
    h=insert(h,"  mode http\n\n  acl client_clear",wrap(bind))
    rule=("  acl iranpro_bond_path path -m str /iranpro-bonding/v2\n"
          f"  acl iranpro_host req.hdr(host),field(1,:) -i {' '.join(ds)}\n"
          "  acl iranpro_private so_name iranpro_metered\n"
          "  http-request deny deny_status 403 if iranpro_bond_path !iranpro_private\n"
          "  http-request deny deny_status 403 if iranpro_bond_path !iranpro_host\n"
          "  http-request set-var(txn.backend) str(iranpro_bonding) if iranpro_bond_path iranpro_private iranpro_host\n")
    h=insert(h,"  # Nothing above took the request: the decoy.",wrap(rule))
    backend=("backend iranpro_bonding\n  mode http\n"
             "  http-request deny deny_status 403 unless { method GET } { req.hdr(upgrade) -i websocket }\n"
             f"  http-request set-header X-IranPro-Metered {key}\n"
             "  timeout tunnel 180s\n  timeout server 180s\n"
             f"  server iranpro_bonding_origin 127.0.0.1:{ORIGIN}\n")
    result[SLUGS[0]]=h.rstrip()+"\n"+wrap(backend,"",False)
    # Keep the local API and outbound bridge rules before the new route, and all existing user routing after it.
    x=strip_marked(templates[SLUGS[1]],JMARK,JEND,1)
    x_rule={"type":"field","network":"tcp","domain":["full:"+d for d in ds],"port":','.join(map(str,ps)),"outboundTag":"iranpro-metered-bond"}
    x=insert(x,'      {\n          "type":"field",\n          "outboundTag": "freedom",',wrap("      "+json.dumps(x_rule,separators=(',',':'))+",\n","      ",True))
    result[SLUGS[1]]=x
    xout=strip_marked(templates[SLUGS[2]],JMARK,JEND,1)
    if '"iranpro-metered-bond"' in xout:raise ValueError("Unexpected metering outbound")
    # Redirect and allow only the one loopback TLS listener (new xray's private-IP policy).
    entry={"tag":"iranpro-metered-bond","protocol":"freedom","settings":{"redirect":f"127.0.0.1:{LOCAL_TLS}","firewall":[{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":str(LOCAL_TLS)}]}}
    result[SLUGS[2]]=insert(xout,'{"tag": "direct", "protocol": "freedom"},',wrap(json.dumps(entry,separators=(',',':'))+",\n","",True))
    sing=strip_marked(templates[SLUGS[3]],JMARK,JEND,1)
    s_rule={"network":["tcp"],"domain":list(ds),"port":list(ps),"action":"route","outbound":"freedom","override_address":"127.0.0.1","override_port":LOCAL_TLS}
    result[SLUGS[3]]=insert(sing,'    {\n      "action": "hijack-dns",\n      "port": [53]',wrap("    "+json.dumps(s_rule,separators=(',',':'))+",\n","    ",True))
    return result

def configure_panel(payload):
    # Imported only on the installed panel; no database read/writes in template unit tests.
    from hiddifypanel import create_app_wsgi
    from hiddifypanel.database import db
    from hiddifypanel.models import ProxyTemplate
    from hiddifypanel.hutils import node
    from hiddifypanel.proxy_v3.builtin_proxy_sync.sync import apply_builtin_override_template
    app=create_app_wsgi()
    with app.app_context():
        if node.is_child():raise ValueError("Configure the standalone/parent panel only; child nodes need their own validated metered route")
        rows={r.slug:r for r in ProxyTemplate.query.filter(ProxyTemplate.child_id==0,ProxyTemplate.slug.in_(SLUGS),ProxyTemplate.is_builtin.is_(True)).all()}
        if set(rows)!=set(SLUGS):raise ValueError("Hiddify template catalog not initialized; finish panel install/restart first")
        original={k:rows[k].effective_content() for k in SLUGS}
        patched=patch_templates(original,payload['domains'],payload['ports'],payload['key'])
        # Backups contain secrets; write to a new mode-0600 file in the protected staging directory.
        backup={k:{'override':bool(rows[k].builtin_override),'content':rows[k].content} for k in SLUGS}
        fd=os.open(payload["backup_path"],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as file:json.dump(backup,file,indent=2)
        try:
            for k,row in rows.items():
                apply_builtin_override_template(row,override=True);row.content=patched[k]
            db.session.commit()
        except Exception:
            db.session.rollback();raise

if __name__=='__main__':
    try:configure_panel(json.load(sys.stdin));print('Metered template overrides saved; Apply Configs required.')
    except (ValueError,KeyError) as e:sys.exit(str(e))
