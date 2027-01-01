"""Scoped, revocable pairing credentials. Only the superadmin can issue/revoke.
Remote callers can provision their own 3 bounded lanes, never access other profiles.
"""
import fcntl, hashlib, hmac, ipaddress, json, os, re, secrets, socket, time
from urllib.parse import urlsplit
import manager as m

MODES={'ws':('WS','ws_port'), 'h2':('XHTTP/2','tls_port'), 'h3':('XHTTP/3','tls_port')}
TOKEN=re.compile(r'[a-f0-9]{64}\Z'); PID=re.compile(r'p[a-f0-9]{16}\Z')
DOMAIN=re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')

def directory():
    p=m.ROOT/'pairs';p.mkdir(parents=True,mode=0o700,exist_ok=True);return p

def host(value):
    if not isinstance(value,str):raise ValueError('Invalid pairing host')
    value=value.lower().rstrip('.')
    if not DOMAIN.fullmatch(value):raise ValueError('Use a public Iran tunnel DNS hostname')
    # Reject private destinations and mixed public/private DNS answers.
    records=socket.getaddrinfo(value,None,type=socket.SOCK_STREAM)
    if not records or any(not ipaddress.ip_address(a[4][0]).is_global or ipaddress.ip_address(a[4][0]).is_multicast for a in records):raise ValueError('Use a public Iran tunnel DNS hostname')
    return value

def port(v):
    if not isinstance(v,str) or not v.isdigit() or not 1024<=int(v)<=65535:raise ValueError('Pairing ports must be 1024–65535')
    return int(v)

def load(i):
    if not PID.fullmatch(i or ''):raise ValueError('Invalid pairing')
    return m.read(directory()/(i+'.json'))
def save(p):m.write(directory()/(p['id']+'.json'),p)
def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def lane_id(p,mode):return p['id']+'-'+mode

def summary(p):return {k:p[k] for k in ('id','host','ws_port','tls_port','egress','created','revoked')}

def issue(req):
    if set(req)!={'action','host','ws_port','tls_port','egress','token_hash'}:raise ValueError('Invalid pairing fields')
    domain=host(req['host']);ws=port(req['ws_port']);tls=port(req['tls_port']);egress=req['egress']
    if ws==tls:raise ValueError('Use different WS and TLS ports')
    if not m.SELECT.fullmatch(egress):raise ValueError('Invalid selected outbound tag')
    # Resolve default once at pairing creation: never silently switch exit.
    selected,_=m.current_selection({'egress':egress})
    rows=[m.read(f) for f in directory().glob('p*.json')];live=[p for p in rows if not p['revoked']]
    if len(live)>=10:raise ValueError('Pairing capacity reached')
    if any(p['host']==domain and ({p['ws_port'],p['tls_port']} & {ws,tls}) for p in live):raise ValueError('Pairing ports already reserved for this host')
    if len(m.manifests())>=m.MAX_PROFILES:raise ValueError('Maximum profile count reached')
    if not TOKEN.fullmatch(req['token_hash']):raise ValueError('Invalid pairing token hash')
    i='p'+secrets.token_hex(8)
    p={'id':i,'token_hash':req['token_hash'],'host':domain,'ws_port':ws,'tls_port':tls,'egress':selected,'created':time.time(),'revoked':False,'lanes':{}}
    save(p);return {'ok':True,'pair_id':i,'pair':summary(p)}

def authenticated(i,token):
    if not TOKEN.fullmatch(token or ''):raise ValueError('Invalid pairing credential')
    try:p=load(i)
    except (OSError,ValueError):raise ValueError('Invalid pairing credential') from None
    if p['revoked'] or not hmac.compare_digest(p['token_hash'],digest(token)):raise ValueError('Invalid pairing credential')
    return p

def verify_link(p,mode,link):
    if not isinstance(link,str) or len(link)>4096 or not link.startswith('vless://'):raise ValueError('Invalid pairing VLESS link')
    c=m.parse_candidate(link);o=m.settings(c);s=o['settings'];t=o['streamSettings']
    label,key=MODES[mode]
    if s['address']!=p['host'] or s['port']!=p[key] or m.transport(c)!=label or s.get('encryption','none')=='none':raise ValueError('Link does not match approved pairing host, port, encryption and mode')
    if t['security']!=('none' if mode=='ws' else 'tls'):raise ValueError('Invalid pairing transport security')
    host(p['host']) # fresh DNS check before creating the core connection
    return c

def stop_lanes(p):
    failed=[]
    for mode in p['lanes']:
        i=lane_id(p,mode)
        if (m.path(i)/'profile.json').exists():
            try:m.locked('stop',i=i)
            except Exception:failed.append(mode)
    return failed

def remote(req):
    if not set(req)<= {'action','pair_id','token','op','mode','link'}:raise ValueError('Invalid pairing fields')
    p=authenticated(req.get('pair_id'),req.get('token'));op=req.get('op');mode=req.get('mode','')
    if op=='info':return {'ok':True,'pair':summary(p),'modes':list(MODES)}
    if op=='status':
        rows=[]
        for lane in p['lanes']:
            i=lane_id(p,lane)
            if (m.path(i)/'profile.json').exists():rows.append({'mode':lane,**m.report(m.profile(i))})
        return {'ok':True,'pair':summary(p),'profiles':rows}
    if op=='stop':
        failed=stop_lanes(p);return {'ok':not failed,'failed':failed}
    if mode not in MODES:raise ValueError('Invalid pairing mode')
    i=lane_id(p,mode)
    if op=='register':
        link=req.get('link','');verify_link(p,mode,link);fingerprint=digest(link)
        previous=p['lanes'].get(mode)
        if previous is not None and previous!=fingerprint:raise ValueError('Pairing lane identity immutable; revoke and create a new pair')
        # Reserve the identity BEFORE attempting change; same request can be retried.
        p['lanes'][mode]=fingerprint;save(p)
        if not (m.path(i)/'profile.json').exists():m.locked('save',i=i,name=f"Auto {p['host']} {mode}",primary=link,egress=p['egress'])
        else:
            q=m.profile(i)
            if q['candidates']!=[m.parse_candidate(link)] or q['egress']!=p['egress']:raise ValueError('Pairing lane differs from its reserved identity')
        m.locked('start',i=i)
        return {'ok':True,'peer_package':m.locked('peer-package',i=i)}
    if mode not in p['lanes'] or not (m.path(i)/'profile.json').exists():raise ValueError('Pairing lane not registered')
    if op=='speed':m.locked('speed',i=i);return {'ok':True}
    raise ValueError('Invalid pairing operation')

def handle(req):
    with open(directory()/'pair.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        a=req.get('action')
        if a=='v2-pair-issue':return issue(req)
        if a=='v2-pair-list':return {'ok':True,'pairs':[summary(m.read(f)) for f in sorted(directory().glob('p*.json'))]}
        if a=='v2-pair-revoke':
            p=load(req.get('pair_id'));p['revoked']=True;save(p);failed=stop_lanes(p)
            return {'ok':not failed,'failed':failed}
        if a=='v2-pair-remote':return remote(req)
        raise ValueError('Invalid pairing action')
