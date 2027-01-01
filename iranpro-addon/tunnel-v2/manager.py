#!/usr/bin/env python3
"""Root-managed independent native Reverse profiles. No changes to legacy service.
All persistent state is root-only; systemd services are isolated, unprivileged.
Egress is explicitly Direct or a selected Hiddify Psiphon; never hybrid.
"""
from concurrent.futures import ThreadPoolExecutor
import argparse, copy, fcntl, getpass, json, os, re, secrets, socket, subprocess, tempfile, time, math, statistics
import network_v3
from pathlib import Path
from config import TAG
from link import parse_link
from monitor import augment, HOST
from psiphon_egress import configure, endpoints

ROOT=Path('/etc/iranpro-tunnel-v2')
BASE=ROOT/'profiles'
LIB=Path('/usr/local/libexec/iranpro-tunnel-v2')
XRAY=LIB/'xray'
GENERATED=Path('/opt/hiddify-manager/generated')
STATUS=Path('/run/iranpro-tunnel-v2.json')
MAX_PROFILES=32
EGRESS='reverse-public-egress'
ID=re.compile(r'[a-z0-9][a-z0-9-]{0,31}\Z')
SELECT=re.compile(r'[a-zA-Z0-9_.-]{1,128}\Z')

def valid_id(i):
    if not isinstance(i,str) or not ID.fullmatch(i):raise ValueError('Invalid tunnel ID (lowercase letters, numbers, hyphens)')
    return i

def path(i):return BASE/valid_id(i)
def read(f):return json.loads(f.read_text())
def write(f,data,mode=0o600):
    f.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with tempfile.NamedTemporaryFile(dir=f.parent,delete=False) as t:
        t.write((json.dumps(data,indent=2)+'\n').encode()); tmp=Path(t.name)
    try:os.chmod(tmp,mode);os.replace(tmp,f)
    finally:tmp.unlink(missing_ok=True)

def run(args,timeout=20,check=True):
    return subprocess.run(args,timeout=timeout,check=check,capture_output=True,text=True)

def svc(i,kind='tunnel'):return ('iranpro-tunnel-v2@' if kind=='tunnel' else 'iranpro-tunnel-health@')+valid_id(i)+'.service'
def system(action,i,kind='tunnel',check=True):return run(['/usr/bin/systemctl','--no-pager',action,svc(i,kind)],timeout=25,check=check).stdout.strip()
def active(i,kind='tunnel'):return system('is-active',i,kind,check=False)=='active'
def profile(i):return read(path(i)/'profile.json')
def manifests():
    if not BASE.exists():return []
    return [read(d/'profile.json') for d in sorted(BASE.iterdir()) if d.is_dir() and ID.fullmatch(d.name) and (d/'profile.json').is_file()]

def settings(c):return next(o for o in c['outbounds'] if o['tag']=='iran-portal')
def identity(c):
    s=settings(c)['settings'];return s['id']
def transport(c):
    t=settings(c)['streamSettings'];a=t.get('tlsSettings',{}).get('alpn',[])
    if t['network']=='ws':return 'WS'
    return 'XHTTP/3' if a==['h3'] else 'XHTTP/2' if t['security']=='tls' and a==['h2'] else 'XHTTP/1.1/auto'

def parse_candidate(raw):
    if not isinstance(raw,str) or not raw.strip():raise ValueError('Paste a dedicated VLESS link')
    c=parse_link(raw.strip());s=settings(c);t=s['streamSettings']
    if t['network']=='xhttp' and t['security']=='tls':
        a=t['tlsSettings'].get('alpn',[])
        if not a:t['tlsSettings']['alpn']=['h2']
        elif a not in (['h2'],['h3']):raise ValueError('Set exactly h2 or h3 ALPN for XHTTP/2 or XHTTP/3')
    return c

def selection(p,xray,core):
    if p['egress']=='direct':return 'direct',None
    tag=core.get('route',{}).get('final') if p['egress']=='default' else p['egress']
    port=endpoints(xray,core).get(tag)
    if not isinstance(tag,str) or port is None:raise ValueError('Selected Hiddify outbound is not an available local Psiphon')
    return tag,port

def current_selection(p):
    if p['egress']=='direct':return 'direct',None
    return selection(p,read(GENERATED/'xray.json'),read(GENERATED/'hiddify-core.json'))

def dns_config(c):
    """Use routed DoH A/AAAA queries, never https+local or plaintext direct fallback."""
    c=copy.deepcopy(c)
    c['dns']={'servers':['https://1.1.1.1/dns-query','https://8.8.8.8/dns-query'],'queryStrategy':'UseIPv4','tag':'iranpro-dns-query','disableCache':False}
    c['outbounds'].append({'tag':'iranpro-dns','protocol':'dns','settings':{'rules':[{'action':'hijack','qType':1},{'action':'hijack','qType':28},{'action':'return','rCode':0}]}})
    rules=c['routing']['rules'];idx=next(i for i,r in enumerate(rules) if r.get('ruleTag','').startswith('iranpro-psiphon-guard-') or (r.get('inboundTag')==[TAG] and r.get('outboundTag')==EGRESS))
    rules[idx:idx]=[
        {'type':'field','inboundTag':['iranpro-dns-query'],'ip':['1.1.1.1','8.8.8.8'],'port':'443','network':'tcp','outboundTag':EGRESS},
        {'type':'field','inboundTag':[TAG],'port':'53','network':'tcp,udp','outboundTag':'iranpro-dns'},
    ]
    return c

def render(p,port,blocked=()):
    c=copy.deepcopy(p['candidates'][p['active_index']]);o=next(o for o in c['outbounds'] if o.get('tag')==EGRESS)
    for field in ('firewall','finalRules'):
        o['settings'][field][0]['ip']=list(dict.fromkeys(o['settings'][field][0]['ip']+list(blocked)))
    if port is None:
        if p['egress']!='direct' or o.get('protocol')!='freedom':
            raise ValueError('Invalid direct egress')
        for field in ('firewall','finalRules'):
            fw=o['settings'][field]
            if not any(r.get('action')=='block' and 'geoip:private' in r.get('ip',[]) for r in fw):
                raise ValueError('Missing private network guard')
        rules=c['routing']['rules']
        payload=[r for r in rules if r.get('inboundTag')==[TAG] and r.get('outboundTag')==EGRESS]
        if len(payload)!=1:raise ValueError('Missing unique direct route')
        # Remove only the old unconditional UDP deny, never scoped guards.
        rules[:]=[r for r in rules if not (
            r.get('inboundTag')==[TAG] and r.get('network')=='udp'
            and r.get('outboundTag')=='deny'
            and r.get('ruleTag','') in ('','iranpro-psiphon-guard-udp')
            and set(r)<={'type','ruleTag','inboundTag','network','outboundTag'})]
        payload[0]['network']='tcp,udp'
    else:
        c=configure(c,port)
    c=dns_config(c)
    c=augment(c,port=p['health_port'],stats=p['stats_port'])
    return c

def local_ips():
    return [a['local'] for i in json.loads(run(['/usr/sbin/ip','-j','address','show'],timeout=5).stdout) for a in i.get('addr_info',[]) if 'local' in a]

def allocate(rows):
    used={p[k] for p in rows for k in ('stats_port','health_port')}
    chosen=[]
    for n in range(25000,26000):
        if n in used:continue
        try:
            with socket.socket() as s:s.bind(('127.0.0.1',n))
        except OSError:continue
        chosen.append(n)
        if len(chosen)==2:return chosen
    raise ValueError('No free loopback statistics and health ports')

def create_profile(i,name,primary,backup='',egress='default',rows=(),ports=None):
    valid_id(i)
    if not isinstance(name,str) or not 1<=len(name.strip())<=80 or any(ord(ch)<32 for ch in name):raise ValueError('Invalid display name')
    if not isinstance(egress,str) or not SELECT.fullmatch(egress):raise ValueError('Invalid selected outbound tag')
    existing=next((p for p in rows if p['id']==i),None)
    if existing is None and len(rows)>=MAX_PROFILES:raise ValueError('Maximum profile count reached')
    candidates=[parse_candidate(primary)]
    if backup:candidates.append(parse_candidate(backup))
    ids=[identity(c) for c in candidates]
    if len(ids)!=len(set(ids)):raise ValueError('Use distinct dedicated UUIDs for primary and backup')
    other={identity(c) for p in rows if p['id']!=i for c in p['candidates']}
    if set(ids)&other:raise ValueError('Reverse identity is already assigned to another tunnel')
    # Avoid a second worker using the live legacy identity. Check only its UUID, never disclose it.
    legacy=Path('/etc/iranpro-reverse/xray.json')
    if legacy.is_file():
        try:
            if identity(read(legacy)) in ids:raise ValueError('Use a new dedicated UUID; legacy tunnel is left unchanged')
        except (KeyError,StopIteration,json.JSONDecodeError):pass
    stats,health=ports or ((existing['stats_port'],existing['health_port']) if existing else allocate(rows))
    return {'id':i,'name':name.strip(),'egress':egress,'desired':existing['desired'] if existing else False,'active_index':0,'stats_port':stats,'health_port':health,'candidates':candidates}

def validate(c):
    with tempfile.NamedTemporaryFile(dir=ROOT,suffix='.json') as t:
        t.write(json.dumps(c).encode());t.flush()
        p=run([str(XRAY),'run','-test','-c',t.name],timeout=15,check=False)
        if p.returncode:raise ValueError('Xray rejected the candidate; original config unchanged')

def make_peer(p):
    d=path(p['id']);f=d/'peer.json'
    if f.exists():return
    run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','825','-subj','/CN='+HOST,'-addext','subjectAltName=DNS:'+HOST,'-addext','extendedKeyUsage=serverAuth','-keyout',str(d/'relay.key'),'-out',str(d/'relay.crt')],timeout=20)
    (d/'relay.key').chmod(0o600);(d/'relay.crt').chmod(0o600)
    write(f,{'id':p['id'],'token':secrets.token_hex(32),'certificate':(d/'relay.crt').read_text(),'port':p['health_port']})

def runtime(i):
    try:return read(path(i)/'runtime.json')
    except (OSError,ValueError):return {}

def health(i):
    try:return read(Path('/var/lib/iranpro-tunnel-health-'+valid_id(i))/'health.json')
    except (OSError,ValueError):return {}

def rendered(p):
    tag,port=current_selection(p);return render(p,port,local_ips()),tag,port

def deploy(p,restart=False,verify=False):
    i=p['id'];d=path(i);d.mkdir(parents=True,exist_ok=True,mode=0o700)
    c,tag,port=rendered(p);validate(c)
    before=read(d/'xray.json') if (d/'xray.json').exists() else None
    changed=before!=c
    make_peer(p)
    if changed:write(d/'xray.json',c)
    was=active(i)
    try:
        if p['desired']:
            system('start',i,'health')
            if was and (changed or restart):system('restart',i)
            elif not was:system('start',i)
            if not active(i):raise RuntimeError('Reverse did not start')
            if verify and (changed or restart or not was):
                time.sleep(5)
                invocation=run(['/usr/bin/systemctl','show','--value','-p','InvocationID',svc(i)]).stdout.strip()
                logs=run(['/usr/bin/journalctl','-u',svc(i),'_SYSTEMD_INVOCATION_ID='+invocation,'--no-pager','-o','cat'],timeout=5,check=False).stdout
                if 'ML-KEM-768 handshake failed' in logs:raise ValueError('VLESS encryption key mismatch; import the current portal link')
                if not active(i):raise RuntimeError('Reverse did not stay active')
            if changed or restart or not was:
                state=runtime(i);state['config_started_at']=time.time();write(d/'runtime.json',state)
        elif was:system('stop',i)
    except Exception:
        if before is not None:write(d/'xray.json',before)
        else:(d/'xray.json').unlink(missing_ok=True)
        if was and before is not None:system('restart',i,check=False)
        else:
            system('stop',i,check=False);system('stop',i,'health',check=False)
        raise
    write(d/'profile.json',p)
    state=runtime(i);state.update(egress=tag,socks_port=port,error=None)
    write(d/'runtime.json',state)

def counters(p):
    try:
        r=run([str(XRAY),'api','statsquery',f'--server=127.0.0.1:{p["stats_port"]}','-pattern','outbound>>>reverse-public-egress>>>traffic>>>'],timeout=3)
        return {x['name'].rsplit('>>>',1)[-1]:int(x.get('value',0)) for x in json.loads(r.stdout).get('stat',[])}
    except (OSError,ValueError,subprocess.SubprocessError):return {}

def report(p,now=None):
    i=p['id'];now=time.time() if now is None else now;h=health(i);r=runtime(i);running=active(i)
    last=h.get('last_seen');verified=running and isinstance(last,(float,int)) and 0<=now-last<=35 and last>=r.get('config_started_at',0)
    s=settings(p['candidates'][p['active_index']])['settings']
    sample=h.get('rtt_samples',[])
    sample=[v for v in sample[-30:] if type(v) is int and 0<v<=60000] if isinstance(sample,list) else []
    p95=sorted(sample)[math.ceil(.95*len(sample))-1] if sample else None
    jitter=round(statistics.mean(abs(b-a) for a,b in zip(sample,sample[1:])),1) if len(sample)>1 else None
    return {'id':i,'name':p['name'],'desired':p['desired'],'running':running,'healthy':bool(verified),'health_state':'verified' if verified else 'stale' if last else 'unverified','last_seen':last,'rtt_ms':h.get('rtt_ms') if verified else None,'connect_ms':h.get('connect_ms') if verified else None,'p95_ms':p95,'jitter_ms':jitter,'probe_samples':len(sample),'dns_cache':True,'speed':h.get('speed'),'disconnects':h.get('disconnects',0),'transport':transport(p['candidates'][p['active_index']]),'domain':s['address'],'port':s['port'],'egress_mode':p['egress'],'egress':r.get('egress'),'error':r.get('error'),'backup':len(p['candidates'])>1,'active_index':p['active_index'],'traffic':counters(p) if running else {}}

def status_all():
    rows=manifests()
    with ThreadPoolExecutor(max_workers=8) as pool:
        profiles=list(pool.map(report,rows))
    try:
        xray,core=read(GENERATED/'xray.json'),read(GENERATED/'hiddify-core.json')
        choices=sorted(endpoints(xray,core));default=core.get('route',{}).get('final')
    except (OSError,ValueError,TypeError,KeyError):
        choices=[];default=None
    now=time.time()
    try:
        prior=read(STATUS);dt=now-prior['updated_at'];old={r['id']:r for r in prior['profiles']}
        if 2<=dt<=120:
            for row in profiles:
                previous=old.get(row['id'],{}).get('traffic',{})
                if row['running'] and old.get(row['id'],{}).get('running'):
                    rates={}
                    for key in ('uplink','downlink'):
                        a,b=previous.get(key),row['traffic'].get(key)
                        if type(a) is int and type(b) is int and b>=a:rates[key]=round((b-a)*8/dt/1e6,2)
                    row['live_mbps']=rates
    except (OSError,ValueError,TypeError,KeyError):pass
    return {'ok':True,'profiles':profiles,'available_egress':['direct']+[x for x in choices if x!='direct'],'default_egress':default,'updated_at':now,'network':network_v3.snapshot()}

def reconcile_one(p,now=None):
    now=time.time() if now is None else now;i=p['id'];d=path(i);state=runtime(i)
    if not p['desired']:return
    try:
        c,tag,port=rendered(p)
    except (ValueError,KeyError,OSError):
        # Fail closed if a regenerated config no longer points at selected Psiphon.
        # Do not send user traffic to the prior port which could now be reused.
        if active(i):system('stop',i)
        state.update(error='selected-egress-unavailable');write(d/'runtime.json',state);return
    old=read(d/'xray.json') if (d/'xray.json').exists() else None
    if old!=c or not active(i):
        deploy(p);state=runtime(i);state['last_recovery']=now;write(d/'runtime.json',state);return
    h=health(i);last=h.get('last_seen')
    if not isinstance(last,(float,int)):return # Missing agent is never interpreted as failure.
    if now-last<=35:
        if state.get('recovery_attempts'):
            state['recovery_attempts']=0;write(d/'runtime.json',state)
        return
    if now-state.get('last_recovery',0)<60:return
    attempts=state.get('recovery_attempts',0)
    if attempts>=1 and len(p['candidates'])>1:
        p=copy.deepcopy(p);p['active_index']=(p['active_index']+1)%len(p['candidates'])
    deploy(p,restart=True);state=runtime(i);state.update(last_recovery=now,recovery_attempts=attempts+1);write(d/'runtime.json',state)

def reconcile():
    for p in manifests():
        try:reconcile_one(p)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            s=runtime(p['id']);s['error']='reconcile-failed';write(path(p['id'])/'runtime.json',s)
    result=status_all();write(STATUS,result);return result

def execute(action,i='',name='',primary='',backup='',egress='default'):
    if action=='list':return status_all()
    if action=='reconcile':return reconcile()
    if action=='save':
        if re.fullmatch(r'p[a-f0-9]{16}-(ws|h2|h3)',i) and (path(i)/'profile.json').exists():
            raise ValueError('Invalid pairing lane: edit egress instead')
        p=create_profile(i,name,primary,backup,egress,manifests());deploy(p,verify=True);return status_all()
    p=profile(i)
    if action=='start':p['desired']=True;deploy(p,verify=True)
    elif action=='stop':p['desired']=False;write(path(i)/'profile.json',p);system('stop',i);system('stop',i,'health')
    elif action=='archive':
        if p['desired'] or active(i) or active(i,'health'):raise ValueError('Stop the tunnel before archiving')
        archive=ROOT/'archive';archive.mkdir(mode=0o700,exist_ok=True)
        os.rename(path(i),archive/(i+'-'+str(time.time_ns())))
    elif action=='egress':
        if not isinstance(egress,str) or not SELECT.fullmatch(egress):raise ValueError('Invalid selected outbound tag')
        p['egress']=egress;deploy(p,verify=True)
    elif action=='switch':
        if len(p['candidates'])<2:raise ValueError('No configured backup')
        p['active_index']=(p['active_index']+1)%len(p['candidates']);deploy(p,verify=True)
    elif action=='speed':
        if not report(p)['healthy']:raise ValueError('Wait for a verified Iran health probe')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(3);s.connect('/run/iranpro-tunnel-health-'+i+'/control.sock');s.sendall(b'S');r=json.load(s.makefile('r'))
        if r.get('error'):raise ValueError('Speed test is rate limited')
    elif action=='peer-package':return read(path(i)/'peer.json')
    else:raise ValueError('Unknown action')
    return status_all()

def paired_egress(i,egress):
    # Pair API always locks pair.lock before control.lock. Keep that order.
    match=re.fullmatch(r'(p[a-f0-9]{16})-(ws|h2|h3)',i)
    if not match:return None
    d=ROOT/'pairs';f=d/(match[1]+'.json')
    if not f.is_file():return None
    with open(d/'pair.lock','a') as pair_lock:
        fcntl.flock(pair_lock,fcntl.LOCK_EX)
        pair=read(f)
        if pair.get('revoked') or match[2] not in pair['lanes']:
            raise ValueError('Invalid pairing lane')
        with open(ROOT/'control.lock','a') as control:
            fcntl.flock(control,fcntl.LOCK_EX)
            tag,_=current_selection({'egress':egress})
            previous=[]
            for mode in pair['lanes']:
                if mode not in ('ws','h2','h3'):raise ValueError('Invalid pairing lane')
                lane=match[1]+'-'+mode
                if (path(lane)/'profile.json').exists():previous.append(profile(lane))
            if not any(p['id']==i for p in previous):raise ValueError('Invalid pairing lane')
            changes=[]
            for old in previous:
                new=copy.deepcopy(old);new['egress']=tag
                validate(rendered(new)[0]);changes.append((old,new))
            # Quiesce all lanes before changing the shared exit: never run
            # old and new exits concurrently for the same pairing.
            attempted=[]
            try:
                for old,new in changes:
                    attempted.append(old)
                    if active(old['id']):system('stop',old['id'])
                for old,new in changes:deploy(new,verify=True)
                pair['egress']=tag;write(f,pair)
            except Exception:
                for old in attempted:system('stop',old['id'],check=False)
                for old in reversed(attempted):
                    try:deploy(old,verify=True)
                    except Exception:
                        system('stop',old['id'],check=False)
                raise
            result=status_all();write(STATUS,result);return result

def locked(action,**kwargs):
    ROOT.mkdir(mode=0o700,exist_ok=True);BASE.mkdir(mode=0o700,exist_ok=True)
    if action=='egress':
        i=valid_id(kwargs.get('i'));egress=kwargs.get('egress','default')
        if not isinstance(egress,str) or not SELECT.fullmatch(egress):raise ValueError('Invalid selected outbound tag')
        result=paired_egress(i,egress)
        if result is not None:return result
    with open(ROOT/'control.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        result=execute(action,**kwargs)
        if isinstance(result,dict) and 'profiles' in result:write(STATUS,result)
        return result

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser();p.add_argument('action',choices=('list','save','start','stop','switch','speed','egress','archive','peer-package','reconcile'));p.add_argument('id',nargs='?');p.add_argument('--name');p.add_argument('--egress',default='default');p.add_argument('--backup',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:p.exit(1,'Run as root\n')
    try:
        kw={'i':a.id or ''}
        if a.action=='egress':kw['egress']=a.egress
        if a.action=='save':kw.update(name=a.name or a.id,primary=getpass.getpass('Dedicated VLESS link: '),backup=getpass.getpass('Dedicated backup VLESS link: ') if a.backup else '',egress=a.egress)
        print(json.dumps(locked(a.action,**kw),indent=2))
    except (OSError,KeyError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        msg=str(e) if type(e) is ValueError and str(e).startswith(('Invalid','Paste','Use','Set','No','Selected','Maximum','Reverse','Xray','Wait','Speed','Unknown','VLESS','Stop')) else 'Tunnel operation failed; no secrets printed'
        p.exit(1,msg+'\n')

if __name__=='__main__':main()

