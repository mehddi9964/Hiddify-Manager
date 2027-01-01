"""Read-only host diagnostics and explicitly opted-in, reversible TCP BBR.

Never changes link MTU, qdisc or global DNS. This is an application-layer
tunnel, not a dedicated network interface. MTU observations are diagnostic.
"""
import argparse, fcntl, json, os
from pathlib import Path

TCP=Path('/proc/sys/net/ipv4/tcp_congestion_control')
AVAILABLE=Path('/proc/sys/net/ipv4/tcp_available_congestion_control')
STATE=Path('/var/lib/iranpro-v3')
def text(p):
    try:return Path(p).read_text().strip()
    except OSError:return None

def snapshot():
    mem={}
    for line in (text('/proc/meminfo') or '').splitlines():
        k,_,v=line.partition(':')
        if k in ('MemTotal','MemAvailable'):
            try:mem[k]=int(v.split()[0])
            except (ValueError,IndexError):pass
    interfaces=[]
    try:
        for i in sorted(Path('/sys/class/net').iterdir()):
            if i.name=='lo' or text(i/'operstate') not in ('up','unknown'):continue
            mtu=text(i/'mtu')
            if mtu and mtu.isdigit():interfaces.append({'interface':i.name,'mtu':int(mtu)})
            if len(interfaces)>=12:break
    except OSError:pass
    try:load=round(os.getloadavg()[0],2)
    except OSError:load=None
    return {'tcp_cc':text(TCP),'available_cc':(text(AVAILABLE) or '').split(),
            'default_qdisc':text('/proc/sys/net/core/default_qdisc'),
            'load_1m':load,'cpu_count':os.cpu_count(),'memory_total_kib':mem.get('MemTotal'),
            'memory_available_kib':mem.get('MemAvailable'),'interfaces':interfaces,
            'mtu_auto':False}

def change(action,confirm):
    if os.geteuid()!=0 or not confirm:raise SystemExit('Root and --confirm-global are required; this affects new TCP sockets system-wide.')
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
    file=STATE/'tcp-cc.json'
    with open(STATE/'lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        current=text(TCP);available=(text(AVAILABLE) or '').split()
        if not current or current not in available:raise SystemExit('Cannot verify current congestion control')
        if action=='bbr':
            if 'bbr' not in available:raise SystemExit('BBR is not available in this kernel; no change')
            if file.exists():raise SystemExit('Existing BBR trial backup; restore first')
            if current=='bbr':return
            with open(file,'x') as out:json.dump({'previous':current},out)
            os.chmod(file,0o600)
            try:
                TCP.write_text('bbr\n')
                if text(TCP)!='bbr':raise OSError('BBR did not take effect')
            except BaseException:
                if text(TCP)==current:file.unlink(missing_ok=True)
                raise
        elif action=='restore':
            previous=json.loads(file.read_text())['previous']
            if current!='bbr' or previous not in available:raise SystemExit('TCP setting changed outside trial; review manually')
            TCP.write_text(previous+'\n')
            if text(TCP)!=previous:raise OSError('Restore failed')
            file.unlink()

if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=('report','bbr','restore'))
    p.add_argument('--confirm-global',action='store_true')
    a=p.parse_args()
    if a.action!='report':change(a.action,a.confirm_global)
    print(json.dumps(snapshot()))
