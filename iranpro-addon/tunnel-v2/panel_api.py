#!/usr/bin/env python3
"""Narrow JSON stdin adapter for the already installed root-only Reverse helper.
No shell, arbitrary executables, config paths, or access to legacy state.
"""
import json, os, sys
import manager

FIELDS={
    'v2-status':{'action'}, 'v2-save':{'action','id','name','primary','backup','egress'},
    'v2-start':{'action','id'},'v2-stop':{'action','id'},
    'v2-egress':{'action','id','egress'},'v2-switch':{'action','id'},
    'v2-speed':{'action','id'},'v2-archive':{'action','id'},'v2-peer-package':{'action','id'},
}
LIMIT=16384

def handle(req):
    if isinstance(req,dict) and isinstance(req.get('action'),str) and req['action'].startswith('v2-pair-'):
        import pair_api
        if any(not isinstance(v,str) for v in req.values()):raise ValueError('Invalid pairing fields')
        return pair_api.handle(req)
    if not isinstance(req,dict) or not isinstance(req.get('action'),str) or req['action'] not in FIELDS:raise ValueError('Invalid request')
    action=req['action']
    if set(req)-FIELDS[action] or any(not isinstance(v,str) for v in req.values()):raise ValueError('Invalid request fields')
    if action=='v2-status':
        # Reconciliation writes the root-only snapshot atomically. Never expose
        # peer tokens or links in ordinary status. No lock/contention on polls.
        try:
            result=manager.read(manager.STATUS)
            if not isinstance(result,dict) or 'profiles' not in result:raise ValueError
            # Explicitly keep only the fields produced by status_all.
            return {k:result[k] for k in ('ok','profiles','available_egress','default_egress','updated_at','network') if k in result}
        except (OSError,ValueError):return manager.locked('list')
    i=manager.valid_id(req.get('id'))
    if action=='v2-save':
        if not 1<=len(req.get('primary',''))<=4096 or len(req.get('backup',''))>4096:raise ValueError('Invalid VLESS link length')
        return manager.locked('save',i=i,name=req.get('name',''),primary=req['primary'],backup=req.get('backup',''),egress=req.get('egress','default'))
    if action=='v2-peer-package':return {'ok':True,'peer_package':manager.locked('peer-package',i=i)}
    if action=='v2-egress':return manager.locked('egress',i=i,egress=req.get('egress','default'))
    return manager.locked(action.removeprefix('v2-'),i=i)

def main():
    os.umask(0o077)
    try:
        if os.geteuid()!=0 or len(sys.argv)!=1:raise ValueError('Invalid invocation')
        data=sys.stdin.buffer.read(LIMIT+1)
        if len(data)>LIMIT:raise ValueError('Invalid request size')
        result=handle(json.loads(data))
        print(json.dumps(result,ensure_ascii=True))
    except ValueError as exc:
        # Never echo credential-bearing parser or OS error text.
        msg=str(exc)
        safe=('Invalid request','Invalid tunnel ID','Invalid display name','Invalid selected outbound tag','Invalid VLESS link length','Maximum profile count reached','Use distinct dedicated UUIDs','Use a new dedicated UUID','Reverse identity is already assigned','Selected Hiddify outbound is not','Xray rejected the candidate','VLESS encryption key mismatch','No configured backup','Wait for a verified Iran health probe','Speed test is rate limited','Stop the tunnel before archiving','Invalid pairing','Use a public Iran','Pairing ports','Use different WS','Pairing capacity','Pairing lane','Pairing ports','Link does not match')
        print(json.dumps({'ok':False,'error':msg if msg.startswith(safe) else 'Invalid VLESS link or request'}))
    except Exception:
        print(json.dumps({'ok':False,'error':'Tunnel operation failed; check the local journal'}))

if __name__=='__main__':main()

