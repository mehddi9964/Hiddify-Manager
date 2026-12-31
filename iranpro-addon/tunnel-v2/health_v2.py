#!/usr/bin/env python3
"""Run a dedicated authenticated probe per tunnel; no public listener."""
import argparse, asyncio, json, ssl
from pathlib import Path
import monitor

monitor.SPEED_BYTES = 8 * 1024 * 1024

async def expiry(m):
    while True:
        m.expire()
        await asyncio.sleep(2)

async def main(a):
    c=Path(a.credentials)
    cfg=json.loads((c/'peer.json').read_text())
    token=bytes.fromhex(cfg['token'])
    if len(token)!=32:raise ValueError('Invalid probe token')
    if a.role=='peer':
        if not 1<=a.socks_port<=65535:raise ValueError('Invalid SOCKS port')
        ctx=ssl.create_default_context(cadata=cfg['certificate'])
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        while True:
            try:await monitor.probe(token,ctx,a.socks_port)
            except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):pass
            await asyncio.sleep(monitor.INTERVAL)
    else:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(c/'relay.crt',c/'relay.key')
        m=monitor.Monitor(token,Path(a.state)/'health.json')
        port=cfg['port']
        if not 25000<=port<26000:raise ValueError('Invalid health port')
        server=await asyncio.start_server(m.handle,'127.0.0.1',port,ssl=ctx,ssl_handshake_timeout=5)
        path=Path(a.runtime)/'control.sock';path.unlink(missing_ok=True)
        control=await asyncio.start_unix_server(m.control,str(path));path.chmod(0o600)
        async with server,control:
            await asyncio.gather(server.serve_forever(),control.serve_forever(),expiry(m))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('role',choices=('server','peer'));p.add_argument('credentials')
    p.add_argument('--state');p.add_argument('--runtime');p.add_argument('--socks-port',type=int,default=18450)
    asyncio.run(main(p.parse_args()))
