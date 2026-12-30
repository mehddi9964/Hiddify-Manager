"""Authenticated binary WS carrier for the two SSH reverse sessions.

Public port 80 is clear HTTP. No reusable token is sent on the wire;
SSH separately authenticates and encrypts the byte stream.
"""
import argparse
import asyncio
import contextlib
import hmac
import http
import json
import re
import secrets
import sys
from pathlib import Path
from websockets.legacy.client import connect
from websockets.legacy.server import serve
from websockets.exceptions import ConnectionClosed, WebSocketException

PATH = "/iranpro-panel-bond/v1"
HEALTH = "/iranpro-panel-bond/health"
CONTEXT = b"IranPro-panel-bond-WS80-v1\x00"
CHUNK = 32768
ORIGIN_PORT = 2082
SSH_PORT = 19450
OPTIONS = dict(compression=None, max_size=CHUNK, max_queue=8,
               read_limit=65536, write_limit=65536, ping_interval=20,
               ping_timeout=20, close_timeout=2, open_timeout=6)


def domain(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value
    ):
        raise ValueError("invalid hostname")
    return value


def proof(key, challenge):
    return hmac.digest(key, CONTEXT + challenge, "sha256")


async def close_writer(w):
    w.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(w.wait_closed(), 2)


async def bridge(ws, reader, writer):
    async def upstream():
        while data := await reader.read(CHUNK):
            await ws.send(data)
    async def downstream():
        async for data in ws:
            if not isinstance(data, bytes):
                raise ValueError("binary only")
            writer.write(data)
            await asyncio.wait_for(writer.drain(), 15)
    tasks = [asyncio.create_task(upstream()), asyncio.create_task(downstream())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            t.result()
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class Gateway:
    def __init__(self, host, key, ssh_port=SSH_PORT, limit=4):
        self.host = domain(host)
        if len(key) != 32:
            raise ValueError("key length")
        self.key = key
        self.ssh_port = ssh_port
        self.limit = limit
        self.active = 0

    async def check(self, path, headers):
        # The public Origin Rule selects exactly this hostname. Never trust a
        # claimed Cloudflare header as authentication.
        hosts = headers.get_all("Host")
        if len(hosts) != 1 or hosts[0].lower() not in (self.host, self.host + ":80", self.host + ":2082"):
            return http.HTTPStatus.NOT_FOUND, [], b"Not found\n"
        if path == HEALTH:
            return http.HTTPStatus.OK, [("Cache-Control", "no-store")], b"ok\n"
        if path != PATH:
            return http.HTTPStatus.NOT_FOUND, [], b"Not found\n"
        if self.active >= self.limit:
            return http.HTTPStatus.SERVICE_UNAVAILABLE, [], b"Busy\n"
        return None

    async def handle(self, ws):
        if self.active >= self.limit:
            await ws.close(code=1013)
            return
        self.active += 1
        writer = None
        try:
            challenge = secrets.token_bytes(32)
            await ws.send(challenge)
            answer = await asyncio.wait_for(ws.recv(), 5)
            if not isinstance(answer, bytes) or not hmac.compare_digest(answer, proof(self.key, challenge)):
                await ws.close(code=1008)
                return
            # This can reach only the dedicated forwarding-only sshd.
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self.ssh_port, limit=65536), 4)
            await ws.send(b"OK")
            await bridge(ws, reader, writer)
        except (OSError, ValueError, TimeoutError, WebSocketException):
            pass
        finally:
            self.active -= 1
            if writer:
                await close_writer(writer)

    async def listen(self, address="0.0.0.0", port=ORIGIN_PORT):
        return await serve(self.handle, address, port,
                           process_request=self.check, server_header=None, **OPTIONS)


class NoRedirect(connect):
    def handle_redirect(self, uri):
        # Never silently fall back to HTTPS: this carrier is port 80 only.
        raise ValueError("unexpected HTTP redirect")


async def client(uri, key, reader, writer, **kwargs):
    if len(key) != 32:
        raise ValueError("key length")
    async with NoRedirect(uri, **OPTIONS, **kwargs) as ws:
        challenge = await asyncio.wait_for(ws.recv(), 5)
        if not isinstance(challenge, bytes) or len(challenge) != 32:
            raise ValueError("invalid gateway challenge")
        await ws.send(proof(key, challenge))
        if await asyncio.wait_for(ws.recv(), 5) != b"OK":
            raise ValueError("gateway rejected")
        await bridge(ws, reader, writer)


async def stdio_client(host, key):
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=65536)
    rt, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    wt, proto = await loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout.buffer)
    writer = asyncio.StreamWriter(wt, proto, None, loop)
    try:
        await client("ws://" + host + ":80" + PATH, key, reader, writer)
    finally:
        rt.close()
        wt.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("gateway", "client"))
    parser.add_argument("credentials")
    args = parser.parse_args()
    settings = json.loads((Path(args.credentials) / "peer.json").read_text())
    host = domain(settings["cf_domain"])
    key = bytes.fromhex(settings["cf_key"])
    if args.role == "gateway":
        gateway = Gateway(host, key)
        async with await gateway.listen() as server:
            print("Panel Bond Cloudflare WS gateway on :2082", flush=True)
            await server.serve_forever()
    else:
        await stdio_client(host, key)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (OSError, ValueError, TimeoutError, WebSocketException):
        print("Cloudflare WS carrier failed", file=sys.stderr)
        sys.exit(1)
