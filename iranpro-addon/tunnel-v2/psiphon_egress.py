"""Select an existing local Hiddify Psiphon egress; do not start a second Psiphon."""
import argparse
import copy
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from config import TAG

BASE = Path('/etc/iranpro-reverse')
FILE = BASE / 'xray.json'
SELECTION = BASE / 'egress.json'
GENERATED = Path('/opt/hiddify-manager/generated')
ASSETS = '/opt/hiddify-manager/services/xray/bin'
UNIT = 'iranpro-reverse.service'
EGRESS = 'reverse-public-egress'
GUARD = 'iranpro-psiphon-guard-'


def read(path):
    return json.loads(path.read_text())


def endpoints(xray, core):
    """Match both generated configs: SOCKS listener -> actual Psiphon outbound.
    Ignore direct/custom remote proxies, aliases, ambiguous and authenticated listeners.
    """
    psiphon = {o['tag'] for o in core.get('outbounds', [])
               if o.get('type') == 'psiphon' and isinstance(o.get('tag'), str)}
    listeners = {}
    for rule in core.get('route', {}).get('rules', []):
        if rule.get('outbound') not in psiphon or set(rule) - {'inbound', 'outbound', 'action'}:
            continue
        if rule.get('action', 'route') != 'route':
            continue
        tags = rule.get('inbound', [])
        if isinstance(tags, str):
            tags = [tags]
        for i in core.get('inbounds', []):
            p = i.get('listen_port')
            if i.get('tag') in tags and i.get('type') == 'socks' and i.get('listen') == '127.0.0.1' and not i.get('users') and type(p) is int and 1 <= p <= 65535:
                listeners.setdefault(p, set()).add(rule['outbound'])
    result = {}
    for o in xray.get('outbounds', []):
        tag, s = o.get('tag'), o.get('settings', {})
        if o.get('protocol') != 'socks' or not isinstance(tag, str) or not isinstance(s, dict):
            continue
        if 'servers' in s:
            if not isinstance(s['servers'], list) or len(s['servers']) != 1:
                continue
            s = s['servers'][0]
        p = s.get('port')
        if s.get('address') != '127.0.0.1' or s.get('user') or s.get('pass') or s.get('users') or type(p) is not int:
            continue
        if len(listeners.get(p, set())) == 1:
            result[tag] = p
    return result


def available():
    return endpoints(read(GENERATED / 'xray.json'), read(GENERATED / 'hiddify-core.json'))


def configure(c, port):
    """Only redirect ordinary reverse payload; keep portal and stats untouched.
    Psiphon is TCP-only. Do not leak UDP traffic to direct Internet.
    """
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Invalid Psiphon SOCKS port')
    c = copy.deepcopy(c)
    o = [o for o in c['outbounds'] if o.get('tag') == EGRESS]
    if len(o) != 1:
        raise ValueError('Missing unique reverse egress')
    egress = o[0]
    rules = c['routing']['rules']
    old = [r for r in rules if r.get('ruleTag', '').startswith(GUARD)]
    if old:
        ips = next((r['ip'] for r in old if r.get('ruleTag') == GUARD + 'private'), None)
    else:
        if egress.get('protocol') != 'freedom':
            raise ValueError('Unknown reverse egress; refusing to replace it')
        firewall = egress.get('settings', {}).get('firewall') or egress.get('settings', {}).get('finalRules', [])
        ips = next((r.get('ip') for r in firewall if r.get('action') == 'block' and r.get('ip')), None)
    if not ips or 'geoip:private' not in ips:
        raise ValueError('Missing reverse private-network guard')
    rules = [r for r in rules if not r.get('ruleTag', '').startswith(GUARD)]
    match = [i for i, r in enumerate(rules) if r.get('inboundTag') == [TAG] and r.get('outboundTag') == EGRESS]
    if len(match) != 1 or not any(o.get('tag') == 'deny' and o.get('protocol') == 'blackhole' for o in c['outbounds']):
        raise ValueError('Missing unique reverse payload route or deny outbound')
    index = match[0]
    # Routing resolves domains for the IP rule, and the SOCKS outbound uses a
    # forced IP target. Keep the previous public-egress tag for native stats.
    c['routing']['domainStrategy'] = 'IPOnDemand'
    rules[index]['network'] = 'tcp'
    rules[index:index] = [
        {'type': 'field', 'ruleTag': GUARD + 'private', 'inboundTag': [TAG], 'ip': ips, 'outboundTag': 'deny'},
        {'type': 'field', 'ruleTag': GUARD + 'smtp', 'inboundTag': [TAG], 'network': 'tcp', 'port': '25,465,587', 'outboundTag': 'deny'},
        {'type': 'field', 'ruleTag': GUARD + 'udp', 'inboundTag': [TAG], 'network': 'udp', 'outboundTag': 'deny'},
    ]
    c['routing']['rules'] = rules
    egress.clear()
    egress.update(tag=EGRESS, protocol='socks', targetStrategy='ForceIP', settings={'address': '127.0.0.1', 'port': port})
    return c


def apply_saved(c):
    if not SELECTION.is_file():
        return c
    tag = read(SELECTION)['tag']
    port = available().get(tag)
    if port is None:
        raise ValueError('Choose an available Psiphon outbound; saved selection is missing')
    return configure(c, port)


def system(*args, check=True, timeout=25):
    return subprocess.run(['/usr/bin/systemctl', '--no-pager', *args], capture_output=True,
                          check=check, text=True, timeout=timeout).stdout.strip()


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        temp = Path(f.name)
    try:
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def encoded(c):
    return (json.dumps(c, indent=2) + '\n').encode()


def check_handshake():
    invocation = system('show', UNIT, '-p', 'InvocationID', '--value')
    if not invocation or invocation == '0' * 32:
        return
    p = subprocess.run(['/usr/bin/journalctl', '-u', UNIT, '_SYSTEMD_INVOCATION_ID=' + invocation,
                        '--no-pager', '-o', 'cat'], check=False, capture_output=True, text=True, timeout=5)
    if 'ML-KEM-768 handshake failed' in p.stdout:
        raise ValueError('VLESS encryption handshake failed; check the current portal link')


def deploy(tag):
    port = available().get(tag)
    if port is None:
        raise ValueError('Choose a listed Psiphon outbound')
    with open(BASE / 'control.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if system('is-active', UNIT, check=False) != 'active':
            raise ValueError('Start the working reverse service first')
        # Test the selected real SOCKS endpoint, before touching the bridge.
        p = subprocess.run(['curl', '-fsS', '--noproxy', '', '--proxy', f'socks5h://127.0.0.1:{port}',
                            '--max-time', '20', 'https://api.ipify.org'], capture_output=True, text=True, timeout=23)
        if p.returncode:
            raise ValueError('Selected Psiphon endpoint failed its HTTPS egress test; no change made')
        ip = ipaddress.ip_address(p.stdout.strip())
        if not ip.is_global:
            raise ValueError('Selected Psiphon endpoint did not return a public IP')
        before = FILE.read_bytes()
        c = configure(json.loads(before), port)
        pid = int(system('show', UNIT, '-p', 'MainPID', '--value'))
        if pid <= 0:
            raise ValueError('Reverse process is unavailable')
        with tempfile.NamedTemporaryFile(dir=BASE, suffix='.json') as f:
            f.write(encoded(c)); f.flush()
            subprocess.run([f'/proc/{pid}/exe', 'run', '-test', '-c', f.name],
                           env=dict(os.environ, XRAY_LOCATION_ASSET=ASSETS), check=True,
                           capture_output=True, timeout=15)
        backup = BASE / ('xray-before-psiphon-' + str(time.time_ns()) + '.json')
        atomic(backup, before)
        try:
            atomic(FILE, encoded(c))
            system('restart', UNIT)
            time.sleep(6)
            if system('is-active', UNIT, check=False) != 'active':
                raise ValueError('Reverse failed to start')
            check_handshake()
            atomic(SELECTION, encoded({'tag': tag}))
        except Exception:
            atomic(FILE, before)
            system('restart', UNIT, check=False)
            raise
        print(json.dumps({'selected': tag, 'socks_port': port, 'psiphon_exit_ip': str(ip),
                          'reverse_active': True, 'backup': str(backup), 'end_to_end_verified': False}, indent=2))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    a = p.add_mutually_exclusive_group(required=True)
    a.add_argument('--list', action='store_true')
    a.add_argument('--tag')
    args = p.parse_args()
    try:
        if args.list:
            print(json.dumps(available(), indent=2))
        else:
            if os.geteuid() != 0:
                raise ValueError('Run as root')
            deploy(args.tag)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        # Never include exception text that could contain config or credentials.
        msg = str(exc) if type(exc) is ValueError and str(exc).startswith(('Choose', 'Start', 'Selected', 'Reverse', 'Missing', 'Unknown', 'Invalid', 'Run', 'VLESS')) else 'Psiphon setup failed; inspect local service status. No secrets printed.'
        p.exit(1, msg + '\n')


if __name__ == '__main__':
    main()
