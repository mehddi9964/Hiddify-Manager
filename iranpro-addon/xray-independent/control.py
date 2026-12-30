#!/usr/bin/python3 -I
"""Fixed CLI for the independent Xray only. Never invokes Hiddify Apply."""
import fcntl
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import uuid

BASE = pathlib.Path("/etc/iranpro-xray")
ACTIVE = BASE / "config.json"
BACKUP = BASE / "previous.json"
CORE = "/usr/local/libexec/iranpro-xray/xray"
UNIT = "iranpro-xray.service"
LIMIT = 512 * 1024
DEFAULT = {"log": {"loglevel": "warning", "access": "none"},
           "inbounds": [], "outbounds": [{"tag": "blocked", "protocol": "blackhole"},
                                          {"tag": "direct", "protocol": "freedom"}]}
# These fields permit privileged host integration or exported control interfaces.
FORBIDDEN_KEYS = {"env", "api", "metrics", "tun", "tproxy", "interface",
                  "reuseport", "routingScript", "luaScript", "lua",
                  "proxyProtocol", "acceptProxyProtocol", "certificateFile",
                  "keyFile", "keyLog", "external", "configFile"}


def run(args, timeout=15):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                          stdin=subprocess.DEVNULL, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def write_config(path, value):
    fd, temp = tempfile.mkstemp(dir=BASE, prefix=".config-")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump(value, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def load(path):
    return json.loads(path.read_text()) if path.exists() else None


def state():
    return run(["systemctl", "is-active", UNIT]).stdout.strip()


def check_config(config):
    if not isinstance(config, dict):
        raise ValueError("Config must be a JSON object")
    if len(json.dumps(config, allow_nan=False).encode()) > LIMIT:
        raise ValueError("Config too large")
    def scan(value, depth=0):
        if depth > 30:
            raise ValueError("JSON too deeply nested")
        if isinstance(value, dict):
            for key, item in value.items():
                if key.lower() in {k.lower() for k in FORBIDDEN_KEYS}:
                    raise ValueError("Host/control integration is not allowed: " + key)
                scan(item, depth + 1)
        elif isinstance(value, list):
            for item in value:
                scan(item, depth + 1)
    scan(config)
    allowed = {"log", "dns", "routing", "policy", "inbounds", "outbounds",
               "stats", "fakedns", "observatory", "burstObservatory", "reverse",
               "geodata", "version", "transport"}
    if set(config) - allowed:
        raise ValueError("Unsupported top-level Xray configuration section")
    inbounds = config.get("inbounds", [])
    outbounds = config.get("outbounds", [])
    if not isinstance(inbounds, list) or not isinstance(outbounds, list) or not outbounds:
        raise ValueError("Expected inbound and nonempty outbound arrays")
    if len(inbounds) > 16 or len(outbounds) > 64:
        raise ValueError("Independent core limit: 16 inbounds, 64 outbounds")
    tags, ports = set(), set()
    for entry in inbounds + outbounds:
        if not isinstance(entry, dict):
            raise ValueError("Invalid inbound/outbound")
        tag = entry.get("tag")
        if not isinstance(tag, str) or not tag or len(tag) > 128 or tag in tags:
            raise ValueError("Inbound/outbound tags must be unique nonempty strings")
        tags.add(tag)
    for entry in inbounds:
        port = entry.get("port")
        if type(port) is not int or not 20000 <= port <= 20999:
            raise ValueError("Independent inbound port must be an integer in 20000–20999")
        if port in ports:
            raise ValueError("Duplicate inbound port")
        ports.add(port)
        if entry.get("listen", "0.0.0.0") not in ("0.0.0.0", "::"):
            raise ValueError("Only wildcard IP listeners are allowed; no Unix sockets")
        if entry.get("protocol") not in ("vless", "vmess", "trojan", "shadowsocks"):
            raise ValueError("Only authenticated proxy inbounds allowed")
        settings = entry.get("settings", {})
        if not isinstance(settings, dict):
            raise ValueError("Invalid inbound settings")
        clients = settings.get("clients", [])
        if entry["protocol"] != "shadowsocks" and not clients:
            raise ValueError("Inbound requires authenticated clients")
        if entry["protocol"] == "shadowsocks" and not (settings.get("password") or clients):
            raise ValueError("Shadowsocks requires authentication")
    log = config.get("log", {})
    if not isinstance(log, dict) or any(log.get(k, "") not in ("", "none") for k in ("access", "error")):
        raise ValueError("Log output must be journal (empty) or none")
    return ports


def validate(config):
    ports = check_config(config)
    # A transient sandbox validates the candidate without listening or networking.
    with tempfile.TemporaryDirectory(dir=BASE, prefix="validate-") as directory:
        path = pathlib.Path(directory) / "config.json"
        write_config(path, config)
        args = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                "--property=User=iranpro-xray", "--property=Group=iranpro-xray",
                "--property=PrivateNetwork=yes", "--property=PrivateTmp=yes",
                "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
                "--property=PrivateDevices=yes", "--property=NoNewPrivileges=yes",
                "--property=CapabilityBoundingSet=", "--property=RestrictNamespaces=yes",
                "--property=InaccessiblePaths=-/opt -/var/lib -/var/log -/etc/iranpro-xray",
                "--property=MemoryMax=256M", "--property=CPUQuota=50%",
                "--property=TasksMax=64", "--property=RuntimeMaxSec=12",
                "--property=LoadCredential=config.json:" + str(path),
                "--setenv=XRAY_LOCATION_ASSET=/usr/local/libexec/iranpro-xray",
                CORE, "run", "-test", "-c", "/run/credentials/"]
        # Explicit transient unit gives the credential path without a shell.
        import uuid
        name = "iranpro-xray-check-" + uuid.uuid4().hex
        args.insert(1, "--unit=" + name)
        args[-1] = "/run/credentials/" + name + ".service/config.json"
        result = run(args, timeout=18)
        if result.returncode:
            # Native error can contain UUIDs/keys. Only return bounded and redacted generic status.
            raise ValueError("Xray rejected the configuration (native sandbox test failed)")
    return ports


def test_outbound(config, tag):
    check_config(config)
    matches = [o for o in config["outbounds"] if o.get("tag") == tag]
    if len(matches) != 1 or matches[0].get("settings", {}).get("reverse"):
        raise ValueError("Select an ordinary outbound; Reverse needs a request from its peer")
    # Only the selected outbound is tested. No copied production inbounds, API,
    # routes, observatory or reverse sessions are allowed into the test process.
    candidate = {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [{"tag": "probe", "listen": "/tmp/iranpro-test.sock",
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": matches,
        "routing": {"rules": [{"type": "field", "inboundTag": ["probe"], "outboundTag": tag}]},
    }
    if "dns" in config:
        candidate["dns"] = config["dns"]
    with tempfile.TemporaryDirectory(dir=BASE, prefix="probe-") as directory:
        path = pathlib.Path(directory) / "config.json"
        write_config(path, candidate)
        name = "iranpro-xray-probe-" + uuid.uuid4().hex
        result = run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                      "--unit=" + name, "--property=User=iranpro-xray",
                      "--property=Group=iranpro-xray",
                      "--property=PrivateTmp=yes", "--property=ProtectSystem=strict",
                      "--property=ProtectHome=yes", "--property=PrivateDevices=yes",
                      "--property=NoNewPrivileges=yes", "--property=CapabilityBoundingSet=",
                      "--property=RestrictNamespaces=yes",
                      "--property=InaccessiblePaths=-/opt -/var/lib -/var/log -/etc/iranpro-xray -/etc/iranpro-reverse -/run/mysqld -/run/redis -/run/systemd/private",
                      "--property=RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                      "--property=IPAddressDeny=localhost 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10",
                      "--property=BindReadOnlyPaths=/usr/local/libexec/iranpro-xray/resolv.conf:/etc/resolv.conf",
                      "--property=MemoryMax=256M", "--property=CPUQuota=50%",
                      "--property=TasksMax=64", "--property=RuntimeMaxSec=22",
                      "--property=LoadCredential=config.json:" + str(path),
                      "--setenv=XRAY_LOCATION_ASSET=/usr/local/libexec/iranpro-xray",
                      "--setenv=GODEBUG=netdns=go",
                      "/usr/bin/python3", "-I", "/usr/local/libexec/iranpro-xray/probe.py"], timeout=25)
        if result.returncode:
            raise ValueError("Independent probe could not run")
        return json.loads(result.stdout)


def occupied(ports):
    if not ports:
        return set()
    result = run(["ss", "-H", "-lntu"])
    if result.returncode:
        raise ValueError("Could not check listening ports")
    found = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 5:
            tail = fields[4].rsplit(":", 1)[-1]
            if tail.isdigit() and int(tail) in ports:
                found.add(int(tail))
    return found


def start(config):
    ports = validate(config)
    if occupied(ports):
        raise ValueError("Inbound port is already in use; no other services were changed")
    result = run(["systemctl", "start", UNIT])
    if result.returncode:
        raise ValueError("Independent Xray could not start")
    for _ in range(5):
        time.sleep(0.5)
        if state() != "active":
            raise ValueError("Independent Xray exited during startup")


def stop():
    if run(["systemctl", "stop", UNIT]).returncode:
        raise ValueError("Could not stop independent Xray")


def replace(config):
    validate(config)
    old = load(ACTIVE)
    running = state() == "active"
    # Applying an active independent config requires a deliberate UI confirmation.
    # Only this unit is stopped. Roll back on any bind/start error.
    old_ports = check_config(old) if running and old is not None else set()
    if occupied(check_config(config) - old_ports):
        raise ValueError("New inbound port is already in use")
    if running:
        stop()
    try:
        if occupied(check_config(config)):
            raise ValueError("Inbound port is already in use")
        write_config(ACTIVE, config)
        if running:
            start(config)
    except Exception:
        if state() == "active":
            stop()
        if old is not None:
            write_config(ACTIVE, old)
            if running:
                start(old)
        else:
            ACTIVE.unlink(missing_ok=True)
        raise
    if old is not None:
        write_config(BACKUP, old)


def handle(body):
    action = body.get("action")
    if action == "status":
        return {"ok": True, "state": state(), "config": load(ACTIVE) or DEFAULT,
                "backup": BACKUP.exists(), "version": (run([CORE, "version"]).stdout.splitlines() or ["Unknown version"])[0][:160]}
    if action == "logs":
        result = run(["journalctl", "--unit=" + UNIT, "-n", "50", "--no-pager", "-o", "cat"])
        if result.returncode:
            raise ValueError("Independent log unavailable")
        return {"ok": True, "logs": result.stdout[-16000:]}
    if action == "validate":
        validate(body.get("config"))
        return {"ok": True, "validated": True}
    if action == "test":
        return test_outbound(body.get("config"), body.get("tag"))
    if action == "save":
        replace(body.get("config"))
    elif action == "start":
        if state() != "active":
            config = load(ACTIVE)
            if config is None:
                raise ValueError("Save a configuration first")
            start(config)
    elif action == "stop":
        stop()
    elif action == "rollback":
        config = load(BACKUP)
        if config is None:
            raise ValueError("No previous configuration")
        replace(config)
    else:
        raise ValueError("Unsupported action")
    return handle({"action": "status"})


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 4097)
        if len(raw) > LIMIT + 4096:
            raise ValueError("Request too large")
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON field")
                obj[key] = value
            return obj
        body = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(body, dict):
            raise ValueError("Expected JSON object")
        with open(BASE / "control.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = handle(body)
    except (ValueError, TypeError, AttributeError, RecursionError, BlockingIOError) as exc:
        result = {"ok": False, "error": str(exc)[:240]}
    except (OSError, subprocess.SubprocessError):
        result = {"ok": False, "error": "Independent Xray operation failed"}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
