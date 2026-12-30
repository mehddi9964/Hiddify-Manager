#!/usr/bin/python3 -I
"""Runs inside the temporary unprivileged sandbox; no public listening port."""
import json
import os
import pathlib
import subprocess
import time

core = "/usr/local/libexec/iranpro-xray/xray"
sock = pathlib.Path("/tmp/iranpro-test.sock")
proc = subprocess.Popen([core, "run", "-c", os.environ["CREDENTIALS_DIRECTORY"] + "/config.json"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(40):
        if sock.exists():
            break
        if proc.poll() is not None:
            raise RuntimeError("Core rejected the candidate")
        time.sleep(0.1)
    if not sock.exists():
        raise RuntimeError("Candidate SOCKS socket not available")
    result = subprocess.run(["/usr/bin/curl", "--silent", "--show-error", "--noproxy", "",
                             "--proxy", "socks5h://localhost/tmp/iranpro-test.sock",
                             "--connect-timeout", "6", "--max-time", "10",
                             "--output", "/dev/null", "--write-out", "%{http_code} %{time_total}",
                             "https://www.gstatic.com/generate_204"], capture_output=True, text=True, timeout=12)
    status, seconds = result.stdout.split()
    if result.returncode or status != "204":
        raise RuntimeError("End-to-end HTTPS test failed")
    print(json.dumps({"ok": True, "http_status": int(status), "latency_ms": round(float(seconds) * 1000)}))
except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
    print(json.dumps({"ok": False, "error": "No successful HTTPS response through the selected outbound"}))
finally:
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
