#!/usr/bin/env python3
"""Boot agent: firewall, load host-supplied config, start browse or scan session."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

LOG = "/var/log/linksandbox-boot.log"


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"{ts} {msg}\n"
    sys.stderr.write(line)
    try:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass
    try:
        with open("/dev/console", "w", encoding="utf-8") as con:
            con.write(line)
    except OSError:
        pass


def wait_for_net(seconds: float = 15) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        r = subprocess.run(["ip", "route"], capture_output=True, text=True)
        if "default" in r.stdout:
            return
        time.sleep(0.2)
    log("warning: no default route yet")


def main() -> int:
    os.makedirs("/var/log", exist_ok=True)
    os.makedirs("/downloads", exist_ok=True)
    log("guest-boot starting")
    wait_for_net()
    subprocess.run(["/opt/sandbox/firewall.sh"], check=False)
    r = subprocess.run(["/opt/sandbox/read-config.sh", "/tmp/linksandbox-config.json"])
    if r.returncode != 0:
        log("idle: no session config (base image)")
        while True:
            time.sleep(3600)
    with open("/tmp/linksandbox-config.json", encoding="utf-8") as fh:
        cfg = json.load(fh)
    url = cfg.get("url") or "https://duckduckgo.com"
    token = cfg.get("token") or ""
    mode = cfg.get("mode") or "browse"
    password = cfg.get("password") or "unused"
    os.chown("/downloads", 10001, 10001)
    env = os.environ.copy()
    env["HOME"] = "/tmp"
    env["SESSION_TOKEN"] = token
    env["VNC_PASSWORD"] = password
    env["START_URL"] = url
    if mode == "scan":
        os.makedirs("/out", exist_ok=True)
        try:
            os.chown("/out", 10001, 10001)
        except OSError:
            pass
        log(f"quick-scan {url}")
        os.execve("/usr/bin/python3", ["python3", "/opt/sandbox/scan-server.py", "--url", url, "--token", token, "--api", "9090"], env)
    log(f"browse {url}")
    # session.sh already execs as the current user; drop to uid 10001.
    if os.geteuid() == 0:
        os.setgid(10001)
        os.setuid(10001)
    os.execve("/opt/sandbox/session.sh", ["session.sh", url], env)
    return 1


if __name__ == "__main__":
    sys.exit(main())
