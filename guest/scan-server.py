#!/usr/bin/env python3
"""Quick-scan mode: serve /health immediately, run scanner.py, then publish the report."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

STATE = {
    "ready": False,
    "report": {
        "input_url": "",
        "findings": [],
        "verdict": "NO THREATS FOUND",
        "level": "safe",
        "redirects": [],
    },
}


def run_scan(url: str) -> None:
    STATE["report"]["input_url"] = url
    try:
        os.makedirs("/out", exist_ok=True)
        sys.argv = ["scanner.py", url, "--max-mb", "100", "--no-screenshot"]
        os.environ.setdefault("HOME", "/tmp")
        from scanner import main as scanner_main
        code = scanner_main()
        found = None
        if os.path.isdir("/out"):
            for root, _dirs, files in os.walk("/out"):
                if "report.json" in files:
                    found = os.path.join(root, "report.json")
        if found:
            with open(found, encoding="utf-8") as fh:
                STATE["report"] = json.load(fh)
        STATE["report"]["scan_exit"] = code
    except SystemExit as e:
        STATE["report"]["scan_exit"] = int(e.code or 0)
    except Exception as e:  # noqa: BLE001
        findings = list(STATE["report"].get("findings") or [])
        findings.append({"severity": "info", "check": "Scan", "detail": f"Scan error: {e}"})
        STATE["report"]["findings"] = findings
        STATE["report"]["error"] = traceback.format_exc()[-1000:]
    v = STATE["report"].get("verdict")
    if v in ("MALICIOUS", "SUSPICIOUS"):
        STATE["report"]["level"] = "dangerous"
    elif v == "CAUTION":
        STATE["report"]["level"] = "caution"
    else:
        STATE["report"]["level"] = STATE["report"].get("level") or "safe"
    STATE["ready"] = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--token", default="")
    ap.add_argument("--api", type=int, default=9090)
    args = ap.parse_args()
    STATE["report"]["input_url"] = args.url
    threading.Thread(target=run_scan, args=(args.url,), daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % a))

        def _auth(self) -> bool:
            if not args.token:
                return True
            got = self.headers.get("X-Session-Token") or ""
            q = urlparse(self.path).query
            return got == args.token or f"token={args.token}" in q.split("&")

        def _json(self, code, obj):
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "X-Session-Token, Content-Type")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "X-Session-Token, Content-Type")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.end_headers()

        def do_GET(self):
            if not self._auth():
                return self._json(401, {"error": "unauthorized"})
            path = urlparse(self.path).path
            if path in ("/health", "/"):
                return self._json(200, {"ok": True, "ready": STATE["ready"], "mode": "scan"})
            if path == "/report":
                return self._json(200, STATE["report"])
            if path == "/downloads":
                return self._json(200, STATE["report"].get("downloads") or [])
            return self._json(404, {"error": "not found"})

    httpd = ThreadingHTTPServer(("0.0.0.0", args.api), Handler)
    print(f"scan-server ready on :{args.api}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
