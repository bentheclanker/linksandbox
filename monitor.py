#!/usr/bin/env python3
"""Talk to sandboxed Chromium over CDP and serve a localhost control API.

The desktop app polls /report for the live safety report (redirects, TLS,
domain age, network requests, popups, downloads). Downloads are analysed
with the existing scanner; they never leave this container unless the
host copies them out after an explicit warning.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from urllib.request import urlopen

import websocket

# scanner.py lives next to us in the image; also allow running from the repo.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner import (  # noqa: E402
    Report,
    analyse_file,
    check_domain_age,
    check_tls,
    check_url,
    refang,
)

MAX_REQUESTS = 400


def map_level(verdict: str) -> str:
    if verdict in ("MALICIOUS", "SUSPICIOUS"):
        return "dangerous"
    if verdict == "CAUTION":
        return "caution"
    return "safe"


class CdpClient:
    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=15)
        self.ws.settimeout(1.0)
        self._id = 0
        self._pending: dict[int, dict] = {}
        self._lock = threading.Lock()
        self.handlers = []
        self.alive = True
        threading.Thread(target=self._read, daemon=True).start()

    def send(self, method: str, params=None, timeout=10):
        with self._lock:
            self._id += 1
            mid = self._id
            ev = threading.Event()
            slot = {"event": ev, "result": None, "error": None}
            self._pending[mid] = slot
            self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        if not ev.wait(timeout):
            raise TimeoutError(method)
        if slot["error"]:
            raise RuntimeError(f"{method}: {slot['error']}")
        return slot["result"]

    def _read(self):
        while self.alive:
            try:
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                self.alive = False
                return
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if "id" in msg and msg["id"] in self._pending:
                slot = self._pending.pop(msg["id"])
                slot["result"] = msg.get("result")
                slot["error"] = msg.get("error")
                slot["event"].set()
            elif "method" in msg:
                for h in list(self.handlers):
                    try:
                        h(msg["method"], msg.get("params") or {})
                    except Exception:
                        traceback.print_exc()

    def close(self):
        self.alive = False
        try:
            self.ws.close()
        except Exception:
            pass


def cdp_websocket_url(port: int, retries: int = 25) -> str:
    last = None
    for _ in range(retries):
        try:
            with urlopen(f"http://127.0.0.1:{port}/json/version", timeout=2) as r:
                data = json.loads(r.read().decode())
            url = data.get("webSocketDebuggerUrl")
            if url:
                return url
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.2)
    raise RuntimeError(f"Could not reach Chromium CDP on 9222: {last}")


class SessionMonitor:
    def __init__(self, start_url: str, downloads_dir: str):
        self.start_url = refang(start_url)
        self.downloads_dir = downloads_dir
        self.rep = Report(self.start_url)
        self.rep["current_url"] = self.start_url
        self.rep["requests"] = []
        self.rep["popups"] = []
        self.rep["downloads"] = []
        self.rep["autoDownloads"] = 0
        self.lock = threading.Lock()
        self._req_index: dict[str, dict] = {}
        self._nav_user_gesture_until = 0.0
        self._known_files: set[str] = set()
        self.cdp: CdpClient | None = None

    def bootstrap_static(self):
        check_url(self.rep, self.start_url)
        host = urlparse(self.start_url).hostname
        if host:
            check_domain_age(self.rep, host)
            if urlparse(self.start_url).scheme == "https":
                check_tls(self.rep, host, urlparse(self.start_url).port or 443)
        self._refresh_verdict()

    def attach(self, cdp: CdpClient):
        self.cdp = cdp
        cdp.handlers.append(self.on_event)
        cdp.send("Page.enable")
        cdp.send("Network.enable")
        cdp.send("Runtime.enable")
        cdp.send("Security.enable")
        try:
            cdp.send("Page.setLifecycleEventsEnabled", {"enabled": True})
        except Exception:
            pass
        try:
            cdp.send("Browser.setDownloadBehavior", {
                "behavior": "allow",
                "downloadPath": self.downloads_dir,
                "eventsEnabled": True,
            })
        except Exception:
            try:
                cdp.send("Page.setDownloadBehavior", {
                    "behavior": "allow",
                    "downloadPath": self.downloads_dir,
                })
            except Exception:
                pass
        cdp.send("Page.navigate", {"url": self.start_url})

    def on_event(self, method: str, params: dict):
        with self.lock:
            if method == "Page.frameNavigated":
                frame = params.get("frame") or {}
                if not frame.get("parentId") and frame.get("url"):
                    url = frame["url"]
                    if url.startswith(("http://", "https://")):
                        prev = self.rep.get("current_url")
                        self.rep["current_url"] = url
                        self.rep["final_url"] = url
                        if prev and prev != url and not prev.startswith("about:"):
                            # Some SPA navigations aren't HTTP redirects; still record the hop.
                            hops = self.rep["redirects"]
                            if not hops or hops[-1].get("to") != url:
                                hops.append({"from": prev, "to": url})
                        self._maybe_recheck_url(url)
            elif method == "Network.requestWillBeSent":
                req = params.get("request") or {}
                rid = params.get("requestId")
                url = req.get("url") or ""
                if url.startswith(("http://", "https://", "ws://", "wss://")):
                    redirect = params.get("redirectResponse")
                    if redirect:
                        hop_from = redirect.get("url") or ""
                        self.rep["redirects"].append({
                            "from": hop_from,
                            "to": url,
                            "status": redirect.get("status"),
                        })
                        if len(self.rep["redirects"]) == 4:
                            self.rep.add("low", "Redirects", "This link bounced through 4 or more addresses")
                        if len(self.rep["redirects"]) >= 8:
                            self.rep.add("medium", "Redirects", f"Long redirect chain ({len(self.rep['redirects'])} hops)")
                    entry = {
                        "id": rid,
                        "method": req.get("method") or "GET",
                        "url": url,
                        "type": params.get("type"),
                        "timestamp": time.time(),
                    }
                    self._req_index[rid] = entry
                    reqs = self.rep["requests"]
                    reqs.append(entry)
                    if len(reqs) > MAX_REQUESTS:
                        dropped = reqs.pop(0)
                        self._req_index.pop(dropped.get("id"), None)
            elif method == "Network.responseReceived":
                rid = params.get("requestId")
                entry = self._req_index.get(rid)
                resp = params.get("response") or {}
                if entry:
                    entry["status"] = resp.get("status")
                    entry["mime"] = resp.get("mimeType")
            elif method == "Network.loadingFinished":
                rid = params.get("requestId")
                entry = self._req_index.get(rid)
                if entry and params.get("encodedDataLength") is not None:
                    entry["size"] = int(params["encodedDataLength"])
            elif method == "Network.loadingFailed":
                rid = params.get("requestId")
                entry = self._req_index.get(rid)
                if entry:
                    entry["failed"] = params.get("errorText") or "failed"
            elif method == "Page.windowOpen":
                url = params.get("url") or ""
                self.rep["popups"].append({"url": url, "timestamp": time.time()})
                self.rep.add("medium", "Pop-ups", f"Page opened a new window: {url[:200] or '(blank)'}")
            elif method == "Page.javascriptDialogOpening":
                typ = params.get("type") or "dialog"
                msg = (params.get("message") or "")[:200]
                self.rep.add("low", "Pop-ups", f"JavaScript {typ}: {msg}")
                if self.cdp:
                    try:
                        self.cdp.send("Page.handleJavaScriptDialog", {"accept": False})
                    except Exception:
                        pass
            elif method in ("Browser.downloadWillBegin", "Page.downloadWillBegin"):
                self._on_download_begin(params)
            elif method in ("Browser.downloadProgress", "Page.downloadProgress"):
                self._on_download_progress(params)
            self._refresh_verdict()

    def _maybe_recheck_url(self, url: str):
        host = urlparse(url).hostname
        start_host = urlparse(self.start_url).hostname
        if host and host != start_host:
            # Don't re-add identical findings for the same host.
            seen = {(f["check"], f["detail"]) for f in self.rep["findings"]}
            before = len(self.rep["findings"])
            check_url(self.rep, url, "Navigated URL")
            # Drop exact duplicates just added
            extra = self.rep["findings"][before:]
            self.rep.data["findings"] = self.rep["findings"][:before] + [
                f for f in extra if (f["check"], f["detail"]) not in seen
            ]
            if not self.rep.get("domain_info") or self.rep["domain_info"].get("domain") != (
                # registered domain may differ; still try
                self.rep.get("domain_info", {}).get("domain")
            ):
                check_domain_age(self.rep, host)
            if urlparse(url).scheme == "https" and not self.rep.get("tls"):
                check_tls(self.rep, host, urlparse(url).port or 443)

    def _on_download_begin(self, params: dict):
        guid = params.get("guid") or params.get("guid", "") or params.get("downloadId") or params.get("url", "")
        name = params.get("suggestedFilename") or os.path.basename(params.get("url") or "") or "download"
        auto = time.time() < self._nav_user_gesture_until or False
        # Treat a download that starts within 2s of first navigation, with no later
        # user gesture, as automatic.
        first_nav = True
        auto = first_nav and (time.time() - self._started) < 8 and not self._user_clicked
        item = {
            "id": str(guid or name),
            "name": name,
            "url": params.get("url"),
            "size": 0,
            "state": "in-progress",
            "auto": auto,
        }
        self.rep["downloads"].append(item)
        if auto:
            self.rep["autoDownloads"] = int(self.rep.get("autoDownloads") or 0) + 1
            self.rep.add("medium", "Downloads", f"The page started a download on its own: {name}")

    def _on_download_progress(self, params: dict):
        guid = str(params.get("guid") or "")
        rec = next((d for d in self.rep["downloads"] if d["id"] == guid), None)
        if rec and params.get("totalBytes"):
            rec["size"] = int(params.get("receivedBytes") or params.get("totalBytes") or 0)
        state = params.get("state")
        if rec and state in ("completed", "canceled", "cancelled"):
            rec["state"] = "completed" if state == "completed" else "cancelled"

    def watch_downloads(self):
        self._started = time.time()
        self._user_clicked = False
        while True:
            try:
                names = [
                    n for n in os.listdir(self.downloads_dir)
                    if not n.endswith(".crdownload") and not n.startswith(".")
                ]
            except FileNotFoundError:
                names = []
            for name in names:
                path = os.path.join(self.downloads_dir, name)
                if path in self._known_files or not os.path.isfile(path):
                    continue
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                # Wait until the size is stable so we don't hash a partial file.
                time.sleep(0.4)
                try:
                    if os.path.getsize(path) != size or size == 0:
                        continue
                except OSError:
                    continue
                self._known_files.add(path)
                self._scan_download(path, name)
            time.sleep(0.6)

    def _scan_download(self, path: str, name: str):
        with self.lock:
            rec = next((d for d in self.rep["downloads"] if d.get("name") == name), None)
            if rec is None:
                rec = {"id": name, "name": name, "auto": False}
                self.rep["downloads"].append(rec)
            rec["path"] = path
            rec["state"] = "scanned"
            self.rep["filename"] = name
            try:
                analyse_file(self.rep, path)
                info = self.rep.get("file") or {}
                rec.update({
                    "size": info.get("size") or os.path.getsize(path),
                    "sha256": info.get("sha256"),
                    "mime": info.get("mime"),
                    "description": info.get("description"),
                    "kind": info.get("kind"),
                    "entropy": info.get("entropy"),
                })
                ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
                rec["extension"] = ext
                rec["realType"] = info.get("description") or info.get("mime")
                rec["typeMismatch"] = any(
                    f["check"] == "File type" and "but the content is actually" in f["detail"]
                    for f in self.rep["findings"]
                )
                rec["executable"] = info.get("kind") in ("pe", "elf", "lnk", "script") or ext in {
                    "exe", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs", "js", "hta", "dll",
                }
                rec["macro"] = info.get("kind") == "office" or ext in {
                    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm",
                }
                rec["findings"] = [
                    f for f in self.rep["findings"]
                    if f["check"] in ("File name", "File type", "ClamAV", "Executable", "Office", "PDF",
                                      "Archive", "Shortcut", "Script", "Macros")
                    or name in f.get("detail", "")
                ]
            except Exception as e:  # noqa: BLE001
                rec["error"] = str(e)[:300]
                rec["size"] = os.path.getsize(path)
                with open(path, "rb") as fh:
                    rec["sha256"] = hashlib.sha256(fh.read()).hexdigest()
            self._refresh_verdict()

    def _refresh_verdict(self):
        v = self.rep.verdict()
        self.rep["level"] = map_level(v)


    def navigate(self, url: str):
        from scanner import refang, check_url
        url = refang(url)
        if self.cdp:
            self.cdp.send("Page.navigate", {"url": url})
        self.rep["current_url"] = url
        check_url(self.rep, url, "Navigated URL")
        self._refresh_verdict()

    def back(self):
        if self.cdp:
            hist = self.cdp.send("Page.getNavigationHistory") or {}
            idx = int(hist.get("currentIndex") or 0)
            entries = hist.get("entries") or []
            if idx > 0:
                self.cdp.send("Page.navigateToHistoryEntry", {"entryId": entries[idx - 1]["id"]})

    def forward(self):
        if self.cdp:
            hist = self.cdp.send("Page.getNavigationHistory") or {}
            idx = int(hist.get("currentIndex") or 0)
            entries = hist.get("entries") or []
            if idx + 1 < len(entries):
                self.cdp.send("Page.navigateToHistoryEntry", {"entryId": entries[idx + 1]["id"]})

    def reload(self):
        if self.cdp:
            self.cdp.send("Page.reload", {"ignoreCache": False})

    def history(self) -> dict:
        if not self.cdp:
            return {"currentIndex": 0, "entries": [], "canGoBack": False, "canGoForward": False}
        hist = self.cdp.send("Page.getNavigationHistory") or {}
        idx = int(hist.get("currentIndex") or 0)
        entries = hist.get("entries") or []
        return {
            "currentIndex": idx,
            "entries": entries,
            "canGoBack": idx > 0,
            "canGoForward": idx + 1 < len(entries),
            "current_url": (entries[idx].get("url") if entries and 0 <= idx < len(entries) else self.rep.get("current_url")),
        }

    def snapshot(self) -> dict:
        with self.lock:
            data = json.loads(json.dumps(self.rep.data, default=str))
            if "filename" in data and not data.get("file"):
                data.pop("filename", None)
            return data


def make_handler(monitor: SessionMonitor, token: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        def _auth(self) -> bool:
            if not token:
                return True
            got = self.headers.get("X-Session-Token") or ""
            if got == token:
                return True
            q = urlparse(self.path).query
            return any(part == f"token={token}" for part in q.split("&"))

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
            parsed = urlparse(self.path)
            path = parsed.path
            if path in ("/health", "/"):
                return self._json(200, {"ok": True, "current_url": monitor.rep.get("current_url")})
            if path == "/report":
                return self._json(200, monitor.snapshot())
            if path == "/downloads":
                return self._json(200, monitor.snapshot().get("downloads") or [])
            if path == "/history":
                return self._json(200, monitor.history())
            if path in ("/file", "/download-file"):
                from urllib.parse import parse_qs
                qs = parse_qs(parsed.query)
                ident = (qs.get("id") or qs.get("name") or [""])[0]
                rec = next((d for d in monitor.snapshot().get("downloads") or []
                            if d.get("id") == ident or d.get("name") == ident), None)
                if not rec or not rec.get("path") or not os.path.isfile(rec["path"]):
                    return self._json(404, {"error": "download not found"})
                size = os.path.getsize(rec["path"])
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(rec["name"])}"')
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                with open(rec["path"], "rb") as fh:
                    while True:
                        chunk = fh.read(1024 * 64)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                return
            return self._json(404, {"error": "not found"})

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            try:
                return json.loads(raw.decode())
            except json.JSONDecodeError:
                return {}

        def do_POST(self):
            if not self._auth():
                return self._json(401, {"error": "unauthorized"})
            path = urlparse(self.path).path
            if path == "/mark-gesture":
                monitor._user_clicked = True
                return self._json(200, {"ok": True})
            if path == "/navigate":
                url = (self._body().get("url") or "").strip()
                if not url:
                    return self._json(400, {"error": "url required"})
                try:
                    monitor.navigate(url)
                except Exception as e:  # noqa: BLE001
                    return self._json(500, {"error": str(e)})
                return self._json(200, {"ok": True})
            if path in ("/back", "/forward", "/reload"):
                try:
                    if path == "/back":
                        monitor.back()
                    elif path == "/forward":
                        monitor.forward()
                    else:
                        monitor.reload()
                except Exception as e:  # noqa: BLE001
                    return self._json(500, {"error": str(e)})
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cdp", type=int, default=9222)
    ap.add_argument("--api", type=int, default=9090)
    ap.add_argument("--token", default="")
    ap.add_argument("--url", required=True)
    ap.add_argument("--downloads", default="/downloads")
    args = ap.parse_args()

    mon = SessionMonitor(args.url, args.downloads)
    mon.bootstrap_static()

    httpd = ThreadingHTTPServer(("0.0.0.0", args.api), make_handler(mon, args.token))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    threading.Thread(target=mon.watch_downloads, daemon=True).start()

    cdp = CdpClient(cdp_websocket_url(args.cdp))
    mon.attach(cdp)
    print(f"monitor ready on :{args.api}", flush=True)
    try:
        while cdp.alive:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        cdp.close()
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(main())
