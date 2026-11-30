#!/usr/bin/env python3
"""Download a suspicious URL inside this container and report whether it looks dangerous.

Nothing that is downloaded is ever executed or opened in a viewer. The file is
only read as bytes by static analysers: ClamAV, oletools, pefile, 7-Zip's
listing mode and a few simple parsers. HTML pages are additionally rendered by
headless Chromium for a screenshot, which is the one place remote content runs
(as JavaScript in the browser), and that happens inside this container.
"""
import argparse
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import subprocess
import sys
import zipfile
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlparse

import magic
import requests
import tldextract
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
WORK = "/work"
OUT = "/out"
MAX_REDIRECTS = 10

# Offline public-suffix list: the container filesystem is read-only.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "lnkd.in", "qrco.de",
}
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
    "rest", "fit", "loan", "kim", "men", "quest", "cam", "sbs", "cfd", "icu", "support",
}
EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msix", "appx", "dll", "sys", "bat", "cmd",
    "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "reg",
    "iso", "img", "vhd", "vhdx", "one", "chm", "application", "gadget", "msc", "xll",
    "sh", "elf", "apk", "dmg", "pkg", "app",
}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
           "jpg", "jpeg", "png", "gif", "bmp", "webp", "mp3", "mp4", "wav", "avi", "mov"}
BRANDS = {
    "microsoft", "office365", "outlook", "onedrive", "sharepoint", "paypal", "apple",
    "icloud", "google", "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp",
    "dhl", "fedex", "ups", "royalmail", "hmrc", "docusign", "dropbox", "adobe", "coinbase",
    "binance", "metamask", "steam", "discord", "linkedin", "barclays", "hsbc", "lloyds",
    "natwest", "santander", "chase", "wellsfargo",
}
SUSPICIOUS_IMPORTS = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
    "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "URLDownloadToFileA",
    "URLDownloadToFileW", "WinExec", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "CryptEncrypt", "AdjustTokenPrivileges", "QueueUserAPC", "InternetOpenUrlA",
    "InternetOpenUrlW", "RegSetValueExA", "RegSetValueExW",
}

SEVERITY_SCORE = {"malicious": 100, "high": 3, "medium": 2, "low": 1, "info": 0}


class Report:
    def __init__(self, url):
        self.data = {
            "input_url": url,
            "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "redirects": [],
            "findings": [],
        }

    def add(self, severity, check, detail):
        self.data["findings"].append({"severity": severity, "check": check, "detail": detail})

    def __setitem__(self, key, value):
        self.data[key] = value

    def __getitem__(self, key):
        return self.data[key]

    def get(self, key, default=None):
        return self.data.get(key, default)

    def verdict(self):
        sev = [f["severity"] for f in self.data["findings"]]
        score = sum(SEVERITY_SCORE[s] for s in sev)
        if "malicious" in sev:
            v = "MALICIOUS"
        elif "high" in sev or score >= 5:
            v = "SUSPICIOUS"
        elif score >= 2:
            v = "CAUTION"
        else:
            v = "NO THREATS FOUND"
        self.data["score"] = score
        self.data["verdict"] = v
        return v


# ---------------------------------------------------------------- helpers

def refang(url):
    """Accept defanged links such as hxxps://evil[.]com."""
    url = url.strip().strip("<>\"'")
    url = re.sub(r"^hxxp", "http", url, flags=re.I)
    url = url.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I):
        url = "http://" + url
    return url


def registered_domain(host):
    ext = EXTRACT(host)
    return ext.registered_domain or host


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          errors="replace", stdin=subprocess.DEVNULL)


def safe_name(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)[:60] or "unknown"


# ---------------------------------------------------------------- URL checks

def check_url(rep, url, label="URL"):
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if p.scheme not in ("http", "https"):
        rep.add("high", label, f"Unusual scheme '{p.scheme}'")
    if p.scheme == "http":
        rep.add("low", label, f"Not encrypted (plain http): {host}")
    if "@" in p.netloc:
        rep.add("high", label, "URL contains '@' - the part before it is ignored and is often used to fake a domain")
    try:
        ipaddress.ip_address(host)
        rep.add("medium", label, f"Host is a raw IP address ({host}) instead of a domain")
    except ValueError:
        pass
    if "xn--" in host:
        rep.add("medium", label, f"Internationalised (punycode) domain {host} - can imitate another brand's letters")
    if p.port and p.port not in (80, 443):
        rep.add("low", label, f"Non-standard port {p.port}")
    if host in SHORTENERS:
        rep.add("low", label, f"Link shortener ({host}) hides the real destination")
    ext = EXTRACT(host)
    if ext.suffix.split(".")[-1] in RISKY_TLDS:
        rep.add("low", label, f"Top-level domain .{ext.suffix} is heavily used for abuse")
    if ext.subdomain.count(".") >= 3:
        rep.add("low", label, f"Unusually deep subdomain: {host}")
    reg = ext.domain.lower()
    tokens = [t for t in re.split(r"[.\-_]", f"{ext.subdomain}.{reg}".lower()) if t]
    for brand in BRANDS:
        if reg == brand:
            continue
        if re.search(rf"(^|\.){brand}\.(com|co|net|org|gov)(\.|$)", ext.subdomain.lower()):
            rep.add("high", label, f"Disguised as {brand}'s site, but the real domain is {ext.registered_domain}")
            break
        # Short names (ups, dhl) only count as a whole label part; longer ones also inside one.
        if any(t == brand or (len(brand) >= 5 and brand in t) for t in tokens):
            rep.add("medium", label, f"Mentions '{brand}' but the real domain is {ext.registered_domain}")
            break


def check_domain_age(rep, host):
    reg = registered_domain(host)
    try:
        ipaddress.ip_address(reg)
        return
    except ValueError:
        pass
    try:
        r = requests.get(f"https://rdap.org/domain/{reg}", timeout=15, headers={"User-Agent": UA})
        if r.status_code != 200:
            rep["domain_info"] = {"domain": reg, "note": f"RDAP lookup returned {r.status_code}"}
            return
        info = r.json()
    except Exception as e:  # noqa: BLE001 - lookup is best effort
        rep["domain_info"] = {"domain": reg, "note": f"RDAP lookup failed: {e}"}
        return
    created = None
    for ev in info.get("events", []):
        if ev.get("eventAction") == "registration":
            created = ev.get("eventDate")
    registrar = None
    for ent in info.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            registrar = next((v[3] for v in vcard if v[0] == "fn"), None)
    rep["domain_info"] = {"domain": reg, "registered": created, "registrar": registrar}
    if created:
        try:
            when = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
            age = (dt.datetime.now(dt.timezone.utc) - when).days
            rep["domain_info"]["age_days"] = age
            if age < 30:
                rep.add("high", "Domain age", f"{reg} was registered only {age} days ago")
            elif age < 180:
                rep.add("medium", "Domain age", f"{reg} was registered {age} days ago")
        except ValueError:
            pass


def check_tls(rep, host, port=443):
    if any(f["check"] == "TLS certificate" for f in rep["findings"]):
        return  # the download already reported the certificate problem
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        rep.add("high", "TLS certificate", f"Certificate for {host} is not valid: {e.verify_message}")
        return
    except Exception as e:  # noqa: BLE001
        rep["tls"] = {"host": host, "note": f"TLS check failed: {e}"}
        return
    issuer = dict(x[0] for x in cert.get("issuer", []))
    not_before = dt.datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    age = (dt.datetime.now(dt.timezone.utc) - not_before).days
    rep["tls"] = {"host": host, "issuer": issuer.get("organizationName"), "issued": not_before.date().isoformat(),
                  "cert_age_days": age}
    if age < 3:
        rep.add("low", "TLS certificate", f"Certificate was issued {age} day(s) ago")


# ---------------------------------------------------------------- download

def download(rep, url, max_bytes):
    session = requests.Session()
    session.headers.update({"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-GB,en;q=0.9"})
    verify = True
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        try:
            resp = session.get(current, allow_redirects=False, stream=True, timeout=30, verify=verify)
        except requests.exceptions.SSLError as e:
            if verify:
                rep.add("high", "TLS certificate", f"Certificate error on {urlparse(current).hostname}: {e.__class__.__name__}")
                verify = False
                continue
            raise
        if resp.is_redirect or resp.is_permanent_redirect:
            nxt = urljoin(current, resp.headers.get("Location", ""))
            rep["redirects"].append({"from": current, "to": nxt, "status": resp.status_code})
            resp.close()
            current = nxt
            continue
        break
    else:
        rep.add("medium", "Redirects", f"More than {MAX_REDIRECTS} redirects - stopped following")
        return None

    rep["final_url"] = current
    rep["http_status"] = resp.status_code
    rep["content_type"] = resp.headers.get("Content-Type")
    rep["server"] = resp.headers.get("Server")

    name = None
    cd = resp.headers.get("Content-Disposition", "")
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", cd, re.I)
    if m:
        name = unquote(m.group(1)).strip()
    if not name:
        name = unquote(os.path.basename(urlparse(current).path)) or "index"
    rep["filename"] = name

    path = os.path.join(WORK, "sample.bin")
    total = 0
    truncated = False
    with open(path, "wb") as fh:
        for chunk in resp.iter_content(65536):
            total += len(chunk)
            if total > max_bytes:
                truncated = True
                break
            fh.write(chunk)
    resp.close()
    if truncated:
        rep.add("info", "Download", f"File is larger than {max_bytes // (1024 * 1024)} MB - only the start was analysed")
    if resp.status_code >= 400:
        rep.add("info", "Download", f"Server answered HTTP {resp.status_code}")
    return path


# ---------------------------------------------------------------- file analysis

def classify(mime, desc, ext):
    d = desc.lower()
    if mime in ("application/x-dosexec", "application/vnd.microsoft.portable-executable") or d.startswith("pe32"):
        return "pe"
    if mime in ("application/x-executable", "application/x-sharedlib", "application/x-pie-executable") or d.startswith("elf"):
        return "elf"
    if mime == "application/x-ms-shortcut" or "ms windows shortcut" in d:
        return "lnk"
    if mime == "application/pdf":
        return "pdf"
    if mime in ("application/x-ole-storage", "application/msword", "application/vnd.ms-excel",
                "application/vnd.ms-powerpoint", "application/vnd.ms-office", "application/CDFV2") \
            or mime.startswith("application/vnd.openxmlformats-officedocument") \
            or mime.startswith("application/vnd.ms-") or "composite document file" in d:
        return "office"
    if mime == "text/rtf" or ext == "rtf":
        return "office"
    if mime in ("text/html", "application/xhtml+xml") or ext in ("htm", "html", "shtml", "svg"):
        return "html"
    if mime in ("application/zip", "application/x-7z-compressed", "application/x-rar", "application/vnd.rar",
                "application/gzip", "application/x-tar", "application/x-bzip2", "application/x-xz",
                "application/x-iso9660-image", "application/vnd.ms-cab-compressed", "application/java-archive"):
        return "archive"
    if mime.startswith("text/") and ext in EXECUTABLE_EXT:
        return "script"
    return "other"


def analyse_file(rep, path):
    with open(path, "rb") as fh:
        data = fh.read()
    name = rep["filename"]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    mime = magic.from_file(path, mime=True)
    desc = magic.from_file(path)
    kind = classify(mime, desc, ext)
    rep["file"] = {
        "name": name, "size": len(data), "mime": mime, "description": desc, "kind": kind,
        "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
        "entropy": round(entropy(data), 3),
    }

    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-2] in DOC_EXT and parts[-1] in EXECUTABLE_EXT:
        rep.add("high", "File name", f"Double extension '{name}' - pretends to be .{parts[-2]} but is .{parts[-1]}")
    if ext in EXECUTABLE_EXT:
        rep.add("medium", "File type", f".{ext} files can run code on your computer when opened")
    if ext in MACRO_EXT:
        rep.add("medium", "File type", f".{ext} is a macro-enabled Office format")
    if ext in DOC_EXT and kind in ("pe", "elf", "lnk", "script"):
        rep.add("high", "File type", f"Named .{ext} but the content is actually: {desc}")
    if "‮" in name:
        rep.add("high", "File name", "Contains a right-to-left override character to disguise the real extension")

    clamav(rep, path)
    {"pe": analyse_pe, "office": analyse_office, "pdf": analyse_pdf, "archive": analyse_archive,
     "html": analyse_html, "lnk": analyse_lnk, "script": analyse_script, "elf": analyse_elf}.get(
        kind, lambda *_: None)(rep, path, data)


def clamav(rep, path):
    r = run(["clamscan", "--no-summary", "--stdout", "--scan-archive=yes", "--alert-encrypted=yes",
             "--max-filesize=200M", "--max-scansize=400M", path], timeout=600)
    hits = [line.split(": ", 1)[1].rsplit(" FOUND", 1)[0] for line in r.stdout.splitlines() if line.endswith(" FOUND")]
    rep["clamav"] = {"exit_code": r.returncode, "detections": hits}
    for h in hits:
        if h.startswith("Heuristics.Encrypted"):
            rep.add("medium", "ClamAV", f"Encrypted content ClamAV cannot look inside ({h})")
        else:
            rep.add("malicious", "ClamAV", f"Detected as {h}")
    if r.returncode == 2:
        rep.add("info", "ClamAV", f"Scan error: {(r.stderr or r.stdout).strip()[:300]}")


def analyse_pe(rep, path, data):
    import pefile
    rep.add("medium", "Executable", "This is a Windows program - running it gives it full access to your user account")
    try:
        pe = pefile.PE(path)
    except pefile.PEFormatError as e:
        rep.add("medium", "Executable", f"Malformed executable: {e}")
        return
    info = {"compiled": dt.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, dt.timezone.utc).isoformat(),
            "sections": []}
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    info["signed"] = sec_dir.Size > 0
    if not info["signed"]:
        rep.add("medium", "Executable", "Not digitally signed - no publisher can be verified")
    for s in pe.sections:
        sname = s.Name.rstrip(b"\0").decode(errors="replace")
        ent = s.get_entropy()
        info["sections"].append({"name": sname, "entropy": round(ent, 2)})
        if sname.upper().startswith("UPX"):
            rep.add("medium", "Executable", "Packed with UPX - often used to hide malware from scanners")
        elif ent > 7.2 and s.SizeOfRawData > 4096:
            rep.add("low", "Executable", f"Section {sname} looks packed/encrypted (entropy {ent:.2f})")
    found = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            if imp.name and imp.name.decode(errors="replace") in SUSPICIOUS_IMPORTS:
                found.add(imp.name.decode())
    info["suspicious_imports"] = sorted(found)
    if len(found) >= 3:
        rep.add("high", "Executable", "Uses APIs typical of malware: " + ", ".join(sorted(found)))
    elif found:
        rep.add("low", "Executable", "Uses sensitive APIs: " + ", ".join(sorted(found)))
    rep["pe"] = info


def analyse_elf(rep, path, data):
    rep.add("medium", "Executable", "This is a Linux program")


def analyse_lnk(rep, path, data):
    text = data.decode("utf-16-le", errors="ignore") + data.decode("latin-1", errors="ignore")
    rep.add("high", "Shortcut", "Windows shortcut (.lnk) downloaded from the internet - a common malware launcher")
    for word in ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "curl", "bitsadmin"):
        if word in text.lower():
            rep.add("high", "Shortcut", f"Shortcut launches {word}")


SCRIPT_PATTERNS = [
    (r"(?i)-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}", "high", "PowerShell encoded command"),
    (r"(?i)(downloadstring|downloadfile|invoke-webrequest|iwr |net\.webclient|start-bitstransfer)", "high", "Downloads more files from the internet"),
    (r"(?i)(invoke-expression|\biex\b)", "medium", "Runs dynamically built code (Invoke-Expression)"),
    (r"(?i)(wscript\.shell|shell\.application|createobject\(\"wscript)", "medium", "Starts other programs"),
    (r"(?i)(frombase64string|atob\(|unescape\()", "low", "Decodes hidden data"),
    (r"(?i)(-w(indowstyle)?\s+hidden|-nop\b|bypass)", "medium", "Hides its window or bypasses execution policy"),
]


def analyse_script(rep, path, data):
    text = data.decode("utf-8", errors="ignore")
    rep.add("medium", "Script", "Script file - double-clicking it runs it")
    for pat, sev, msg in SCRIPT_PATTERNS:
        if re.search(pat, text):
            rep.add(sev, "Script", msg)


def analyse_office(rep, path, data):
    from oletools.olevba import VBA_Parser
    try:
        vp = VBA_Parser(path, data=data)
        if vp.detect_vba_macros():
            results = vp.analyze_macros()
            kinds = {}
            for kw_type, keyword, _desc in results:
                kinds.setdefault(kw_type, set()).add(keyword)
            rep["macros"] = {k: sorted(v) for k, v in kinds.items()}
            sev = "high" if "AutoExec" in kinds and "Suspicious" in kinds else "medium"
            rep.add(sev, "Office macros", "Contains VBA macros" +
                    (" that run automatically on open" if "AutoExec" in kinds else ""))
            if "Suspicious" in kinds:
                rep.add(sev, "Office macros", "Suspicious macro behaviour: " + ", ".join(sorted(kinds["Suspicious"]))[:400])
            if "IOC" in kinds:
                rep.add("medium", "Office macros", "Macros contain URLs/IPs/file names: " + ", ".join(sorted(kinds["IOC"]))[:400])
        if getattr(vp, "contains_xlm_macros", False):
            rep.add("high", "Office macros", "Contains Excel 4.0 (XLM) macros - almost only used by malware today")
        vp.close()
    except Exception as e:  # noqa: BLE001
        rep.add("info", "Office macros", f"Macro analysis failed: {e}")

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.endswith(".rels"):
                    rel = z.read(n).decode("utf-8", errors="ignore")
                    for element in re.findall(r"<Relationship\b[^>]*>", rel):
                        if 'TargetMode="External"' not in element:
                            continue
                        target = re.search(r'Target="([^"]*)"', element)
                        target = target.group(1) if target else "?"
                        if re.search(r"(?i)Type=\"[^\"]*/(attachedTemplate|oleObject|frame|subDocument)\"", element):
                            rep.add("high", "Office document", f"Loads a remote template/object from {target} (template injection)")
                elif "embeddings/" in n and n.endswith(".bin"):
                    rep.add("medium", "Office document", f"Embedded OLE object {n}")
    if data[:5] == b"{\\rtf" and re.search(rb"\\objdata|\\objupdate|equation\.3", data, re.I):
        rep.add("high", "Office document", "RTF with embedded objects (used by Equation Editor exploits)")


def analyse_pdf(rep, path, data):
    counts = {k: len(re.findall(rb"/" + k.encode() + rb"\b", data))
              for k in ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "RichMedia", "XFA", "URI", "AcroForm")}
    rep["pdf"] = counts
    js = counts["JavaScript"] + counts["JS"]
    auto = counts["OpenAction"] + counts["AA"]
    if js and auto:
        rep.add("high", "PDF", "Contains JavaScript that runs automatically when opened")
    elif js:
        rep.add("medium", "PDF", "Contains JavaScript")
    if counts["Launch"]:
        rep.add("high", "PDF", "Has a /Launch action that can start programs")
    if counts["EmbeddedFile"]:
        rep.add("medium", "PDF", "Has files embedded inside it")
    if counts["RichMedia"] or counts["XFA"]:
        rep.add("low", "PDF", "Uses Flash/XFA features that have a history of exploits")
    if counts["URI"] and counts["URI"] <= 3 and len(data) < 200_000:
        rep.add("low", "PDF", "Short PDF whose main content is link(s) - typical of phishing lures")


def analyse_archive(rep, path, data):
    r = run(["7z", "l", "-slt", "-pnotthepassword", path], timeout=120)
    entries, cur = [], {}
    for line in r.stdout.splitlines():
        if line.startswith("Path = "):
            if cur:
                entries.append(cur)
            cur = {"path": line[7:]}
        elif line.startswith("Encrypted = "):
            cur["encrypted"] = line.endswith("+")
        elif line.startswith("Size = "):
            cur["size"] = line[7:]
    if cur:
        entries.append(cur)
    entries = entries[1:] if entries and entries[0]["path"] == path else entries
    rep["archive"] = {"entries": [e["path"] for e in entries][:200], "count": len(entries)}
    encrypted = any(e.get("encrypted") for e in entries) or "Wrong password" in r.stdout + r.stderr
    if encrypted:
        rep.add("medium", "Archive", "Password-protected archive - a common trick to stop scanners looking inside")
    for e in entries:
        p = e["path"].lower()
        ext = p.rsplit(".", 1)[-1] if "." in p else ""
        parts = os.path.basename(p).split(".")
        if len(parts) >= 3 and parts[-2] in DOC_EXT and parts[-1] in EXECUTABLE_EXT:
            rep.add("high", "Archive", f"Contains disguised file {e['path']}")
        elif ext in EXECUTABLE_EXT:
            rep.add("high" if encrypted else "medium", "Archive", f"Contains runnable file {e['path']}")
        elif ext in MACRO_EXT:
            rep.add("medium", "Archive", f"Contains macro-enabled document {e['path']}")


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.in_title = "", False
        self.forms, self.scripts, self.iframes, self.meta_refresh = [], [], [], []
        self.password_fields = 0
        self.inline_js = []
        self.in_script = False
        self.text = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self.in_title = True
        elif tag == "form":
            self.forms.append(a.get("action", ""))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_fields += 1
        elif tag == "script":
            self.in_script = True
            if a.get("src"):
                self.scripts.append(a["src"])
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False

    def handle_data(self, d):
        if self.in_title:
            self.title += d
        elif self.in_script:
            self.inline_js.append(d)
        else:
            self.text.append(d)


def analyse_html(rep, path, data):
    text = data.decode("utf-8", errors="ignore")
    page = PageParser()
    try:
        page.feed(text)
    except Exception:  # noqa: BLE001 - malformed HTML is normal
        pass
    base = rep.get("final_url") or rep["input_url"] or ""
    host = urlparse(base).hostname or ""
    site = registered_domain(host)
    js = "\n".join(page.inline_js)
    body = " ".join(page.text).lower()
    rep["html"] = {"title": page.title.strip()[:200], "forms": page.forms[:20], "password_fields": page.password_fields,
                   "external_scripts": page.scripts[:30], "iframes": page.iframes[:20], "meta_refresh": page.meta_refresh}

    if page.password_fields:
        rep.add("medium", "Web page", "Page asks for a password")
        for action in page.forms:
            target = urlparse(urljoin(base, action)).hostname or host
            if registered_domain(target) != site:
                rep.add("high", "Web page", f"Login form sends what you type to a different site: {target}")
        hay = (page.title + " " + body[:5000]).lower()
        for brand in BRANDS:
            if re.search(rf"\b{brand}\b", hay) and brand not in site:
                rep.add("high", "Web page", f"Login page uses the '{brand}' name but is hosted on {site} - likely phishing")
                break
    for refresh in page.meta_refresh:
        m = re.search(r"url=(.+)", refresh, re.I)
        if m:
            rep.add("low", "Web page", f"Auto-redirects to {m.group(1).strip()[:200]}")
    for src in page.iframes:
        if (urlparse(urljoin(base, src)).hostname or host) != host:
            rep.add("low", "Web page", f"Embeds another site in a frame: {src[:200]}")

    if re.search(r"(?i)(msSaveOrOpenBlob|\.download\s*=|download=['\"]).{0,400}(blob|base64)|new Blob\(\[.{0,200}(atob|Uint8Array)", js + text, re.S):
        rep.add("high", "Web page", "HTML smuggling: builds a file in the browser and downloads it automatically")
    if re.search(r"data:application/(octet-stream|x-msdownload|zip|x-zip)", text, re.I):
        rep.add("high", "Web page", "Contains an embedded downloadable file (data: URL)")
    if re.search(r"eval\s*\(\s*(atob|unescape|decodeURIComponent|String\.fromCharCode)", js):
        rep.add("medium", "Web page", "Runs hidden/obfuscated JavaScript (eval of decoded data)")
    if re.search(r"[A-Za-z0-9+/]{3000,}={0,2}", js):
        rep.add("low", "Web page", "Contains a very large encoded blob in its scripts")
    if re.search(r"(?i)(powershell|mshta|cmd /c|win\s*\+\s*r|ctrl\s*\+\s*v).{0,200}(verify|captcha|human|robot)|"
                 r"(verify|captcha|human|robot).{0,200}(powershell|mshta|win\s*\+\s*r)", text, re.S):
        rep.add("high", "Web page", "Fake CAPTCHA that tells you to paste a command into Run/PowerShell (ClickFix scam)")
    if re.search(r"navigator\.clipboard\.writeText|document\.execCommand\(['\"]copy", js) and re.search(r"(?i)powershell|mshta|cmd", js):
        rep.add("high", "Web page", "Silently copies a command to your clipboard")


# ---------------------------------------------------------------- extras

def virustotal(rep, url, sha256):
    key = os.environ.get("VT_API_KEY")
    if not key:
        return
    headers = {"x-apikey": key}
    vt = {}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=") if url else None
    for kind, ident in (("url", url_id), ("file", sha256)):
        if not ident:
            continue
        endpoint = "urls" if kind == "url" else "files"
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/{endpoint}/{ident}", headers=headers, timeout=20)
        except Exception as e:  # noqa: BLE001
            vt[kind] = f"lookup failed: {e}"
            continue
        if r.status_code == 404:
            vt[kind] = "not seen by VirusTotal before"
            continue
        if r.status_code != 200:
            vt[kind] = f"HTTP {r.status_code}"
            continue
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        vt[kind] = stats
        bad = stats.get("malicious", 0)
        if bad >= 3:
            rep.add("malicious", "VirusTotal", f"{bad} engines flag this {kind} as malicious")
        elif bad or stats.get("suspicious", 0):
            rep.add("medium", "VirusTotal", f"{bad} malicious / {stats.get('suspicious', 0)} suspicious verdicts for this {kind}")
    rep["virustotal"] = vt


def screenshot(rep, url, outdir):
    shot = os.path.join(outdir, "screenshot.png")
    try:
        r = run(["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                 "--no-first-run", "--hide-scrollbars", "--mute-audio", "--disable-extensions",
                 "--disable-background-networking", "--user-data-dir=/tmp/chrome",
                 "--window-size=1280,900", "--virtual-time-budget=8000",
                 f"--user-agent={UA}", f"--screenshot={shot}", url], timeout=60)
    except subprocess.TimeoutExpired:
        rep["screenshot"] = "timed out"
        return
    rep["screenshot"] = "screenshot.png" if os.path.exists(shot) else f"failed: {r.stderr.strip()[-300:]}"


def keep_sample(rep, path, outdir):
    dest = os.path.join(outdir, "sample.zip")
    inner = safe_name(rep["filename"]) + ".infected"
    linked = os.path.join(WORK, inner)
    os.rename(path, linked)
    run(["7z", "a", "-tzip", "-pinfected", "-mem=AES256", dest, linked])
    os.rename(linked, path)
    rep["kept_sample"] = "sample.zip (password: infected)"


# ---------------------------------------------------------------- output

ICONS = {"MALICIOUS": "[!!!]", "SUSPICIOUS": "[!!]", "CAUTION": "[!]", "NO THREATS FOUND": "[ok]"}
ORDER = ["malicious", "high", "medium", "low", "info"]


def write_markdown(rep, outdir):
    d = rep.data
    lines = [f"# {ICONS[d['verdict']]} {d['verdict']}", ""]
    if d["input_url"]:
        lines.append(f"- **Link:** `{d['input_url']}`")
    if d.get("final_url") and d["final_url"] != d["input_url"]:
        lines.append(f"- **Ended up at:** `{d['final_url']}`")
    f = d.get("file")
    if f:
        lines.append(f"- **Downloaded:** `{f['name']}` - {f['description'][:120]} ({f['size']:,} bytes)")
        lines.append(f"- **SHA-256:** `{f['sha256']}`")
    di = d.get("domain_info")
    if di and di.get("registered"):
        lines.append(f"- **Domain:** {di['domain']} registered {di['registered'][:10]}"
                     + (f" ({di['age_days']} days ago)" if "age_days" in di else "")
                     + (f" via {di['registrar']}" if di.get("registrar") else ""))
    if d.get("clamav"):
        hits = d["clamav"]["detections"]
        lines.append(f"- **ClamAV:** {', '.join(hits) if hits else 'nothing detected'}")
    if d.get("virustotal"):
        lines.append(f"- **VirusTotal:** {json.dumps(d['virustotal'])}")
    if d.get("screenshot") == "screenshot.png":
        lines.append("- **Screenshot:** screenshot.png")
    lines += ["", "## Findings", ""]
    findings = sorted(d["findings"], key=lambda x: ORDER.index(x["severity"]))
    if not findings:
        lines.append("Nothing suspicious found.")
    for x in findings:
        lines.append(f"- **{x['severity'].upper()}** ({x['check']}): {x['detail']}")
    if d["redirects"]:
        lines += ["", "## Redirect chain", ""]
        for r in d["redirects"]:
            lines.append(f"- {r['status']}: `{r['from']}` -> `{r['to']}`")
    lines += ["", "---",
              "_\"No threats found\" means none of these checks matched. It is not a guarantee: new malware, "
              "pages that only attack certain visitors, and password-protected files can slip through._", ""]
    md = "\n".join(lines)
    with open(os.path.join(outdir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(md)
    return md


def finish(rep, outdir):
    rep.verdict()
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(rep.data, fh, indent=2)
    print(write_markdown(rep, outdir))
    print(f"Report folder: {os.path.basename(outdir)}", file=sys.stderr)
    return {"MALICIOUS": 3, "SUSPICIOUS": 2, "CAUTION": 1}.get(rep["verdict"], 0)


def scan_local_file(path):
    """Analyse a file that is already inside the container (a browser download)."""
    name = os.path.basename(path)
    rep = Report(None)
    rep["filename"] = name
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(OUT, f"{stamp}_download_{safe_name(name)}")
    os.makedirs(outdir, exist_ok=True)
    print(f"Scanning downloaded file {name}", file=sys.stderr)
    analyse_file(rep, path)
    virustotal(rep, None, rep["file"]["sha256"])
    return finish(rep, outdir)


def main():
    ap = argparse.ArgumentParser(description="Download and statically analyse a suspicious link.")
    ap.add_argument("url", nargs="?")
    ap.add_argument("--file", help="analyse a file already in the container instead of a URL")
    ap.add_argument("--max-mb", type=int, default=100)
    ap.add_argument("--no-screenshot", action="store_true")
    ap.add_argument("--keep", action="store_true", help="save the download as a zip with password 'infected'")
    args = ap.parse_args()
    if args.file:
        return scan_local_file(args.file)
    if not args.url:
        print("No link given.\n\n"
              "This image isn't meant to be started from Docker Desktop's Run button:\n"
              "that skips the port, password and security settings.\n\n"
              "In the LinkSandbox folder, double-click instead:\n"
              "  Browse.bat     - open the sandboxed browser\n"
              "  Scan link.bat  - check a single link\n", file=sys.stderr)
        return 64

    url = refang(args.url)
    rep = Report(url)
    host = urlparse(url).hostname or "unknown"
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(OUT, f"{stamp}_{safe_name(host)}")
    os.makedirs(outdir, exist_ok=True)

    print(f"Scanning {url}", file=sys.stderr)
    check_url(rep, url)
    path = None
    try:
        path = download(rep, url, args.max_mb * 1024 * 1024)
    except requests.exceptions.RequestException as e:
        rep.add("info", "Download", f"Could not download: {e.__class__.__name__}: {str(e)[:300]}")

    final = rep.get("final_url") or url
    final_host = urlparse(final).hostname
    if final_host and final_host != host:
        check_url(rep, final, "Final URL")
    for h in {host, final_host} - {None}:
        check_domain_age(rep, h)
    if urlparse(final).scheme == "https" and final_host:
        check_tls(rep, final_host, urlparse(final).port or 443)

    if path and os.path.getsize(path):
        print("Analysing download", file=sys.stderr)
        analyse_file(rep, path)
    virustotal(rep, final, rep.get("file", {}).get("sha256"))
    if path and rep.get("file", {}).get("kind") == "html" and not args.no_screenshot:
        print("Taking screenshot", file=sys.stderr)
        screenshot(rep, final, outdir)
    if path and args.keep and os.path.getsize(path):
        keep_sample(rep, path, outdir)

    return finish(rep, outdir)


if __name__ == "__main__":
    sys.exit(main())

