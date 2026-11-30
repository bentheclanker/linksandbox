#!/usr/bin/env python3
"""URL-check tests against the original scanner.py, with native deps stubbed."""
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# scanner.py imports magic/requests/tldextract at import time. Stub what we
# don't need for check_url, and install tldextract if present.
magic = types.ModuleType("magic")
magic.from_file = lambda *a, **k: ""
sys.modules.setdefault("magic", magic)

try:
    import tldextract  # noqa: F401
    import requests  # noqa: F401
except ImportError:
    # Minimal stand-in so check_url can still run in a lean environment.
    class _Ext:
        def __init__(self, host):
            parts = host.lower().split(".")
            self.suffix = parts[-1] if parts else ""
            self.domain = parts[-2] if len(parts) >= 2 else host
            self.subdomain = ".".join(parts[:-2])
            self.registered_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host

    tld = types.ModuleType("tldextract")
    tld.TLDExtract = lambda **k: (lambda host: _Ext(host))
    sys.modules["tldextract"] = tld
    req = types.ModuleType("requests")
    sys.modules["requests"] = req
    urllib3 = types.ModuleType("urllib3")
    urllib3.exceptions = types.SimpleNamespace(InsecureRequestWarning=type("E", (), {}))
    urllib3.disable_warnings = lambda *a, **k: None
    sys.modules["urllib3"] = urllib3

sys.path.insert(0, str(ROOT))
from scanner import Report, check_url, refang  # noqa: E402


def findings(url):
    rep = Report(url)
    check_url(rep, url)
    return rep["findings"]


def test_refang():
    assert refang("hxxps://evil[.]com/login") == "https://evil.com/login"


def test_ip_and_http():
    f = findings("http://192.168.1.20/payload")
    assert any("raw IP address" in x["detail"] for x in f)
    assert any("plain http" in x["detail"] for x in f)


def test_brand_in_subdomain():
    f = findings("https://paypal.com.account-check.xyz/login")
    assert any("Disguised as paypal" in x["detail"] and x["severity"] == "high" for x in f)


def test_punycode():
    f = findings("https://xn--pypal-4ve.com/")
    assert any("punycode" in x["detail"].lower() for x in f)


def main():
    tests = [test_refang, test_ip_and_http, test_brand_in_subdomain, test_punycode]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"ok  {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
        except Exception as e:
            failed += 1
            print(f"ERROR {t.__name__}: {e.__class__.__name__}: {e}")
    if failed:
        print(f"{failed} failed")
        return 1
    print(f"{len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
