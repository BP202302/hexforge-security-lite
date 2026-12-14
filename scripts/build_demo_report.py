"""Build website/demo-report.json: a real engine run over a built-in lab page, with no network.

The page, headers, TLS handshake results and DNS zone below are fixtures for the fictional host
demo.hexforge.lab; every finding in the demo comes from the real analyzers running on them.
Run: python3 scripts/build_demo_report.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import hexforge_lite.engine.scanner as scanner  # noqa: E402
import hexforge_lite.intel as intel  # noqa: E402
from hexforge_lite.intel import dns_email, tls_deep  # noqa: E402
from hexforge_lite.models import ScanContext  # noqa: E402

URL = "https://demo.hexforge.lab/"
HTML = """<!doctype html><html><head><meta charset="utf-8"><meta name="generator" content="WordPress 6.2.1">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@4.1.3/dist/js/bootstrap.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-DEMO"></script>
<script>window.dataLayer = window.dataLayer || [];</script>
<!-- TODO: remove staging admin link before launch -->
</head><body><img src="https://images.example-cdn.com/logo.png" alt="">
<form action="/wp-login.php" method="post"><input name="log"><input type="password" name="pwd"></form>
<button onclick="openCart()">Cart</button><a href="/wp-json/wp/v2/users?per_page=10">team</a>
<script src="/wp-content/themes/shop/app.js"></script></body></html>"""
HEADERS = {
    "Content-Type": "text/html; charset=UTF-8",
    "Server": "nginx/1.18.0",
    "X-Powered-By": "PHP/7.4.33",
    "Strict-Transport-Security": "max-age=300",
    "Content-Security-Policy": ("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net "
                                "https://code.jquery.com https://cdnjs.cloudflare.com https://www.googletagmanager.com; img-src *"),
    "Set-Cookie": "PHPSESSID=9f2c1d; path=/",
    "CF-RAY": "8f00demo-MIA",
}
NOW = datetime(2026, 12, 14, 17, 0, tzinfo=timezone.utc)
CODES = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
ZONE = {
    ("demo.hexforge.lab", "A"): ["203.0.113.24"],
    ("hexforge.lab", "NS"): ["ns1.dns-demo.net.", "ns2.dns-demo.net."],
    ("hexforge.lab", "MX"): ["10 mx1.mail-demo.net.", "20 mx2.mail-demo.net."],
    ("hexforge.lab", "TXT"): ['"v=spf1 include:_spf.mail-demo.net include:sendgrid.net include:mailchimp.example ?all"',
                              '"google-site-verification=demo"'],
    ("_dmarc.hexforge.lab", "TXT"): ['"v=DMARC1; p=none; rua=mailto:dmarc@hexforge.lab"'],
    ("google._domainkey.hexforge.lab", "TXT"): ['"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAdemo"'],
}


def fake_resolve(name, rtype):
    return {"Status": 0, "AD": False, "Answer": [{"type": CODES[rtype], "data": d} for d in ZONE.get((name, rtype), [])]}


def fake_handshake(host, port=443):
    return {"verified": True, "error": "", "version": "TLSv1.3", "cipher": ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128),
            "cert": {"subject": ((("commonName", "demo.hexforge.lab"),),),
                     "issuer": ((("organizationName", "Let's Encrypt"),), (("commonName", "R11"),)),
                     "notBefore": (NOW - timedelta(days=79)).strftime("%b %d %H:%M:%S %Y GMT"),
                     "notAfter": (NOW + timedelta(days=11)).strftime("%b %d %H:%M:%S %Y GMT"),
                     "subjectAltName": (("DNS", "demo.hexforge.lab"), ("DNS", "www.demo.hexforge.lab")),
                     "serialNumber": "04A1DEMO5E1F"}}


SUPPORT = {"TLSv1.3": True, "TLSv1.2": True, "TLSv1.1": True, "TLSv1.0": False}


def main() -> None:
    tls_deep._handshake = fake_handshake
    tls_deep._supports = lambda host, version, port=443: SUPPORT[next(n for n, v in tls_deep.PROTOCOLS if v == version)]
    tls_deep._http_redirect = lambda host, ua: {"status": 200, "location": "", "upgrades": False}
    real_tls = tls_deep.analyze_tls
    intel.analyze_tls = lambda *a, **k: real_tls(*a, **{**k, "now": NOW})
    intel._safe_dns = lambda host: dns_email.analyze_dns(host, fake_resolve)
    intel._fetch_head = lambda ua: (lambda url: "")
    scanner.ENABLE_INTEL = True
    scanner.fetch_url = lambda url: ScanContext(URL, URL, 200, dict(HEADERS), HTML, urlparse(URL))
    import hexforge_lite.modules.robots_sitemap as rs
    import hexforge_lite.modules.security_txt as st
    import hexforge_lite.modules.http_methods as hm
    import hexforge_lite.modules.js_surface as js
    import hexforge_lite.modules.tls as tl
    import hexforge_lite.modules.client_surface as cs
    cs.fetch_text = lambda url, *a, **k: (200, {}, "<html><a href='/wp-json/shop/v1/orders?id=7'>o</a><form action='/checkout' method='post'><input name='coupon'></form></html>")
    rs.fetch_text = lambda url, *a, **k: (200, {}, "User-agent: *\nDisallow: /wp-admin/\nSitemap: https://demo.hexforge.lab/sitemap.xml") if "robots" in url else (200, {}, "<urlset></urlset>")
    st.fetch_text = lambda url, *a, **k: (_ for _ in ()).throw(OSError("404"))
    hm.fetch_method = lambda url, method="OPTIONS", *a, **k: (200, {"Allow": "GET, POST, OPTIONS, PUT, DELETE"}, "")
    if hasattr(js, "fetch_text"):
        js.fetch_text = lambda url, *a, **k: (200, {}, "fetch('/wp-json/shop/v1/cart');const API_KEY_NAME='x';")
    tl.tls_summary = lambda host: "TLS TLSv1.3; CN=demo.hexforge.lab; certificate expires: " + (NOW + timedelta(days=11)).strftime("%b %d %H:%M:%S %Y GMT")
    report = scanner.ScanEngine().scan(URL)
    report["generated_at"] = NOW.isoformat()
    report["demo"] = True
    out = ROOT / "website" / "demo-report.json"
    out.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    g = report["intel"]["grade"]
    print(f"{out.relative_to(ROOT)}: grade {g['grade']} ({g['score']}), {report['count']} findings")


if __name__ == "__main__":
    main()
