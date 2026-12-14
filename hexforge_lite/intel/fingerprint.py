"""Technology fingerprinting with versions, and known-vulnerable / end-of-life library checks."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urljoin, urlparse

V = r"v?(\d+\.\d+(?:\.\d+)?)"

# (name, category, [(source, regex)]) ; source: header:<name>, html, script, cookie, meta
SIGNATURES: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("nginx", "Web server", [("header:server", r"nginx(?:/" + V + ")?")]),
    ("Apache httpd", "Web server", [("header:server", r"apache(?:/" + V + ")?")]),
    ("Microsoft IIS", "Web server", [("header:server", r"microsoft-iis(?:/" + V + ")?")]),
    ("LiteSpeed", "Web server", [("header:server", r"litespeed")]),
    ("Caddy", "Web server", [("header:server", r"caddy")]),
    ("Envoy", "Web server", [("header:server", r"envoy"), ("header:x-envoy-upstream-service-time", r".")]),
    ("Cloudflare", "CDN / WAF", [("header:cf-ray", r"."), ("header:server", r"cloudflare")]),
    ("Amazon CloudFront", "CDN / WAF", [("header:x-amz-cf-id", r"."), ("header:via", r"cloudfront")]),
    ("Fastly", "CDN / WAF", [("header:x-fastly-request-id", r"."), ("header:x-served-by", r"cache-")]),
    ("Akamai", "CDN / WAF", [("header:x-akamai-transformed", r"."), ("header:server", r"akamaighost")]),
    ("Sucuri", "CDN / WAF", [("header:x-sucuri-id", r".")]),
    ("Vercel", "Hosting", [("header:x-vercel-id", r"."), ("header:server", r"^vercel")]),
    ("Netlify", "Hosting", [("header:x-nf-request-id", r"."), ("header:server", r"netlify")]),
    ("GitHub Pages", "Hosting", [("header:server", r"github\.com")]),
    ("Render", "Hosting", [("header:rndr-id", r"."), ("header:x-render-origin-server", r".")]),
    ("Heroku", "Hosting", [("header:via", r"vegur"), ("header:server", r"heroku")]),
    ("Firebase Hosting", "Hosting", [("header:x-firebase-hosting", r".")]),
    ("PHP", "Language", [("header:x-powered-by", r"php(?:/" + V + ")?"), ("cookie", r"^phpsessid$")]),
    ("ASP.NET", "Framework", [("header:x-powered-by", r"asp\.net"), ("header:x-aspnet-version", V), ("cookie", r"^asp\.net_sessionid$")]),
    ("Express", "Framework", [("header:x-powered-by", r"express")]),
    ("Next.js", "Framework", [("header:x-powered-by", r"next\.js(?: " + V + ")?"), ("html", r"/_next/static/|__NEXT_DATA__")]),
    ("Nuxt", "Framework", [("html", r"/_nuxt/|window\.__NUXT__")]),
    ("Gatsby", "Framework", [("html", r"id=\"___gatsby\"")]),
    ("SvelteKit", "Framework", [("html", r"__sveltekit|data-sveltekit")]),
    ("Remix", "Framework", [("html", r"__remixContext")]),
    ("Astro", "Framework", [("html", r"astro-island|data-astro-cid"), ("meta", r"astro(?: v" + V + ")?")]),
    ("Django", "Framework", [("cookie", r"^csrftoken$"), ("html", r"csrfmiddlewaretoken")]),
    ("Laravel", "Framework", [("cookie", r"^laravel_session$")]),
    ("Ruby on Rails", "Framework", [("html", r"name=\"csrf-param\" content=\"authenticity_token\""), ("cookie", r"^_[\w]+_session$")]),
    ("Flask", "Framework", [("header:server", r"werkzeug(?:/" + V + ")?")]),
    ("WordPress", "CMS", [("meta", r"wordpress(?: " + V + ")?"), ("html", r"/wp-content/|/wp-includes/")]),
    ("Drupal", "CMS", [("meta", r"drupal(?: " + V + ")?"), ("header:x-generator", r"drupal(?: " + V + ")?")]),
    ("Joomla", "CMS", [("meta", r"joomla")]),
    ("Ghost", "CMS", [("meta", r"ghost(?: " + V + ")?")]),
    ("Shopify", "E-commerce", [("header:x-shopid", r"."), ("html", r"cdn\.shopify\.com")]),
    ("WooCommerce", "E-commerce", [("html", r"woocommerce")]),
    ("Wix", "Site builder", [("header:x-wix-request-id", r"."), ("meta", r"wix\.com")]),
    ("Squarespace", "Site builder", [("html", r"static\.squarespace\.com")]),
    ("Webflow", "Site builder", [("html", r"data-wf-site")]),
    ("React", "JavaScript library", [("html", r"data-reactroot|__REACT_DEVTOOLS"), ("script", r"react(?:-dom)?(?:@|[.-])" + V)]),
    ("Vue.js", "JavaScript library", [("html", r"data-v-[0-9a-f]{8}|__VUE__"), ("script", r"vue(?:\.js)?(?:@|[.-]|/)" + V)]),
    ("Angular", "JavaScript library", [("html", r"ng-version=\"" + V + "\"")]),
    ("AngularJS", "JavaScript library", [("html", r"\bng-app\b"), ("script", r"angular(?:js)?(?:\.js)?(?:@|[.-]|/)" + V)]),
    ("jQuery", "JavaScript library", [("script", r"jquery(?:@|[.-]|/)" + V + r"(?:/|\.min)?"), ("script", r"jquery(?:\.min)?\.js\?ver=" + V), ("script", r"jquery(?:\.min)?\.js")]),
    ("jQuery UI", "JavaScript library", [("script", r"jquery-?ui(?:@|[.-]|/)" + V), ("script", r"jquery-ui(?:\.min)?\.js")]),
    ("Bootstrap", "UI framework", [("script", r"bootstrap(?:@|[.-]|/)" + V), ("style", r"bootstrap(?:@|[.-]|/)" + V), ("script", r"bootstrap(?:\.bundle)?(?:\.min)?\.js")]),
    ("Lodash", "JavaScript library", [("script", r"lodash(?:\.js)?(?:@|[.-]|/)" + V), ("script", r"lodash(?:\.min)?\.js")]),
    ("Underscore.js", "JavaScript library", [("script", r"underscore(?:\.js)?(?:@|[.-]|/)" + V), ("script", r"underscore(?:-min|\.min)?\.js")]),
    ("Moment.js", "JavaScript library", [("script", r"moment(?:\.js)?(?:@|[.-]|/)" + V), ("script", r"moment(?:\.min)?\.js")]),
    ("Handlebars", "JavaScript library", [("script", r"handlebars(?:\.js)?(?:@|[.-]|/)" + V), ("script", r"handlebars(?:\.min)?\.js")]),
    ("Axios", "JavaScript library", [("script", r"axios(?:\.js)?(?:@|[.-]|/)" + V)]),
    ("Alpine.js", "JavaScript library", [("script", r"alpinejs(?:@|/)" + V), ("html", r"\bx-data=")]),
    ("htmx", "JavaScript library", [("script", r"htmx(?:\.org)?(?:@|[.-]|/)" + V), ("html", r"\bhx-(?:get|post)=")]),
    ("Font Awesome", "UI framework", [("style", r"font-?awesome(?:@|[.-]|/)" + V), ("script", r"kit\.fontawesome\.com")]),
    ("Tailwind CSS", "UI framework", [("style", r"tailwind(?:css)?(?:@|[.-]|/)" + V), ("script", r"cdn\.tailwindcss\.com")]),
    ("Google Tag Manager", "Analytics", [("script", r"googletagmanager\.com")]),
    ("Google Analytics", "Analytics", [("script", r"google-analytics\.com|gtag/js")]),
    ("Meta Pixel", "Analytics", [("script", r"connect\.facebook\.net")]),
    ("Hotjar", "Analytics", [("script", r"static\.hotjar\.com")]),
    ("Plausible", "Analytics", [("script", r"plausible\.io")]),
    ("Sentry", "Monitoring", [("script", r"sentry-cdn\.com|@sentry/")]),
    ("Stripe.js", "Payments", [("script", r"js\.stripe\.com")]),
    ("PayPal SDK", "Payments", [("script", r"paypal\.com/sdk")]),
    ("reCAPTCHA", "Security", [("script", r"recaptcha")]),
    ("Cloudflare Turnstile", "Security", [("script", r"challenges\.cloudflare\.com/turnstile")]),
    ("hCaptcha", "Security", [("script", r"hcaptcha\.com")]),
]

# Known issues by library and version. "below" means affected when version < below (and >= from).
VULNS: dict[str, list[dict]] = {
    "jQuery": [
        {"below": "1.9.0", "ids": ["CVE-2012-6708"], "severity": "medium", "summary": "XSS: selector strings starting with text are treated as HTML."},
        {"below": "3.0.0", "ids": ["CVE-2015-9251"], "severity": "medium", "summary": "Cross-domain ajax responses with text/javascript are executed."},
        {"below": "3.4.0", "ids": ["CVE-2019-11358"], "severity": "medium", "summary": "Prototype pollution in jQuery.extend(true, ...)."},
        {"below": "3.5.0", "ids": ["CVE-2020-11022", "CVE-2020-11023"], "severity": "medium", "summary": "XSS when passing untrusted HTML to .html(), .append() and similar."},
    ],
    "jQuery UI": [
        {"below": "1.13.0", "ids": ["CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"], "severity": "medium", "summary": "XSS through altField, *Text options and .position() of."},
    ],
    "Bootstrap": [
        {"below": "3.4.0", "ids": ["CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042"], "severity": "medium", "summary": "XSS in collapse, scrollspy and tooltip data attributes."},
        {"below": "3.4.1", "ids": ["CVE-2019-8331"], "severity": "medium", "summary": "XSS in the tooltip/popover data-template attribute."},
        {"from": "4.0.0", "below": "4.1.2", "ids": ["CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042"], "severity": "medium", "summary": "XSS in collapse, scrollspy and tooltip data attributes."},
        {"from": "4.0.0", "below": "4.3.1", "ids": ["CVE-2019-8331"], "severity": "medium", "summary": "XSS in the tooltip/popover data-template attribute."},
    ],
    "Lodash": [
        {"below": "4.17.12", "ids": ["CVE-2019-10744"], "severity": "high", "summary": "Prototype pollution in defaultsDeep."},
        {"below": "4.17.21", "ids": ["CVE-2021-23337", "CVE-2020-28500"], "severity": "high", "summary": "Command injection via template, and ReDoS in trim functions."},
    ],
    "Underscore.js": [
        {"from": "1.3.2", "below": "1.12.1", "ids": ["CVE-2021-23358"], "severity": "high", "summary": "Arbitrary code execution through _.template variable settings."},
    ],
    "Moment.js": [
        {"below": "2.29.2", "ids": ["CVE-2022-24785"], "severity": "high", "summary": "Path traversal when a user-controlled locale string is loaded."},
        {"below": "2.29.4", "ids": ["CVE-2022-31129"], "severity": "high", "summary": "ReDoS when parsing long user-supplied date strings."},
    ],
    "Handlebars": [
        {"below": "4.7.7", "ids": ["CVE-2021-23369", "CVE-2021-23383"], "severity": "high", "summary": "Remote code execution when compiling untrusted templates."},
    ],
    "AngularJS": [
        {"below": "1.8.0", "ids": ["CVE-2020-7676"], "severity": "medium", "summary": "XSS through <option> elements in <select> sanitization."},
    ],
    "Axios": [
        {"below": "0.21.1", "ids": ["CVE-2020-28168"], "severity": "medium", "summary": "SSRF by following a redirect to a different host."},
        {"from": "0.8.1", "below": "1.6.0", "ids": ["CVE-2023-45857"], "severity": "medium", "summary": "XSRF-TOKEN cookie sent to third-party hosts."},
    ],
}
EOL: dict[str, list[dict]] = {
    "AngularJS": [{"below": "99", "note": "AngularJS reached end of life on 2021-12-31 and gets no security fixes."}],
    "Vue.js": [{"below": "3.0.0", "note": "Vue 2 reached end of life on 2023-12-31."}],
    "jQuery": [{"below": "3.0.0", "note": "jQuery 1.x and 2.x are no longer supported."}],
    "Bootstrap": [{"below": "4.0.0", "note": "Bootstrap 3 reached end of life in 2019."}],
    "PHP": [{"below": "8.2.0", "note": "This PHP branch no longer receives security fixes."}],
}


def vkey(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version)[:3]) + (0,) * (3 - len(re.findall(r"\d+", version)[:3]))


def known_issues(name: str, version: str) -> tuple[list[dict], list[str]]:
    if not version:
        return [], []
    v = vkey(version)
    vulns = [e for e in VULNS.get(name, []) if vkey(e.get("from", "0")) <= v < vkey(e["below"])]
    eol = [e["note"] for e in EOL.get(name, []) if v < vkey(e["below"])]
    return vulns, eol


class _Assets(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.generators: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower() and a.get("href"):
            self.styles.append(a["href"])
        elif tag == "meta" and a.get("name", "").lower() == "generator" and a.get("content"):
            self.generators.append(a["content"])


BANNERS = {
    "jQuery": r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
    "jQuery UI": r"jQuery UI - v(\d+\.\d+\.\d+)",
    "Bootstrap": r"Bootstrap v(\d+\.\d+\.\d+)",
    "Moment.js": r"version : (\d+\.\d+\.\d+)",
    "Handlebars": r"handlebars v(\d+\.\d+\.\d+)",
    "Underscore.js": r"Underscore\.js (\d+\.\d+\.\d+)",
    "AngularJS": r"AngularJS v(\d+\.\d+\.\d+)",
    "Vue.js": r"Vue\.js v(\d+\.\d+\.\d+)",
}

Fetch = Callable[[str], str]


def fingerprint(headers: dict[str, str], html: str, base_url: str, fetch: Fetch | None = None) -> dict:
    low = {k.lower(): v for k, v in headers.items()}
    cookies = [c.split("=", 1)[0].strip().lower() for c in re.split(r",(?=\s*[\w.\-]+=)", low.get("set-cookie", "")) if "=" in c]
    assets = _Assets()
    try:
        assets.feed(html or "")
    except Exception:
        pass
    sources = {
        "html": [html[:400_000]],
        "script": assets.scripts,
        "style": assets.styles,
        "meta": assets.generators,
        "cookie": cookies,
    }
    found: dict[str, dict] = {}
    for name, category, sigs in SIGNATURES:
        for source, pattern in sigs:
            if source.startswith("header:"):
                values = [low.get(source[7:], "")] if low.get(source[7:]) else []
            else:
                values = sources.get(source, [])
            for value in values:
                m = re.search(pattern, value, re.I)
                if not m:
                    continue
                version = next((g for g in m.groups() if g), "") if m.groups() else ""
                entry = found.setdefault(name, {"name": name, "category": category, "version": "", "evidence": [], "asset": ""})
                if version and not entry["version"]:
                    entry["version"] = version
                ev = f"{source}: {value[:120]}" if source != "html" else f"html: {m.group(0)[:80]}"
                if ev not in entry["evidence"]:
                    entry["evidence"].append(ev)
                if source in {"script", "style"} and not entry["asset"]:
                    entry["asset"] = urljoin(base_url, value)
                break

    # Read the license banner of library files whose URL carries no version (first bytes, at most 5 files).
    if fetch:
        pending = [e for e in found.values() if not e["version"] and e["name"] in BANNERS and e["asset"]
                   and urlparse(e["asset"]).scheme in {"http", "https"}][:5]
        if pending:
            with ThreadPoolExecutor(max_workers=5) as pool:
                heads = list(pool.map(lambda e: _safe(fetch, e["asset"]), pending))
            for entry, head in zip(pending, heads):
                m = re.search(BANNERS[entry["name"]], head or "", re.I)
                if m:
                    entry["version"] = m.group(1)
                    entry["evidence"].append("file banner: " + m.group(0)[:60])

    vulnerable = []
    for entry in found.values():
        vulns, eol = known_issues(entry["name"], entry["version"])
        entry["vulns"] = vulns
        entry["eol"] = eol
        entry["evidence"] = entry["evidence"][:3]
        if vulns or eol:
            vulnerable.append(entry["name"])
    order = ["Web server", "CDN / WAF", "Hosting", "Language", "Framework", "CMS", "E-commerce", "Site builder",
             "JavaScript library", "UI framework", "Analytics", "Monitoring", "Payments", "Security"]
    items = sorted(found.values(), key=lambda e: (order.index(e["category"]) if e["category"] in order else 99, e["name"]))
    disclosed = [e["name"] for e in items if e["version"] and e["category"] in {"Web server", "Language", "Framework", "CMS"}
                 and any(x.startswith(("header:", "meta:")) for x in e["evidence"])]
    return {"technologies": items, "vulnerable": vulnerable, "version_disclosed": disclosed, "count": len(items)}


def _safe(fetch: Fetch, url: str) -> str:
    try:
        return fetch(url) or ""
    except Exception:
        return ""
