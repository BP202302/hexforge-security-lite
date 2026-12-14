"""Content-Security-Policy evaluation and a starter policy built from what the page loads."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

# Hosts that serve JSONP endpoints or whole script libraries anyone can publish to, so
# allowlisting them in script-src lets an attacker load their own code (known CSP bypasses).
BYPASS_HOSTS = (
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "ajax.googleapis.com",
    "www.google.com", "www.gstatic.com", "accounts.google.com", "raw.githubusercontent.com",
    "*.googleapis.com", "*.cloudfront.net", "*.herokuapp.com", "*.firebaseapp.com",
    "*.appspot.com", "*.azurewebsites.net", "*.github.io", "*.s3.amazonaws.com",
)
FETCH_DIRECTIVES = ("script-src", "style-src", "img-src", "connect-src", "font-src",
                    "frame-src", "media-src", "object-src", "worker-src", "manifest-src")


def parse_policy(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:  # browsers ignore repeated directives
            continue
        directives[name] = tokens[1:]
    return directives


class _MetaCsp(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.policies: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag != "meta":
            return
        data = {k.lower(): (v or "") for k, v in attrs}
        if data.get("http-equiv", "").lower() == "content-security-policy" and data.get("content"):
            self.policies.append(data["content"])


class _Resources(HTMLParser):
    """Collects the origins a page loads from, by kind, for the starter policy."""

    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.origins: dict[str, set[str]] = {k: set() for k in
                                             ("script", "style", "img", "font", "frame", "form", "media", "connect")}
        self.inline_scripts = 0
        self.inline_handlers = 0
        self.inline_styles = 0
        self._in_script = False

    def _add(self, kind: str, url: str) -> None:
        if not url or url.startswith(("javascript:", "#", "mailto:", "tel:")):
            return
        if url.startswith("data:"):
            self.origins[kind].add("data:")
            return
        full = urljoin(self.base, url)
        p = urlparse(full)
        if p.scheme in {"http", "https"} and p.netloc:
            self.origins[kind].add(f"{p.scheme}://{p.netloc}")

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if any(k.startswith("on") for k in a):
            self.inline_handlers += 1
        if "style" in a:
            self.inline_styles += 1
        if tag == "script":
            if a.get("src"):
                self._add("script", a["src"])
            elif a.get("type", "").lower() not in {"application/ld+json", "application/json", "text/template", "importmap"}:
                self._in_script = True
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel:
                self._add("style", a.get("href", ""))
            elif "preload" in rel and a.get("as") == "font":
                self._add("font", a.get("href", ""))
            elif "icon" in rel:
                self._add("img", a.get("href", ""))
        elif tag in {"img", "source"} and a.get("src"):
            self._add("img", a["src"])
        elif tag in {"iframe", "frame"} and a.get("src"):
            self._add("frame", a["src"])
        elif tag == "form":
            self._add("form", a.get("action", "") or self.base)
        elif tag in {"video", "audio"} and a.get("src"):
            self._add("media", a["src"])
        elif tag == "style":
            self.inline_styles += 1

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_scripts += 1
            self._in_script = False

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False


def _check(checks, cid, severity, directive, message, fix):
    checks.append({"id": cid, "severity": severity, "directive": directive, "message": message, "fix": fix})


def _host_matches(source: str, pattern: str) -> bool:
    host = re.sub(r"^[a-z]+://", "", source.lower()).split("/")[0].split(":")[0]
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) or host == pattern
    return host == pattern


def evaluate(directives: dict[str, list[str]]) -> list[dict]:
    checks: list[dict] = []
    default = directives.get("default-src")
    script = directives.get("script-src", default)
    script_name = "script-src" if "script-src" in directives else "default-src"
    if script is None:
        _check(checks, "CSP-NO-SCRIPT-SRC", "high", "script-src",
               "No script-src or default-src: the policy does not restrict where scripts load from.",
               "Add script-src 'self' (plus nonces or hashes for inline code).")
    else:
        lowered = [v.lower() for v in script]
        has_nonce = any(v.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for v in lowered)
        strict_dynamic = "'strict-dynamic'" in lowered
        if "'unsafe-inline'" in lowered and not has_nonce:
            _check(checks, "CSP-UNSAFE-INLINE", "high", script_name,
                   "'unsafe-inline' allows any inline script, so the policy gives almost no XSS protection.",
                   "Replace 'unsafe-inline' with per-response nonces or script hashes.")
        if "'unsafe-eval'" in lowered:
            _check(checks, "CSP-UNSAFE-EVAL", "medium", script_name,
                   "'unsafe-eval' allows eval() and new Function(), which turns string injection into code execution.",
                   "Remove 'unsafe-eval'; refactor code or libraries that need eval.")
        if not strict_dynamic:
            for v in lowered:
                if v in {"*", "http:", "https:", "data:", "blob:"}:
                    _check(checks, "CSP-WILDCARD-SCRIPT", "high", script_name,
                           f"Source {v} lets scripts load from {'any host' if v != 'data:' else 'data: URLs'}.",
                           "List exact hosts, or use nonces with 'strict-dynamic'.")
            bypass = sorted({v for v in lowered for pat in BYPASS_HOSTS if _host_matches(v, pat)})
            if bypass:
                _check(checks, "CSP-BYPASS-HOST", "medium", script_name,
                       "Allowlisted hosts serve JSONP or user-published scripts that are known CSP bypasses: " + ", ".join(bypass),
                       "Pin exact script URLs with hashes, or move to nonces with 'strict-dynamic'.")
        if "http:" not in lowered and any(v.startswith("http://") for v in lowered):
            _check(checks, "CSP-HTTP-SOURCE", "medium", script_name,
                   "A script source uses plain http://, so a network attacker can swap the script.",
                   "Serve that script over https:// and update the policy.")
    obj = directives.get("object-src", default)
    if obj is None or [v.lower() for v in obj] != ["'none'"]:
        _check(checks, "CSP-OBJECT-SRC", "medium", "object-src",
               "object-src is not 'none', so plugin content (<object>, <embed>) can still run.",
               "Add object-src 'none'.")
    if "base-uri" not in directives:
        _check(checks, "CSP-BASE-URI", "medium", "base-uri",
               "No base-uri: an injected <base> tag can redirect relative script URLs, even with nonces.",
               "Add base-uri 'self' (or 'none').")
    if "frame-ancestors" not in directives:
        _check(checks, "CSP-FRAME-ANCESTORS", "low", "frame-ancestors",
               "No frame-ancestors, so other sites may frame this page unless X-Frame-Options covers it.",
               "Add frame-ancestors 'self' (or 'none').")
    if "form-action" not in directives:
        _check(checks, "CSP-FORM-ACTION", "low", "form-action",
               "No form-action: injected forms can post data to any host (form-action does not fall back to default-src).",
               "Add form-action 'self' plus any real form hosts.")
    if not any(k in directives for k in ("report-uri", "report-to")):
        _check(checks, "CSP-NO-REPORTING", "info", "report-to",
               "Violations are not reported, so blocked attacks and broken pages go unseen.",
               "Add report-to (or report-uri) pointing at a collector.")
    return checks


def _score(checks: list[dict], present: bool, enforced: bool) -> int:
    if not present:
        return 0
    penalty = {"high": 30, "medium": 12, "low": 5, "info": 1}
    score = 100 - sum(penalty.get(c["severity"], 0) for c in checks)
    if not enforced:
        score = min(score, 35)
    return max(0, min(100, score))


def suggest_policy(html: str, base_url: str) -> dict:
    parser = _Resources(base_url)
    try:
        parser.feed(html or "")
    except Exception:
        pass
    own = urlparse(base_url)
    own_origin = f"{own.scheme}://{own.netloc}"

    def sources(kind: str, extra: tuple[str, ...] = ()) -> list[str]:
        found = sorted(o for o in parser.origins[kind] if o != own_origin)
        return ["'self'", *extra, *found]

    script = sources("script")
    if parser.inline_scripts:
        script = ["'self'", "'nonce-{RANDOM}'", "'strict-dynamic'", *script[1:]]
    style = sources("style")
    if parser.inline_styles:
        style.append("'unsafe-inline'")
    img = sources("img", ("data:",)) if "data:" not in parser.origins["img"] else sources("img")
    form = sources("form")
    lines = [
        "default-src 'self'",
        "script-src " + " ".join(dict.fromkeys(script)),
        "style-src " + " ".join(dict.fromkeys(style)),
        "img-src " + " ".join(dict.fromkeys(img)),
        "font-src " + " ".join(dict.fromkeys(sources("font"))),
        "connect-src 'self'",
        "frame-src " + (" ".join(dict.fromkeys(sources("frame"))) if parser.origins["frame"] else "'none'"),
        "object-src 'none'",
        "base-uri 'self'",
        "form-action " + " ".join(dict.fromkeys(form)),
        "frame-ancestors 'self'",
        "upgrade-insecure-requests",
    ]
    notes = []
    if parser.inline_scripts:
        notes.append(f"{parser.inline_scripts} inline script block(s): give each a nonce generated per response; 'strict-dynamic' lets scripts they load run.")
    if parser.inline_handlers:
        notes.append(f"{parser.inline_handlers} element(s) use inline on* event handlers, which nonces do not cover: move them to addEventListener.")
    if parser.inline_styles:
        notes.append("Inline styles were found, so style-src keeps 'unsafe-inline' (low risk compared with scripts).")
    notes.append("connect-src only allows 'self': add the API hosts your JavaScript calls. Ship it as Content-Security-Policy-Report-Only first.")
    return {
        "policy": "; ".join(lines),
        "origins": {k: sorted(v) for k, v in parser.origins.items() if v},
        "inline_scripts": parser.inline_scripts,
        "inline_handlers": parser.inline_handlers,
        "notes": notes,
    }


def analyze_csp(headers: dict[str, str], html: str, base_url: str) -> dict:
    low = {k.lower(): v for k, v in headers.items()}
    policy, source, enforced = "", "none", False
    if low.get("content-security-policy"):
        policy, source, enforced = low["content-security-policy"], "header", True
    else:
        meta = _MetaCsp()
        try:
            meta.feed(html or "")
        except Exception:
            pass
        if meta.policies:
            policy, source, enforced = meta.policies[0], "meta", True
        elif low.get("content-security-policy-report-only"):
            policy, source = low["content-security-policy-report-only"], "report-only"
    directives = parse_policy(policy) if policy else {}
    checks = evaluate(directives) if policy else []
    if policy and not enforced:
        checks.insert(0, {"id": "CSP-REPORT-ONLY", "severity": "medium", "directive": "-",
                          "message": "The policy is Report-Only: browsers log violations but block nothing.",
                          "fix": "Switch to Content-Security-Policy once the reports are clean."})
    if source == "meta":
        checks.append({"id": "CSP-META", "severity": "info", "directive": "-",
                       "message": "Policy set in a <meta> tag: frame-ancestors, report-uri and sandbox are ignored there.",
                       "fix": "Send the policy as an HTTP header."})
    return {
        "present": bool(policy),
        "source": source,
        "enforced": enforced,
        "policy": policy,
        "directives": [{"name": k, "values": v} for k, v in directives.items()],
        "checks": checks,
        "score": _score(checks, bool(policy), enforced),
        "suggested": suggest_policy(html, base_url),
    }
