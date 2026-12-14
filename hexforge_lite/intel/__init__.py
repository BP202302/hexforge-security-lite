"""Deeper, still passive intelligence: CSP, TLS, DNS/email, technology stack, grade and OWASP mapping."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen

from ..models import Finding, ScanContext
from .compliance import classify, summarize
from .csp import analyze_csp
from .dns_email import analyze_dns
from .fingerprint import fingerprint
from .grade import grade
from .tls_deep import analyze_tls

__all__ = ["collect", "intel_findings", "classify", "summarize", "grade"]


def _fetch_head(user_agent: str):
    def fetch(url: str) -> str:
        req = Request(url, headers={"User-Agent": user_agent, "Range": "bytes=0-3071"})
        with urlopen(req, timeout=4) as resp:
            return resp.read(3072).decode("utf-8", errors="replace")
    return fetch


def collect(context: ScanContext, user_agent: str, network: bool = True) -> dict:
    """Run every intel probe. Network probes (TLS, DNS, library banners) run in parallel."""
    csp = analyze_csp(context.headers, context.html, context.final_url)
    if not network:
        return {"csp": csp, "tls": {}, "dns": {"available": False, "issues": []},
                "stack": fingerprint(context.headers, context.html, context.final_url)}
    with ThreadPoolExecutor(max_workers=3) as pool:
        tls_f = pool.submit(analyze_tls, context.host, context.scheme, context.headers, user_agent)
        dns_f = pool.submit(_safe_dns, context.host)
        stack_f = pool.submit(fingerprint, context.headers, context.html, context.final_url, _fetch_head(user_agent))
        return {"csp": csp, "tls": _safe(tls_f), "dns": dns_f.result(), "stack": _safe(stack_f) or
                fingerprint(context.headers, context.html, context.final_url)}


def _safe(future):
    try:
        return future.result()
    except Exception:  # pragma: no cover - network dependent
        return {}


def _safe_dns(host: str) -> dict:
    try:
        return analyze_dns(host)
    except Exception as exc:  # pragma: no cover - network dependent
        return {"available": False, "error": str(exc)[:120], "issues": []}


def _finding(fid, module, title, description, location, evidence, fix, severity, confidence="high"):
    return Finding(id=fid, module=module, title=title, description=description, location=location,
                   evidence=evidence, recommendation=fix, severity=severity, confidence=confidence,
                   kind="Informational" if severity == "info" else "Review", evidence_type="direct_observation",
                   precision_note="Passive observation: no payloads were sent and nothing was exploited.")


CSP_TITLES = {
    "CSP-NO-SCRIPT-SRC": "CSP does not restrict scripts", "CSP-UNSAFE-INLINE": "CSP allows any inline script",
    "CSP-UNSAFE-EVAL": "CSP allows eval()", "CSP-WILDCARD-SCRIPT": "CSP allows scripts from any host",
    "CSP-BYPASS-HOST": "CSP allowlists hosts with known bypasses", "CSP-HTTP-SOURCE": "CSP allows a script over plain HTTP",
    "CSP-OBJECT-SRC": "CSP does not block plugins (object-src)", "CSP-BASE-URI": "CSP is missing base-uri",
    "CSP-FRAME-ANCESTORS": "CSP is missing frame-ancestors", "CSP-FORM-ACTION": "CSP is missing form-action",
    "CSP-NO-REPORTING": "CSP violations are not reported", "CSP-REPORT-ONLY": "CSP is report-only (not enforced)",
    "CSP-META": "CSP delivered in a meta tag",
}


TLS_TITLES = {
    "TLS-CERT-INVALID": "TLS certificate fails verification", "TLS-CERT-EXPIRED": "TLS certificate has expired",
    "TLS-CERT-EXPIRING": "TLS certificate expires within two weeks", "TLS-CERT-EXPIRING-SOON": "TLS certificate expires within 30 days",
    "TLS-LEGACY-10": "Server accepts TLS 1.0", "TLS-LEGACY-11": "Server accepts TLS 1.1", "TLS-NO-13": "TLS 1.3 not offered",
    "TLS-WEAK-CIPHER": "Weak TLS cipher negotiated", "TLS-NO-HTTP-REDIRECT": "Plain HTTP is not redirected to HTTPS",
    "TLS-HSTS-SHORT": "HSTS max-age is short",
}
DNS_TITLES = {
    "DNS-SPF-MISSING": "No SPF record (email spoofing)", "DNS-SPF-MULTIPLE": "Multiple SPF records break SPF",
    "DNS-SPF-PASS-ALL": "SPF authorizes every sender (+all)", "DNS-SPF-NEUTRAL": "SPF ends in neutral ?all",
    "DNS-SPF-NO-ALL": "SPF has no all mechanism", "DNS-SPF-TOO-MANY-LOOKUPS": "SPF exceeds the 10-lookup limit",
    "DNS-SPF-NEAR-LIMIT": "SPF is close to the 10-lookup limit", "DNS-DMARC-MISSING": "No DMARC policy (email spoofing)",
    "DNS-DMARC-NONE": "DMARC policy does not block spoofing (p=none)", "DNS-DMARC-INVALID": "DMARC record has no valid policy",
    "DNS-DMARC-PCT": "DMARC applies to part of the mail only", "DNS-CAA-MISSING": "No CAA record restricting certificate issuers",
}


def intel_findings(intel: dict) -> list[Finding]:
    out: list[Finding] = []
    csp = intel.get("csp") or {}
    for c in csp.get("checks", []):
        if c["severity"] == "info":
            continue
        out.append(_finding("HF-" + c["id"], "csp_evaluator", CSP_TITLES.get(c["id"], c["id"]), c["message"],
                            f"Content-Security-Policy ({csp.get('source')}) · {c['directive']}",
                            csp.get("policy", "")[:400], c["fix"], c["severity"]))
    tls = intel.get("tls") or {}
    for i in tls.get("issues", []):
        if i["severity"] == "info":
            continue
        out.append(_finding("HF-" + i["id"], "tls_deep", TLS_TITLES.get(i["id"], i["id"]), i["message"],
                            "TLS endpoint", i["message"], i["fix"], i["severity"]))
    dns = intel.get("dns") or {}
    for i in dns.get("issues", []):
        if i["severity"] == "info":
            continue
        evidence = (dns.get("spf", {}).get("record") if "SPF" in i["id"] else dns.get("dmarc", {}).get("record") if "DMARC" in i["id"] else "") or "No record found"
        out.append(_finding("HF-" + i["id"], "dns_email", DNS_TITLES.get(i["id"], i["id"]), i["message"],
                            f"DNS · {dns.get('domain', '')}", evidence, i["fix"], i["severity"]))
    stack = intel.get("stack") or {}
    for tech in stack.get("technologies", []):
        vulns = tech.get("vulns", [])
        if vulns:
            rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            worst = min((v["severity"] for v in vulns), key=lambda x: rank.get(x, 9))
            cves = [i for v in vulns for i in v["ids"]]
            fix_to = max((v["below"] for v in vulns), key=lambda x: [int(p) for p in x.split(".")])
            out.append(_finding(f"HF-LIB-{tech['name'].upper().replace(' ', '-').replace('.', '')}", "tech_stack",
                                f"{tech['name']} {tech['version']} has {len(cves)} known vulnerabilit{'y' if len(cves) == 1 else 'ies'}",
                                " ".join(f"{', '.join(v['ids'])}: {v['summary']}" for v in vulns), tech.get("asset") or "Detected technology",
                                "; ".join(tech.get("evidence", [])), f"Upgrade {tech['name']} to {fix_to} or later (latest stable is best).",
                                worst, confidence="medium"))
        for note in tech.get("eol", []):
            out.append(_finding(f"HF-EOL-{tech['name'].upper().replace(' ', '-').replace('.', '')}", "tech_stack",
                                f"{tech['name']} {tech['version']} is end of life", note, tech.get("asset") or "Detected technology",
                                "; ".join(tech.get("evidence", [])), f"Plan a move to a supported {tech['name']} release.", "low",
                                confidence="medium"))
    return out
