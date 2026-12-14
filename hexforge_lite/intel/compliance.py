"""Map each finding to an OWASP Top 10 (2021) category and a CWE."""

from __future__ import annotations

OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A09": "A09:2021 Security Logging and Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

BY_ID = {
    "HF-LITE-001": ("A05", "CWE-693"), "HF-LITE-002": ("A05", "CWE-200"), "HF-LITE-003": ("A05", "CWE-200"),
    "HF-LITE-004": ("A05", "CWE-16"), "HF-LITE-005": ("A05", "CWE-942"), "HF-LITE-012": ("A05", "CWE-693"),
    "HF-LITE-013": ("A05", "CWE-615"), "HF-LITE-014": ("A04", "CWE-525"), "HF-LITE-016": ("A01", "CWE-352"),
    "HF-LITE-017": ("A02", "CWE-319"), "HF-LITE-029": ("A02", "CWE-326"), "HF-LITE-030": ("A02", "CWE-319"),
    "HF-LITE-037": ("A02", "CWE-319"),
}
BY_MODULE = {
    "security_headers": ("A05", "CWE-693"), "clickjacking": ("A05", "CWE-1021"), "cors_policy": ("A05", "CWE-942"),
    "cookie_flags": ("A05", "CWE-614"), "cache_policy": ("A04", "CWE-525"), "redirect_policy": ("A02", "CWE-319"),
    "content_type": ("A05", "CWE-16"), "metadata_exposure": ("A05", "CWE-200"), "comments_exposure": ("A05", "CWE-615"),
    "email_token_exposure": ("A01", "CWE-200"), "external_resources": ("A08", "CWE-353"), "mixed_content": ("A02", "CWE-319"),
    "forms_basics": ("A04", "CWE-1173"), "client_surface": ("A01", "CWE-200"), "js_surface_analyzer": ("A01", "CWE-200"),
    "robots_sitemap": ("A05", "CWE-200"), "security_txt": ("A09", "CWE-1059"), "http_methods": ("A05", "CWE-650"),
    "tls_basics": ("A02", "CWE-319"), "csp_evaluator": ("A03", "CWE-1021"), "tls_deep": ("A02", "CWE-326"),
    "dns_email": ("A07", "CWE-290"), "tech_stack": ("A06", "CWE-1104"),
}
CWE_OVERRIDE = {
    "HF-CSP-UNSAFE-INLINE": "CWE-79", "HF-CSP-UNSAFE-EVAL": "CWE-95", "HF-CSP-WILDCARD-SCRIPT": "CWE-79",
    "HF-CSP-BYPASS-HOST": "CWE-79", "HF-CSP-NO-SCRIPT-SRC": "CWE-79", "HF-CSP-FRAME-ANCESTORS": "CWE-1021",
    "HF-TLS-CERT-INVALID": "CWE-295", "HF-TLS-CERT-EXPIRED": "CWE-298", "HF-TLS-NO-HTTP-REDIRECT": "CWE-319",
    "HF-DNS-CAA-MISSING": "CWE-295", "HF-DNS-NO-DNSSEC": "CWE-350",
}
CWE_NAMES = {
    "CWE-16": "Configuration", "CWE-79": "Cross-site Scripting", "CWE-95": "Eval Injection",
    "CWE-200": "Exposure of Sensitive Information", "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-295": "Improper Certificate Validation", "CWE-298": "Improper Validation of Certificate Expiration",
    "CWE-319": "Cleartext Transmission of Sensitive Information", "CWE-326": "Inadequate Encryption Strength",
    "CWE-350": "Reliance on Reverse DNS Resolution", "CWE-352": "Cross-Site Request Forgery",
    "CWE-353": "Missing Support for Integrity Check", "CWE-525": "Browser Cache Containing Sensitive Information",
    "CWE-614": "Sensitive Cookie Without Secure Attribute", "CWE-615": "Sensitive Information in Source Code Comments",
    "CWE-650": "Trusting HTTP Permission Methods on the Server Side", "CWE-693": "Protection Mechanism Failure",
    "CWE-942": "Permissive Cross-domain Policy", "CWE-1021": "Improper Restriction of Rendered UI Layers",
    "CWE-1059": "Insufficient Technical Documentation", "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1173": "Improper Use of Validation Framework",
}


def classify(finding: dict) -> dict:
    owasp, cwe = BY_ID.get(finding.get("id", "")) or BY_MODULE.get(finding.get("module", ""), ("A05", "CWE-16"))
    cwe = CWE_OVERRIDE.get(finding.get("id", ""), cwe)
    if finding.get("id", "").startswith("HF-DNS-CAA"):
        owasp = "A02"
    return {"owasp": OWASP[owasp], "owasp_id": owasp, "cwe": cwe, "cwe_name": CWE_NAMES.get(cwe, "")}


def summarize(findings: list[dict]) -> list[dict]:
    rows: dict[str, dict] = {}
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in findings:
        key = f.get("owasp_id", "A05")
        row = rows.setdefault(key, {"id": key, "name": OWASP[key], "count": 0, "worst": "info", "cwes": set()})
        if f.get("severity") == "info":
            continue
        row["count"] += 1
        row["cwes"].add(f.get("cwe", ""))
        if rank.get(f.get("severity", "info"), 4) < rank[row["worst"]]:
            row["worst"] = f.get("severity", "info")
    out = []
    for key in sorted(OWASP):
        row = rows.get(key, {"id": key, "name": OWASP[key], "count": 0, "worst": "", "cwes": set()})
        out.append({**row, "cwes": sorted(c for c in row["cwes"] if c)})
    return out
