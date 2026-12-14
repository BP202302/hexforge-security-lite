"""Category scores (0-100) and an overall letter grade from findings and the intel sections."""

from __future__ import annotations

PENALTY = {"critical": 45, "high": 25, "medium": 12, "low": 4, "info": 0}
CATEGORIES = [
    ("headers", "Browser hardening", 0.22),
    ("transport", "TLS and HTTPS", 0.22),
    ("content", "Content and exposure", 0.16),
    ("components", "Third-party components", 0.16),
    ("cookies", "Cookies and sessions", 0.10),
    ("email", "DNS and email spoofing", 0.14),
]
MODULE_CATEGORY = {
    "security_headers": "headers", "clickjacking": "headers", "content_type": "headers", "csp_evaluator": "headers",
    "cors_policy": "headers", "tls_basics": "transport", "tls_deep": "transport", "redirect_policy": "transport",
    "mixed_content": "transport", "cookie_flags": "cookies", "cache_policy": "cookies", "forms_basics": "cookies",
    "metadata_exposure": "content", "comments_exposure": "content", "email_token_exposure": "content",
    "robots_sitemap": "content", "security_txt": "content", "http_methods": "content", "client_surface": "content",
    "js_surface_analyzer": "content", "external_resources": "components", "tech_stack": "components", "dns_email": "email",
}


def letter(score: float, worst: str) -> str:
    if score >= 95 and worst not in {"critical", "high", "medium"}:
        g = "A+"
    elif score >= 85:
        g = "A"
    elif score >= 72:
        g = "B"
    elif score >= 58:
        g = "C"
    elif score >= 42:
        g = "D"
    else:
        g = "F"
    caps = {"critical": "D", "high": "C"}
    if worst in caps and "ABCDF".index(g[0]) < "ABCDF".index(caps[worst]):
        g = caps[worst]
    return g


def grade(findings: list[dict], intel: dict) -> dict:
    buckets: dict[str, list[dict]] = {key: [] for key, _, _ in CATEGORIES}
    for f in findings:
        buckets.setdefault(MODULE_CATEGORY.get(f.get("module", ""), "content"), []).append(f)
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    cats = []
    total = weight_sum = 0.0
    worst_all = "info"
    for key, label, weight in CATEGORIES:
        items = buckets.get(key, [])
        if key == "email" and not intel.get("dns", {}).get("available"):
            cats.append({"id": key, "label": label, "score": None, "grade": "n/a", "issues": 0})
            continue
        score = 100.0
        worst = "info"
        for f in items:
            score -= PENALTY.get(f.get("severity", "info"), 0)
            if rank.get(f.get("severity", "info"), 4) < rank[worst]:
                worst = f.get("severity", "info")
        if key == "headers" and intel.get("csp"):
            csp_score = intel["csp"].get("score", 0)
            score = min(score, 40 + csp_score * 0.6)
        score = max(0.0, min(100.0, score))
        if rank[worst] < rank[worst_all]:
            worst_all = worst
        cats.append({"id": key, "label": label, "score": round(score), "grade": letter(score, worst),
                     "issues": sum(1 for f in items if f.get("severity") != "info")})
        total += score * weight
        weight_sum += weight
    overall = round(total / weight_sum) if weight_sum else 0
    return {"score": overall, "grade": letter(overall, worst_all), "categories": cats, "worst": worst_all}
