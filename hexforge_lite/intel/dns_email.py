"""DNS and email-spoofing posture: SPF, DMARC, DKIM, CAA, DNSSEC, MX, via DNS-over-HTTPS."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable
from urllib.parse import urlencode
from urllib.request import Request, urlopen

RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")
TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "mxvault")
# Second-level suffixes where the registrable domain has three labels.
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "com.br", "com.mx",
                "com.ar", "com.co", "com.sv", "edu.sv", "gob.sv", "org.sv", "co.jp", "com.cn", "co.in", "co.za",
                "com.tr", "com.es", "com.pe", "com.gt", "com.hn", "com.ni", "co.cr", "com.ec", "com.uy", "com.ve"}

Resolver = Callable[[str, str], dict]


def doh_query(name: str, rtype: str, timeout: int = 4) -> dict:
    last = None
    for base in RESOLVERS:
        try:
            req = Request(f"{base}?{urlencode({'name': name, 'type': rtype})}",
                          headers={"Accept": "application/dns-json", "User-Agent": "HexForgeSecurityLite"})
            with urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read(200_000).decode("utf-8"))
        except Exception as exc:  # pragma: no cover - network dependent
            last = exc
    return {"Status": -1, "error": str(last)[:120]}


def registrable_domain(host: str) -> str:
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    take = 3 if ".".join(labels[-2:]) in MULTI_SUFFIX else 2
    return ".".join(labels[-take:])


def _answers(resp: dict, rtype: str) -> list[str]:
    code = TYPES[rtype]
    out = []
    for ans in resp.get("Answer") or []:
        if ans.get("type") == code:
            data = str(ans.get("data", ""))
            if rtype == "TXT":
                data = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data.strip('"')
            out.append(data)
    return out


def _caa_value(raw: str) -> str:
    # Resolvers return either "0 issue \"letsencrypt.org\"" or a hex dump ("\\# 22 00 05 ...").
    if raw.startswith("\\#"):
        try:
            data = bytes.fromhex("".join(raw.split()[2:]))
            tag_len = data[1]
            tag = data[2:2 + tag_len].decode()
            value = data[2 + tag_len:].decode(errors="replace")
            return f"{data[0]} {tag} \"{value}\""
        except Exception:
            return raw
    return raw


def analyze_spf(records: list[str]) -> dict:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    out = {"record": spf[0] if spf else "", "count": len(spf), "all": "", "lookups": 0, "includes": []}
    if not spf:
        return out
    terms = spf[0].split()[1:]
    for term in terms:
        t = term.lower().lstrip("+")
        if t.endswith("all") and len(t) <= 4:
            out["all"] = term if term[0] in "+-~?" else "+all"
        mech = re.sub(r"^[+\-~?]", "", t).split(":")[0].split("=")[0].split("/")[0]
        if mech in {"include", "a", "mx", "ptr", "exists", "redirect"}:
            out["lookups"] += 1
        if mech == "include":
            out["includes"].append(term.split(":", 1)[1] if ":" in term else "")
    return out


def analyze_dmarc(records: list[str]) -> dict:
    dm = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    out = {"record": dm[0] if dm else "", "policy": "", "subdomain_policy": "", "pct": 100, "rua": "", "count": len(dm)}
    if not dm:
        return out
    tags = {}
    for part in dm[0].split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    out["policy"] = tags.get("p", "").lower()
    out["subdomain_policy"] = tags.get("sp", "").lower()
    try:
        out["pct"] = int(tags.get("pct", "100"))
    except ValueError:
        pass
    out["rua"] = tags.get("rua", "")
    return out


def analyze_dns(host: str, resolve: Resolver = doh_query) -> dict:
    domain = registrable_domain(host)
    jobs = {
        "A": (host, "A"), "AAAA": (host, "AAAA"), "NS": (domain, "NS"), "MX": (domain, "MX"),
        "TXT": (domain, "TXT"), "DMARC": (f"_dmarc.{domain}", "TXT"), "CAA": (domain, "CAA"),
    }
    for sel in DKIM_SELECTORS:
        jobs[f"DKIM:{sel}"] = (f"{sel}._domainkey.{domain}", "TXT")
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = {k: pool.submit(resolve, n, t) for k, (n, t) in jobs.items()}
        raw = {k: f.result() for k, f in futures.items()}

    if all(r.get("Status") == -1 for r in raw.values()):
        return {"available": False, "domain": domain, "error": "DNS lookups could not be made from the scanner.", "issues": []}

    a = _answers(raw["A"], "A")
    aaaa = _answers(raw["AAAA"], "AAAA")
    ns = _answers(raw["NS"], "NS")
    mx = sorted(_answers(raw["MX"], "MX"), key=lambda v: int(v.split()[0]) if v.split()[0].isdigit() else 99)
    txt = _answers(raw["TXT"], "TXT")
    caa = [_caa_value(v) for v in _answers(raw["CAA"], "CAA")]
    spf = analyze_spf(txt)
    dmarc = analyze_dmarc(_answers(raw["DMARC"], "TXT"))
    dkim = [sel for sel in DKIM_SELECTORS if any("p=" in v for v in _answers(raw[f"DKIM:{sel}"], "TXT"))]
    dnssec = bool(raw["A"].get("AD") or raw["NS"].get("AD"))
    verifications = sorted({re.split(r"[=:]", v, 1)[0] for v in txt if re.match(r"^[\w.-]+-(site-)?verification[=:]", v, re.I)})

    issues = []

    def add(sev, cid, msg, fix):
        issues.append({"id": cid, "severity": sev, "message": msg, "fix": fix})

    sends_mail = bool(mx)
    if not spf["record"]:
        add("medium" if sends_mail else "low", "DNS-SPF-MISSING",
            f"{domain} has no SPF record, so anyone can send mail that claims to come from it.",
            "Publish v=spf1 with your real senders and -all" if sends_mail else "This domain has no MX: publish v=spf1 -all to say it never sends mail.")
    else:
        if spf["count"] > 1:
            add("high", "DNS-SPF-MULTIPLE", f"{spf['count']} SPF records: receivers treat this as a permanent error and SPF fails.",
                "Merge them into one v=spf1 record.")
        allq = spf["all"].lower()
        if allq in {"+all", "all"}:
            add("high", "DNS-SPF-PASS-ALL", "SPF ends in +all, which authorizes every server on the internet.", "Change it to -all (or ~all while testing).")
        elif allq == "?all":
            add("medium", "DNS-SPF-NEUTRAL", "SPF ends in ?all (neutral), which gives receivers no instruction.", "Change it to -all or ~all.")
        elif not allq:
            add("low", "DNS-SPF-NO-ALL", "SPF has no all mechanism, so unlisted senders are not rejected.", "End the record with -all.")
        if spf["lookups"] > 10:
            add("high", "DNS-SPF-TOO-MANY-LOOKUPS", f"SPF uses {spf['lookups']} DNS-lookup mechanisms at the top level (limit 10), which breaks SPF.",
                "Flatten includes or drop senders you no longer use.")
        elif spf["lookups"] >= 8:
            add("low", "DNS-SPF-NEAR-LIMIT", f"SPF uses {spf['lookups']} of 10 lookup mechanisms before counting nested includes.",
                "Check nested includes; the 10-lookup limit counts them too.")
    if not dmarc["record"]:
        add("medium", "DNS-DMARC-MISSING", f"No DMARC record at _dmarc.{domain}: spoofed mail is not quarantined or reported.",
            "Start with v=DMARC1; p=none; rua=mailto:you@yourdomain, then move to quarantine and reject.")
    else:
        if dmarc["policy"] == "none":
            add("medium", "DNS-DMARC-NONE", "DMARC policy is p=none: it reports spoofing but does not stop it.",
                "Move to p=quarantine, then p=reject, once reports show your own mail passes.")
        elif dmarc["policy"] not in {"quarantine", "reject"}:
            add("medium", "DNS-DMARC-INVALID", "The DMARC record has no valid p= tag, so receivers ignore it.", "Set p=none, quarantine or reject.")
        if dmarc["pct"] < 100 and dmarc["policy"] in {"quarantine", "reject"}:
            add("low", "DNS-DMARC-PCT", f"DMARC only applies to {dmarc['pct']}% of failing mail.", "Raise pct to 100.")
        if not dmarc["rua"]:
            add("info", "DNS-DMARC-NO-RUA", "DMARC has no rua= address, so you get no aggregate reports.", "Add rua=mailto:dmarc@yourdomain.")
    if sends_mail and not dkim:
        add("info", "DNS-DKIM-UNSEEN", f"No DKIM key found at {len(DKIM_SELECTORS)} common selectors (yours may use another name).",
            "Check your mail provider's DKIM setting is on.")
    if not caa:
        add("low", "DNS-CAA-MISSING", "No CAA record, so any certificate authority may issue certificates for this domain.",
            'Add CAA records for the CAs you use, e.g. 0 issue "letsencrypt.org".')
    if not dnssec:
        add("info", "DNS-NO-DNSSEC", "DNS answers are not DNSSEC-validated.", "Enable DNSSEC at your DNS host and registrar if they support it.")
    if a and not aaaa:
        add("info", "DNS-NO-IPV6", "The host has no IPv6 (AAAA) address.", "Optional: add IPv6 if your host supports it.")

    return {
        "available": True,
        "domain": domain,
        "records": {"A": a, "AAAA": aaaa, "NS": ns, "MX": mx, "CAA": caa, "TXT_count": len(txt)},
        "spf": spf,
        "dmarc": dmarc,
        "dkim_selectors": dkim,
        "dnssec": dnssec,
        "verifications": verifications,
        "issues": issues,
    }
