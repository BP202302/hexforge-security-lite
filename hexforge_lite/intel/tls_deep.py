"""TLS certificate, protocol support and HTTPS enforcement, using ordinary client handshakes."""

from __future__ import annotations

import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

TIMEOUT = 5
PROTOCOLS = [
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
]


def _name(seq) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in seq or []:
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def _cert_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _handshake(host: str, port: int = 443) -> dict:
    """One verified handshake; on a verification failure, a second unverified one to show why."""
    result: dict = {"verified": False, "error": ""}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                result.update(verified=True, cert=tls.getpeercert(), version=tls.version(), cipher=tls.cipher())
                return result
    except ssl.SSLCertVerificationError as exc:
        result["error"] = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError) as exc:
        result["error"] = str(exc)
        return result
    # Verification failed: reconnect without verification only to describe the certificate.
    loose = ssl.create_default_context()
    loose.check_hostname = False
    loose.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with loose.wrap_socket(sock, server_hostname=host) as tls:
                result.update(version=tls.version(), cipher=tls.cipher())
                der = tls.getpeercert(binary_form=True)
                if der:
                    result["cert"] = _decode_der(der)
    except (OSError, ssl.SSLError):
        pass
    return result


def _decode_der(der: bytes) -> dict:
    """Decode an unverified certificate with the stdlib's own parser, to show what is wrong with it."""
    import os
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
            path = fh.name
        try:
            return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            os.unlink(path)
    except Exception:
        return {}


def _supports(host: str, version: ssl.TLSVersion, port: int = 443) -> bool | None:
    """True/False when the handshake answers, None when this client cannot test the version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version() is not None
    except ssl.SSLError as exc:
        text = str(exc).lower()
        if "no protocols available" in text or "unsupported protocol" in text and "local" in text:
            return None
        return False
    except OSError:
        return False


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _http_redirect(host: str, user_agent: str) -> dict:
    opener = build_opener(_NoRedirect)
    try:
        resp = opener.open(Request(f"http://{host}/", headers={"User-Agent": user_agent}, method="HEAD"), timeout=TIMEOUT)
        return {"status": resp.status, "location": "", "upgrades": False}
    except HTTPError as exc:
        loc = exc.headers.get("Location", "") if exc.headers else ""
        return {"status": exc.code, "location": loc[:200], "upgrades": exc.code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://")}
    except (URLError, OSError) as exc:
        return {"status": 0, "location": "", "upgrades": False, "error": str(getattr(exc, "reason", exc))[:120]}


def parse_hsts(value: str) -> dict:
    out = {"present": bool(value), "max_age": 0, "include_subdomains": False, "preload": False, "preload_ready": False}
    if not value:
        return out
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    out["max_age"] = int(m.group(1)) if m else 0
    out["include_subdomains"] = bool(re.search(r"includesubdomains", value, re.I))
    out["preload"] = bool(re.search(r"\bpreload\b", value, re.I))
    out["preload_ready"] = out["max_age"] >= 31536000 and out["include_subdomains"] and out["preload"]
    return out


def analyze_tls(host: str, scheme: str, headers: dict[str, str], user_agent: str, now: datetime | None = None, port: int = 443) -> dict:
    now = now or datetime.now(timezone.utc)
    low = {k.lower(): v for k, v in headers.items()}
    hsts = parse_hsts(low.get("strict-transport-security", "") if scheme == "https" else "")
    report: dict = {"https": scheme == "https", "hsts": hsts, "issues": []}
    if not host:
        return report
    with ThreadPoolExecutor(max_workers=6) as pool:
        redirect_f = pool.submit(_http_redirect, host, user_agent)
        hs_f = pool.submit(_handshake, host, port)
        proto_f = {name: pool.submit(_supports, host, ver, port) for name, ver in PROTOCOLS}
        report["http_redirect"] = redirect_f.result()
        hs = hs_f.result()
        protocols = {name: f.result() for name, f in proto_f.items()}

    report["protocols"] = protocols
    report["verified"] = hs.get("verified", False)
    report["verify_error"] = hs.get("error", "")
    report["negotiated"] = hs.get("version") or ""
    cipher = hs.get("cipher")
    report["cipher"] = {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]} if cipher else None
    cert = hs.get("cert")
    if cert:
        subject, issuer = _name(cert.get("subject")), _name(cert.get("issuer"))
        not_after, not_before = _cert_time(cert.get("notAfter", "")), _cert_time(cert.get("notBefore", ""))
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        report["certificate"] = {
            "subject": subject.get("commonName", ""),
            "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
            "issuer_cn": issuer.get("commonName", ""),
            "not_before": not_before.isoformat() if not_before else "",
            "not_after": not_after.isoformat() if not_after else "",
            "days_left": (not_after - now).days if not_after else None,
            "lifetime_days": (not_after - not_before).days if not_after and not_before else None,
            "sans": sans[:40],
            "san_count": len(sans),
            "wildcard": any(s.startswith("*.") for s in sans),
            "serial": cert.get("serialNumber", ""),
            "ocsp": list(cert.get("OCSP", ()))[:2],
        }

    issues = report["issues"]

    def add(sev, cid, msg, fix):
        issues.append({"id": cid, "severity": sev, "message": msg, "fix": fix})

    if scheme == "https" and not report["verified"] and report["verify_error"]:
        add("high", "TLS-CERT-INVALID", f"The certificate failed verification: {report['verify_error']}.",
            "Install a certificate from a public CA that covers this hostname, with the full chain.")
    days = report.get("certificate", {}).get("days_left")
    if days is not None:
        if days < 0:
            add("high", "TLS-CERT-EXPIRED", f"The certificate expired {-days} day(s) ago.", "Renew the certificate now.")
        elif days < 14:
            add("medium", "TLS-CERT-EXPIRING", f"The certificate expires in {days} day(s).", "Renew it, and automate renewal (ACME).")
        elif days < 30:
            add("low", "TLS-CERT-EXPIRING-SOON", f"The certificate expires in {days} days.", "Check that automatic renewal is working.")
    for legacy in ("TLSv1.0", "TLSv1.1"):
        if protocols.get(legacy):
            add("medium", f"TLS-LEGACY-{legacy[-3:].replace('.', '')}",
                f"The server still accepts {legacy}, deprecated by RFC 8996 and rejected by modern browsers.",
                f"Disable {legacy}; keep TLS 1.2 and 1.3 only.")
    if protocols.get("TLSv1.3") is False and protocols.get("TLSv1.2"):
        add("low", "TLS-NO-13", "TLS 1.3 is not offered.", "Enable TLS 1.3 for faster, forward-secret handshakes.")
    if report["cipher"] and report["cipher"]["bits"] and report["cipher"]["bits"] < 128:
        add("high", "TLS-WEAK-CIPHER", f"Negotiated cipher {report['cipher']['name']} uses {report['cipher']['bits']}-bit keys.",
            "Allow only AEAD ciphers with 128-bit keys or more.")
    redirect = report.get("http_redirect", {})
    if redirect.get("status") and not redirect.get("upgrades") and scheme == "https":
        add("medium", "TLS-NO-HTTP-REDIRECT", f"http://{host}/ answers {redirect['status']} without redirecting to HTTPS.",
            "Redirect all plain HTTP requests to HTTPS with a 301.")
    if scheme == "https" and hsts["present"] and hsts["max_age"] < 15552000:
        add("low", "TLS-HSTS-SHORT", f"HSTS max-age is {hsts['max_age']} seconds (under 180 days).",
            "Raise max-age to at least 31536000 (one year).")
    if scheme == "https" and hsts["present"] and not hsts["preload_ready"]:
        add("info", "TLS-HSTS-NOT-PRELOAD", "HSTS is not eligible for browser preload lists.",
            "Use max-age=31536000; includeSubDomains; preload, then submit to hstspreload.org.")
    return report
