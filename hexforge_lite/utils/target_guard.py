"""Refuse scans of private, loopback and internal addresses on the public API.

A hosted scanner that fetches any URL can be pointed at its own network
(SSRF). The public API therefore only scans hosts that resolve to public
addresses. Set HEXFORGE_ALLOW_PRIVATE=1 to scan a local lab on purpose.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlparse

BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home.arpa", ".intranet", ".corp")


def private_allowed() -> bool:
    return os.environ.get("HEXFORGE_ALLOW_PRIVATE", "0").lower() in {"1", "true", "yes"}


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def check_target(url: str, resolve=socket.getaddrinfo) -> str | None:
    """Return a reason string when the target must not be scanned, else None."""
    if private_allowed():
        return None
    host = (urlparse(url).hostname or "").strip(".").lower()
    if not host:
        return "Invalid URL."
    if host == "localhost" or host.endswith(BLOCKED_SUFFIXES):
        return "Internal host names can't be scanned by the public scanner."
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        return None if _is_public(host) else "Private, loopback and reserved addresses can't be scanned."
    try:
        infos = resolve(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return None  # unresolvable: the fetch fails with its own error
    ips = {info[4][0] for info in infos}
    if any(not _is_public(ip) for ip in ips):
        return "This host resolves to a private or reserved address, so it can't be scanned."
    return None
