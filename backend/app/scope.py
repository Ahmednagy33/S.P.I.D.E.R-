"""Scope normalization and checks (design.md §6). Pure functions, easy to test."""
import ipaddress
import socket
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

DENY_NETS = [ipaddress.ip_network(n) for n in
             ("127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10", "0.0.0.0/8")]


class Scope(BaseModel):
    origins: list[str] = Field(min_length=1, max_length=20)
    include_subdomains: bool = False  # wildcard must be explicit, shown in snapshot
    excluded_paths: list[str] = []
    allow_lab_private: list[str] = []  # exact hosts allowed despite private range


def normalize_origin(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("origin must be http(s) URL")
    host = p.hostname.encode("idna").decode().lower()
    port = p.port or (443 if p.scheme == "https" else 80)
    return p.scheme, host, port


def _blocked_ip(host: str, scope: Scope) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # hostname: DNS pinned and re-checked at connect time (later phase)
    if host in scope.allow_lab_private:
        return False
    return any(ip in n for n in DENY_NETS) or ip.is_private


def validate_scope(scope: Scope) -> Scope:
    for o in scope.origins:
        _, host, _ = normalize_origin(o)
        if host in ("localhost",) or _blocked_ip(host, scope):
            raise ValueError(f"destination not permitted: {host}")
    return scope


def in_scope(url: str, scope: Scope) -> bool:
    try:
        s, host, port = normalize_origin(url)
    except ValueError:
        return False
    if _blocked_ip(host, scope):
        return False
    path = urlsplit(url).path or "/"
    if any(path.startswith(x) for x in scope.excluded_paths):  # exclusions win
        return False
    for o in scope.origins:
        os_, oh, op = normalize_origin(o)
        if (s, port) == (os_, op) and (host == oh or (scope.include_subdomains and host.endswith("." + oh))):
            return True
    return False


def resolve_check(host: str, scope: Scope) -> None:
    """Resolve and verify every address. NOTE: this narrows but does not eliminate DNS
    rebinding (TOCTOU); the egress proxy phase must pin the validated IP at connect time."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError("unresolvable host") from None
    for info in infos:
        ip = info[4][0]
        if _blocked_ip(ip, scope) and host not in scope.allow_lab_private:
            raise ValueError(f"{host} resolves to blocked address")
