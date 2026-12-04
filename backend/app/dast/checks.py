"""DAST capability adapters. Each returns JSON {"capability","items":[{key,location,detail,control_hit}]}.
Evidence is built from SUMMARIES (header names, cookie flags) so secrets (cookie values) never exist
in the artifact - redaction is a second line of defense, not the first."""
import json
import re
import socket
import ssl
import uuid
from urllib.parse import urlsplit

import httpx

from ..recon.net import safe_request
from ..scope import normalize_origin, resolve_check

HEADERS = {
    "content-security-policy": "Missing Content-Security-Policy",
    "x-content-type-options": "Missing X-Content-Type-Options",
    "referrer-policy": "Missing Referrer-Policy",
}
ERR_SIGNATURES = [
    r"Traceback \(most recent call last\)", r"\bat [\w.$]+\([\w]+\.java:\d+\)", r"SQLSTATE\[",
    r"SQLITE_ERROR:", r"SequelizeDatabaseError", r"PG::SyntaxError", r"sqlite3\.OperationalError",
    r"You have an error in your SQL syntax", r"\bORA-\d{5}\b", r"Fatal error:.* in /[\w/.-]+ on line \d+",
    r"\bat Object\.<anonymous> \(/[\w/.-]+\.js:\d+", r"node_modules/", r"Microsoft OLE DB", r"Warning: .* on line \d+",
]
_ERR = re.compile("|".join(ERR_SIGNATURES))


def _item(key, url, detail, control_hit=False, method="GET", param=None):
    return {"key": key, "location": {"url": url, "method": method, "param": param},
            "detail": detail, "control_hit": control_hit}


def _pages(targets):
    return list(dict.fromkeys(targets))[:45]


def check_headers(targets, timeout, ctx):
    items = []
    for u in _pages(targets):
        try:
            r = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            continue
        h = {k.lower() for k, _ in r["headers_raw"]}
        if "text/html" not in r["headers"].get("content-type", "") or r["status"] >= 400:
            continue
        for name, title in HEADERS.items():
            if name not in h:
                items.append(_item(f"missing:{name}", r["url"], title))
        csp = r["headers"].get("content-security-policy", "")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            items.append(_item("missing:clickjacking", r["url"], "No X-Frame-Options or frame-ancestors"))
        if r["url"].startswith("https://") and "strict-transport-security" not in h:
            items.append(_item("missing:hsts", r["url"], "Missing Strict-Transport-Security"))
        if r["headers"].get("access-control-allow-origin", "").strip() == "*":
            items.append(_item("cors:wildcard", r["url"], "Wildcard Access-Control-Allow-Origin: * header"))
    return json.dumps({"capability": "headers", "items": items})


def check_cookies(targets, timeout, ctx):
    items = []
    for u in _pages(targets):
        try:
            r = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            continue
        https = r["url"].startswith("https://")
        for k, v in r["headers_raw"]:
            if k.lower() != "set-cookie":
                continue
            name = v.split("=", 1)[0].strip()  # name only; value is never copied
            attrs = {a.strip().lower().split("=")[0] for a in v.split(";")[1:]}
            samesite = re.search(r"(?i)samesite=(\w+)", v)
            if "httponly" not in attrs:
                items.append(_item(f"cookie.{name}.httponly", r["url"], f"Cookie '{name}' lacks HttpOnly"))
            if https and "secure" not in attrs:
                items.append(_item(f"cookie.{name}.secure", r["url"], f"Cookie '{name}' lacks Secure"))
            if not samesite:
                items.append(_item(f"cookie.{name}.samesite", r["url"], f"Cookie '{name}' lacks SameSite"))
    return json.dumps({"capability": "cookies", "items": items})


def check_errors(targets, timeout, ctx):
    """Benign malformed requests only (404 path, stray quote/brace). A control request without the
    probe must NOT show the signature, otherwise the page naturally contains it."""
    items = []
    for u in _pages(targets):
        sep = "&" if "?" in u else "?"
        base = u.split("?")[0]
        probes = {f"{base.rstrip('/')}/spider-{uuid.uuid4().hex[:8]}": None, f"{u}{sep}spider=%27%22%7B": "spider"}
        try:
            control = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            continue
        control_hit = bool(_ERR.search(control["body"]))
        for pu, param in probes.items():
            try:
                r = safe_request(pu, ctx.scope, timeout, proxy=ctx.proxy)
            except (ValueError, httpx.HTTPError):
                continue
            m = _ERR.search(r["body"])
            if m:
                items.append(_item("verbose_error", u, f"Error disclosure signature: {m.group(0)[:60]}",
                                   control_hit, param=param))
    return json.dumps({"capability": "errors", "items": items})


# ---- TLS / transport (through the egress proxy CONNECT when present) -------------------
def tls_info(host, port, proxy, timeout=10):
    ctx = ssl.create_default_context()
    if proxy:
        p = urlsplit(proxy)
        sock = socket.create_connection((p.hostname, p.port), timeout)
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        if b" 200 " not in sock.recv(256):
            raise ValueError("proxy refused CONNECT")
    else:
        sock = socket.create_connection((host, port), timeout)
    try:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return {"version": s.version(), "cert_error": None}
    except ssl.SSLCertVerificationError as e:
        return {"version": None, "cert_error": e.verify_message}


def evaluate_tls(info) -> list[tuple[str, str]]:
    out = []
    if info.get("cert_error"):
        out.append(("tls:certificate", f"Certificate validation failed: {info['cert_error']}"))
    if info.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(("tls:protocol", f"Obsolete protocol negotiated: {info['version']}"))
    return out


def check_transport(targets, timeout, ctx):
    items = []
    for o in sorted({normalize_origin(t)[:3] for t in targets}):
        scheme, host, port = o
        url = f"{scheme}://{host}:{port}/"
        if scheme == "https":
            try:
                resolve_check(host, ctx.scope)
                info = tls_info(host, port, ctx.proxy, timeout)
            except (OSError, ValueError):
                continue
            items += [_item(k, url, d) for k, d in evaluate_tls(info)]
        else:
            items.append(_item("transport:cleartext", url, "Origin served over plain HTTP"))
    return json.dumps({"capability": "transport", "items": items})
