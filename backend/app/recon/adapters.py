"""Recon adapters. Each returns JSON {"observations": [...]}; the executor redacts+stores it,
then ingest.py merges it into assets. Every adapter re-filters results by scope."""
import json
import re
from urllib.parse import urljoin, urlsplit

import defusedxml.ElementTree as ET
import httpx
import yaml
from bs4 import BeautifulSoup

from ..config import settings
from ..scope import in_scope, normalize_origin
from ..sessions import headers_for_url
from .base import ToolMissing, obs, pack, run_cmd


def _auth_headers_for(ctx, url: str) -> dict[str, str]:
    identities = (getattr(ctx, "config", None) or {}).get("_identities") or []
    for ident in identities:
        hdrs = headers_for_url(ident, url)
        if hdrs:
            return hdrs
    return {}


def _run(tool, args, timeout):
    """Sandbox when enabled (fail closed if unavailable); host execution only when explicitly off."""
    if settings.sandbox_enabled:
        from .. import sandbox
        return sandbox.run(tool, args[1:], timeout)
    return run_cmd(args, timeout)

from .net import safe_get

SKIP = re.compile(r"(?i)logout|signout|sign-out|delete|remove|destroy")


def _keep(url, ctx):
    return bool(url) and in_scope(url, ctx.scope) and not SKIP.search(urlsplit(url).path)


# --- HTTPX baseline (python httpx; manual redirect + scope checks) -------------------
def httpx_probe(targets, timeout, ctx):
    out = []
    for t in targets:
        try:
            status, headers, body, final = safe_get(t, ctx.scope, timeout, proxy=ctx.proxy)
            title = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
            out.append(obs(final, "GET", status, server=headers.get("server"),
                           title=(title.group(1).strip()[:120] if title else None),
                           content_type=headers.get("content-type"), baseline=True))
        except (ValueError, httpx.HTTPError) as e:
            out.append(obs(t, "GET", None, error=type(e).__name__))
    return pack(out)


# --- Katana breadth crawl ------------------------------------------------------------
def katana_args(origin, timeout, include_subdomains, proxy=None):
    return (["katana", "-u", origin, "-d", "2", "-jsonl", "-silent", "-rl", "10", "-c", "5",
            "-timeout", "10", "-ct", f"{max(timeout - 15, 10)}s",
            "-fs", "rdn" if include_subdomains else "fqdn", "-cos", "logout|signout|delete|remove"] + (["-proxy", proxy] if proxy else []))


def parse_katana(raw, ctx):
    out = []
    for line in raw.splitlines():
        try:
            j = json.loads(line)
            req, resp = j.get("request", {}), j.get("response", {})
            url = req.get("endpoint") or req.get("url")
        except (ValueError, AttributeError):
            continue
        if _keep(url, ctx):
            out.append(obs(url, req.get("method", "GET"), resp.get("status_code")))
    return out


def katana(targets, timeout, ctx):
    out = []
    for t in targets:
        out += parse_katana(_run("katana", katana_args(t, timeout, ctx.scope.include_subdomains, ctx.proxy), timeout), ctx)
    return pack(out)


# --- Playwright rendered crawl -------------------------------------------------------
def playwright_crawl(targets, timeout, ctx, max_pages=10):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ToolMissing("playwright") from None
    seen_req: dict[tuple, int] = {}
    blocked = 0
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, proxy={"server": ctx.proxy} if ctx.proxy else None)
        auth_hdrs = _auth_headers_for(ctx, targets[0]) if targets else {}
        ctx_kwargs = {"ignore_https_errors": False, "accept_downloads": False}
        if auth_hdrs:
            ctx_kwargs["extra_http_headers"] = auth_hdrs
        context = browser.new_context(**ctx_kwargs)

        def gate(route):  # every request incl. subrequests is scope-checked
            nonlocal blocked
            if in_scope(route.request.url, ctx.scope):
                route.continue_()
            else:
                blocked += 1
                route.abort()
        context.route("**/*", gate)
        queue, visited = list(targets), set()
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited or not _keep(url, ctx):
                continue
            visited.add(url)
            page = context.new_page()
            page.on("request", lambda r: seen_req.setdefault((r.method, r.url.split("#")[0]), 0))
            try:
                page.goto(url, timeout=timeout * 1000 // 2, wait_until="networkidle")
                for h in page.eval_on_selector_all("a[href]", "e=>e.map(x=>x.href)"):
                    queue.append(h.split("#")[0])
            except Exception:  # noqa: BLE001  navigation errors are non-fatal for recon
                pass
            finally:
                page.close()
        browser.close()
    out = [obs(u, m, None, rendered=True) for (m, u) in seen_req if _keep(u, ctx)]
    out.append(obs(None, kind="note", blocked_out_of_scope=blocked, pages=len(visited)))
    return pack(out)


# --- BeautifulSoup static structure --------------------------------------------------
def parse_html(html, base, ctx):
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for a in soup.find_all("a", href=True):
        u = urljoin(base, a["href"]).split("#")[0]
        if _keep(u, ctx):
            out.append(obs(u, "GET", None, static=True))
    for f in soup.find_all("form"):
        u = urljoin(base, f.get("action") or base).split("#")[0]
        names = [i.get("name") for i in f.find_all(["input", "select", "textarea"]) if i.get("name")]
        if _keep(u, ctx):
            out.append(obs(u, (f.get("method") or "GET").upper(), None, form=True, params=names))
    for s in soup.find_all("script", src=True):
        u = urljoin(base, s["src"])
        if _keep(u, ctx):
            out.append(obs(u, "GET", None, script=True))
    return out


_JS_ROUTE_RE = re.compile(r"""['"`/]((?:api|rest|graphql|v1|v2|ftp|metrics)(?:/[A-Za-z0-9_-]+){0,4})(?:['"`?])""")


def extract_js_routes(js_text: str, origin_base: str, ctx) -> list[dict]:
    """Extract embedded REST/API endpoint paths from SPA JavaScript bundles (Angular/React/Vue)."""
    out = []
    for match in sorted(set(_JS_ROUTE_RE.findall(js_text)))[:60]:
        u = urljoin(origin_base, "/" + match.lstrip("/"))
        if _keep(u, ctx):
            out.append(obs(u, "GET", None, js_bundle=True))
    return out


def bs4_static(targets, timeout, ctx):
    out = []
    queue = list(targets)
    visited = set()
    max_pages = 15
    while queue and len(visited) < max_pages:
        t = queue.pop(0)
        if t in visited or not _keep(t, ctx):
            continue
        visited.add(t)
        try:
            _, hdrs, body, final = safe_get(t, ctx.scope, timeout, proxy=ctx.proxy, extra_headers=_auth_headers_for(ctx, t))
            parsed = parse_html(body, final, ctx)
            out += parsed
            if "text/html" in hdrs.get("content-type", ""):
                for o in parsed:
                    if o.get("attrs", {}).get("static") and o["url"] not in visited:
                        queue.append(o["url"])
            # Inspect up to 5 same-origin JS bundles for SPA API routes
            scripts = [o["url"] for o in parsed if o.get("attrs", {}).get("script")][:5]
            for s_url in scripts:
                try:
                    _, _, js_body, _ = safe_get(s_url, ctx.scope, timeout, proxy=ctx.proxy, extra_headers=_auth_headers_for(ctx, s_url))
                    out += extract_js_routes(js_body, final, ctx)
                except (ValueError, httpx.HTTPError):
                    continue
        except (ValueError, httpx.HTTPError):
            pass
    return pack(out)


# --- Wappalyzer-style fingerprinting (small built-in signature set) ------------------
_HDR = re.compile(r"^([A-Za-z][\w .-]*?)(?:/(\d[\w.\-]*))?(?:\s|$)")
_SCRIPTS = [(re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I), "jQuery", True),
            (re.compile(r"wp-(?:content|includes)/", re.I), "WordPress", False),
            (re.compile(r"/_next/", re.I), "Next.js", False),
            (re.compile(r"bootstrap[-.](\d+\.\d+(?:\.\d+)?)", re.I), "Bootstrap", True)]


def fingerprint(headers, html):
    found = []
    for h in ("server", "x-powered-by"):
        v = headers.get(h)
        m = v and _HDR.match(v)
        if m:
            found.append({"name": m.group(1), "version": m.group(2),
                          "version_proven": bool(m.group(2)), "evidence": f"header {h}"})
    soup = BeautifulSoup(html, "html.parser")
    g = soup.find("meta", attrs={"name": "generator"})
    if g and g.get("content"):
        m = re.match(r"([A-Za-z][\w .]*?)\s*(\d[\w.]*)?$", g["content"].strip())
        if m:
            found.append({"name": m.group(1), "version": m.group(2),
                          "version_proven": bool(m.group(2)), "evidence": "meta generator"})
    for s in soup.find_all("script", src=True):
        for rx, name, has_v in _SCRIPTS:
            m = rx.search(s["src"])
            if m:
                v = m.group(1) if has_v else None
                found.append({"name": name, "version": v, "version_proven": bool(v), "evidence": "script src"})
    return found


def wappalyzer(targets, timeout, ctx):
    out = []
    for t in targets:
        try:
            _, headers, body, final = safe_get(t, ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            continue
        for f in fingerprint({k.lower(): v for k, v in headers.items()}, body):
            out.append(obs(final, "TECH", None, kind="tech", **f))
    return pack(out)


# --- OpenAPI documented schemas (untrusted upload; servers scope-checked) ------------
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def parse_openapi(text, ctx):
    spec = yaml.safe_load(text)
    if not isinstance(spec, dict) or "paths" not in spec:
        raise ValueError("not an OpenAPI document")
    servers = [s.get("url", "") for s in spec.get("servers", []) if isinstance(s, dict)]
    servers = [s.rstrip("/") for s in servers if s.startswith("http") and in_scope(s + "/", ctx.scope)]
    out = []
    for path, item in spec["paths"].items():
        if not isinstance(item, dict):
            continue
        for m, op in item.items():
            if m.lower() not in METHODS or not isinstance(op, dict):
                continue
            params = [p.get("name") for p in (item.get("parameters", []) + op.get("parameters", []))
                      if isinstance(p, dict) and p.get("name")]
            try:
                body = op["requestBody"]["content"]["application/json"]["schema"].get("properties", {})
                params += list(body)
            except (KeyError, AttributeError, TypeError):
                pass
            for s in servers:
                u = s + path
                if _keep(u, ctx):
                    out.append(obs(u, m.upper(), None, documented=True, params=params))
    return out


def openapi(targets, timeout, ctx):
    with open(targets[0], "rb") as f:
        text = f.read(5_000_000).decode("utf-8", "replace")
    return pack(parse_openapi(text, ctx))


# --- ZAP passive (talks to a running ZAP daemon; only accesses in-scope URLs) --------
def zap_passive(targets, timeout, ctx):
    from .zap_client import scan
    return pack([obs(al["url"], al.get("method", "GET"), None, zap_alert=al.get("alert"),
                     risk=al.get("risk"), passive=True) for al in scan(targets[:5], timeout, ctx)])


# --- Nmap bounded service discovery --------------------------------------------------
def nmap_args(host, proxy=None):
    if not re.fullmatch(r"[A-Za-z0-9.\-:]+", host) or host.startswith("-"):
        raise ValueError("invalid nmap host")
    # Single host, top-100 TCP connect scan with version detection. No -A/-p-/aggressive timing.
    base = ["nmap", "-Pn", "-sT", "-sV", "--top-ports", "100", "-T3", "--max-retries", "2",
            "--host-timeout", "240s", "-oX", "-"]
    # --proxies forces connect scans through the egress proxy (CONNECT only; no raw packets)
    return base + (["--proxies", proxy] if proxy else []) + [host]


def parse_nmap(xml_text, host):
    out = []
    root = ET.fromstring(xml_text)
    for port in root.iter("port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = port.find("service")
        out.append(obs(f"tcp://{host}:{port.get('portid')}", "SERVICE", None, kind="service",
                       service=svc.get("name") if svc is not None else None,
                       product=svc.get("product") if svc is not None else None,
                       version=svc.get("version") if svc is not None else None))
    return out


def nmap(targets, timeout, ctx):
    out = []
    for h in sorted({normalize_origin(t)[1] for t in targets}):  # unique hosts from authorized URLs only
        out += parse_nmap(_run("nmap", nmap_args(h, ctx.proxy), timeout), h)
    return pack(out)
