"""Extended DAST capabilities (design.md §7, plan1.md M4):
- Bounded boolean-differential SQLi + bounded SQLmap proof (when permitted)
- Browser-verified XSS (Playwright dialog/execution proof; reflection alone is NOT confirmed)
- Role-aware IDOR / access control across isolated identities
- SSRF controlled per-test callback listener (distinguishes target callbacks from scanner requests)
- Proven-version component matching (unproven versions never confirm a vulnerable component)
- Curated Nuclei + ZAP active adapters
- Explicit observable design/integrity/logging checks + user hypothesis handling
- Bounded record/account creation + idempotent cleanup ledger
"""
import http.server
import json
import re
import threading
import tempfile
import time
import uuid
from urllib.parse import parse_qs, quote, urlencode, urlsplit, urlunsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models_assess import Asset, CleanupEntry, ScanIdentity
from ..recon.base import ToolMissing, run_cmd
from ..recon.net import safe_request
from ..scope import in_scope, normalize_origin
from ..sessions import headers_for_url
from .checks import _ERR, _item, _pages


def _auth_headers_for(ctx, url: str) -> dict[str, str]:
    identities: list[ScanIdentity] = (getattr(ctx, "config", None) or {}).get("_identities") or []
    for ident in identities:
        hdrs = headers_for_url(ident, url)
        if hdrs:
            return hdrs
    return {}


def _with_param(url: str, param: str, value: str) -> str:
    p = urlsplit(url)
    q = parse_qs(p.query, keep_blank_values=True)
    q[param] = [value]
    return urlunsplit((p.scheme, p.netloc, p.path or "/", urlencode(q, doseq=True), ""))


def _candidate_params(url: str, ctx) -> list[str]:
    p = urlsplit(url)
    q = list(parse_qs(p.query).keys())
    asset_map = (getattr(ctx, "config", None) or {}).get("_asset_params") or {}
    try:
        s, h, port = normalize_origin(url)
        norm_key = f"{s}://{h}:{port}{p.path or '/'}"
    except ValueError:
        norm_key = ""
    raw_key = f"{p.scheme}://{p.netloc}{p.path or '/'}"
    discovered = asset_map.get(norm_key) or asset_map.get(raw_key) or []
    merged = list(dict.fromkeys(q + list(discovered)))
    non_submit = [k for k in merged if k.lower() not in ("submit", "btnsign", "btn", "login")]
    params = non_submit or merged
    return params[:5] if params else ["id", "q"]


# ---- 1. Bounded SQLi differential + bounded SQLmap proof ----------------------------
def _probe_sqli_pair(send_fn, sql_rx):
    """Run bounded SQLi boolean-differential and parser-error probes via send_fn(val)."""
    try:
        base = send_fn("1")
        quote_r = send_fn("1'")
        true_r = send_fn("1' AND '1'='1")
        false_r = send_fn("1' AND '1'='2")
    except (ValueError, httpx.HTTPError):
        return None
    base_err = bool(_ERR.search(base["body"]) or sql_rx.search(base["body"]))
    quote_sql_err = bool(sql_rx.search(quote_r["body"]) or sql_rx.search(false_r["body"]))
    diff_ok = (
        base["status"] == true_r["status"] == 200
        and abs(len(base["body"]) - len(true_r["body"])) <= 25
        and (false_r["status"] != 200 or abs(len(true_r["body"]) - len(false_r["body"])) >= 40)
    )
    used_true, used_false = "1' AND '1'='1", "1' AND '1'='2"
    if not diff_ok:
        try:
            l_base = send_fn("a")
            l_true = send_fn("a%' AND '1%'='1")
            l_false = send_fn("a%' AND '1%'='2")
            if (
                l_base["status"] == l_true["status"] == 200
                and abs(len(l_base["body"]) - len(l_true["body"])) <= 25
                and (l_false["status"] != 200 or abs(len(l_true["body"]) - len(l_false["body"])) >= 40)
            ):
                diff_ok = True
                used_true, used_false = "a%' AND '1%'='1", "a%' AND '1%'='2"
        except (ValueError, httpx.HTTPError):
            pass
    if not (diff_ok or (quote_sql_err and not base_err)):
        return None
    return diff_ok, base_err, used_true, used_false, quote_r


def check_sqli(targets, timeout, ctx):
    items = []
    sql_rx = re.compile(r"SQLITE_ERROR|SequelizeDatabaseError|SQLSTATE\[|SQL syntax|ORA-\d{5}|sqlite3\.OperationalError|PG::SyntaxError")
    for u in _pages(targets):
        base_u = u
        hdrs = _auth_headers_for(ctx, base_u)
        for param in _candidate_params(u, ctx):
            res = _probe_sqli_pair(
                lambda val, _bu=base_u, _p=param, _h=hdrs: safe_request(
                    _with_param(_bu, _p, val), ctx.scope, timeout, proxy=ctx.proxy, extra_headers=_h
                ),
                sql_rx,
            )
            if not res:
                continue
            diff_ok, base_err, used_true, used_false, quote_r = res
            detail = ("Repeatable boolean differential response"
                      if diff_ok else "Deterministic SQL parser error triggered only on quote probe")
            item = _item("sqli:differential" if diff_ok else "sqli:parser_error", base_u, detail, control_hit=base_err, param=param)
            item["sql_execution_proven"] = diff_ok
            item["location"]["probe"] = {
                "payload": used_true if diff_ok else ("1'" if sql_rx.search(quote_r["body"]) else used_false),
                "control_payload": used_false if diff_ok else "1",
                "observed": detail,
            }
            items.append(item)

    # Discovered POST forms (e.g., PHP/HTML form inputs)
    for ft in ((getattr(ctx, "config", None) or {}).get("_form_targets") or [])[:10]:
        fu, fparams = ft["url"], ft.get("params") or []
        if not ctx.scope or not in_scope(fu, ctx.scope):
            continue
        hdrs = _auth_headers_for(ctx, fu)
        non_sub = [k for k in fparams if k.lower() not in ("submit", "btnsign", "btn", "login")]
        for param in non_sub[:3]:
            base_form = {k: ("Submit" if k.lower() in ("submit", "btnsign", "btn") else "1") for k in fparams}
            res = _probe_sqli_pair(
                lambda val, _fu=fu, _p=param, _bf=base_form, _h=hdrs: safe_request(
                    _fu, ctx.scope, timeout, proxy=ctx.proxy, method="POST",
                    extra_headers=_h, data_body={**_bf, _p: val},
                ),
                sql_rx,
            )
            if not res:
                continue
            diff_ok, base_err, used_true, used_false, quote_r = res
            detail = ("Repeatable POST form boolean differential response"
                      if diff_ok else "Deterministic SQL parser error on POST form")
            item = _item("sqli:post_form_diff" if diff_ok else "sqli:parser_error", fu, detail,
                         control_hit=base_err, method="POST", param=param)
            item["sql_execution_proven"] = diff_ok
            item["location"]["probe"] = {
                "payload": used_true if diff_ok else ("1'" if sql_rx.search(quote_r["body"]) else used_false),
                "control_payload": used_false if diff_ok else "1",
                "observed": detail,
            }
            items.append(item)

    # Also test discovered or standard JSON login endpoints for POST SQLi auth bypass
    login_candidates = [u for u in _pages(targets) if any(k in u.lower() for k in ("login", "signin", "auth"))]
    origins_seen = {f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in _pages(targets)}
    for orig in origins_seen:
        login_candidates.append(f"{orig}/rest/user/login")
    for lu in list(dict.fromkeys(login_candidates))[:5]:
        if not ctx.scope or not in_scope(lu, ctx.scope):
            continue
        try:
            ctrl = safe_request(lu, ctx.scope, timeout, proxy=ctx.proxy, method="POST",
                                json_body={"email": "spider-ctrl@invalid.local", "password": "x"})
            inj = safe_request(lu, ctx.scope, timeout, proxy=ctx.proxy, method="POST",
                               json_body={"email": "' OR 1=1--", "password": "x"})
        except (ValueError, httpx.HTTPError):
            continue
        if ctrl["status"] in (401, 403) and inj["status"] == 200 and any(k in inj["body"].lower() for k in ("token", "authentication", "jwt")):
            detail = "POST JSON authentication bypass via SQL injection (' OR 1=1--)"
            item = _item("sqli:post_auth_bypass", lu, detail, control_hit=False, method="POST", param="email")
            item["sql_execution_proven"] = True
            item["location"]["probe"] = {
                "payload": '{"email":"\' OR 1=1--","password":"x"}',
                "control_payload": '{"email":"spider-ctrl@invalid.local","password":"x"}',
                "observed": f"Control returned HTTP {ctrl['status']}; SQLi probe returned HTTP 200 with authentication token.",
            }
            items.append(item)
    return json.dumps({"capability": "sqli", "items": items})


def sqlmap_args(url: str, param: str, proxy: str | None = None) -> list[str]:
    """Strictly bounded proof: level 1, risk 1, batch, no bulk dump/OS/file flags."""
    if url.startswith("-"):
        raise ValueError("invalid url")
    base = ["sqlmap", "-u", url, "-p", param, "--batch", "--level=1", "--risk=1",
            "--technique=BE", "--answers=follow=N", "--timeout=10", "--retries=1", "--flush-session", "--ignore-redirects", "--disable-coloring"]
    return base + ([f"--proxy={proxy}"] if proxy else [])


def _remote_scan(tool, target, timeout, ctx, param=None):
    with httpx.Client(timeout=timeout + 20, trust_env=False) as client:
        response = client.post(settings.scanner_url + "/scan/" + tool,
                               headers={"X-Scanner-Key": settings.scanner_api_key},
                               json={"target": target, "param": param, "timeout": timeout,
                                     "proxy": ctx.proxy, "scope": ctx.scope.model_dump()})
        response.raise_for_status()
        return response.json()["output"]


def check_sqlmap(targets, timeout, ctx):
    """Escalates automatically ONLY when sqli_proof capability is permitted and targets exist."""
    if not ctx.proxy:
        raise ToolMissing("assessment_egress_proxy")
    items = []
    for u in _pages(targets)[:5]:
        for param in _candidate_params(u, ctx)[:2]:
            probe_url = u if param in parse_qs(urlsplit(u).query) else _with_param(u, param, "1")
            args = sqlmap_args(probe_url, param, ctx.proxy)
            with tempfile.TemporaryDirectory(prefix="spider-sqlmap-") as output_dir:
                args.append("--output-dir=" + output_dir)
                if settings.scanner_url:
                    out = _remote_scan("sqlmap", probe_url, timeout, ctx, param)
                elif settings.sandbox_enabled:
                    from .. import sandbox
                    out = sandbox.run("sqlmap", args[1:], timeout)
                else:
                    out = run_cmd(args, timeout)
            failures = [line for line in out.splitlines() if "[CRITICAL]" in line or "[ERROR]" in line]
            if any("all tested parameters do not appear to be injectable" not in line for line in failures):
                raise RuntimeError("sqlmap_execution_failed")
            block = re.search(r"Parameter: " + re.escape(param) + r" \(GET\)(.*?)(?:\nParameter:|\n---|\Z)", out, re.S)
            payload = re.search(r"^\s*Payload: (.+)$", block[1], re.M) if block else None
            if payload:
                item = _item("sqli:sqlmap", u, f"SQLmap bounded BE proof on '{param}'", param=param)
                item["sql_execution_proven"] = True
                item["location"]["probe"] = {"payload": payload[1], "observed": "SQLmap identified an injectable GET parameter using bounded BE tests"}
                items.append(item)
    return json.dumps({"capability": "sqlmap", "items": items})


# ---- 2. XSS: reflected, DOM-based, and stored + isolated browser execution proof ----
_XSS_PROBES = [
    lambda t: f"\"><script>window.__spider_xss='{t}'</script>",
    lambda t: f"\"><ScRiPt>window.__spider_xss='{t}'</ScRiPt>",
    lambda t: f"\"><img src=x onerror=\"window.__spider_xss='{t}'\">",
    lambda t: f"\"><svg onload=\"window.__spider_xss='{t}'\">",
]


def check_xss(targets, timeout, ctx):
    """Reflection alone sets execution_confirmed=False -> verifier marks Inconclusive, NEVER Confirmed.
    Browser execution proof via Playwright sets execution_confirmed=True for Reflected, DOM, and Stored XSS."""
    items = []
    token = "spdrxss731"
    seen_confirmed: set[tuple[str, str]] = set()

    # 2a. Reflected XSS (GET query params)
    for u in _pages(targets)[:15]:
        base_u = u
        hdrs = _auth_headers_for(ctx, base_u)
        for param in _candidate_params(u, ctx)[:3]:
            for mk_payload in _XSS_PROBES:
                payload = mk_payload(token)
                probe_u = _with_param(base_u, param, payload)
                try:
                    r = safe_request(probe_u, ctx.scope, timeout, proxy=ctx.proxy, extra_headers=hdrs)
                except (ValueError, httpx.HTTPError):
                    continue
                if payload not in r["body"] or "text/html" not in r["headers"].get("content-type", ""):
                    continue
                executed = _browser_verify_xss(probe_u, token, ctx)
                items.append({
                    "key": f"xss:{'exec' if executed else 'reflected'}",
                    "location": {"url": base_u, "method": "GET", "param": param,
                                 "probe": {"payload": payload, "observed": "Browser execution" if executed else "Reflection only"}},
                    "detail": ("XSS payload executed in isolated headless browser"
                               if executed else "Unencoded script reflection observed (browser execution unverified)"),
                    "control_hit": False,
                    "execution_confirmed": executed,
                })
                if executed:
                    seen_confirmed.add((base_u, param))
                    break

    # 2b. DOM-based XSS (direct Playwright execution on GET params + SPA hash routes)
    dom_payloads = [
        f"<img src=x onerror=\"window.__spider_xss='{token}'\">",
        f"<iframe src=\"javascript:parent.__spider_xss='{token}'\">",
    ]
    for u in _pages(targets)[:6]:
        for param in _candidate_params(u, ctx)[:2]:
            if (u, param) in seen_confirmed:
                continue
            for dp in dom_payloads:
                probe_u = _with_param(u, param, dp)
                if _browser_verify_xss(probe_u, token, ctx):
                    seen_confirmed.add((u, param))
                    items.append({
                        "key": "xss:dom_exec",
                        "location": {"url": u, "method": "GET", "param": param,
                                     "probe": {"payload": dp, "observed": "DOM XSS executed in headless browser"}},
                        "detail": "DOM-based XSS payload executed in isolated headless browser",
                        "control_hit": False,
                        "execution_confirmed": True,
                    })
                    break

    origins_seen = {f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in _pages(targets) if u.startswith("http")}
    for orig in list(origins_seen)[:3]:
        spa_base = f"{orig}/#/search"
        if not ctx.scope or not in_scope(orig + "/", ctx.scope):
            continue
        for dp in dom_payloads:
            spa_probe = f"{spa_base}?q={quote(dp)}"
            if _browser_verify_xss(spa_probe, token, ctx):
                items.append({
                    "key": "xss:dom_spa_exec",
                    "location": {"url": spa_base, "method": "GET", "param": "q",
                                 "probe": {"payload": dp, "observed": "SPA hash-route DOM XSS executed in headless browser"}},
                    "detail": "SPA DOM-based XSS payload executed in isolated headless browser",
                    "control_hit": False,
                    "execution_confirmed": True,
                })
                break

    # 2c. Stored XSS (POST form submission followed by Playwright render of the page)
    for ft in ((getattr(ctx, "config", None) or {}).get("_form_targets") or [])[:6]:
        fu, fparams = ft["url"], ft.get("params") or []
        if not ctx.scope or not in_scope(fu, ctx.scope):
            continue
        if any(skip in fu.lower() for skip in ("login", "setup", "csrf", "logout", "upload")):
            continue
        hdrs = _auth_headers_for(ctx, fu)
        non_sub = [k for k in fparams if k.lower() not in ("submit", "btnsign", "btn", "login", "btnclear")]
        if not non_sub:
            continue
        stored_payload = f"<img src=x onerror=\"window.__spider_xss='{token}'\">"
        form_data = {k: ("Submit" if k.lower() in ("submit", "btnsign", "btn") else stored_payload) for k in fparams}
        try:
            safe_request(fu, ctx.scope, timeout, proxy=ctx.proxy, method="POST", extra_headers=hdrs, data_body=form_data)
        except (ValueError, httpx.HTTPError):
            continue
        if _browser_verify_xss(fu, token, ctx):
            items.append({
                "key": "xss:stored_exec",
                "location": {"url": fu, "method": "POST", "param": non_sub[0],
                             "probe": {"payload": stored_payload, "observed": "Stored XSS executed on page reload in headless browser"}},
                "detail": "Stored XSS payload persisted and executed in isolated headless browser",
                "control_hit": False,
                "execution_confirmed": True,
            })

    return json.dumps({"capability": "xss", "items": items})


def _browser_verify_xss(url: str, token: str, ctx) -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    hit = False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, proxy={"server": ctx.proxy} if ctx.proxy else None)
            auth_hdrs = _auth_headers_for(ctx, url)
            ctx_kwargs = {"ignore_https_errors": False, "accept_downloads": False}
            if auth_hdrs:
                ctx_kwargs["extra_http_headers"] = auth_hdrs
            context = browser.new_context(**ctx_kwargs)
            context.route("**/*", lambda route: route.continue_() if in_scope(route.request.url, ctx.scope) else route.abort())
            page = context.new_page()
            is_spa = "#/" in url
            page.goto(url, timeout=12000, wait_until="load")
            page.wait_for_timeout(1500 if is_spa else 200)
            hit = page.evaluate("() => window.__spider_xss || ''") == token
            browser.close()
    except Exception:  # noqa: BLE001
        return False
    return hit


# ---- 3. Role-aware Access Control / IDOR --------------------------------------------
def check_access_control(targets, timeout, ctx):
    """Requires >=2 isolated identities with declared owned_paths; never guesses ownership."""
    identities: list[ScanIdentity] = ctx.config.get("_identities") or []
    if len(identities) < 2:
        raise ToolMissing("requires_two_identities_with_declared_ownership")
    items = []
    for owner in identities:
        for path in (owner.owned_paths or []):
            full = owner.origin.rstrip("/") + "/" + path.lstrip("/")
            if not in_scope(full, ctx.scope):
                continue
            owner_hdrs = headers_for_url(owner, full)
            try:
                own_r = safe_request(full, ctx.scope, timeout, proxy=ctx.proxy, extra_headers=owner_hdrs)
            except (ValueError, httpx.HTTPError):
                continue
            if own_r["status"] != 200 or len(own_r["body"]) < 5:
                continue
            for other in identities:
                if other.id == owner.id or other.role == "admin":
                    continue
                other_hdrs = headers_for_url(other, full)
                try:
                    oth_r = safe_request(full, ctx.scope, timeout, proxy=ctx.proxy, extra_headers=other_hdrs)
                    anon_r = safe_request(full, ctx.scope, timeout, proxy=ctx.proxy)
                except (ValueError, httpx.HTTPError):
                    continue
                # Control: public resource accessible anonymously is NOT an IDOR; must deny anon OR match private owner body
                anon_open = anon_r["status"] == 200 and anon_r["body"] == own_r["body"]
                if oth_r["status"] == 200 and oth_r["body"] == own_r["body"]:
                    items.append(_item(
                        f"idor:{owner.label}->{other.label}",
                        full,
                        f"Identity '{other.label}' ({other.role}) read resource declared owned by '{owner.label}'",
                        control_hit=anon_open,
                    ))
    return json.dumps({"capability": "access_control", "items": items})


# ---- 4. Controlled SSRF callback service --------------------------------------------
class CallbackServer:
    """Ephemeral local HTTP listener issuing per-test tokens and recording non-scanner hits."""
    def __init__(self, bind: str = "127.0.0.1"):
        self.bind = bind
        self.hits: dict[str, list[dict]] = {}
        self._srv = None
        self.base_url = ""

    def start(self) -> str:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                tok = self.path.strip("/").split("/")[0]
                ua = self.headers.get("User-Agent", "")
                outer.hits.setdefault(tok, []).append({
                    "ua": ua,
                    "from_scanner": "SPIDER-recon" in ua,
                })
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        self._srv = http.server.ThreadingHTTPServer((self.bind, 0), Handler)
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        self.base_url = f"http://{self.bind}:{self._srv.server_address[1]}"
        return self.base_url

    def stop(self) -> None:
        if self._srv:
            self._srv.shutdown()


def check_ssrf(targets, timeout, ctx):
    cb = CallbackServer()
    cb_base = cb.start()
    secrets_list: list[str] = ctx.config.setdefault("_ephemeral_tokens", [])
    items = []
    try:
        for u in _pages(targets)[:8]:
            base_u = u
            for param in ("url", "uri", "callback", "webhook", "dest"):
                tok = f"cb-{uuid.uuid4().hex[:12]}"
                secrets_list.append(tok)  # ensure token is redacted in persisted artifacts
                probe = _with_param(base_u, param, f"{cb_base}/{tok}")
                try:
                    safe_request(probe, ctx.scope, timeout, proxy=ctx.proxy)
                except (ValueError, httpx.HTTPError):
                    continue
                time.sleep(0.05)
                ev = cb.hits.get(tok, [])
                target_hits = [h for h in ev if not h["from_scanner"]]
                if target_hits:
                    items.append(_item("ssrf:callback", base_u,
                                       f"Target fetched controlled out-of-band callback via '{param}'",
                                       control_hit=False, param=param))
    finally:
        cb.stop()
    return json.dumps({"capability": "ssrf", "items": items})


# ---- 5. Vulnerable component matching (ONLY proven versions confirm) ----------------
KNOWN_VULN_RANGES = {
    # product_lower -> list of (max_vulnerable_tuple, cve, summary)
    "jquery": [((3, 5, 0), "CVE-2020-11022", "jQuery < 3.5.0 HTML prefilter XSS")],
    "nginx": [((1, 20, 0), "CVE-2021-23017", "nginx < 1.20.0 DNS resolver off-by-one")],
    "bootstrap": [((3, 4, 1), "CVE-2019-8331", "Bootstrap < 3.4.1 tooltip/popover XSS")],
    "wordpress": [((6, 4, 3), "CVE-2024-22145", "WordPress < 6.4.3 known core advisories")],
}


def _ver_tuple(v: str) -> tuple[int, ...] | None:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in nums[:3]) if nums else None


def check_components(targets, timeout, ctx):
    tech_assets: list[Asset] = ctx.config.get("_tech_assets") or []
    items = []
    for t in tech_assets:
        name = (t.attrs.get("wappalyzer.name") or "").lower()
        ver = t.attrs.get("wappalyzer.version")
        proven = bool(t.attrs.get("wappalyzer.version_proven") and ver)
        vt = _ver_tuple(ver) if proven else None
        for limit_v, cve, desc in KNOWN_VULN_RANGES.get(name, []):
            if proven and vt and vt < limit_v:
                items.append({
                    "key": f"component:{name}:{cve}",
                    "location": {"url": t.origin + t.path, "method": "TECH", "param": None},
                    "detail": f"{name} {ver} ({cve}: {desc})",
                    "control_hit": False,
                    "version_proven": True,
                })
            elif not proven and name in KNOWN_VULN_RANGES:
                items.append({
                    "key": f"component:{name}:unproven",
                    "location": {"url": t.origin + t.path, "method": "TECH", "param": None},
                    "detail": f"{name} detected without proven version; cannot confirm CVE applicability",
                    "control_hit": False,
                    "version_proven": False,
                })
    return json.dumps({"capability": "components", "items": items})


# ---- 6. Curated Nuclei & ZAP Active (both run when applicable) ----------------------
def nuclei_args(target: str, proxy: str | None = None) -> list[str]:
    if target.startswith("-"):
        raise ValueError("invalid target")
    base = ["nuclei", "-u", target, "-jsonl", "-silent", "-rl", "10", "-c", "5",
            "-t", settings.nuclei_templates, "-duc", "-ni", "-dr", "-timeout", "10", "-retries", "0"]
    return base + (["-proxy", proxy] if proxy else [])


def check_nuclei(targets, timeout, ctx):
    if not ctx.proxy:
        raise ToolMissing("assessment_egress_proxy")
    items = []
    for t in _pages(targets)[:5]:
        args = nuclei_args(t, ctx.proxy)
        out = _remote_scan("nuclei", t, timeout, ctx) if settings.scanner_url else _exec_cli("nuclei", args, timeout)
        for line in out.splitlines():
            try:
                j = json.loads(line)
            except ValueError:
                continue
            matched = j.get("matched-at") or j.get("host") or t
            tid = j.get("template-id", "unknown")
            if in_scope(matched, ctx.scope):
                item = _item(f"nuclei:{tid}", matched, j.get("info", {}).get("name", tid))
                items.append(item)
    return json.dumps({"capability": "nuclei", "items": items, "coverage_limits": ["Only the bundled, reviewed HTTP templates ran; this is not the complete Nuclei community template library."]})


def _exec_cli(tool: str, args: list[str], timeout: int) -> str:
    if settings.sandbox_enabled:
        from .. import sandbox
        return sandbox.run(tool, args[1:], timeout)
    return run_cmd(args, timeout)


def check_zap_active(targets, timeout, ctx):
    from ..recon.zap_client import scan
    items = []
    for al in scan(_pages(targets)[:3], timeout, ctx, active=True):
        if str(al.get("pluginId")) not in ("40012", "40018") or al.get("risk") not in ("Medium", "High"):
            continue
        item = _item(f"zap:{al.get('pluginId', '0')}", al["url"], al.get("alert", "ZAP alert"), param=al.get("param") or None)
        item["location"]["probe"] = {"payload": al.get("attack", ""), "observed": al.get("evidence") or al.get("description", "")}
        items.append(item)
    return json.dumps({"capability": "zap_active", "items": items,
                       "coverage_limits": ["ZAP active policy: reflected XSS and generic SQL injection on up to three discovered GET endpoints."]})


# ---- 7. Observable Integrity / Design / Logging checks ------------------------------
def check_integrity(targets, timeout, ctx):
    """Subresource Integrity (SRI): external/CDN scripts missing integrity= hash attribute."""
    from bs4 import BeautifulSoup
    items = []
    for u in _pages(targets):
        try:
            r = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            continue
        soup = BeautifulSoup(r["body"], "html.parser")
        page_host = urlsplit(r["url"]).hostname
        for s in soup.find_all("script", src=True):
            sp = urlsplit(s["src"])
            if sp.hostname and sp.hostname != page_host and not s.get("integrity"):
                items.append(_item(f"sri:{sp.hostname}", r["url"],
                                   f"Cross-origin script '{sp.hostname}' loaded without Subresource Integrity hash"))
    return json.dumps({"capability": "integrity", "items": items})


# ---- 8. Sensitive Endpoint & Directory Exposure (SPA fallback negative control) ----
SENSITIVE_PATHS = [
    ("/ftp", re.compile(r"listing directory /ftp|Index of /ftp", re.I), "Open directory listing exposed at /ftp"),
    ("/metrics", re.compile(r"^# HELP\s+\w+", re.M), "Unauthenticated Prometheus /metrics endpoint exposed"),
    ("/.env", re.compile(r"^(?:DB_|SECRET_|API_KEY|POSTGRES_)[A-Z0-9_]*=", re.M), "Environment configuration file /.env exposed"),
    ("/.git/config", re.compile(r"^\[core\]", re.M), "Git repository metadata /.git/config exposed"),
    ("/.git/HEAD", re.compile(r"^ref:\s+refs/", re.M), "Git HEAD reference /.git/HEAD exposed"),
    ("/api-docs", re.compile(r'"openapi"\s*:|"swagger"\s*:', re.I), "Public API specification exposed at /api-docs"),
    ("/swagger.json", re.compile(r'"openapi"\s*:|"swagger"\s*:', re.I), "Public Swagger specification exposed at /swagger.json"),
    ("/graphql", re.compile(r"GraphQL|__schema|Must provide query string", re.I), "GraphQL endpoint exposed at /graphql"),
    ("/actuator/env", re.compile(r'"activeProfiles"|"propertySources"', re.I), "Spring Boot Actuator /actuator/env exposed"),
]


def check_sensitive_paths(targets, timeout, ctx):
    items = []
    origins = sorted({f"{urlsplit(t).scheme}://{urlsplit(t).netloc}" for t in targets if t.startswith("http")})
    for orig in origins:
        try:
            ctrl = safe_request(f"{orig}/spider-404-ctrl-{uuid.uuid4().hex[:8]}", ctx.scope, timeout, proxy=ctx.proxy)
        except (ValueError, httpx.HTTPError):
            ctrl = {"status": 404, "body": ""}
        for path, sig_rx, desc in SENSITIVE_PATHS:
            u = f"{orig}{path}"
            if not in_scope(u, ctx.scope):
                continue
            try:
                r = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy)
            except (ValueError, httpx.HTTPError):
                continue
            if r["status"] != 200:
                continue
            # Negative control: reject if response matches SPA fallback HTML or control already matches signature
            if r["body"] == ctrl["body"] or bool(sig_rx.search(ctrl["body"])):
                continue
            if sig_rx.search(r["body"]):
                item = _item(f"exposed:{path.strip('/')}", u, desc)
                item["location"]["probe"] = {
                    "payload": f"GET {path}",
                    "control_payload": f"GET /spider-404-ctrl (HTTP {ctrl['status']})",
                    "observed": f"HTTP 200 matched sensitive content signature ({desc}).",
                }
                items.append(item)
    return json.dumps({"capability": "sensitive_paths", "items": items})


# ---- 8. Bounded record creation + idempotent cleanup ledger -------------------------
def record_and_cleanup(db: Session, assessment_id, scope, entries: list[CleanupEntry], proxy=None) -> dict:
    """Idempotent cleanup runner; records remaining objects if deletion fails (never erases obligations)."""
    cleaned, failed = 0, 0
    for e in entries:
        if e.status == "cleaned":
            cleaned += 1
            continue
        if not e.cleanup_url or not in_scope(e.cleanup_url, scope):
            e.status, e.note = "manual_required", "no in-scope cleanup endpoint configured"
            failed += 1
            continue
        try:
            r = safe_request(e.cleanup_url, scope, proxy=proxy, method=e.cleanup_method)
            if r["status"] in (200, 202, 204, 404):
                e.status, e.note = "cleaned", f"HTTP {r['status']}"
                cleaned += 1
            else:
                e.status, e.note = "failed", f"HTTP {r['status']}"
                failed += 1
        except (ValueError, httpx.HTTPError) as ex:
            e.status, e.note = "failed", type(ex).__name__
            failed += 1
    db.commit()
    return {"cleaned": cleaned, "remaining": failed}


# ---- 9. Bounded OS Command Injection (deterministic echo marker + baseline) ----------
def check_cmdi(targets, timeout, ctx):
    items = []
    marker = "spdrcmd842"
    separators = [f";echo {marker}", f"&&echo {marker}", f"|echo {marker}", f"||echo {marker}"]
    endpoints: list[tuple[str, str, list[str], dict]] = []
    for u in _pages(targets)[:12]:
        endpoints.append((u, "GET", _candidate_params(u, ctx)[:3], {}))
    for ft in ((getattr(ctx, "config", None) or {}).get("_form_targets") or [])[:10]:
        fu, fparams = ft["url"], ft.get("params") or []
        if not ctx.scope or not in_scope(fu, ctx.scope):
            continue
        non_sub = [k for k in fparams if k.lower() not in ("submit", "btnsign", "btn", "login")]
        base_form = {k: ("Submit" if k.lower() in ("submit", "btnsign", "btn") else "127.0.0.1") for k in fparams}
        endpoints.append((fu, "POST", non_sub[:3], base_form))

    for url, method, params, base_form in endpoints:
        hdrs = _auth_headers_for(ctx, url)
        for param in params:
            try:
                if method == "GET":
                    ctrl = safe_request(_with_param(url, param, "127.0.0.1"), ctx.scope, timeout, proxy=ctx.proxy, extra_headers=hdrs)
                else:
                    ctrl = safe_request(url, ctx.scope, timeout, proxy=ctx.proxy, method="POST",
                                        extra_headers=hdrs, data_body={**base_form, param: "127.0.0.1"})
            except (ValueError, httpx.HTTPError):
                continue
            for sep in separators:
                payload = f"127.0.0.1{sep}"
                try:
                    if method == "GET":
                        r = safe_request(_with_param(url, param, payload), ctx.scope, timeout, proxy=ctx.proxy, extra_headers=hdrs)
                    else:
                        r = safe_request(url, ctx.scope, timeout, proxy=ctx.proxy, method="POST",
                                            extra_headers=hdrs, data_body={**base_form, param: payload})
                except (ValueError, httpx.HTTPError):
                    continue
                if marker in r["body"] and marker not in ctrl["body"] and f"echo {marker}" not in r["body"]:
                    item = _item("cmdi:echo", url, f"OS command injection executed echo marker via '{param}'",
                                 control_hit=False, method=method, param=param)
                    item["location"]["probe"] = {
                        "payload": payload,
                        "control_payload": "127.0.0.1",
                        "observed": f"Executed command marker '{marker}' appeared in output without literal command echo.",
                    }
                    items.append(item)
                    break
    return json.dumps({"capability": "cmdi", "items": items})


# ---- 10. Bounded Path Traversal / Local File Inclusion ------------------------------
def check_lfi(targets, timeout, ctx):
    items = []
    sig_rx = re.compile(r"root:[x*]:0:0:")
    probes = ["../../../../../../etc/passwd", "....//....//....//....//....//etc/passwd"]
    for u in _pages(targets)[:12]:
        hdrs = _auth_headers_for(ctx, u)
        for param in _candidate_params(u, ctx)[:3]:
            try:
                ctrl = safe_request(_with_param(u, param, "spider_nonexistent_ctrl.php"), ctx.scope, timeout,
                                    proxy=ctx.proxy, extra_headers=hdrs)
            except (ValueError, httpx.HTTPError):
                continue
            if sig_rx.search(ctrl["body"]):
                continue
            for probe in probes:
                try:
                    r = safe_request(_with_param(u, param, probe), ctx.scope, timeout,
                                     proxy=ctx.proxy, extra_headers=hdrs)
                except (ValueError, httpx.HTTPError):
                    continue
                if sig_rx.search(r["body"]):
                    item = _item("lfi:etc_passwd", u, f"Path traversal / local file inclusion via '{param}'",
                                 control_hit=False, method="GET", param=param)
                    item["location"]["probe"] = {
                        "payload": probe,
                        "control_payload": "spider_nonexistent_ctrl.php",
                        "observed": "Response matched /etc/passwd root entry signature not present in baseline.",
                    }
                    items.append(item)
                    break
    return json.dumps({"capability": "lfi", "items": items})


# ---- 11. JSON API Security: Mass Assignment & CORS Credentials Check -----------------
def check_api_security(targets, timeout, ctx):
    items = []
    origins = sorted({f"{urlsplit(t).scheme}://{urlsplit(t).netloc}" for t in targets if t.startswith("http")})
    # 11a. Reflected Origin + Allow-Credentials: true CORS misconfiguration
    for orig in origins[:3]:
        u = f"{orig}/"
        if not ctx.scope or not in_scope(u, ctx.scope):
            continue
        try:
            r = safe_request(u, ctx.scope, timeout, proxy=ctx.proxy, extra_headers={"Origin": "https://evil.example"})
        except (ValueError, httpx.HTTPError):
            continue
        acao = r["headers"].get("access-control-allow-origin", "")
        acac = r["headers"].get("access-control-allow-credentials", "").lower()
        if acao == "https://evil.example" and acac == "true":
            item = _item("api:cors_credentials", u, "CORS reflects arbitrary Origin with Access-Control-Allow-Credentials: true")
            item["location"]["probe"] = {
                "payload": "Origin: https://evil.example",
                "observed": f"ACAO={acao}, ACAC={acac}",
            }
            items.append(item)

    # 11b. Mass assignment / role escalation on user registration JSON endpoints
    user_endpoints = [t for t in _pages(targets) if any(k in t.lower() for k in ("/api/users", "/api/register", "/rest/user/register"))]
    for orig in origins[:2]:
        user_endpoints.append(f"{orig}/api/Users")
    for ue in list(dict.fromkeys(user_endpoints))[:4]:
        if not ctx.scope or not in_scope(ue, ctx.scope):
            continue
        hdrs = _auth_headers_for(ctx, ue)
        ctrl_email = f"spdr-ctrl-{uuid.uuid4().hex[:6]}@example.local"
        probe_email = f"spdr-priv-{uuid.uuid4().hex[:6]}@example.local"
        try:
            ctrl = safe_request(ue, ctx.scope, timeout, proxy=ctx.proxy, method="POST", extra_headers=hdrs,
                                json_body={"email": ctrl_email, "password": "SpdrCtrl!987", "passwordRepeat": "SpdrCtrl!987"})
            probe = safe_request(ue, ctx.scope, timeout, proxy=ctx.proxy, method="POST", extra_headers=hdrs,
                                 json_body={"email": probe_email, "password": "SpdrCtrl!987", "passwordRepeat": "SpdrCtrl!987", "role": "admin"})
        except (ValueError, httpx.HTTPError):
            continue
        ctrl_admin = bool(re.search(r'"role"\s*:\s*"admin"', ctrl["body"]))
        probe_admin = bool(re.search(r'"role"\s*:\s*"admin"', probe["body"]))
        if probe["status"] in (200, 201) and probe_admin and not ctrl_admin:
            item = _item("api:mass_assignment", ue, "JSON registration endpoint accepts privileged 'role: admin' via mass assignment",
                         control_hit=False, method="POST", param="role")
            item["location"]["probe"] = {
                "payload": '{"email":"...","role":"admin"}',
                "control_payload": '{"email":"..."}',
                "observed": f"HTTP {probe['status']} persisted role=admin in response JSON.",
            }
            items.append(item)
    return json.dumps({"capability": "api_security", "items": items})
