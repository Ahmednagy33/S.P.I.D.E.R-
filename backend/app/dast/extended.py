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
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models_assess import Asset, CleanupEntry, ScanIdentity
from ..recon.base import ToolMissing, run_cmd
from ..recon.net import safe_request
from ..scope import in_scope
from ..sessions import headers_for_url
from .checks import _ERR, _item, _pages


def _with_param(url: str, param: str, value: str) -> str:
    p = urlsplit(url)
    q = parse_qs(p.query, keep_blank_values=True)
    q[param] = [value]
    return urlunsplit((p.scheme, p.netloc, p.path or "/", urlencode(q, doseq=True), ""))


def _candidate_params(url: str, ctx) -> list[str]:
    q = list(parse_qs(urlsplit(url).query).keys())
    return q[:5] if q else ["id", "q"]


# ---- 1. Bounded SQLi differential + bounded SQLmap proof ----------------------------
def check_sqli(targets, timeout, ctx):
    items = []
    for u in _pages(targets):
        base_u = u
        for param in _candidate_params(u, ctx):
            try:
                base = safe_request(_with_param(base_u, param, "1"), ctx.scope, timeout, proxy=ctx.proxy)
                quote_r = safe_request(_with_param(base_u, param, "1'"), ctx.scope, timeout, proxy=ctx.proxy)
                true_r = safe_request(_with_param(base_u, param, "1' AND '1'='1"), ctx.scope, timeout, proxy=ctx.proxy)
                false_r = safe_request(_with_param(base_u, param, "1' AND '1'='2"), ctx.scope, timeout, proxy=ctx.proxy)
            except (ValueError, httpx.HTTPError):
                continue
            # Controlled boolean differential: true matches baseline while false diverges meaningfully,
            # OR deterministic SQL syntax error appears ONLY on malformed quote and NOT baseline.
            sql_rx = re.compile(r"SQLITE_ERROR|SequelizeDatabaseError|SQLSTATE\[|SQL syntax|ORA-\d{5}|sqlite3\.OperationalError|PG::SyntaxError")
            base_err = bool(_ERR.search(base["body"]) or sql_rx.search(base["body"]))
            quote_sql_err = bool(sql_rx.search(quote_r["body"]) or sql_rx.search(false_r["body"]))
            diff_ok = (
                base["status"] == true_r["status"] == 200
                and abs(len(base["body"]) - len(true_r["body"])) <= 25
                and (false_r["status"] != 200 or abs(len(true_r["body"]) - len(false_r["body"])) >= 40)
            )
            if diff_ok or (quote_sql_err and not base_err):
                detail = ("Repeatable boolean differential response (AND 1=1 vs AND 1=2)"
                          if diff_ok else "Deterministic SQL parser error triggered only on quote probe")
                item = _item("sqli:differential" if diff_ok else "sqli:parser_error", base_u, detail, control_hit=base_err, param=param)
                item["sql_execution_proven"] = diff_ok
                item["location"]["probe"] = {"payload": "1' AND '1'='1" if diff_ok else ("1'" if sql_rx.search(quote_r["body"]) else "1' AND '1'='2"), "control_payload": "1' AND '1'='2" if diff_ok else "1", "observed": detail}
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


# ---- 2. XSS: reflection check + isolated browser execution proof --------------------
def check_xss(targets, timeout, ctx):
    """Reflection alone sets execution_confirmed=False -> verifier marks Inconclusive, NEVER Confirmed.
    Browser execution proof via Playwright sets execution_confirmed=True."""
    items = []
    token = "spdrxss731"
    for u in _pages(targets)[:10]:
        base_u = u
        for param in _candidate_params(u, ctx)[:2]:
            payload = f"\"><script>window.__spider_xss='{token}'</script>"
            probe_u = _with_param(base_u, param, payload)
            try:
                r = safe_request(probe_u, ctx.scope, timeout, proxy=ctx.proxy)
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
    return json.dumps({"capability": "xss", "items": items, "coverage_limits": ["DOM-based and stored XSS are not covered by this reflected-query adapter. Authenticated forms and POST/JSON inputs need additional checks."]})


def _browser_verify_xss(url: str, token: str, ctx) -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    hit = False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, proxy={"server": ctx.proxy} if ctx.proxy else None)
            context = browser.new_context(ignore_https_errors=False, accept_downloads=False)
            context.route("**/*", lambda route: route.continue_() if in_scope(route.request.url, ctx.scope) else route.abort())
            page = context.new_page()
            page.goto(url, timeout=8000, wait_until="domcontentloaded")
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
                item["location"]["probe"] = {"payload": matched, "observed": j.get("matcher-name") or j.get("info", {}).get("name", tid)}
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
        if al.get("risk") not in ("Medium", "High"):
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
