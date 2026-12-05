import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from app.dast import CAPS
from app.dast.extended import (
    _candidate_params,
    check_cmdi,
    check_lfi,
    check_sqli,
    check_xss,
)
from app.rag import retrieve, search_new_door_cves
from app.scope import Scope


def _ctx(extra_cfg=None):
    scope = Scope(origins=["http://127.0.0.1:3001"], allow_lab_private=["127.0.0.1"])
    return SimpleNamespace(scope=scope, proxy=None, config=extra_cfg or {})


def test_rag_includes_external_top10_cybernative_and_new_door():
    hits = retrieve("broken access control A01 SQL injection CWE-89", top_k=5)
    assert hits, "expected RAG results from bundled + external TOP10/CYBERNATIVE corpus"
    ids = [h.chunk_id for h in hits]
    assert any(i.startswith("ext-top10-") or i.startswith("ext-cn-") or h.cwe == "CWE-89" for i, h in zip(ids, hits))

    cve_hits = search_new_door_cves("SQL injection", limit=3)
    assert isinstance(cve_hits, list)
    assert all(h.cwe != "Rejected" for h in cve_hits)


def test_candidate_params_uses_discovered_assets_and_deprioritizes_submit():
    ctx = _ctx({"_asset_params": {"http://127.0.0.1:3001/vulnerabilities/xss_r/": ["Submit", "name"]}})
    params = _candidate_params("http://127.0.0.1:3001/vulnerabilities/xss_r/", ctx)
    assert params[0] == "name"


def test_xss_multicontext_bypasses_and_auth_headers(monkeypatch):
    seen_headers = []
    ident = SimpleNamespace(origin="http://127.0.0.1:3001")
    monkeypatch.setattr("app.dast.extended.headers_for_url", lambda _i, _u: {"Cookie": "PHPSESSID=abc; security=medium"})

    def fake_safe_request(url, scope, timeout=10, proxy=None, extra_headers=None, **_kw):
        seen_headers.append(extra_headers or {})
        val = parse_qs(urlsplit(url).query).get("name", [""])[0]
        # Simulate DVWA Medium: strips lowercase <script>, allows <ScRiPt> or <img onerror=...>
        filtered = val.replace("<script>", "")
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": f"<pre>Hello {filtered}</pre>", "url": url}

    monkeypatch.setattr("app.dast.extended.safe_request", fake_safe_request)
    monkeypatch.setattr("app.dast.extended._browser_verify_xss", lambda url, token, ctx: True)

    ctx = _ctx({
        "_identities": [ident],
        "_asset_params": {"http://127.0.0.1:3001/vulnerabilities/xss_r/": ["name", "Submit"]},
    })
    out = json.loads(check_xss(["http://127.0.0.1:3001/vulnerabilities/xss_r/"], 10, ctx))
    assert any(i["execution_confirmed"] is True and i["location"]["param"] == "name" for i in out["items"])
    assert any("<ScRiPt>" in i["location"]["probe"]["payload"] or "<img " in i["location"]["probe"]["payload"] for i in out["items"])
    assert any(h.get("Cookie") == "PHPSESSID=abc; security=medium" for h in seen_headers)


def test_sqli_post_form_and_asset_params(monkeypatch):
    def fake_safe_request(url, scope, timeout=10, proxy=None, method="GET", data_body=None, **_kw):
        val = (data_body or {}).get("id", "") if method == "POST" else parse_qs(urlsplit(url).query).get("id", [""])[0]
        if "1'='2" in val:
            return {"status": 200, "headers": {}, "body": "0 results", "url": url}
        return {"status": 200, "headers": {}, "body": "First name: admin Surname: admin " + ("x" * 60), "url": url}

    monkeypatch.setattr("app.dast.extended.safe_request", fake_safe_request)
    ctx = _ctx({"_form_targets": [{"url": "http://127.0.0.1:3001/vulnerabilities/sqli/", "method": "POST", "params": ["id", "Submit"]}]})
    out = json.loads(check_sqli(["http://127.0.0.1:3001/vulnerabilities/sqli/"], 10, ctx))
    assert any(i["sql_execution_proven"] is True and i["location"]["method"] == "POST" for i in out["items"])


def test_cmdi_exec_marker_and_rejects_raw_reflection(monkeypatch):
    def fake_safe_request(url, scope, timeout=10, proxy=None, method="POST", data_body=None, **_kw):
        ip = (data_body or {}).get("ip", "")
        # Simulate DVWA Medium/Hard: strips ';' and '&&', executes '|echo ...'
        if "|" in ip and "echo " in ip:
            return {"status": 200, "headers": {}, "body": "PING 127.0.0.1\nspdrcmd842\n", "url": url}
        return {"status": 200, "headers": {}, "body": f"Invalid: {ip}", "url": url}

    monkeypatch.setattr("app.dast.extended.safe_request", fake_safe_request)
    ctx = _ctx({"_form_targets": [{"url": "http://127.0.0.1:3001/vulnerabilities/exec/", "method": "POST", "params": ["ip", "Submit"]}]})
    out = json.loads(check_cmdi([], 10, ctx))
    assert "cmdi" in CAPS
    assert len(out["items"]) == 1
    assert out["items"][0]["key"] == "cmdi:echo"


def test_lfi_traversal_bypass_and_baseline(monkeypatch):
    def fake_safe_request(url, scope, timeout=10, proxy=None, **_kw):
        page = parse_qs(urlsplit(url).query).get("page", [""])[0]
        # Simulate DVWA Medium: strips '../' once so '....//' survives
        cleaned = page.replace("../", "")
        if "etc/passwd" in cleaned and ".." in cleaned:
            return {"status": 200, "headers": {}, "body": "root:x:0:0:root:/root:/bin/bash", "url": url}
        return {"status": 200, "headers": {}, "body": "File not found", "url": url}

    monkeypatch.setattr("app.dast.extended.safe_request", fake_safe_request)
    ctx = _ctx({"_asset_params": {"http://127.0.0.1:3001/vulnerabilities/fi/": ["page"]}})
    out = json.loads(check_lfi(["http://127.0.0.1:3001/vulnerabilities/fi/"], 10, ctx))
    assert "lfi" in CAPS
    assert len(out["items"]) == 1
    assert "....//" in out["items"][0]["location"]["probe"]["payload"]


def test_xss_dom_spa_and_stored(monkeypatch):
    stored_db = []

    def fake_safe_request(url, scope, timeout=10, proxy=None, method="GET", data_body=None, **_kw):
        if method == "POST" and "xss_s" in url:
            stored_db.append(str(data_body))
            return {"status": 200, "headers": {"content-type": "text/html"}, "body": "Saved", "url": url}
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": "<html>SPA shell</html>", "url": url}

    def fake_browser(url, token, ctx):
        if "#/search?q=" in url and "onerror" in url:
            return True
        if "xss_s" in url and stored_db:
            return True
        return False

    monkeypatch.setattr("app.dast.extended.safe_request", fake_safe_request)
    monkeypatch.setattr("app.dast.extended._browser_verify_xss", fake_browser)

    ctx = _ctx({
        "_form_targets": [
            {"url": "http://127.0.0.1:3001/vulnerabilities/xss_s/", "method": "POST", "params": ["txtName", "mtxMessage", "btnSign"]}
        ]
    })
    out = json.loads(check_xss(["http://127.0.0.1:3001/"], 10, ctx))
    keys = {i["key"] for i in out["items"]}
    assert "xss:dom_spa_exec" in keys
    assert "xss:stored_exec" in keys
