import json
import socket
import tempfile
import uuid

import httpx
import pytest
from sqlalchemy import select

from tests.test_auth import dbm
from tests.test_assess import _user
from app.config import settings
from app import dast, recon  # noqa: F401
from app.dast import extended as E
from app.dast.stage import dast_stage
from app.dast.verifiers import verify
from app.models_assess import (Asset, Assessment, CleanupEntry, CoverageRecord,
                               Finding, FindingInstance, ScanIdentity)
from app.recon import net
from app.scope import Scope
from app.sessions import create_identity, headers_for_url, wipe_secrets
from app.tools import ToolContext

dbm.Base.metadata.create_all(dbm.engine)


def test_session_isolation_encryption_and_wipe():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {
        "project_id": pid, "mode": "dast", "authorized": True,
        "scope": {"origins": ["https://example.com"]},
        "identities": [{
            "label": "alice", "role": "user", "origin": "https://example.com",
            "auth_kind": "bearer", "secret": {"token": "SUPERSECRETBEARER99"},
            "owned_paths": ["/api/profile/alice"],
        }],
    }
    r = c.post("/api/v1/assessments", json=body, headers=h)
    assert r.status_code == 200
    aid = uuid.UUID(r.json()["id"])
    # Assessment config JSON must NEVER contain the raw token
    detail = c.get(f"/api/v1/assessments/{aid}").json()
    assert "SUPERSECRETBEARER99" not in json.dumps(detail)

    with dbm.SessionLocal() as db:
        ident = db.scalar(select(ScanIdentity).where(ScanIdentity.assessment_id == aid))
        assert ident.encrypted_secret and "SUPERSECRETBEARER99" not in ident.encrypted_secret
        # Released ONLY for exact origin, blocked cross-origin
        assert headers_for_url(ident, "https://example.com/api/profile/alice") == {"Authorization": "Bearer SUPERSECRETBEARER99"}
        assert headers_for_url(ident, "https://evil.com/api") == {}
        assert headers_for_url(ident, "http://example.com/api") == {}

    # Terminal state (cancel) wipes encrypted secrets automatically
    c.post(f"/api/v1/assessments/{aid}/cancel", headers=h)
    with dbm.SessionLocal() as db:
        ident = db.scalar(select(ScanIdentity).where(ScanIdentity.assessment_id == aid))
        assert ident.encrypted_secret is None


def test_sqli_differential_and_sqlmap_bounded_args(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    settings.evidence_dir = tempfile.mkdtemp()

    def handler(req):
        q = str(req.url.query)
        if "1%27+AND+%271%27%3D%272" in q or "1%27%20AND%20%271%27%3D%272" in q:
            return httpx.Response(200, text="empty")
        return httpx.Response(200, text="user record row " * 8)

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = ToolContext(Scope(origins=["https://example.com"]))
    out = json.loads(E.check_sqli(["https://example.com/items?id=1"], 5, ctx))
    assert len(out["items"]) == 1 and out["items"][0]["key"] == "sqli:differential"

    args = E.sqlmap_args("https://example.com/items?id=1", "id", "http://127.0.0.1:8888")
    assert "--batch" in args and "--level=1" in args and "--risk=1" in args
    assert not any(bad in args for bad in ("--os-shell", "--dump-all", "--sql-shell", "--file-write"))


def test_xss_reflection_without_browser_execution_is_not_confirmed(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(E, "_browser_verify_xss", lambda u, t, c: False)

    def handler(req):
        from urllib.parse import parse_qs
        q = parse_qs(req.url.query.decode()).get("q", [""])[0]
        return httpx.Response(200, text=f"<html>{q}</html>", headers={"content-type": "text/html"})

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = ToolContext(Scope(origins=["https://example.com"]))
    doc = json.loads(E.check_xss(["https://example.com/search?q=hi"], 5, ctx))
    assert doc["items"][0]["execution_confirmed"] is False
    # Verifier refuses to confirm reflection-only XSS
    verdicts = verify(doc, doc)
    assert verdicts[0].outcome == "insufficient_evidence"


def test_idor_access_control_cross_identity_and_public_control(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    scope = Scope(origins=["https://example.com"])
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "dast", "authorized": True, "scope": scope.model_dump()
    }, headers=h).json()["id"])

    with dbm.SessionLocal() as db:
        alice = create_identity(db, aid, scope, "alice", "user", "https://example.com",
                                "bearer", {"token": "tok-alice"}, ["/orders/101", "/public/doc"])
        bob = create_identity(db, aid, scope, "bob", "user", "https://example.com",
                              "bearer", {"token": "tok-bob"}, [])

        def handler(req):
            auth = req.headers.get("authorization", "")
            if req.url.path == "/orders/101":
                if auth in ("Bearer tok-alice", "Bearer tok-bob"):
                    return httpx.Response(200, text="alice private order 101")
                return httpx.Response(401, text="unauth")
            if req.url.path == "/public/doc":
                return httpx.Response(200, text="everyone can read this")
            return httpx.Response(404)

        monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
        ctx = ToolContext(scope, {"_identities": [alice, bob]})
        doc = json.loads(E.check_access_control(["https://example.com"], 5, ctx))
        verdicts = {v.location["url"]: v for v in verify(doc, doc)}
        assert verdicts["https://example.com:443/orders/101"].outcome == "confirmed"
        assert verdicts["https://example.com:443/public/doc"].outcome == "rejected"  # anon control caught public page


def test_ssrf_callback_distinguishes_target_from_scanner(monkeypatch):
    real_getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda h, p, *a, **k: real_getaddrinfo(h, p, *a, **k) if h == "127.0.0.1" else [(2, 1, 6, "", ("93.184.216.34", p or 0))],
    )

    def handler(req):
        from urllib.parse import parse_qs
        cb_url = parse_qs(req.url.query.decode()).get("url", [""])[0]
        if cb_url:
            # Simulate target server fetching the callback URL with its own User-Agent
            httpx.get(cb_url, headers={"User-Agent": "TargetBackend/1.0"}, timeout=2)
        return httpx.Response(200, text="fetched")

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    tokens: list[str] = []
    ctx = ToolContext(Scope(origins=["https://example.com"]), {"_ephemeral_tokens": tokens})
    doc = json.loads(E.check_ssrf(["https://example.com/fetch"], 5, ctx))
    assert any(i["key"] == "ssrf:callback" for i in doc["items"])
    assert len(tokens) >= 1  # tokens captured for redaction


def test_component_matching_requires_proven_version():
    t_proven = Asset(origin="https://example.com:443", path="/", method="TECH",
                     attrs={"wappalyzer.name": "jQuery", "wappalyzer.version": "3.4.1", "wappalyzer.version_proven": True})
    t_unproven = Asset(origin="https://example.com:443", path="/", method="TECH",
                       attrs={"wappalyzer.name": "WordPress", "wappalyzer.version": None, "wappalyzer.version_proven": False})
    ctx = ToolContext(Scope(origins=["https://example.com"]), {"_tech_assets": [t_proven, t_unproven]})
    doc = json.loads(E.check_components(["https://example.com"], 5, ctx))
    vs = {v.key[0]: v.outcome for v in verify(doc, doc)}
    assert vs["component:jquery:CVE-2020-11022"] == "confirmed"
    assert vs["component:wordpress:unproven"] == "insufficient_evidence"


def test_cleanup_ledger_idempotent_and_preserves_failures(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    scope = Scope(origins=["https://example.com"])
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "dast", "authorized": True, "scope": scope.model_dump()
    }, headers=h).json()["id"])

    def handler(req):
        if req.url.path == "/api/records/1" and req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(500)

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    with dbm.SessionLocal() as db:
        e1 = CleanupEntry(assessment_id=aid, kind="record", resource_ref="rec-1",
                          cleanup_url="https://example.com/api/records/1")
        e2 = CleanupEntry(assessment_id=aid, kind="account", resource_ref="user-temp",
                          cleanup_url="https://example.com/api/users/temp")
        db.add_all([e1, e2])
        db.commit()
        res = E.record_and_cleanup(db, aid, scope, [e1, e2])
        assert res == {"cleaned": 1, "remaining": 1}
        assert e1.status == "cleaned" and e2.status == "failed"


def test_parser_error_alone_cannot_confirm_sql_execution():
    item = {'key': 'sqli:parser_error', 'location': {'url': 'https://example.com/search', 'param': 'q'},
            'detail': 'SQLITE_ERROR on malformed input', 'control_hit': False, 'sql_execution_proven': False}
    doc = {'capability': 'sqli', 'items': [item]}
    assert verify(doc, doc)[0].outcome == 'insufficient_evidence'
    proven = {**item, 'key': 'sqli:differential', 'sql_execution_proven': True}
    assert verify({'items': [proven]}, {'items': [proven]})[0].outcome == 'confirmed'


def test_sqli_payload_record_matches_sent_probe(monkeypatch):
    from types import SimpleNamespace
    from urllib.parse import parse_qs, urlsplit
    sent = []
    def request(url, *args, **kwargs):
        value = parse_qs(urlsplit(url).query)['q'][0]
        sent.append(value)
        body = 'A' * 100 if value in ('1', "1' AND '1'='1") else 'B' * 10
        return {'status': 200, 'body': body}
    monkeypatch.setattr(E, 'safe_request', request)
    doc = json.loads(E.check_sqli(['https://example.com/search?q=1'], 5, SimpleNamespace(scope=None, proxy=None)))
    item = doc['items'][0]
    assert item['sql_execution_proven'] is True
    assert item['location']['probe']['payload'] in sent
    assert item['location']['probe']['control_payload'] in sent
    assert verify(doc, doc)[0].location['probe'] == item['location']['probe']


def test_post_json_sqli_auth_bypass(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])

    def handler(req):
        if req.method == "POST" and req.url.path == "/rest/user/login":
            body = json.loads(req.content.decode())
            if "' OR 1=1--" in body.get("email", ""):
                return httpx.Response(200, json={"authentication": {"token": "jwt.tok.sig"}})
            return httpx.Response(401, text="Invalid email or password.")
        return httpx.Response(200, text="<html>ok</html>")

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = ToolContext(Scope(origins=["https://example.com"]))
    doc = json.loads(E.check_sqli(["https://example.com/"], 5, ctx))
    bypass = [i for i in doc["items"] if i["key"] == "sqli:post_auth_bypass"]
    assert len(bypass) == 1 and bypass[0]["sql_execution_proven"] is True
    assert verify(doc, doc)[0].outcome == "confirmed"


def test_sensitive_paths_with_spa_fallback_control(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])

    def handler(req):
        if req.url.path == "/ftp":
            return httpx.Response(200, text="<html><title>listing directory /ftp</title></html>")
        if req.url.path == "/metrics":
            return httpx.Response(200, text="# HELP http_requests_total Total\nhttp_requests_total 1\n")
        # SPA catch-all returns 200 index.html for unknown routes like /.env or /spider-404-ctrl-*
        return httpx.Response(200, text="<!doctype html><html><body>SPA</body></html>")

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = ToolContext(Scope(origins=["https://example.com"]))
    doc = json.loads(E.check_sensitive_paths(["https://example.com/"], 5, ctx))
    keys = {i["key"] for i in doc["items"]}
    assert keys == {"exposed:ftp", "exposed:metrics"}
    assert all(v.outcome == "confirmed" for v in verify(doc, doc))

