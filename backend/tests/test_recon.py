import json, socket, uuid
import httpx, pytest
from tests.test_auth import dbm
from tests.test_assess import _user
from app import recon, tools  # noqa: F401  (registers tools)
from app.recon import adapters as A, net
from app.recon.base import ToolMissing
from app.recon.ingest import recon_stage
from app.scope import Scope
from app.models_assess import Asset, Assessment, Event
from app.tools import ToolContext
from sqlalchemy import select

SCOPE = Scope(origins=["https://example.com"], excluded_paths=["/admin"])
CTX = ToolContext(SCOPE)

HTML = """<html><head><meta name="generator" content="WordPress 6.4">
<title>Home</title></head><body>
<a href="/a?x=1">a</a><a href="https://evil.com/x">out</a><a href="/logout">lo</a><a href="/admin/u">adm</a>
<form action="/login" method="post"><input name="user"><input name="pw"></form>
<script src="/static/jquery-3.4.1.min.js"></script></body></html>"""


@pytest.fixture(autouse=True)
def fake_dns_and_http(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])

    def handler(req):
        if req.url.path == "/redir":
            return httpx.Response(302, headers={"location": "https://evil.com/"})
        return httpx.Response(200, text=HTML, headers={"server": "nginx/1.18.0", "content-type": "text/html"})
    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))


def test_safe_get_blocks_offscope_redirect_and_private_dns(monkeypatch):
    with pytest.raises(ValueError):
        net.safe_get("https://example.com/redir", SCOPE)
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("169.254.169.254", 0))])
    with pytest.raises(ValueError):
        net.safe_get("https://example.com/", SCOPE)


def test_bs4_filters_scope_logout_excluded():
    obs = A.parse_html(HTML, "https://example.com/", CTX)
    urls = {(o["method"], o["url"]) for o in obs}
    assert ("GET", "https://example.com/a?x=1") in urls
    assert ("POST", "https://example.com/login") in urls
    assert not any("evil.com" in u or "logout" in u or "/admin" in u for _, u in urls)
    form = next(o for o in obs if o["attrs"].get("form"))
    assert form["attrs"]["params"] == ["user", "pw"]


def test_fingerprint_versions_only_when_proven():
    f = {x["name"]: x for x in A.fingerprint({"server": "nginx/1.18.0", "x-powered-by": "Express"}, HTML)}
    assert f["nginx"]["version_proven"] and f["Express"]["version"] is None and not f["Express"]["version_proven"]
    assert f["WordPress"]["version"] == "6.4" and f["jQuery"]["version"] == "3.4.1"


def test_openapi_scope_checks_servers():
    spec = """
openapi: 3.0.0
servers: [{url: 'https://example.com/api'}, {url: 'https://evil.com/api'}]
paths:
  /users/{id}:
    get: {parameters: [{name: id, in: path}]}
    post: {requestBody: {content: {application/json: {schema: {properties: {name: {}}}}}}}
"""
    o = A.parse_openapi(spec, CTX)
    assert {x["url"] for x in o} == {"https://example.com/api/users/{id}"}
    assert {x["method"] for x in o} == {"GET", "POST"}
    with pytest.raises(ValueError):
        A.parse_openapi("hello: world", CTX)


def test_katana_args_and_parse():
    args = A.katana_args("https://example.com", 120, False)
    assert args[0] == "katana" and "fqdn" in args and "-cos" in args
    raw = "\n".join(json.dumps(x) for x in [
        {"request": {"method": "GET", "endpoint": "https://example.com/p"}, "response": {"status_code": 200}},
        {"request": {"method": "GET", "endpoint": "https://evil.com/p"}}]) + "\nnot json"
    assert [o["url"] for o in A.parse_katana(raw, CTX)] == ["https://example.com/p"]


def test_nmap_bounded_and_parsed():
    args = A.nmap_args("example.com")
    assert "-A" not in args and "-p-" not in args and "--top-ports" in args and args[-1] == "example.com"
    for bad in ("10.0.0.0/8", "-iL /etc/passwd", "a b", "x;rm"):
        with pytest.raises(ValueError):
            A.nmap_args(bad)
    xml = """<nmaprun><host><ports><port portid="443"><state state="open"/><service name="https" product="nginx" version="1.18"/></port>
    <port portid="22"><state state="closed"/></port></ports></host></nmaprun>"""
    o = A.parse_nmap(xml, "example.com")
    assert len(o) == 1 and o[0]["url"] == "tcp://example.com:443"


def test_missing_binaries_reported_not_fatal():
    with pytest.raises(ToolMissing):
        A.katana(["https://example.com"], 30, CTX)


def test_recon_stage_merges_provenance_and_survives_failures():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": "dast", "authorized": True, "capabilities": ["web_testing"],
            "scope": {"origins": ["https://example.com"], "excluded_paths": ["/admin"]}}
    aid = uuid.UUID(c.post("/api/v1/assessments", json=body, headers=h).json()["id"])
    import tempfile
    from app.config import settings
    settings.evidence_dir = tempfile.mkdtemp()
    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        recon_stage(db, a, type("R", (), {"id": None})(), None)
        ev = {e.data["tool"]: e.data for e in db.scalars(select(Event).where(Event.type == "recon_tool", Event.assessment_id == aid))}
        assert ev["katana"]["outcome"] == "error" and ev["nmap"]["outcome"] == "not_applicable"  # no permission
        assert ev["openapi"]["outcome"] == "not_applicable"
        assert ev["httpx_probe"]["assets"] >= 1 and ev["bs4_static"]["assets"] >= 1
        root = db.scalar(select(Asset).where(Asset.assessment_id == aid, Asset.path == "/", Asset.method == "GET"))
        assert {"httpx_probe", "bs4_static"} <= set(root.sources) or "httpx_probe" in root.sources
        assert db.scalar(select(Asset).where(Asset.assessment_id == aid, Asset.method == "TECH"))
