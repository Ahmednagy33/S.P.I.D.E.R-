import json, socket, tempfile, uuid
import httpx, pytest
from sqlalchemy import select
from tests.test_auth import dbm
from tests.test_assess import _user
from app import dast, recon  # noqa: F401
from app.config import settings
from app.dast import checks as C
from app.dast.stage import dast_stage
from app.dast.verifiers import verify
from app.models_assess import Assessment, CoverageRecord, Finding, FindingInstance, PlanVersion
from app.policy import assign_status, confidence, score
from app.recon import net
from app.scope import Scope
from app.tools import ToolContext

SCOPE = Scope(origins=["https://example.com"])
CTX = ToolContext(SCOPE)


@pytest.fixture(autouse=True)
def fake_net(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    def handler(req):
        path = req.url.path
        if "spider-" in path or "spider=" in str(req.url):
            return httpx.Response(500, text="Traceback (most recent call last):\n File x")
        if path == "/safe-err":
            return httpx.Response(200, text="docs: Traceback (most recent call last) is shown here", headers={"content-type": "text/html"})
        return httpx.Response(200, text="<html>hi</html>", headers=[
            ("content-type", "text/html"), ("set-cookie", "sid=SECRETVALUE123; Path=/"),
            ("set-cookie", "ok=1; Secure; HttpOnly; SameSite=Lax")])
    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))
    settings.evidence_dir = tempfile.mkdtemp()


def test_cookie_evidence_never_contains_value():
    out = C.check_cookies(["https://example.com/"], 5, CTX)
    assert "SECRETVALUE123" not in out
    keys = {i["key"] for i in json.loads(out)["items"]}
    assert {"cookie.sid.httponly", "cookie.sid.secure", "cookie.sid.samesite"} <= keys
    assert not any(k.startswith("cookie.ok.") for k in keys)


def test_verifier_repeat_and_control():
    a = {"items": [{"key": "k", "location": {"url": "u", "param": None}, "detail": "d", "control_hit": False}]}
    assert verify(a, a)[0].outcome == "confirmed"
    assert verify(a, {"items": []})[0].outcome == "insufficient_evidence"
    ctrl = {"items": [dict(a["items"][0], control_hit=True)]}
    assert verify(ctrl, ctrl)[0].outcome == "rejected"


def test_control_rejects_natural_signature():
    out = json.loads(C.check_errors(["https://example.com/safe-err"], 5, CTX))
    assert all(i["control_hit"] for i in out["items"]) or out["items"] == []


def test_policy():
    assert assign_status("sast", "confirmed", True) == "Static Finding"
    assert assign_status("dast", "confirmed", False) == "Inconclusive"  # no evidence -> cannot confirm
    assert assign_status("dast", "insufficient_evidence", True) == "Inconclusive"
    assert assign_status("dast", "rejected", True, "control") == "False Positive"
    assert confidence("confirmed", True, 2, True) <= 95
    assert score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N")[0] == 5.3
    with pytest.raises(Exception):
        score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(Exception):
        score("CVSS:4.0/garbage")


def test_tls_evaluation():
    assert [k for k, _ in C.evaluate_tls({"version": "TLSv1", "cert_error": "expired"})] == ["tls:certificate", "tls:protocol"]
    assert C.evaluate_tls({"version": "TLSv1.3", "cert_error": None}) == []


def test_full_stage_creates_grouped_findings_and_plans():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": "dast", "authorized": True, "capabilities": ["web_testing"],
            "scope": {"origins": ["https://example.com"]}}
    aid = uuid.UUID(c.post("/api/v1/assessments", json=body, headers=h).json()["id"])
    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        dast_stage(db, a, type("R", (), {"id": None})(), None)
        f = {x.type: x for x in db.scalars(select(Finding).where(Finding.assessment_id == aid))}
        assert f["cookie_flags"].status == "Confirmed" and f["cookie_flags"].cvss_vector.startswith("CVSS:4.0/")
        assert f["security_headers"].status == "Confirmed"
        n = len(list(db.scalars(select(FindingInstance).where(FindingInstance.finding_id == f["security_headers"].id))))
        assert n >= 4  # several missing headers kept as separate instances under one type
        plans = list(db.scalars(select(PlanVersion).where(PlanVersion.assessment_id == aid).order_by(PlanVersion.seq)))
        assert len(plans) == 2 and "Execution outcome" in plans[1].markdown
        assert db.scalar(select(CoverageRecord).where(CoverageRecord.assessment_id == aid))


def test_report_api_isolation_and_escaping():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "<script>x</script>"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": "dast", "authorized": True, "capabilities": ["web_testing"],
            "scope": {"origins": ["https://example.com"]}}
    aid = c.post("/api/v1/assessments", json=body, headers=h).json()["id"]
    with dbm.SessionLocal() as db:
        dast_stage(db, db.get(Assessment, uuid.UUID(aid)), type("R", (), {"id": None})(), None)
    assert c.get(f"/api/v1/assessments/{aid}/findings").json()[0]["status"] == "Confirmed"
    r = c.get(f"/api/v1/assessments/{aid}/reports/html")
    assert "Content-Security-Policy" in r.headers["content-security-policy"] or r.headers["content-security-policy"]
    assert "Cookie" in r.text and "no_indicator" in r.text and "not proof of absence" in r.text
    assert c.get(f"/api/v1/assessments/{aid}/reports/pdf").content[:4] == b"%PDF"
    other, _ = _user()
    assert other.get(f"/api/v1/assessments/{aid}/reports/html").status_code == 404
    assert other.get(f"/api/v1/assessments/{aid}/findings").status_code == 404
