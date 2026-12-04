import io
import socket
import tempfile
import uuid
import zipfile

import httpx
from sqlalchemy import select

from tests.test_auth import dbm
from tests.test_assess import _user
from app.config import settings
from app import dast, recon, sast  # noqa: F401
from app.comparisons import compute_comparison
from app.correlator import correlate_assessment
from app.dast.stage import dast_stage
from app.models_assess import (Assessment, CorrelationLink, CoverageRecord,
                               Finding, FindingInstance)
from app.recon import net
from app.sast.stage import sast_stage


def _upload_zip(client, headers, project_id: str, files: dict[str, str]) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    r = client.post(
        f"/api/v1/uploads?project_id={project_id}",
        headers=headers,
        files={"file": ("repo.zip", buf.getvalue())},
    )
    assert r.status_code == 200
    return r.json()["id"]


def test_sast_multilanguage_treesitter_and_static_status_only():
    settings.evidence_dir = tempfile.mkdtemp()
    settings.upload_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "sast-proj"}, headers=h).json()["id"]
    uid = _upload_zip(c, h, pid, {
        "app/users.py": '@app.get("/api/users")\ndef get_user(uid):\n    q = "SELECT * FROM users WHERE id = " + uid\n    eval(uid)\n',
        "web/server.js": 'app.post("/api/exec", (req, res) => { child_process.execSync(req.body.cmd); });\n',
        "legacy/index.php": '<?php\nRoute::get("/legacy/run", function($x) { shell_exec($x); });\n',
    })
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "sast", "source_upload_id": uid, "authorized": True,
    }, headers=h).json()["id"])

    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        sast_stage(db, a, type("R", (), {"id": None})(), None)
        findings = list(db.scalars(select(Finding).where(Finding.assessment_id == aid)))
        types = {f.type for f in findings}
        assert {"sql_injection", "code_injection", "command_injection"} <= types
        # Static findings must NEVER receive dynamic Confirmed status
        assert all(f.status == "Static Finding" for f in findings)


def test_bandit_skipped_when_no_python():
    settings.evidence_dir = tempfile.mkdtemp()
    settings.upload_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "js-only"}, headers=h).json()["id"]
    uid = _upload_zip(c, h, pid, {"index.js": "const x = 1;\n"})
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "sast", "source_upload_id": uid, "authorized": True,
    }, headers=h).json()["id"])
    with dbm.SessionLocal() as db:
        sast_stage(db, db.get(Assessment, aid), type("R", (), {"id": None})(), None)
        b_cov = db.scalar(select(CoverageRecord).where(
            CoverageRecord.assessment_id == aid, CoverageRecord.capability == "sast:bandit"
        ))
        assert b_cov and b_cov.outcome == "not_applicable"


def test_combined_correlation_links_route_to_handler_without_upgrading_static(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    settings.evidence_dir = tempfile.mkdtemp()
    settings.upload_dir = tempfile.mkdtemp()

    def handler(req):
        q = str(req.url.query)
        if req.url.path == "/":
            return httpx.Response(200, text='<a href="/api/users?id=1">u</a>', headers={"content-type": "text/html"})
        if "1%27+AND+%271%27%3D%272" in q or "1%27%20AND%20%271%27%3D%272" in q:
            return httpx.Response(200, text="none")
        return httpx.Response(200, text="user row details " * 10)

    monkeypatch.setattr(net, "_client_factory", lambda proxy=None: httpx.Client(transport=httpx.MockTransport(handler)))

    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "combo"}, headers=h).json()["id"]
    uid = _upload_zip(c, h, pid, {
        "src/users.py": '@app.get("/api/users")\ndef users(id):\n    db.execute("SELECT * FROM users WHERE id=" + id)\n',
    })
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "combined", "source_upload_id": uid,
        "authorized": True, "capabilities": ["web_testing"],
        "scope": {"origins": ["https://example.com"]},
    }, headers=h).json()["id"])

    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        sast_stage(db, a, type("R", (), {"id": None})(), None)
        dast_stage(db, a, type("R", (), {"id": None})(), None)
        links = correlate_assessment(db, a)
        assert links >= 1
        row = db.scalar(select(CorrelationLink).where(CorrelationLink.assessment_id == aid))
        assert "src/users.py" in row.linkage_basis and "/api/users" in row.linkage_basis
        # SAST finding must remain Static Finding while DAST finding is Confirmed
        sast_sqli = db.scalar(select(Finding).where(Finding.assessment_id == aid, Finding.source == "sast", Finding.type == "sql_injection"))
        dast_sqli = db.scalar(select(Finding).where(Finding.assessment_id == aid, Finding.source == "dast", Finding.type == "sql_injection"))
        assert sast_sqli.status == "Static Finding"
        assert dast_sqli.status == "Confirmed"


def test_rerun_and_coverage_aware_comparison():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "cmp"}, headers=h).json()["id"]
    a1_id = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "dast", "authorized": True, "scope": {"origins": ["https://example.com"]}
    }, headers=h).json()["id"])
    # Rerun requires renewed authorization
    assert c.post(f"/api/v1/assessments/{a1_id}/rerun?authorized=false", headers=h).status_code == 422
    r2 = c.post(f"/api/v1/assessments/{a1_id}/rerun?authorized=true", headers=h)
    assert r2.status_code == 200
    a2_id = uuid.UUID(r2.json()["id"])

    with dbm.SessionLocal() as db:
        a1, a2 = db.get(Assessment, a1_id), db.get(Assessment, a2_id)
        a1.status = a2.status = "completed"
        f_hdr = Finding(assessment_id=a1_id, source="dast", type="security_headers", title="Headers",
                        status="Confirmed", confidence=85, cvss_version="4.0",
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", cvss_score=5.1)
        f_sqli = Finding(assessment_id=a1_id, source="dast", type="sql_injection", title="SQLi",
                         status="Confirmed", confidence=85, cvss_version="4.0",
                         cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", cvss_score=9.2)
        db.add_all([f_hdr, f_sqli])
        db.flush()
        db.add_all([
            FindingInstance(finding_id=f_hdr.id, location={"url": "https://example.com/", "method": "GET"}, detail="CSP", status="Confirmed"),
            FindingInstance(finding_id=f_sqli.id, location={"url": "https://example.com/q", "method": "GET"}, detail="SQLi", status="Confirmed"),
            CoverageRecord(assessment_id=a1_id, capability="headers", outcome="indicator_found"),
            CoverageRecord(assessment_id=a1_id, capability="sqli", outcome="indicator_found"),
            # In a2: headers check ran cleanly and found nothing -> RESOLVED; sqli check errored -> NOT_REOBSERVED
            CoverageRecord(assessment_id=a2_id, capability="headers", outcome="no_indicator"),
            CoverageRecord(assessment_id=a2_id, capability="sqli", outcome="error", reason="timeout"),
        ])
        db.commit()
        cmp_res = compute_comparison(db, a1, a2)
        assert cmp_res["counts"]["resolved"] == 1
        assert cmp_res["counts"]["not_reobserved"] == 1
        assert cmp_res["resolved"][0]["type"] == "security_headers"
        assert cmp_res["not_reobserved"][0]["type"] == "sql_injection"
