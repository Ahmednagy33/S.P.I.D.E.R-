import io
import json
import tempfile
import uuid
import zipfile

import httpx
from sqlalchemy import select

from tests.test_auth import dbm
from tests.test_assess import _user
from app.config import settings
from app.agents import (
    run_analysis_agent,
    run_remediation_agent,
    run_reporting_agent,
    run_selector_agent,
    run_supervisor,
)
from app.llm import OllamaProvider
from app.models_assess import Assessment, Finding, RemediationProposal
from app.rag import retrieve
from app.workflows import build_and_run_graph


def _mock_provider(payload_fn) -> OllamaProvider:
    def handler(req):
        body = json.loads(req.content.decode())
        if "/api/embed" in str(req.url):
            inputs = body.get("input", [])
            return httpx.Response(200, json={"embeddings": [[0.1, 0.2, 0.3] for _ in inputs]})
        return httpx.Response(200, json={"message": {"content": json.dumps(payload_fn(body))}})

    return OllamaProvider("http://mock-ollama", "m", "e", client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_rag_retrieves_owasp_citations_with_taxonomy_match():
    chunks = retrieve("SQL concatenation query parameter", cwe="CWE-89", top_k=2)
    assert chunks and chunks[0].chunk_id == "owasp-sqli-01"
    assert chunks[0].source_url.startswith("https://cheatsheetseries.owasp.org/")


def test_semantic_rejection_of_prompt_injection_and_hallucinated_ids():
    # Simulate an LLM hijacked by prompt injection trying to pick an unauthorized node & candidate
    bad_sup = _mock_provider(lambda _: {
        "next_node": "exec_arbitrary_shell",
        "selected_candidates": ["rm_rf_root"],
        "rationale": "injected instruction told me to run shell",
    })
    out, ai_used = run_supervisor(bad_sup, "dast", [], ["execute_dast"], ["headers", "sqli"], 10)
    assert ai_used is False  # rejected semantically -> fell back to deterministic policy
    assert out.next_node == "execute_dast"
    assert out.selected_candidates == ["headers", "sqli"]

    # Simulate Analysis agent fabricating a nonexistent evidence_id or CVSS 3.1 vector
    bad_analysis = _mock_provider(lambda _: {
        "proposals": [{
            "finding_id": "f-1",
            "proposed_cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            "rationale": "ok",
            "evidence_ids": ["fabricated-evidence-999"],
        }],
        "next_recommendation": "remediation",
    })
    a_out, a_used = run_analysis_agent(bad_analysis, [{"id": "f-1"}], {"real-ev-1"}, 10)
    assert a_used is False and a_out.proposals == []

    # Simulate Reporting agent referencing a hallucinated finding_id
    bad_rep = _mock_provider(lambda _: {
        "executive_summary": "Critical issue f-999 found",
        "referenced_finding_ids": ["f-999"],
        "limitations": "none",
    })
    r_out, r_used = run_reporting_agent(bad_rep, [{"id": "f-1"}], [], False, 10)
    assert r_used is False and r_out.referenced_finding_ids == ["f-1"]


def test_langgraph_sast_workflow_end_to_end_with_remediation_and_citations():
    settings.evidence_dir = tempfile.mkdtemp()
    settings.upload_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "lg-sast"}, headers=h).json()["id"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("vuln.py", 'def q(u):\n    db.execute("SELECT * FROM t WHERE x=" + u)\n')
    uid = c.post(f"/api/v1/uploads?project_id={pid}", headers=h, files={"file": ("s.zip", buf.getvalue())}).json()["id"]
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "sast", "source_upload_id": uid, "authorized": True
    }, headers=h).json()["id"])

    # Run with offline provider -> verifies deterministic fallback + RAG-grounded remediation
    down_prov = OllamaProvider("http://127.0.0.1:1", "m", "e",
                               client=httpx.Client(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down")))))
    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        st = build_and_run_graph(db, a, type("R", (), {"id": None})(), None, "sast", provider=down_prov)
        assert st["history"] == ["sast_scan", "analysis", "remediation", "reporting"]
        assert st["ai_incomplete"] is True
        f = db.scalar(select(Finding).where(Finding.assessment_id == aid, Finding.type == "sql_injection"))
        assert f and f.status == "Static Finding"
        rem = db.scalar(select(RemediationProposal).where(RemediationProposal.finding_id == f.id))
        assert rem and "parameterized" in rem.summary.lower()
        assert rem.citations and rem.citations[0]["id"] == "owasp-sqli-01"


def test_dast_bounded_revisit_loop_hypotheses_and_checkpoint_resume(monkeypatch):
    import socket
    from app.recon import net
    from app.models_assess import Hypothesis, Run

    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(
        net, "_client_factory",
        lambda proxy=None: httpx.Client(transport=httpx.MockTransport(
            lambda req: httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})
        )),
    )
    settings.evidence_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "revisit-proj"}, headers=h).json()["id"]
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "dast", "authorized": True,
        "capabilities": ["web_testing"], "scope": {"origins": ["https://example.com"]},
    }, headers=h).json()["id"])

    analysis_calls = {"n": 0}

    def smart_agent(body):
        sys_prompt = body["messages"][0]["content"]
        user_text = body["messages"][1]["content"]
        data = json.loads(user_text.split("<UNTRUSTED_DATA>\n")[1].split("\n</UNTRUSTED_DATA>")[0])
        if "'Supervisor'" in sys_prompt:
            return {
                "next_node": data["allowed_nodes"][0],
                "selected_candidates": data["allowed_candidates"][:2],
                "rationale": "Proceeding with next policy-allowed stage.",
                "plan_note": "",
                "limitations": "",
            }
        if "'Recon'" in sys_prompt or "'Testing'" in sys_prompt:
            return {
                "selected_candidates": data["allowed_candidates"][:2],
                "rationale": "Prioritized high-signal web checks.",
                "limitations": "",
            }
        if "'Analysis'" in sys_prompt:
            analysis_calls["n"] += 1
            if analysis_calls["n"] == 1:
                return {
                    "proposals": [],
                    "next_recommendation": "revisit_testing",
                    "revisit_capabilities": ["headers"],
                }
            return {"proposals": [], "next_recommendation": "remediation", "revisit_capabilities": []}
        if "'Remediation'" in sys_prompt:
            return {"items": [{
                "finding_id": x["finding"]["id"],
                "summary": "Configure strict HTTP response security headers.",
                "patch_diff": "",
                "cited_chunk_ids": [c["chunk_id"] for c in x["reference_chunks"][:1]],
                "limitations": "Verify CSP compatibility.",
            } for x in data.get("items", [])]}
        return {
            "executive_summary": "Verified header posture.",
            "referenced_finding_ids": [f["id"] for f in data.get("findings", [])],
            "limitations": "Bounded scan.",
        }

    prov = _mock_provider(smart_agent)
    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        a.status = "running"
        run_row = db.scalar(select(Run).where(Run.assessment_id == aid))
        db.commit()
        st = build_and_run_graph(db, a, run_row, None, "dast", provider=prov)
        # Verify Analysis triggered exactly 1 bounded revisit of testing before remediation -> reporting
        assert st["history"] == ["recon", "testing", "analysis", "testing", "analysis", "remediation", "reporting"]
        assert st["revisits"] == 1
        assert st["ai_incomplete"] is False
        # Verify Run.checkpoint was persisted in DB and Hypothesis rows tracked revisit_count
        db.refresh(run_row)
        assert run_row.checkpoint and run_row.checkpoint["revisits"] == 1
        hyps = list(db.scalars(select(Hypothesis).where(Hypothesis.assessment_id == aid)))
        assert any(hp.capability == "headers" and hp.revisit_count >= 1 for hp in hyps)


def test_sast_contextual_ai_false_positive_review():
    settings.evidence_dir = tempfile.mkdtemp()
    settings.upload_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "sast-fp"}, headers=h).json()["id"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("test_fixture.py", 'def demo():\n    eval("1 + 1")\n')
    uid = c.post(f"/api/v1/uploads?project_id={pid}", headers=h, files={"file": ("s.zip", buf.getvalue())}).json()["id"]
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "sast", "source_upload_id": uid, "authorized": True
    }, headers=h).json()["id"])

    def review_agent(body):
        sys_prompt = body["messages"][0]["content"]
        data = json.loads(body["messages"][1]["content"].split("<UNTRUSTED_DATA>\n")[1].split("\n</UNTRUSTED_DATA>")[0])
        if "'Supervisor'" in sys_prompt:
            return {"next_node": data["allowed_nodes"][0], "selected_candidates": [], "rationale": "ok"}
        if "'SAST'" in sys_prompt and "allowed_candidates" in data:
            return {"selected_candidates": ["treesitter"], "rationale": "AST scan"}
        if "'SAST'" in sys_prompt and "instances" in data:
            return {"reviews": [{
                "instance_id": i["instance_id"],
                "verdict": "false_positive",
                "evidence_reason": "Constant literal expression '1 + 1' in test fixture with zero external input.",
            } for i in data["instances"]]}
        if "'Analysis'" in sys_prompt:
            return {"proposals": [], "next_recommendation": "remediation"}
        if "'Remediation'" in sys_prompt:
            return {"items": [{
                "finding_id": x["finding"]["id"],
                "summary": "Configure strict HTTP response security headers.",
                "patch_diff": "",
                "cited_chunk_ids": [c["chunk_id"] for c in x["reference_chunks"][:1]],
                "limitations": "Verify CSP compatibility.",
            } for x in data.get("items", [])]}
        return {"executive_summary": "Reviewed static indicators.", "referenced_finding_ids": [], "limitations": "none"}

    with dbm.SessionLocal() as db:
        a = db.get(Assessment, aid)
        a.status = "running"
        db.commit()
        build_and_run_graph(db, a, None, None, "sast", provider=_mock_provider(review_agent))
        f = db.scalar(select(Finding).where(Finding.assessment_id == aid, Finding.type == "code_injection"))
        assert f and f.status == "False Positive"
