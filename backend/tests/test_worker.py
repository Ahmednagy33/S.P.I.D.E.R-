from datetime import timedelta
import uuid

from tests.test_auth import TestClient, app, login, dbm
from tests.test_assess import _user
from app import worker
from app.models_assess import Assessment, Job
from sqlalchemy import select

import pytest


@pytest.fixture(autouse=True)
def _clean_jobs():
    with dbm.SessionLocal() as db:
        db.query(Job).delete()
        db.commit()


def _queued(c, h, mode="combined"):
    import io, tempfile, zipfile
    from app.config import settings
    settings.upload_dir = tempfile.mkdtemp()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": mode, "authorized": True, "scope": {"origins": ["https://example.com"]}}
    if mode in ("sast", "combined"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("app.py", "x = 1\n")
        body["source_upload_id"] = c.post(f"/api/v1/uploads?project_id={pid}", headers=h,
                                          files={"file": ("s.zip", buf.getvalue())}).json()["id"]
    aid = c.post("/api/v1/assessments", json=body, headers=h).json()["id"]
    c.post(f"/api/v1/assessments/{aid}/start", headers=h)
    return aid


def test_admission_and_completion():
    c, h = _user()
    aid = _queued(c, h)  # combined = 2 runs = 2 jobs
    with dbm.SessionLocal() as db:
        j1 = worker.claim(db, "w1")
        assert j1 and worker.claim(db, "w2") is None  # admission: only 1 at a time
        worker.process(db, j1)
        j2 = worker.claim(db, "w1")
        worker.process(db, j2)
    assert c.get(f"/api/v1/assessments/{aid}").json()["status"] == "completed"


def test_recovery_interrupts_not_restarts():
    c, h = _user()
    aid = _queued(c, h, "dast")
    with dbm.SessionLocal() as db:
        j = worker.claim(db, "dead")
        a = db.get(Assessment, j.assessment_id)
        worker.transition(db, a, "running")
        j.lease_expires_at = worker._now() - timedelta(seconds=5)
        db.commit()
        assert worker.recover(db) == 1
    assert c.get(f"/api/v1/assessments/{aid}").json()["status"] == "interrupted"
    assert c.post(f"/api/v1/assessments/{aid}/cancel", headers=h).json()["status"] == "cancelled"
