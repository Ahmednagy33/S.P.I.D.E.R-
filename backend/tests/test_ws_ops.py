import io
import tempfile
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from starlette.websockets import WebSocketDisconnect

from tests.test_auth import TestClient, app, dbm, login
from tests.test_assess import _user
from app.config import settings
from app import dast, recon, sast  # noqa: F401
from app.models_assess import Assessment, Evidence, Upload
from app.ops import CAIRO_TZ, generate_daily_syscheck, run_retention_cleanup


def test_websocket_auth_isolation_replay_and_disconnect_safety():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "ws-proj"}, headers=h).json()["id"]
    aid = c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "dast", "authorized": True, "scope": {"origins": ["https://example.com"]}
    }, headers=h).json()["id"]
    c.post(f"/api/v1/assessments/{aid}/start", headers=h)

    # Another user MUST be rejected on WebSocket connect
    other, _ = _user()
    with pytest.raises(WebSocketDisconnect):
        with other.websocket_connect(f"/api/v1/assessments/{aid}/live"):
            pass

    # Owner receives replayed events from seq > 1 and disconnecting leaves assessment queued/running
    with c.websocket_connect(f"/api/v1/assessments/{aid}/live?after=1") as ws:
        ev = ws.receive_json()
        assert ev["seq"] == 2 and ev["type"] == "status"
        ws.send_json({"type": "snapshot"})
        snap = ws.receive_json()
        assert snap["type"] == "snapshot" and snap["last_seq"] == 2

    # Verify disconnect did NOT cancel the assessment
    assert c.get(f"/api/v1/assessments/{aid}").json()["status"] == "queued"


def test_daily_syscheck_idempotent_and_admin_only():
    settings.syscheck_dir = tempfile.mkdtemp()
    fixed_day = datetime(2026, 12, 4, 3, 5, tzinfo=CAIRO_TZ)
    with dbm.SessionLocal() as db:
        p1 = generate_daily_syscheck(db, now_cairo=fixed_day)
        p2 = generate_daily_syscheck(db, now_cairo=fixed_day)
        assert p1 == p2 and p1.read_bytes()[:4] == b"%PDF"

    # Regular user gets 403; admin can list and download
    user_c, _ = _user()
    assert user_c.get("/api/v1/admin/syschecks").status_code == 403

    adm = TestClient(app)
    r = login(adm, "admin@x.io", "adminpassword1")
    ah = {"X-CSRF-Token": r.json()["csrf_token"]}
    items = adm.get("/api/v1/admin/syschecks").json()
    assert len(items) == 1 and items[0]["date"] == "2026-12-04"
    dl = adm.get(f"/api/v1/admin/syschecks/{items[0]['date']}/{items[0]['filename']}", headers=ah)
    assert dl.status_code == 200 and dl.content[:4] == b"%PDF"


def test_retention_deletes_expired_uploads_and_evidence():
    settings.upload_dir = tempfile.mkdtemp()
    settings.evidence_dir = tempfile.mkdtemp()
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "ret"}, headers=h).json()["id"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.py", "x = 1\n")
    uid = uuid.UUID(c.post(f"/api/v1/uploads?project_id={pid}", headers=h,
                           files={"file": ("a.zip", buf.getvalue())}).json()["id"])

    ev_file = Path(settings.evidence_dir) / "old.txt"
    ev_file.write_text("sanitized")
    aid = uuid.UUID(c.post("/api/v1/assessments", json={
        "project_id": pid, "mode": "sast", "source_upload_id": str(uid), "authorized": True
    }, headers=h).json()["id"])

    with dbm.SessionLocal() as db:
        up = db.get(Upload, uid)
        up_path = Path(up.storage_path)
        assert up_path.is_file()
        ev = Evidence(
            assessment_id=aid, kind="tool_output", sha256="0" * 64,
            storage_path=str(ev_file), producer="t", tool_version="1",
            redaction_version="1", created_at=datetime.now(timezone.utc) - timedelta(days=31),
        )
        up.created_at = datetime.now(timezone.utc) - timedelta(hours=25)
        db.add(ev)
        db.commit()

        res = run_retention_cleanup(db)
        assert res["deleted_uploads"] >= 1 and res["deleted_evidence"] >= 1
        assert not up_path.is_file() and not ev_file.is_file()
