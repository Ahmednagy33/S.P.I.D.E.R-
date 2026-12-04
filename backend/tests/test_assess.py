from tests.test_auth import TestClient, app, login, dbm  # reuse fixtures/DB
from app import models_assess  # noqa: F401
from app.scope import Scope, in_scope, validate_scope
import pytest

dbm.Base.metadata.create_all(dbm.engine)


def _user():
    c = TestClient(app)
    a = TestClient(app)
    r = login(a, "admin@x.io", "adminpassword1")
    ah = {"X-CSRF-Token": r.json()["csrf_token"]}
    import uuid
    email = f"{uuid.uuid4().hex[:6]}@x.io"
    tok = a.post("/api/v1/auth/invites", json={"email": email}, headers=ah).json()["token"]
    r = c.post("/api/v1/auth/accept-invite", json={"token": tok, "password": "userpassword12"})
    return c, {"X-CSRF-Token": r.json()["csrf_token"]}


def test_lifecycle_and_isolation():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": "dast", "authorized": True,
            "scope": {"origins": ["https://example.com"]}}
    aid = c.post("/api/v1/assessments", json=body, headers=h).json()["id"]
    assert c.post(f"/api/v1/assessments/{aid}/pause", headers=h).status_code == 409  # draft->paused illegal
    assert c.post(f"/api/v1/assessments/{aid}/start", headers=h).json()["status"] == "queued"
    assert c.post(f"/api/v1/assessments/{aid}/start", headers=h).status_code == 200  # idempotent
    ev = c.get(f"/api/v1/assessments/{aid}/events").json()
    assert [e["seq"] for e in ev] == [1, 2]
    o, _ = _user()
    assert o.get(f"/api/v1/assessments/{aid}").status_code == 404
    bad = dict(body, scope={"origins": ["http://169.254.169.254"]})
    assert c.post("/api/v1/assessments", json=bad, headers=h).status_code == 422
    assert c.post("/api/v1/assessments", json=dict(body, authorized=False), headers=h).status_code == 422


def test_scope():
    s = Scope(origins=["https://example.com"], excluded_paths=["/logout"])
    assert in_scope("https://example.com/a", s)
    assert not in_scope("https://example.com/logout", s)
    assert not in_scope("https://sub.example.com/", s)
    assert not in_scope("http://example.com/", s)  # scheme/port must match
    assert in_scope("https://sub.example.com/", Scope(origins=["https://example.com"], include_subdomains=True))
    with pytest.raises(ValueError):
        validate_scope(Scope(origins=["http://127.0.0.1:3000"]))
    validate_scope(Scope(origins=["http://172.17.0.2:3000"], allow_lab_private=["172.17.0.2"]))
