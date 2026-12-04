import os
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["REDIS_URL"] = "redis://127.0.0.1:1/0"
os.environ["COOKIE_SECURE"] = "false"

from fastapi.testclient import TestClient
from sqlalchemy.pool import StaticPool
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import db as dbm
from app.models import User
from app.security import hash_password

eng = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
dbm.engine = eng
dbm.SessionLocal = sessionmaker(bind=eng, expire_on_commit=False)
dbm.Base.metadata.create_all(eng)

from app.main import app
from app.db import get_db


def _get_db():
    d = dbm.SessionLocal()
    try:
        yield d
    finally:
        d.close()


app.dependency_overrides[get_db] = _get_db
with dbm.SessionLocal() as d:
    d.add(User(email="admin@x.io", password_hash=hash_password("adminpassword1"), role="admin"))
    d.commit()


def login(c, email, pw):
    r = c.post("/api/v1/auth/login", json={"email": email, "password": pw})
    return r


def test_flow_and_isolation():
    a = TestClient(app)
    assert login(a, "admin@x.io", "wrong").status_code == 401
    r = login(a, "admin@x.io", "adminpassword1")
    h = {"X-CSRF-Token": r.json()["csrf_token"]}
    assert a.post("/api/v1/auth/invites", json={"email": "u@x.io"}).status_code == 403  # no CSRF
    tok = a.post("/api/v1/auth/invites", json={"email": "u@x.io"}, headers=h).json()["token"]

    u = TestClient(app)
    r = u.post("/api/v1/auth/accept-invite", json={"token": tok, "password": "userpassword12"})
    assert r.status_code == 200
    uh = {"X-CSRF-Token": r.json()["csrf_token"]}
    assert u.post("/api/v1/auth/accept-invite", json={"token": tok, "password": "userpassword12"}).status_code == 400  # single use
    assert u.post("/api/v1/auth/invites", json={"email": "z@x.io"}, headers=uh).status_code == 403  # not admin
    pid = u.post("/api/v1/projects", json={"name": "p"}, headers=uh).json()["id"]
    assert a.get(f"/api/v1/projects/{pid}").status_code == 404  # ownership isolation
    assert u.get(f"/api/v1/projects/{pid}").status_code == 200
    u.post("/api/v1/auth/logout", headers=uh)
    assert u.get("/api/v1/auth/me").status_code == 401


def test_throttle():
    c = TestClient(app)
    codes = [login(c, "nobody@x.io", "x").status_code for _ in range(7)]
    assert codes[-1] == 429
