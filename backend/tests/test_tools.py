import os, tempfile
from tests.test_auth import dbm
from tests.test_assess import _user
from app.config import settings
from app.redaction import redact
from app import tools
from app.models_assess import Assessment, Evidence

settings.evidence_dir = tempfile.mkdtemp()


def test_redaction():
    raw = ("Authorization: Bearer abc123456789\nCookie: sid=zzz\npassword=hunter22 "
           "key AKIAABCDEFGHIJKLMNOP jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0NTY3.SflKxwRJSMeKKF2QT4 "
           "mine=SuperSecretValue")
    out = redact(raw, ["SuperSecretValue"])
    for leak in ("abc123456789", "sid=zzz", "hunter22", "AKIAABCDEFGHIJKLMNOP", "SflKxw", "SuperSecretValue"):
        assert leak not in out


def _assessment(mode, caps):
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    body = {"project_id": pid, "mode": mode, "authorized": True, "scope": {"origins": ["https://example.com"]}}
    aid = c.post("/api/v1/assessments", json=body, headers=h).json()["id"]
    db = dbm.SessionLocal()
    a = db.get(Assessment, __import__("uuid").UUID(aid))
    a.config = {**a.config, "capabilities": caps}
    db.commit()
    return db, a


def test_executor_policy_and_evidence():
    tools.register(tools.ToolDef("fake", "1.0", ("dast",), permissions=("web",), network=True),
                   lambda targets, t, ctx: "Set-Cookie: s=1\nbody ok token=abcdef123")
    db, a = _assessment("dast", ["web"])
    assert tools.execute(db, a, None, "fake", "sast", ["https://example.com/"]).outcome == tools.Outcome.not_applicable
    r = tools.execute(db, a, None, "fake", "dast", ["https://evil.com/"])
    assert r.outcome == tools.Outcome.error  # out of scope blocked
    r = tools.execute(db, a, None, "fake", "dast", ["https://example.com/x"])
    ev = db.get(Evidence, __import__("uuid").UUID(r.evidence_id))
    text = open(ev.storage_path).read()
    assert "abcdef123" not in text and "s=1" not in text
    assert oct(os.stat(ev.storage_path).st_mode)[-3:] == "600"
    db2, a2 = _assessment("dast", [])  # no capability flag
    assert tools.execute(db2, a2, None, "fake", "dast", ["https://example.com/"]).reason.startswith("missing permission")
    tools.register(tools.ToolDef("ghost", "1", ("dast",)))
    assert tools.execute(db, a, None, "ghost", "dast", []).outcome == tools.Outcome.not_implemented
