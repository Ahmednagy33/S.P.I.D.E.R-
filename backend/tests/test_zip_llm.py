import io, json, tempfile, zipfile, pytest, httpx
from pydantic import BaseModel
from tests.test_auth import dbm
from tests.test_assess import _user
from app.config import settings
from app import ziputil, llm

settings.upload_dir = tempfile.mkdtemp()
settings.inference_lock = tempfile.mktemp()


def mkzip(entries, path=None):
    path = path or tempfile.mktemp(suffix=".zip")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            if isinstance(name, zipfile.ZipInfo):
                z.writestr(name, data)
            else:
                z.writestr(name, data)
    return path


def test_zip_rules(tmp_path):
    ok = mkzip([("src/a.py", "print(1)")])
    ziputil.inspect(ok)
    n = ziputil.extract(ok, str(tmp_path / "o"))
    assert n == 8
    bad = {
        "traversal": [("../evil.py", "x")],
        "absolute": [("/etc/x", "x")],
        "nested": [("a.zip", "x")],
        "dup": [("A.py", "1"), ("a.py", "2")],
        "ratio": [("big.txt", "0" * 5_000_000)],
    }
    for k, e in bad.items():
        with pytest.raises(ziputil.UnsafeArchive):
            ziputil.inspect(mkzip(e))
    sym = zipfile.ZipInfo("link"); sym.external_attr = (0o120777 << 16)
    with pytest.raises(ziputil.UnsafeArchive):
        ziputil.inspect(mkzip([(sym, "/etc/passwd")]))
    p = tempfile.mktemp(); open(p, "w").write("not a zip")
    with pytest.raises(ziputil.UnsafeArchive):
        ziputil.inspect(p)


def test_upload_endpoint():
    c, h = _user()
    pid = c.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    good = io.BytesIO(); zipfile.ZipFile(good, "w").writestr("a.py", "x=1")
    r = c.post(f"/api/v1/uploads?project_id={pid}", headers=h, files={"file": ("../../x.zip", good.getvalue())})
    assert r.status_code == 200
    r = c.post(f"/api/v1/uploads?project_id={pid}", headers=h, files={"file": ("a.zip", b"junk")})
    assert r.status_code == 422


class Out(BaseModel):
    decision: str


def _prov(handler):
    return llm.OllamaProvider("http://x", "m", "e", client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_llm_validation_and_failure():
    good = lambda req: httpx.Response(200, json={"message": {"content": json.dumps({"decision": "go"})}})
    assert _prov(good).generate(Out, []).decision == "go"
    bad = lambda req: httpx.Response(200, json={"message": {"content": "{}"}})
    with pytest.raises(llm.ModelUnavailable):
        _prov(bad).generate(Out, [])
    def down(req): raise httpx.ConnectError("x")
    with pytest.raises(llm.ModelUnavailable):
        _prov(down).generate(Out, [])
    assert _prov(down).health()["ok"] is False
