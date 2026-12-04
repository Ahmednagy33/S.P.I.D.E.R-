import json, subprocess
import pytest
from app import sandbox
from app.config import settings
from app.recon import adapters as A
from app.scope import Scope
from app.tools import ToolContext


def test_docker_args_hardened_and_injection_safe():
    a = sandbox.docker_args("nmap", ["-Pn", "host; rm -rf /"], "n1")
    for flag in ("--read-only", "--cap-drop", "no-new-privileges", "--pids-limit", "--memory", "--user"):
        assert flag in a
    assert "--privileged" not in a and not any("docker.sock" in x for x in a) and "-v" not in a
    assert a[a.index("--network") + 1] == settings.sandbox_network
    assert a[-1] == "host; rm -rf /"  # passed as one argv element, never through a shell
    assert a.index("spider/nmap:1") < a.index("-Pn")
    with pytest.raises(sandbox.SandboxUnavailable):
        sandbox.docker_args("bash", [], "x")  # unregistered tool cannot run


def test_fail_closed_without_docker(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda x: None)
    with pytest.raises(sandbox.SandboxUnavailable):
        sandbox.run("nmap", ["-V"], 5)
    monkeypatch.setattr(settings, "sandbox_enabled", True)
    ctx = ToolContext(Scope(origins=["https://example.com"]))
    with pytest.raises(sandbox.SandboxUnavailable):  # adapter must NOT fall back to host execution
        A.nmap(["https://example.com"], 5, ctx)


def test_network_must_be_internal(monkeypatch):
    def fake(*a, timeout=30):
        return json.dumps([{"Internal": False, "IPAM": {"Config": [{"Gateway": "172.20.0.1"}]}}])
    monkeypatch.setattr(sandbox, "_docker", fake)
    with pytest.raises(sandbox.SandboxUnavailable):
        sandbox.ensure_network()
    monkeypatch.setattr(sandbox, "_docker", lambda *a, timeout=30: json.dumps(
        [{"Internal": True, "IPAM": {"Config": [{"Gateway": "172.20.0.1"}]}}]))
    assert sandbox.ensure_network() == "172.20.0.1"
