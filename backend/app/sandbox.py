"""Docker sandbox executor (design.md §1). Only REGISTERED templates run; callers pass an argv
list for the tool, never an image, mount, or docker flag. Fails closed if isolation is missing.
Containers sit on an --internal network (no route out); the only reachable endpoint is the
egress proxy bound to that network's gateway address."""
import json
import shutil
import subprocess
import uuid
from dataclasses import dataclass

from .config import settings
from .recon.base import ToolMissing


class SandboxUnavailable(ToolMissing):
    pass


@dataclass(frozen=True)
class Template:
    image: str
    entrypoint: str
    memory: str = "512m"
    cpus: str = "1"
    pids: int = 128


TEMPLATES = {
    "katana": Template("spider/katana:1", "katana"),
    "nmap": Template("spider/nmap:1", "nmap", memory="256m", pids=64),
    "nuclei": Template("spider/nuclei:1", "nuclei", memory="512m", pids=128),
    "sqlmap": Template("spider/sqlmap:1", "sqlmap", memory="256m", pids=64),
    "semgrep": Template("spider/semgrep:1", "semgrep", memory="1024m", pids=128),
    "bandit": Template("spider/bandit:1", "bandit", memory="256m", pids=64),
    "gitleaks": Template("spider/gitleaks:1", "gitleaks", memory="256m", pids=64),
    "trivy": Template("spider/trivy:1", "trivy", memory="512m", pids=128),
}


def docker_args(tool: str, argv: list[str], name: str) -> list[str]:
    t = TEMPLATES.get(tool)
    if not t:
        raise SandboxUnavailable(f"no sandbox template for {tool}")
    if any(not isinstance(a, str) for a in argv):
        raise ValueError("argv must be strings")
    return ["docker", "run", "--rm", "--name", name,
            "--network", settings.sandbox_network,
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "10001:10001", "--env", "HOME=/tmp",
            "--memory", t.memory, "--memory-swap", t.memory, "--cpus", t.cpus,
            "--pids-limit", str(t.pids),
            "--entrypoint", t.entrypoint, t.image, *argv]


def _docker(*args, timeout=30) -> str:
    if not shutil.which("docker"):
        raise SandboxUnavailable("docker not installed")
    r = subprocess.run(["docker", *args], capture_output=True, timeout=timeout, text=True)
    if r.returncode:
        raise SandboxUnavailable(r.stderr.strip()[:200] or "docker error")
    return r.stdout


def ensure_network() -> str:
    """Create the internal network if absent; return the gateway IP the proxy must bind to."""
    n = settings.sandbox_network
    try:
        info = json.loads(_docker("network", "inspect", n))
    except SandboxUnavailable:
        _docker("network", "create", "--internal", n)
        info = json.loads(_docker("network", "inspect", n))
    if not info[0].get("Internal"):
        raise SandboxUnavailable("sandbox network is not internal")  # fail closed
    return info[0]["IPAM"]["Config"][0]["Gateway"]


def run(tool: str, argv: list[str], timeout: int, max_bytes: int = 2_000_000,
        assessment_id=None, ro_mount: tuple[str, str] | None = None, no_network: bool = False) -> str:
    name = f"spider-{tool}-{uuid.uuid4().hex[:10]}"
    args = docker_args(tool, argv, name)
    if no_network:
        idx = args.index("--network")
        args[idx + 1] = "none"
    if ro_mount:
        host_src, container_dst = ro_mount
        ins = args.index("--entrypoint")
        args = args[:ins] + ["-v", f"{host_src}:{container_dst}:ro"] + args[ins:]
    if not shutil.which("docker"):
        raise SandboxUnavailable("docker not installed")
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if assessment_id:
        from .worker import register_container, unregister_container
        register_container(assessment_id, name)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)  # kills the container itself
        p.kill()
        out, _ = p.communicate()
    finally:
        if assessment_id:
            from .worker import unregister_container
            unregister_container(assessment_id, name)
    return out[:max_bytes].decode("utf-8", "replace")
