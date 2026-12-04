import json
import os
import shutil
import signal
import subprocess


class ToolExecutionError(RuntimeError):
    pass


class ToolMissing(Exception):
    pass


def run_cmd(args: list[str], timeout: int, max_bytes: int = 2_000_000, assessment_id=None) -> str:
    """No shell, list args only, minimal env, own process group killed on timeout or cancel."""
    if not shutil.which(args[0]):
        raise ToolMissing(args[0])
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, start_new_session=True,
                         env={"PATH": os.environ.get("PATH", ""), "HOME": "/tmp"})
    if assessment_id:
        from ..worker import register_child_pid, unregister_child_pid
        register_child_pid(assessment_id, p.pid)
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.communicate()
        raise ToolExecutionError("scanner_timeout") from None
    finally:
        if assessment_id:
            from ..worker import unregister_child_pid
            unregister_child_pid(assessment_id, p.pid)
    if p.returncode != 0:
        raise ToolExecutionError("scanner_nonzero_exit")
    if len(out) > max_bytes:
        raise ToolExecutionError("scanner_output_limit")
    return out[:max_bytes].decode("utf-8", "replace")


def obs(url=None, method="GET", status=None, kind="endpoint", **attrs) -> dict:
    return {"kind": kind, "url": url, "method": method, "status": status, "attrs": attrs}


def pack(observations: list[dict]) -> str:
    return json.dumps({"observations": observations})
