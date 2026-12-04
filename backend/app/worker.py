"""Worker core: lease-based claiming, per-user & global admission, heartbeat, process cancellation, restart recovery."""
import os
import signal
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import settings
from .db import SessionLocal
from .lifecycle import InvalidTransition, emit, transition
from .models_assess import Assessment, Job, Run

LEASE_SECONDS = 60
MAX_CONCURRENT_ASSESSMENTS = int(os.getenv("MAX_CONCURRENT_ASSESSMENTS", "1"))

# Track active subprocess PGIDs / docker container names per assessment for bounded cancellation
_ACTIVE_PROCS: dict[str, set[int]] = {}
_ACTIVE_CONTAINERS: dict[str, set[str]] = {}
_PROC_LOCK = threading.Lock()


def register_child_pid(assessment_id, pgid: int) -> None:
    with _PROC_LOCK:
        _ACTIVE_PROCS.setdefault(str(assessment_id), set()).add(pgid)


def unregister_child_pid(assessment_id, pgid: int) -> None:
    with _PROC_LOCK:
        s = _ACTIVE_PROCS.get(str(assessment_id))
        if s:
            s.discard(pgid)


def register_container(assessment_id, name: str) -> None:
    with _PROC_LOCK:
        _ACTIVE_CONTAINERS.setdefault(str(assessment_id), set()).add(name)


def unregister_container(assessment_id, name: str) -> None:
    with _PROC_LOCK:
        s = _ACTIVE_CONTAINERS.get(str(assessment_id))
        if s:
            s.discard(name)


def cancel_active_jobs(db: Session, assessment_id) -> int:
    """Mark pending/leased jobs cancelled and terminate any tracked child processes/containers."""
    import shutil
    import subprocess

    n = 0
    for j in db.scalars(select(Job).where(Job.assessment_id == assessment_id, Job.status.in_(("pending", "leased")))):
        j.status, j.lease_owner = "cancelled", None
        n += 1
    db.commit()

    key = str(assessment_id)
    with _PROC_LOCK:
        pgids = list(_ACTIVE_PROCS.pop(key, set()))
        containers = list(_ACTIVE_CONTAINERS.pop(key, set()))
    for pgid in pgids:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    if containers and shutil.which("docker"):
        for cname in containers:
            subprocess.run(["docker", "kill", cname], capture_output=True)
    return n


def _now():
    return datetime.now(timezone.utc)


def _aware(dt):
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def enqueue_runs(db: Session, a: Assessment) -> None:
    queued = 0
    for r in db.scalars(select(Run).where(Run.assessment_id == a.id)):
        if r.status == "completed":
            continue
        r.status = "queued"
        db.add(Job(assessment_id=a.id, run_id=r.id, kind=r.kind))
        queued += 1
    db.commit()
    if queued:
        from .security import get_redis
        rc = get_redis()
        if rc is not None:
            try:
                rc.lpush("spider:wakeup", str(a.id))
            except Exception:  # noqa: BLE001
                pass


def recover(db: Session) -> int:
    """Startup: leased jobs with expired leases are orphans. Mark them and interrupt the
    assessment; nothing restarts until the user explicitly resumes or cancels."""
    n = 0
    for j in db.scalars(select(Job).where(Job.status == "leased")):
        if j.lease_expires_at and _aware(j.lease_expires_at) > _now():
            continue
        j.status, j.lease_owner = "failed", None
        a = db.get(Assessment, j.assessment_id)
        try:
            if a and a.status == "running":
                transition(db, a, "interrupted", reason="worker lost")
        except InvalidTransition:
            pass
        db.commit()
        n += 1
    return n


def claim(db: Session, worker_id: str) -> Job | None:
    busy = db.scalar(select(func.count(func.distinct(Job.assessment_id))).where(Job.status == "leased"))
    if busy >= MAX_CONCURRENT_ASSESSMENTS:
        return None  # global admission control

    # Enforce 1 active assessment per user (plan1.md §3, §5)
    busy_owners = set(db.scalars(
        select(Assessment.owner_id).join(Job, Job.assessment_id == Assessment.id).where(Job.status == "leased")
    ))

    candidates = db.scalars(
        select(Job).where(Job.status == "pending").order_by(Job.created_at).with_for_update(skip_locked=True)
    ).all()
    chosen: Job | None = None
    for cand in candidates:
        a = db.get(Assessment, cand.assessment_id)
        if not a:
            continue
        if a.owner_id in busy_owners and a.id not in set(
            db.scalars(select(Job.assessment_id).where(Job.status == "leased"))
        ):
            continue  # user already has another active assessment leased
        chosen = cand
        break
    if not chosen:
        return None
    chosen.status, chosen.lease_owner = "leased", worker_id
    chosen.lease_expires_at = _now() + timedelta(seconds=LEASE_SECONDS)
    chosen.attempts += 1
    db.commit()
    return chosen


def heartbeat(db: Session, j: Job) -> None:
    j.lease_expires_at = _now() + timedelta(seconds=LEASE_SECONDS)
    db.commit()


HANDLERS: dict = {}


def _load_handlers():
    from . import dast, sast  # noqa: F401
    from .workflows.runner import execute_dast_workflow, execute_sast_workflow
    HANDLERS["dast"] = execute_dast_workflow
    HANDLERS["sast"] = execute_sast_workflow


def _stub(db, a, run, j):
    emit(db, a.id, "stage", {"run": run.kind, "note": "no handler registered yet"})


def process(db: Session, j: Job) -> None:
    a = db.get(Assessment, j.assessment_id)
    run = db.get(Run, j.run_id)
    if a.status == "cancelled":
        j.status = "cancelled"
        db.commit()
        return
    if a.status == "queued":
        transition(db, a, "running")
    elif a.status != "running":  # paused / awaiting_input: release slot back to pending
        j.status, j.lease_owner = "pending", None
        db.commit()
        return

    stop_hb = threading.Event()

    def _hb_loop():
        while not stop_hb.wait(LEASE_SECONDS // 3):
            try:
                with SessionLocal() as hdb:
                    hj = hdb.get(Job, j.id)
                    if hj and hj.status == "leased":
                        hj.lease_expires_at = _now() + timedelta(seconds=LEASE_SECONDS)
                        hdb.commit()
            except Exception:  # noqa: BLE001
                pass

    hb_thread = threading.Thread(target=_hb_loop, daemon=True)
    hb_thread.start()
    try:
        HANDLERS.get(j.kind, _stub)(db, a, run, j)
        db.refresh(a)
        if a.status == "cancelled":
            j.status, run.status = "cancelled", "cancelled"
        elif a.status in ("paused", "awaiting_input"):
            j.status, run.status = "pending", "queued"
        else:
            j.status, run.status = "done", "completed"
    except Exception as e:  # noqa: BLE001  (sanitized: type only, never message)
        db.rollback()
        j = db.get(Job, j.id)
        run = db.get(Run, j.run_id)
        j.status, run.status = "failed", "failed"
        emit(db, a.id, "run_failed", {"run": run.kind, "error": type(e).__name__})
    finally:
        stop_hb.set()
    j.lease_owner = None
    db.commit()

    runs = db.scalars(select(Run).where(Run.assessment_id == a.id)).all()
    if all(r.status in ("completed", "failed") for r in runs):
        db.refresh(a)
        if a.status == "running":
            if a.mode == "combined" and all(r.status == "completed" for r in runs):
                try:
                    from .correlator import correlate_assessment
                    correlate_assessment(db, a)
                except Exception:  # noqa: BLE001
                    pass
            transition(db, a, "failed" if any(r.status == "failed" for r in runs) else "completed")


def run_once(worker_id: str) -> bool:
    with SessionLocal() as db:
        j = claim(db, worker_id)
        if not j:
            return False
        process(db, j)
        return True


def main() -> None:
    _load_handlers()
    wid = f"worker-{uuid.uuid4().hex[:8]}"
    with SessionLocal() as db:
        recover(db)
    while True:
        if not run_once(wid):
            from .security import get_redis
            rc = get_redis()
            if rc is not None:
                try:
                    rc.blpop("spider:wakeup", timeout=2)
                    continue
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(2)


if __name__ == "__main__":
    main()
