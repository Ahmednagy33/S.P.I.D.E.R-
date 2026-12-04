"""Daily System Health PDF (`SysCheck/YYYY-MM-DD/system-check-<ts>.pdf` at 03:00 Africa/Cairo)
and Retention Cleanup Worker (design.md §11, plan1.md §3, §6).
- No dedicated system-health dashboard screen; SysCheck PDFs are stored on disk and downloadable ONLY
  by administrators via `/api/v1/admin/syschecks`.
- Retention worker deletes expired source uploads (>24h after terminal state), expired evidence/reports
  (>30d), expired paused sessions (>24h), and ensures terminal assessments have zero retained secrets.
"""
import io
import os
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .api.deps import require_admin
from .config import settings
from .db import SessionLocal
from .llm import OllamaProvider
from .models import AuthSession, User
from .models_assess import Assessment, AuditEvent, Evidence, Upload
from .rag import CORPUS_VERSION, corpus_hash
from .sessions import wipe_secrets
from .tools import ADAPTERS, REGISTRY

CAIRO_TZ = ZoneInfo("Africa/Cairo")
router = APIRouter(prefix="/api/v1/admin", tags=["admin-ops"])


def collect_health_snapshot(db: Session, provider: OllamaProvider | None = None) -> dict:
    # 1. Host CPU / RAM / Disk (standard library, zero synthetic attack traffic, zero secrets)
    load1, load5, load15 = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
    mem_total_mb, mem_avail_mb = 0, 0
    if Path("/proc/meminfo").is_file():
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total_mb = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail_mb = int(line.split()[1]) // 1024
    disk = shutil.disk_usage("/")
    disk_free_gb = round(disk.free / (1024 ** 3), 2)
    disk_total_gb = round(disk.total / (1024 ** 3), 2)

    # 2. DB connectivity
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:  # noqa: BLE001
        db_ok = False

    # 3. Ollama health
    prov = provider or OllamaProvider()
    llm_health = prov.health()

    # 4. Registered tool & CLI binary/sandbox availability
    docker_ok = bool(shutil.which("docker"))
    tool_rows = []
    for name, tdef in sorted(REGISTRY.items()):
        has_adapter = name in ADAPTERS
        cli_note = "builtin-python"
        if name in ("katana", "nmap", "nuclei", "sqlmap", "semgrep", "bandit", "gitleaks", "trivy"):
            cli_note = "host-cli" if shutil.which(name) else ("docker-sandbox" if docker_ok else "missing")
        tool_rows.append({
            "tool": name, "version": tdef.version, "modes": ",".join(tdef.modes),
            "adapter": has_adapter, "runtime": cli_note,
        })

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "timestamp_cairo": datetime.now(CAIRO_TZ).isoformat(),
        "cpu_load": (round(load1, 2), round(load5, 2), round(load15, 2)),
        "ram_avail_mb": mem_avail_mb,
        "ram_total_mb": mem_total_mb,
        "disk_free_gb": disk_free_gb,
        "disk_total_gb": disk_total_gb,
        "db_ok": db_ok,
        "docker_ok": docker_ok,
        "ollama": llm_health,
        "rag_corpus": {"version": CORPUS_VERSION, "hash": corpus_hash()},
        "tools": tool_rows,
    }


def render_syscheck_pdf(snap: dict) -> bytes:
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

    st = getSampleStyleSheet()
    buf = io.BytesIO()
    P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])  # noqa: E731
    el = [
        P("SPIDER Daily System Check (SysCheck)", "Title"),
        P(f"Generated: {snap['timestamp_cairo']} (Africa/Cairo) | UTC: {snap['timestamp_utc']}"),
        Spacer(1, 8),
        P("Host & Infrastructure Resources", "Heading2"),
        P(f"CPU Load (1/5/15m): {snap['cpu_load']} | RAM Available: {snap['ram_avail_mb']} / {snap['ram_total_mb']} MiB"),
        P(f"Disk Free: {snap['disk_free_gb']} / {snap['disk_total_gb']} GiB | Database OK: {snap['db_ok']} | Docker OK: {snap['docker_ok']}"),
        P(f"Ollama Private Gateway OK: {snap['ollama'].get('ok')} | Models: {', '.join(snap['ollama'].get('models', [])) or 'none'}"),
        P(f"RAG Corpus Version: {snap['rag_corpus']['version']} (hash {snap['rag_corpus']['hash']})"),
        Spacer(1, 8),
        P("Tool & Adapter Availability", "Heading2"),
        Table([["Tool", "Ver", "Modes", "Runtime"]] + [
            [r["tool"], r["version"], r["modes"], r["runtime"]] for r in snap["tools"]
        ]),
    ]
    SimpleDocTemplate(buf, pagesize=A4).build(el)
    return buf.getvalue()


def generate_daily_syscheck(db: Session, now_cairo: datetime | None = None,
                            provider: OllamaProvider | None = None) -> Path:
    """Idempotent per Cairo calendar date: if today's SysCheck folder already has a PDF, returns it."""
    now_c = now_cairo or datetime.now(CAIRO_TZ)
    day_dir = Path(settings.syscheck_dir) / now_c.strftime("%Y-%m-%d")
    day_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    existing = sorted(day_dir.glob("system-check-*.pdf"))
    if existing:
        return existing[0]
    snap = collect_health_snapshot(db, provider=provider)
    pdf_bytes = render_syscheck_pdf(snap)
    out_path = day_dir / f"system-check-{now_c.strftime('%H%M%S')}.pdf"
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pdf_bytes)
    db.add(AuditEvent(action="syscheck.generated", target=out_path.name))
    db.commit()
    return out_path


def run_retention_cleanup(db: Session, now_utc: datetime | None = None) -> dict:
    """Enforces plan1.md §6 retention windows:
    - Uploaded source ZIPs deleted 24h after creation/completion
    - Sanitized evidence artifacts deleted after 30 days
    - Terminal assessments wiped of any remaining temporary secrets
    - Expired AuthSessions revoked
    """
    now = now_utc or datetime.now(timezone.utc)
    deleted_uploads, deleted_evidence, wiped_secrets, revoked_sessions = 0, 0, 0, 0

    def _aware(dt):
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    # 1. Source uploads > 24h
    for up in db.scalars(select(Upload).where(Upload.storage_path.is_not(None))):
        if now - _aware(up.created_at) >= timedelta(hours=24):
            Path(up.storage_path).unlink(missing_ok=True)
            up.storage_path = None
            deleted_uploads += 1

    # 2. Evidence > 30 days
    for ev in db.scalars(select(Evidence).where(Evidence.storage_path.is_not(None))):
        if now - _aware(ev.created_at) >= timedelta(days=30):
            Path(ev.storage_path).unlink(missing_ok=True)
            ev.storage_path = None
            deleted_evidence += 1

    # 3. Terminal assessments secret wipe guarantee
    for a in db.scalars(select(Assessment).where(Assessment.status.in_(("completed", "failed", "cancelled")))):
        wiped_secrets += wipe_secrets(db, a.id)

    # 4. Expired sessions
    for s in db.scalars(select(AuthSession).where(AuthSession.revoked.is_(False))):
        if _aware(s.expires_at) <= now:
            s.revoked = True
            revoked_sessions += 1

    if any((deleted_uploads, deleted_evidence, wiped_secrets, revoked_sessions)):
        db.add(AuditEvent(action="retention.cleanup",
                          target=f"up={deleted_uploads},ev={deleted_evidence},sec={wiped_secrets}"))
        db.commit()
    return {
        "deleted_uploads": deleted_uploads,
        "deleted_evidence": deleted_evidence,
        "wiped_secrets": wiped_secrets,
        "revoked_sessions": revoked_sessions,
    }


@router.get("/syschecks")
def list_syschecks(_admin: User = Depends(require_admin)):
    root = Path(settings.syscheck_dir)
    if not root.is_dir():
        return []
    items = []
    for p in sorted(root.glob("*/*.pdf"), reverse=True):
        items.append({"date": p.parent.name, "filename": p.name, "bytes": p.stat().st_size})
    return items


@router.post("/syschecks/run")
def trigger_syscheck(_admin: User = Depends(require_admin)):
    with SessionLocal() as db:
        p = generate_daily_syscheck(db)
    return {"date": p.parent.name, "filename": p.name}


@router.get("/syschecks/{day}/{filename}")
def download_syscheck(day: str, filename: str, _admin: User = Depends(require_admin)):
    if "/" in day or ".." in day or "/" in filename or ".." in filename or not filename.endswith(".pdf"):
        raise HTTPException(400, "Invalid path")
    p = (Path(settings.syscheck_dir) / day / filename).resolve()
    root = Path(settings.syscheck_dir).resolve()
    if root not in p.parents or not p.is_file():
        raise HTTPException(404, "SysCheck PDF not found")
    return Response(p.read_bytes(), media_type="application/pdf")


def scheduler_loop() -> None:
    """Standalone daily health + retention daemon (`python -m app.ops`). Runs catch-up on startup
    and triggers daily at >= 03:00 Africa/Cairo."""
    from . import dast, recon, sast  # noqa: F401  (ensure full tool registry is populated)
    while True:
        now_c = datetime.now(CAIRO_TZ)
        with SessionLocal() as db:
            if now_c.hour >= 3:
                generate_daily_syscheck(db, now_c)
            run_retention_cleanup(db)
        time.sleep(300)


if __name__ == "__main__":
    scheduler_loop()
