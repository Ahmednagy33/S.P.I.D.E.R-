from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .models_assess import Assessment, AuditEvent, Event

TRANSITIONS = {
    "draft": {"queued", "cancelled"},
    "queued": {"running", "cancelled"},
    "running": {"paused", "awaiting_input", "interrupted", "completed", "failed", "cancelled"},
    "paused": {"running", "cancelled"},
    "awaiting_input": {"running", "cancelled"},
    "interrupted": {"queued", "cancelled"},  # needs explicit resume or cancel
    "completed": set(), "failed": set(), "cancelled": set(),
}


class InvalidTransition(Exception):
    pass


def emit(db: Session, assessment_id, type_: str, data: dict) -> int:
    seq = (db.scalar(select(func.max(Event.seq)).where(Event.assessment_id == assessment_id)) or 0) + 1
    db.add(Event(assessment_id=assessment_id, seq=seq, type=type_, data=data))
    return seq


def transition(db: Session, a: Assessment, new: str, actor_id=None, reason: str | None = None) -> None:
    if new not in TRANSITIONS[a.status]:
        raise InvalidTransition(f"{a.status} -> {new}")
    # Optimistic version check: a concurrent change makes rowcount 0.
    res = db.execute(update(Assessment).where(Assessment.id == a.id, Assessment.version == a.version)
                     .values(status=new, version=a.version + 1, interruption_reason=reason))
    if res.rowcount != 1:
        raise InvalidTransition("concurrent modification")
    emit(db, a.id, "status", {"from": a.status, "to": new})
    db.add(AuditEvent(actor_id=actor_id, action=f"assessment.{new}", target=str(a.id)))
    if new in ("completed", "failed", "cancelled"):
        from .sessions import wipe_secrets
        wipe_secrets(db, a.id)
    db.commit()
    db.refresh(a)
