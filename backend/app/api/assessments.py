import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..lifecycle import InvalidTransition, emit, transition
from ..models import Project, User
from ..models_assess import Assessment, CleanupEntry, Event, InputRequest, Run, ScanIdentity, Upload
from ..scope import Scope, validate_scope
from ..sessions import create_identity
from ..worker import enqueue_runs
from .deps import current_user

router = APIRouter(prefix="/api/v1/assessments", tags=["assessments"])

CapLiteral = Literal[
    "web_testing", "network_discovery", "sqli_proof", "callback_testing",
    "record_creation", "account_creation"
]


class IdentityIn(BaseModel):
    label: str = Field(min_length=1, max_length=60)
    role: str = Field(default="user", max_length=40)
    origin: str
    auth_kind: Literal["bearer", "cookie", "basic", "header"]
    secret: dict
    owned_paths: list[str] = []


class AssessmentIn(BaseModel):
    project_id: uuid.UUID
    mode: str = Field(pattern="^(sast|dast|combined)$")
    scope: Scope | None = None  # required for dast/combined
    capabilities: list[CapLiteral] = []
    source_upload_id: uuid.UUID | None = None  # required for sast/combined
    openapi_upload_id: uuid.UUID | None = None
    user_hypotheses: list[str] = Field(default=[], max_length=20)
    identities: list[IdentityIn] = Field(default=[], max_length=10)
    tools_only: bool = False  # True = deterministic baseline without Ollama calls
    authorized: bool = False  # explicit confirmation of authorization


class InputAnswerIn(BaseModel):
    request_id: uuid.UUID
    action: Literal["answer", "skip", "approve", "deny"]
    data: dict = {}


def _mine(db, aid, u) -> Assessment:
    a = db.scalar(select(Assessment).where(Assessment.id == aid, Assessment.owner_id == u.id))
    if not a:
        raise HTTPException(404, "Not found")
    return a


@router.post("")
def create(body: AssessmentIn, u: User = Depends(current_user), db: Session = Depends(get_db)):
    if not db.scalar(select(Project).where(Project.id == body.project_id, Project.owner_id == u.id)):
        raise HTTPException(404, "Project not found")
    for up_id in (body.openapi_upload_id, body.source_upload_id):
        if up_id and not db.scalar(select(Upload).where(Upload.id == up_id, Upload.owner_id == u.id, Upload.status == "accepted")):
            raise HTTPException(404, "Upload not found or not accepted")
    if body.mode in ("sast", "combined") and not body.source_upload_id:
        raise HTTPException(422, "SAST requires an accepted source_upload_id")
    snapshot: dict = {}
    if body.mode in ("dast", "combined"):
        if not body.scope or not body.authorized:
            raise HTTPException(422, "DAST requires scope and authorization confirmation")
        try:
            validate_scope(body.scope)
        except ValueError as e:
            raise HTTPException(422, str(e))
        snapshot = {"scope": body.scope.model_dump(), "confirmed_by": str(u.id)}
    elif not body.authorized:
        # SAST still records attestation if supplied, optional default True for backward compatibility in SAST
        snapshot = {"confirmed_by": str(u.id)}
    # Never store raw identity secrets inside Assessment.config JSON
    cfg = body.model_dump(mode="json", exclude={"authorized", "identities"})
    cfg["identity_labels"] = [i.label for i in body.identities]
    a = Assessment(owner_id=u.id, project_id=body.project_id, mode=body.mode,
                   config=cfg, authorization_snapshot=snapshot)
    db.add(a)
    db.flush()
    if body.identities and body.scope:
        for ident in body.identities:
            try:
                create_identity(db, a.id, body.scope, ident.label, ident.role,
                                ident.origin, ident.auth_kind, ident.secret, ident.owned_paths)
            except ValueError as e:
                raise HTTPException(422, str(e))
    kinds = {"sast": ["sast"], "dast": ["dast"], "combined": ["sast", "dast"]}[body.mode]
    for k in kinds:
        db.add(Run(assessment_id=a.id, kind=k))
    emit(db, a.id, "created", {"mode": body.mode})
    db.commit()
    return {"id": str(a.id), "status": a.status}


@router.get("")
def list_mine(project_id: uuid.UUID | None = None, u: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(Assessment).where(Assessment.owner_id == u.id)
    if project_id:
        q = q.where(Assessment.project_id == project_id)
    rows = db.scalars(q.order_by(Assessment.created_at.desc())).all()
    return [{"id": str(a.id), "project_id": str(a.project_id), "mode": a.mode,
             "status": a.status, "created_at": a.created_at.isoformat()} for a in rows]


@router.get("/{aid}")
def get_one(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _mine(db, aid, u)
    idents = db.scalars(select(ScanIdentity).where(ScanIdentity.assessment_id == a.id)).all()
    cleanup = db.scalars(select(CleanupEntry).where(CleanupEntry.assessment_id == a.id)).all()
    inputs = db.scalars(select(InputRequest).where(InputRequest.assessment_id == a.id)).all()
    return {
        "id": str(a.id), "project_id": str(a.project_id), "mode": a.mode, "status": a.status,
        "interruption_reason": a.interruption_reason,
        "config": a.config, "authorization_snapshot": a.authorization_snapshot,
        "identities": [{"label": i.label, "role": i.role, "origin": i.origin,
                        "auth_kind": i.auth_kind, "active": i.encrypted_secret is not None} for i in idents],
        "cleanup": [{"kind": c.kind, "resource": c.resource_ref, "status": c.status, "note": c.note} for c in cleanup],
        "input_requests": [{"id": str(r.id), "kind": r.kind, "prompt": r.prompt, "status": r.status} for r in inputs],
    }


@router.post("/{aid}/rerun")
def rerun(aid: uuid.UUID, authorized: bool = False, u: User = Depends(current_user), db: Session = Depends(get_db)):
    """Clones immutable configuration into a fresh draft assessment; requires renewed authorization."""
    base = _mine(db, aid, u)
    if not authorized:
        raise HTTPException(422, "Rerun requires explicit renewed authorization")
    snap = dict(base.authorization_snapshot)
    snap["confirmed_by"] = str(u.id)
    snap["rerun_of"] = str(base.id)
    clone = Assessment(owner_id=u.id, project_id=base.project_id, mode=base.mode,
                       config=dict(base.config), authorization_snapshot=snap)
    db.add(clone)
    db.flush()
    for k in {"sast": ["sast"], "dast": ["dast"], "combined": ["sast", "dast"]}[clone.mode]:
        db.add(Run(assessment_id=clone.id, kind=k))
    emit(db, clone.id, "created", {"mode": clone.mode, "rerun_of": str(base.id)})
    db.commit()
    return {"id": str(clone.id), "status": clone.status, "rerun_of": str(base.id)}


@router.post("/{aid}/input")
def submit_input(aid: uuid.UUID, body: InputAnswerIn, u: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _mine(db, aid, u)
    req = db.scalar(select(InputRequest).where(InputRequest.id == body.request_id, InputRequest.assessment_id == a.id))
    if not req:
        raise HTTPException(404, "Input request not found")
    if req.status in ("answered", "skipped"):
        return {"status": req.status, "assessment_status": a.status}  # idempotent duplicate answer
    now = datetime.now(timezone.utc)
    exp = req.expires_at if req.expires_at.tzinfo else req.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        req.status = "expired"
        db.commit()
        raise HTTPException(410, "Input request expired")
    req.status = "skipped" if body.action in ("skip", "deny") else "answered"
    # Never store raw secret tokens inside InputRequest.response; store non-secret decision metadata only
    req.response = {"action": body.action}
    if body.action == "answer" and "cookie" in body.data and a.authorization_snapshot.get("scope"):
        sc = Scope(**a.authorization_snapshot["scope"])
        create_identity(db, a.id, sc, body.data.get("label", "manual"), "user",
                        sc.origins[0], "cookie", {"cookie": str(body.data["cookie"])})
    if a.status == "awaiting_input":
        transition(db, a, "running", actor_id=u.id)
        enqueue_runs(db, a)
    else:
        db.commit()
    return {"status": req.status, "assessment_status": a.status}


@router.post("/{aid}/{action}")
def command(aid: uuid.UUID, action: str, u: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _mine(db, aid, u)
    if action == "resume" and a.status == "interrupted":
        target = "queued"  # plan1.md §5: interrupted resume enters queue, never steals active slot
    else:
        target = {"start": "queued", "pause": "paused", "resume": "running", "cancel": "cancelled"}.get(action)
    if not target:
        raise HTTPException(404, "Unknown action")
    if a.status == target:  # idempotent repeat
        return {"status": a.status}
    try:
        transition(db, a, target, actor_id=u.id)
    except InvalidTransition as e:
        raise HTTPException(409, str(e))
    if action == "start" or (action == "resume" and target == "queued"):
        enqueue_runs(db, a)
    if action == "cancel":
        from ..worker import cancel_active_jobs
        cancel_active_jobs(db, a.id)
    return {"status": a.status}


@router.get("/{aid}/events")
def events(aid: uuid.UUID, after: int = 0, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    rows = db.scalars(select(Event).where(Event.assessment_id == aid, Event.seq > after)
                      .order_by(Event.seq)).all()
    return [{"seq": e.seq, "type": e.type, "data": e.data, "ts": e.created_at.isoformat()} for e in rows]
