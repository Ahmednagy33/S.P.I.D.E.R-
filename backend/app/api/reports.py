import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import reporting
from ..db import get_db
from ..models import User
from ..models_assess import (Assessment, CorrelationLink, CoverageRecord, Evidence,
                             FindingInstance, Hypothesis, PlanVersion, RemediationProposal)
from .deps import current_user

router = APIRouter(prefix="/api/v1/assessments", tags=["reports"])


def _mine(db, aid, u) -> Assessment:
    a = db.scalar(select(Assessment).where(Assessment.id == aid, Assessment.owner_id == u.id))
    if not a:
        raise HTTPException(404, "Not found")
    return a


@router.get("/{aid}/findings")
def findings(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    a = _mine(db, aid, u)
    d = reporting.collect(db, a)
    rems = {r.finding_id: r for r in db.scalars(select(RemediationProposal).where(
        RemediationProposal.finding_id.in_([x["f"].id for x in d["findings"]])
    ))} if d["findings"] else {}
    return [{
        "id": str(x["f"].id), "source": x["f"].source, "type": x["f"].type,
        "title": x["f"].title, "status": x["f"].status,
        "confidence": x["f"].confidence,
        "cvss": {"version": x["f"].cvss_version, "vector": x["f"].cvss_vector, "score": x["f"].cvss_score},
        "cwe": x["f"].cwe, "owasp": x["f"].owasp,
        "description": x["f"].description, "limitations": x["f"].limitations,
        "remediation": ({
            "summary": rems[x["f"].id].summary,
            "patch_diff": rems[x["f"].id].patch_diff,
            "citations": rems[x["f"].id].citations,
            "limitations": rems[x["f"].id].limitations,
        } if x["f"].id in rems else None),
        "instances": [{
            "id": str(i.id), "location": i.location, "status": i.status,
            "detail": i.detail, "evidence_ids": i.evidence_ids,
        } for i in x["instances"]],
    } for x in d["findings"]]


@router.get("/{aid}/correlations")
def correlations(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    rows = db.scalars(select(CorrelationLink).where(CorrelationLink.assessment_id == aid)).all()
    return [{
        "id": str(c.id), "sast_instance_id": str(c.sast_instance_id),
        "dast_instance_id": str(c.dast_instance_id),
        "linkage_basis": c.linkage_basis, "confidence": c.confidence,
    } for c in rows]


@router.get("/{aid}/coverage")
def coverage(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    rows = db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == aid)).all()
    return [{"capability": r.capability, "outcome": r.outcome, "reason": r.reason} for r in rows]


@router.get("/{aid}/hypotheses")
def hypotheses(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    rows = db.scalars(select(Hypothesis).where(Hypothesis.assessment_id == aid)).all()
    return [{"id": str(h.id), "capability": h.capability, "target": h.target,
             "rationale": h.rationale, "revisit_count": h.revisit_count, "status": h.status} for h in rows]


@router.get("/{aid}/evidence/{eid}")
def download_evidence(aid: uuid.UUID, eid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    ev = db.scalar(select(Evidence).where(Evidence.id == eid, Evidence.assessment_id == aid))
    if not ev or ev.redaction_failed or not ev.storage_path:
        raise HTTPException(404, "Sanitized artifact unavailable")
    p = Path(ev.storage_path)
    if not p.is_file():
        raise HTTPException(404, "Artifact file missing")
    return Response(p.read_bytes(), media_type="text/plain; charset=utf-8",
                    headers={"X-Content-Type-Options": "nosniff"})


@router.get("/{aid}/plan")
def plan(aid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    _mine(db, aid, u)
    rows = db.scalars(select(PlanVersion).where(PlanVersion.assessment_id == aid).order_by(PlanVersion.seq)).all()
    return [{"seq": p.seq, "markdown": p.markdown} for p in rows]


@router.get("/{aid}/reports/{fmt}")
def report(aid: uuid.UUID, fmt: str, u: User = Depends(current_user), db: Session = Depends(get_db)):
    d = reporting.collect(db, _mine(db, aid, u))
    if fmt == "html":
        return Response(reporting.render_html(d), media_type="text/html",
                        headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
    if fmt == "pdf":
        return Response(reporting.render_pdf(d), media_type="application/pdf")
    raise HTTPException(404, "Unknown format")
