"""Coverage-aware assessment comparisons (design.md §3, §12; plan1.md §5).
Labels:
- `new`: present in current, absent in baseline (and baseline ran the relevant capability)
- `recurring`: present in both baseline and current
- `resolved`: present in baseline, absent in current, AND the relevant capability executed cleanly in current
- `not_reobserved`: present in baseline, absent in current, because the relevant capability failed/skipped/changed
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .api.deps import current_user
from .db import get_db
from .models import User
from .models_assess import Assessment, ComparisonRecord, CoverageRecord, Finding, FindingInstance

router = APIRouter(prefix="/api/v1/comparisons", tags=["comparisons"])

# Map finding types back to the capability that detects them so missing coverage is caught
TYPE_TO_CAP = {
    "security_headers": "headers",
    "cookie_flags": "cookies",
    "verbose_errors": "errors",
    "transport_security": "transport",
    "sql_injection": "sqli",
    "cross_site_scripting": "xss",
    "broken_access_control": "access_control",
    "ssrf": "ssrf",
    "vulnerable_components": "components",
    "subresource_integrity": "integrity",
}


def _instance_fingerprint(f: Finding, i: FindingInstance) -> tuple:
    loc = i.location
    return (
        f.source, f.type,
        loc.get("url") or loc.get("file") or "",
        loc.get("method") or "",
        str(loc.get("param") or loc.get("line") or ""),
        i.detail[:80],
    )


def _cap_healthy(cov_map: dict[str, str], f: Finding) -> bool:
    if f.source == "sast":
        return any(k.startswith("sast:") and v in ("indicator_found", "no_indicator") for k, v in cov_map.items())
    cap = TYPE_TO_CAP.get(f.type)
    if not cap:
        return True
    return cov_map.get(cap) in ("indicator_found", "no_indicator")


def compute_comparison(db: Session, baseline: Assessment, current: Assessment) -> dict:
    if baseline.project_id != current.project_id or baseline.mode != current.mode:
        raise ValueError("Incompatible assessments: must belong to the same project and mode")

    def _load_map(aid):
        out = {}
        for f in db.scalars(select(Finding).where(Finding.assessment_id == aid)):
            if f.status == "False Positive":
                continue
            for inst in db.scalars(select(FindingInstance).where(FindingInstance.finding_id == f.id)):
                if inst.status == "False Positive":
                    continue
                out[_instance_fingerprint(f, inst)] = (f, inst)
        cov = {c.capability: c.outcome for c in db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == aid))}
        return out, cov

    base_map, base_cov = _load_map(baseline.id)
    curr_map, curr_cov = _load_map(current.id)

    new, recurring, resolved, not_reobserved = [], [], [], []
    qualifications: list[str] = []

    if current.status != "completed":
        qualifications.append(f"Current assessment status is '{current.status}' (partial coverage).")

    for fp, (f, inst) in curr_map.items():
        entry = {"source": f.source, "type": f.type, "title": f.title, "location": inst.location, "status": inst.status}
        if fp in base_map:
            recurring.append(entry)
        else:
            new.append(entry)

    for fp, (f, inst) in base_map.items():
        if fp in curr_map:
            continue
        entry = {"source": f.source, "type": f.type, "title": f.title, "location": inst.location, "status": inst.status}
        if current.status == "completed" and _cap_healthy(curr_cov, f):
            resolved.append(entry)
        else:
            not_reobserved.append(entry)
            qualifications.append(f"'{f.type}' marked not_reobserved because its detector did not complete cleanly.")

    return {
        "baseline_id": str(baseline.id),
        "current_id": str(current.id),
        "counts": {
            "new": len(new), "recurring": len(recurring),
            "resolved": len(resolved), "not_reobserved": len(not_reobserved),
        },
        "new": new, "recurring": recurring, "resolved": resolved, "not_reobserved": not_reobserved,
        "qualifications": sorted(set(qualifications)),
    }


class CompareIn(BaseModel):
    baseline_id: uuid.UUID
    current_id: uuid.UUID


@router.post("")
def create_comparison(body: CompareIn, u: User = Depends(current_user), db: Session = Depends(get_db)):
    b = db.scalar(select(Assessment).where(Assessment.id == body.baseline_id, Assessment.owner_id == u.id))
    c = db.scalar(select(Assessment).where(Assessment.id == body.current_id, Assessment.owner_id == u.id))
    if not b or not c:
        raise HTTPException(404, "Assessment not found")
    try:
        summary = compute_comparison(db, b, c)
    except ValueError as e:
        raise HTTPException(422, str(e))
    rec = ComparisonRecord(owner_id=u.id, project_id=b.project_id, baseline_id=b.id, current_id=c.id, summary=summary)
    db.add(rec)
    db.commit()
    return {"id": str(rec.id), **summary}


@router.get("")
def list_comparisons(project_id: uuid.UUID | None = None, u: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(ComparisonRecord).where(ComparisonRecord.owner_id == u.id)
    if project_id:
        q = q.where(ComparisonRecord.project_id == project_id)
    rows = db.scalars(q.order_by(ComparisonRecord.created_at.desc())).all()
    return [{"id": str(r.id), **r.summary} for r in rows]
