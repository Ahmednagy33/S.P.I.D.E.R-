import json
import shutil
import tempfile
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..dast import plan as planmod
from ..lifecycle import emit
from ..models_assess import (Asset, Assessment, CoverageRecord, Evidence,
                             Finding, FindingInstance, Job, Run, Upload)
from ..policy import CVSS_VERSION, assign_status, score
from ..tools import execute
from ..ziputil import extract
from . import DEFAULT_SAST_VECTOR, SAST_SCANNERS, SAST_VECTORS


def _render_sast_plan(a: Assessment, coverage: list[CoverageRecord] | None = None) -> str:
    lines = [
        "# SpiderTestingPlan", "", f"Assessment `{a.id}` - mode: {a.mode}", "",
        "## Source intake",
        f"- Uploaded ZIP ID: `{a.config.get('source_upload_id')}`",
        "- Isolated disposable extraction; zero source execution; zero dependency installation.", "",
        "## Planned SAST scanners",
        *[f"{i + 1}. `{s}` (static analysis, `--network none`)" for i, s in enumerate(SAST_SCANNERS)], "",
        "## Semantic rules",
        "- Static findings carry status `Static Finding` and are never marked dynamically Confirmed.",
        "- Offline vulnerability DBs (Trivy) may lag live advisories; limitations are disclosed.",
    ]
    if coverage:
        lines += ["", "## Execution outcome", *[f"- {c.capability}: {c.outcome} {c.reason}".rstrip() for c in coverage]]
    return "\n".join(lines)


def _persist_sast_findings(db: Session, a: Assessment, items: list[dict], ev_id: str, scanner: str) -> int:
    count = 0
    for it in items:
        ftype = it["type"]
        vec = SAST_VECTORS.get(ftype, DEFAULT_SAST_VECTOR)
        sc, _ = score(vec)
        status = assign_status("sast", None, True)  # strictly "Static Finding"
        f = db.scalar(select(Finding).where(Finding.assessment_id == a.id,
                                            Finding.source == "sast", Finding.type == ftype))
        if not f:
            f = Finding(
                assessment_id=a.id, source="sast", type=ftype, title=it["title"],
                status=status, confidence=65, cvss_version=CVSS_VERSION, cvss_vector=vec,
                cvss_score=sc, cwe=it.get("cwe"), owasp=it.get("owasp"),
                limitations="Static code indicator only; runtime reachability is not dynamically verified.",
            )
            db.add(f)
            db.flush()
        loc = {"file": it["file"], "line": it["line"]}
        # Deduplicate exact file+line within the same finding type
        existing = [
            inst for inst in db.scalars(select(FindingInstance).where(FindingInstance.finding_id == f.id))
            if inst.location == loc
        ]
        if existing:
            ex = existing[0]
            if ev_id not in ex.evidence_ids:
                ex.evidence_ids = [*ex.evidence_ids, ev_id]
        else:
            db.add(FindingInstance(
                finding_id=f.id, location=loc,
                detail=f"[{scanner}] {it['detail']}"[:500],
                status=status, evidence_ids=[ev_id],
            ))
            count += 1
    db.commit()
    return count


def sast_stage(db: Session, a: Assessment, run: Run, job: Job,
               selected_scanners: list[str] | None = None) -> None:
    scanners_to_run = [s for s in SAST_SCANNERS if not selected_scanners or s in selected_scanners or s == "treesitter"]
    if a.mode == "sast":
        planmod.save(db, a, _render_sast_plan(a))
    up_id = a.config.get("source_upload_id")
    up = db.get(Upload, uuid.UUID(up_id)) if up_id else None
    if not up or not up.storage_path:
        raise RuntimeError("accepted source upload missing")

    # Disposable per-run workspace outside repository directory; cleaned unconditionally in finally
    work_dir = tempfile.mkdtemp(prefix="spider-sast-")
    try:
        extract(up.storage_path, work_dir)
        for scanner in scanners_to_run:
            r = execute(db, a, run.id if run else None, scanner, "sast", [work_dir])
            if not r.evidence_id:
                db.add(CoverageRecord(assessment_id=a.id, capability=f"sast:{scanner}",
                                      outcome=r.outcome.value, reason=r.reason[:300]))
                emit(db, a.id, "sast_scanner", {"scanner": scanner, "outcome": r.outcome.value})
                db.commit()
                continue
            ev = db.get(Evidence, uuid.UUID(r.evidence_id))
            doc = json.load(open(ev.storage_path)) if ev and ev.storage_path else {}
            if doc.get("skipped_no_python"):
                db.add(CoverageRecord(assessment_id=a.id, capability=f"sast:{scanner}",
                                      outcome="not_applicable", reason="no Python files in archive"))
                db.commit()
                continue
            # Store route->handler mappings as SAST ROUTE assets for defensible cross-mode correlation
            for rt in doc.get("routes", []):
                rpath = rt["path"] if rt["path"].startswith("/") else "/" + rt["path"]
                existing_rt = db.scalar(select(Asset).where(
                    Asset.assessment_id == a.id, Asset.origin == "sast://routes",
                    Asset.path == rpath, Asset.method == rt["method"]
                ))
                if not existing_rt:
                    db.add(Asset(
                        assessment_id=a.id, origin="sast://routes", path=rpath, method=rt["method"],
                        sources=["treesitter"], attrs={"file": rt["file"], "line": rt["line"]},
                    ))
            db.flush()
            added = _persist_sast_findings(db, a, doc.get("findings", []), r.evidence_id, scanner)
            outcome = "indicator_found" if doc.get("findings") else "no_indicator"
            note = doc.get("note", "")
            db.add(CoverageRecord(assessment_id=a.id, capability=f"sast:{scanner}",
                                  outcome=outcome, reason=note[:300]))
            emit(db, a.id, "sast_scanner", {"scanner": scanner, "outcome": outcome, "instances": added})
            db.commit()
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    if a.mode == "sast":
        cov = list(db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == a.id)))
        planmod.save(db, a, _render_sast_plan(a, cov))
