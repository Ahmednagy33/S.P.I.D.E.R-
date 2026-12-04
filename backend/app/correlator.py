"""Cross-mode SAST <-> DAST correlation (design.md §2, §9; plan1.md §5).
Rules:
1. Never merge static and dynamic findings into a single source row; both provenance records stay intact.
2. Never upgrade a SAST `Static Finding` to `Confirmed` merely because DAST ran or matched category.
3. A `CorrelationLink` is created ONLY when an explicit route->handler mapping links the DAST endpoint
   path to the SAST file containing the static vulnerability instance of a compatible CWE/type.
"""
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from .lifecycle import emit
from .models_assess import Asset, Assessment, CorrelationLink, Finding, FindingInstance


def _normalize_route_pattern(route_path: str) -> str:
    """Convert `/users/<id>` or `/users/{id}` or `/users/:id` into prefix `/users/`."""
    parts = []
    for seg in route_path.strip("/").split("/"):
        if not seg:
            continue
        if seg.startswith(("{", "<", ":")) or seg.endswith(("}", ">")):
            break
        parts.append(seg)
    return "/" + "/".join(parts)


def correlate_assessment(db: Session, a: Assessment) -> int:
    route_assets = list(db.scalars(select(Asset).where(
        Asset.assessment_id == a.id, Asset.origin == "sast://routes"
    )))
    if not route_assets:
        return 0

    sast_findings = {f.id: f for f in db.scalars(select(Finding).where(
        Finding.assessment_id == a.id, Finding.source == "sast"
    ))}
    dast_findings = {f.id: f for f in db.scalars(select(Finding).where(
        Finding.assessment_id == a.id, Finding.source == "dast"
    ))}
    if not sast_findings or not dast_findings:
        return 0

    sast_insts = list(db.scalars(select(FindingInstance).where(
        FindingInstance.finding_id.in_(sast_findings.keys())
    )))
    dast_insts = list(db.scalars(select(FindingInstance).where(
        FindingInstance.finding_id.in_(dast_findings.keys())
    )))

    created = 0
    for di in dast_insts:
        df = dast_findings[di.finding_id]
        d_url = di.location.get("url", "")
        d_path = urlsplit(d_url).path or "/"
        for rt in route_assets:
            prefix = _normalize_route_pattern(rt.path)
            if not (d_path == rt.path or (prefix != "/" and d_path.startswith(prefix))):
                continue
            rt_file = rt.attrs.get("file")
            for si in sast_insts:
                sf = sast_findings[si.finding_id]
                # Require matching CWE or canonical finding type AND same handler file
                if si.location.get("file") != rt_file:
                    continue
                if sf.type != df.type and (not sf.cwe or sf.cwe != df.cwe):
                    continue
                exists = db.scalar(select(CorrelationLink).where(
                    CorrelationLink.assessment_id == a.id,
                    CorrelationLink.sast_instance_id == si.id,
                    CorrelationLink.dast_instance_id == di.id,
                ))
                if exists:
                    continue
                basis = f"Endpoint {d_path} mapped via AST route '{rt.path}' to handler {rt_file}:{si.location.get('line')}"
                db.add(CorrelationLink(
                    assessment_id=a.id,
                    sast_instance_id=si.id,
                    dast_instance_id=di.id,
                    linkage_basis=basis[:300],
                    confidence=85,
                ))
                created += 1
    if created:
        emit(db, a.id, "correlated", {"links": created})
        db.commit()
    return created
