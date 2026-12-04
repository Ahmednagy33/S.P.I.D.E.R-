from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models_assess import Assessment, CoverageRecord, PlanVersion


def render(a: Assessment, caps: list[str], coverage: list[CoverageRecord] | None = None) -> str:
    sc = a.authorization_snapshot.get("scope", {})
    lines = ["# SpiderTestingPlan", "", f"Assessment `{a.id}` - mode: {a.mode}", "",
             "## Scope", *[f"- {o}" for o in sc.get("origins", [])],
             f"- Subdomains included: {sc.get('include_subdomains', False)}",
             f"- Excluded paths: {', '.join(sc.get('excluded_paths', [])) or 'none'}", "",
             "## Permitted capabilities", *([f"- {c}" for c in a.config.get("capabilities", [])] or ["- none"]), "",
             "## Planned steps",
             "1. Recon: HTTPX baseline, BeautifulSoup, Wappalyzer, OpenAPI (if supplied), Katana, Playwright, ZAP passive, Nmap (if permitted)",
             *[f"{i + 2}. Capability check: {c} (executed twice for repeatability, with control)" for i, c in enumerate(caps)],
             "", "## Assumptions and limits",
             "- Findings are Confirmed only after a deterministic verifier and captured evidence.",
             "- A check that finds nothing is reported as 'no indicator', not as proof of absence.",
             "- This plan explains intent; it does not grant authority beyond the stored scope."]
    if coverage:
        lines += ["", "## Execution outcome", *[f"- {c.capability}: {c.outcome} {c.reason}".rstrip() for c in coverage]]
    return "\n".join(lines)


def save(db: Session, a: Assessment, md: str) -> int:
    seq = (db.scalar(select(func.max(PlanVersion.seq)).where(PlanVersion.assessment_id == a.id)) or 0) + 1
    db.add(PlanVersion(assessment_id=a.id, seq=seq, markdown=md))
    db.commit()
    return seq
