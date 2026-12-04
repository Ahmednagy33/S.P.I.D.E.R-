"""Deterministic report service: facts/tables come from validated DB records only, enriched with
validated AI or RAG-grounded remediation and narrative when available. HTML is static + escaped,
no scripts or remote resources (English-only LTR per plan1.md §4.10)."""
import html
import io
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models_assess import (
    Assessment,
    CleanupEntry,
    CorrelationLink,
    CoverageRecord,
    Event,
    Evidence,
    Finding,
    FindingInstance,
    PlanVersion,
    RemediationProposal,
)
from .policy import rank

MAIN = ("Confirmed", "Static Finding", "Potential")
APPENDIX = ("Inconclusive", "False Positive")


def collect(db: Session, a: Assessment) -> dict:
    findings = []
    for f in db.scalars(select(Finding).where(Finding.assessment_id == a.id)):
        inst = list(db.scalars(select(FindingInstance).where(FindingInstance.finding_id == f.id)))
        rem = db.scalar(select(RemediationProposal).where(RemediationProposal.finding_id == f.id))
        findings.append({"f": f, "instances": inst, "remediation": rem})
    findings.sort(key=lambda x: (-rank(x["f"].status), -x["f"].cvss_score))
    ev = list(db.scalars(select(Evidence).where(Evidence.assessment_id == a.id)))
    ai_ev = db.scalar(select(Event).where(Event.assessment_id == a.id, Event.type == "ai_analysis")
                      .order_by(Event.seq.desc()).limit(1))
    return {
        "assessment": a,
        "findings": findings,
        "coverage": list(db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == a.id))),
        "correlations": list(db.scalars(select(CorrelationLink).where(CorrelationLink.assessment_id == a.id))),
        "cleanup": list(db.scalars(select(CleanupEntry).where(CleanupEntry.assessment_id == a.id))),
        "evidence": ev,
        "executive_summary": (ai_ev.data.get("executive_summary") if ai_ev else None),
        "ai_incomplete": (ai_ev.data.get("ai_incomplete", False) if ai_ev else True),
        "disabled_tools": sorted({c.capability for c in db.scalars(select(CoverageRecord).where(
            CoverageRecord.assessment_id == a.id)) if c.outcome in ("not_implemented", "error", "not_applicable")}),
        "plan": db.scalar(select(PlanVersion).where(PlanVersion.assessment_id == a.id)
                          .order_by(PlanVersion.seq.desc()).limit(1)),
        "partial": a.status in ("cancelled", "interrupted", "failed"),
    }


def _e(x) -> str:
    return html.escape(str(x))


def render_html(d: dict) -> str:
    a = d["assessment"]
    sc = a.authorization_snapshot.get("scope", {})
    out = [
        "<!doctype html><html lang='en' dir='ltr'><head><meta charset='utf-8'><title>SPIDER Security Assessment Report</title>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<style>body{font:14px/1.5 system-ui,sans-serif;max-width:940px;margin:2em auto;color:#111;padding:0 1em}"
        "table{border-collapse:collapse;width:100%;margin:.6em 0}td,th{border:1px solid #bbb;padding:6px;text-align:left}"
        "code,pre{background:#f4f4f4;font-family:monospace}pre{padding:8px;overflow-x:auto}.c{color:#a00}</style></head><body>",
        f"<h1>SPIDER Security Assessment</h1><p>Assessment <code>{_e(a.id)}</code> &middot; mode <b>{_e(a.mode)}</b>"
        f" &middot; status <b>{_e(a.status)}</b></p>",
    ]
    if d["partial"]:
        out.append(f"<p class='c'><b>Partial report:</b> assessment ended as {_e(a.status)}"
                   f"{(' (' + _e(a.interruption_reason) + ')') if a.interruption_reason else ''}.</p>")
    if d["executive_summary"]:
        out.append(f"<h2>Executive summary</h2><p>{_e(d['executive_summary'])}</p>")
    if d["ai_incomplete"]:
        out.append("<p><i>Note: One or more AI narrative/analysis stages were unavailable or skipped; "
                   "all findings and scores below come from deterministic verifiers and reference rules.</i></p>")
    out += [
        "<h2>Scope and authorization</h2><ul>",
        *([f"<li>{_e(o)}</li>" for o in sc.get("origins", [])] or ["<li>Source archive SAST scan</li>"]),
        f"<li>Subdomains included: {_e(sc.get('include_subdomains', False))}</li>",
        f"<li>Excluded paths: {_e(', '.join(sc.get('excluded_paths', [])) or 'none')}</li></ul>",
        "<p>Authorization is the user's attestation recorded at start, not independently verified.</p>",
    ]
    for title, statuses in (("Findings", MAIN), ("Appendix: inconclusive and false positives", APPENDIX)):
        out.append(f"<h2>{title}</h2>")
        rows = [x for x in d["findings"] if x["f"].status in statuses]
        if not rows:
            out.append("<p>None.</p>")
        for x in rows:
            f, rem = x["f"], x["remediation"]
            out.append(
                f"<h3>{_e(f.title)} <small>[{_e(f.status)} &middot; {_e(f.source.upper())}]</small></h3><table>"
                f"<tr><th>CVSS {_e(f.cvss_version)}</th><td>{f.cvss_score} <code>{_e(f.cvss_vector)}</code></td></tr>"
                f"<tr><th>Confidence (evidence signal, 0-100)</th><td>{f.confidence}</td></tr>"
                f"<tr><th>CWE / OWASP</th><td>{_e(f.cwe)} / {_e(f.owasp)}</td></tr>"
                f"<tr><th>Limitations</th><td>{_e(f.limitations)}</td></tr></table><ul>"
            )
            for i in x["instances"]:
                loc = i.location
                target_str = loc.get("url") or f"{loc.get('file', '')}:{loc.get('line', '')}"
                out.append(
                    f"<li>[{_e(i.status)}] {_e(loc.get('method', ''))} <code>{_e(target_str)}</code>"
                    f"{(' param ' + _e(loc['param'])) if loc.get('param') else ''} - {_e(i.detail)}"
                    f" <small>evidence: {_e(', '.join(i.evidence_ids))}</small></li>"
                )
            out.append("</ul>")
            if rem:
                out.append(f"<p><b>Remediation:</b> {_e(rem.summary)}</p>")
                if rem.patch_diff:
                    out.append(f"<pre>{_e(rem.patch_diff)}</pre>")
                if rem.citations:
                    cites = ", ".join(f"{_e(c.get('title'))} ({_e(c.get('id'))})" for c in rem.citations)
                    out.append(f"<p><small>References: {cites}</small></p>")
    if d["correlations"]:
        out.append("<h2>Cross-mode SAST &harr; DAST correlations</h2><ul>")
        for c in d["correlations"]:
            out.append(f"<li>{_e(c.linkage_basis)} (confidence {c.confidence}/100)</li>")
        out.append("</ul>")
    out.append("<h2>Coverage</h2><table><tr><th>Check</th><th>Outcome</th><th>Note</th></tr>")
    out += [f"<tr><td>{_e(c.capability)}</td><td>{_e(c.outcome)}</td><td>{_e(c.reason)}</td></tr>" for c in d["coverage"]]
    out.append("</table><p>'no_indicator' means the check ran and found nothing; it is not proof of absence. "
               "Checks not listed were not run.</p>")
    if d["disabled_tools"]:
        out.append(f"<p>Unavailable or disabled checks: {_e(', '.join(d['disabled_tools']))}.</p>")
    if d["cleanup"]:
        out.append("<h2>Cleanup ledger</h2><ul>")
        out += [f"<li>{_e(c.kind)} <code>{_e(c.resource_ref)}</code>: {_e(c.status)} ({_e(c.note)})</li>" for c in d["cleanup"]]
        out.append("</ul>")
    out.append(f"<h2>Evidence</h2><p>{len(d['evidence'])} sanitized artifacts (hash-verified, secrets redacted).</p>")
    out.append(f"<p><small>Generated {datetime.now(timezone.utc).isoformat()}</small></p></body></html>")
    return "".join(out)


def render_pdf(d: dict) -> bytes:
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

    st = getSampleStyleSheet()
    a = d["assessment"]
    buf = io.BytesIO()
    P = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])  # noqa: E731
    el = [P("SPIDER Security Assessment", "Title"), P(f"Assessment {a.id} | mode {a.mode} | status {a.status}")]
    if d["partial"]:
        el.append(P(f"PARTIAL REPORT: assessment ended as {a.status}."))
    if d["executive_summary"]:
        el += [P("Executive Summary", "Heading2"), P(d["executive_summary"])]
    el += [Spacer(1, 8), P("Scope", "Heading2"),
           *([P(o) for o in a.authorization_snapshot.get("scope", {}).get("origins", [])] or [P("SAST Source Archive")])]
    for title, statuses in (("Findings", MAIN), ("Appendix: inconclusive / false positives", APPENDIX)):
        el.append(P(title, "Heading2"))
        rows = [x for x in d["findings"] if x["f"].status in statuses]
        if not rows:
            el.append(P("None."))
        for x in rows:
            f, rem = x["f"], x["remediation"]
            el += [
                P(f"{f.title} [{f.status} - {f.source.upper()}]", "Heading3"),
                P(f"CVSS {f.cvss_version}: {f.cvss_score}  {f.cvss_vector}  | confidence {f.confidence}/100 | {f.cwe} | {f.owasp}"),
                *[P(f"- [{i.status}] {i.location.get('method', '')} {i.location.get('url') or i.location.get('file', '')} - {i.detail}")
                  for i in x["instances"]],
            ]
            if rem:
                el.append(P(f"Remediation: {rem.summary}"))
    if d["correlations"]:
        el += [P("Cross-mode Correlations", "Heading2"), *[P(f"- {c.linkage_basis}") for c in d["correlations"]]]
    cov_rows = [["Check", "Outcome", "Note"]] + [[c.capability, c.outcome, c.reason[:60]] for c in d["coverage"]]
    el += [P("Coverage", "Heading2"), Table(cov_rows),
           P("'no_indicator' is not proof of absence; unlisted checks were not run.")]
    SimpleDocTemplate(buf, pagesize=A4).build(el)
    return buf.getvalue()
