"""LangGraph supervisor workflow orchestrating all 7 runtime agents (agent.md §5-§6, design.md §4-§5).
Graph topology:
- SAST: supervisor -> sast_scan (SAST Agent + isolated scanners + contextual review) -> analysis
        -> remediation (Remediation Agent + OWASP/CWE RAG) -> reporting (Reporting Agent) -> END
- DAST: supervisor -> recon (Recon Agent + recon adapters) -> testing (Testing Agent + Hypotheses + verifiers)
        -> analysis (Analysis Agent; may propose bounded `testing` revisit up to MAX_TESTING_REVISITS=3)
        -> remediation (Remediation Agent + OWASP/CWE RAG) -> reporting (Reporting Agent) -> END

Invariants:
1. Shared GraphState holds compact IDs, counters, and bounded stage history ONLY (never raw evidence or secrets).
2. Compact checkpoints are persisted to `Run.checkpoint` in PostgreSQL after every stage so pause/resume continues
   cleanly without repeating finished stages.
3. Hard LLM call budget: 100 total per assessment, with 20 reserved exclusively for analysis/remediation/reporting.
4. Policy controls allowed transitions; Supervisor selects among policy-permitted next nodes only.
"""
from typing import TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agents import (
    run_analysis_agent,
    run_remediation_agent,
    run_reporting_agent,
    run_sast_review_agent,
    run_selector_agent,
    run_supervisor,
)
from ..dast import CAPS
from ..dast import plan as planmod
from ..dast.stage import dast_stage
from ..lifecycle import emit
from ..llm import OllamaProvider
from ..models_assess import (
    Asset,
    Assessment,
    CoverageRecord,
    Evidence,
    Finding,
    FindingInstance,
    Hypothesis,
    Job,
    RemediationProposal,
    Run,
    Verification,
)
from ..policy import assign_status, score
from ..recon import RECON_ORDER
from ..recon.ingest import recon_stage
from ..sast import SAST_SCANNERS
from ..sast.stage import sast_stage

TOTAL_LLM_BUDGET = 100
RESERVED_FINAL_LLM_BUDGET = 20  # reserved for analysis + remediation + reporting
MAX_TESTING_REVISITS = 3  # plan1.md §6: verification revisits per hypothesis: 3


class GraphState(TypedDict):
    mode: str  # sast | dast
    history: list[str]
    next_node: str
    revisits: int
    needs_revisit: bool
    revisit_caps: list[str]
    llm_calls: int
    ai_incomplete: bool
    executive_summary: str


def _save_checkpoint(db: Session, run: Run | None, state: GraphState) -> None:
    if run is not None and hasattr(run, "checkpoint") and getattr(run, "id", None) is not None:
        r_row = db.get(Run, run.id)
        if r_row is not None:
            r_row.checkpoint = dict(state)
            db.commit()


def _calls_spent(prov: OllamaProvider | None, used: bool) -> int:
    if not used or prov is None:
        return 0
    return max(1, getattr(prov, "last_attempts", 1))


def _findings_payload(db: Session, aid, source: str) -> list[dict]:
    rows = db.scalars(select(Finding).where(Finding.assessment_id == aid, Finding.source == source)).all()
    return [{
        "id": str(f.id), "type": f.type, "title": f.title, "status": f.status,
        "cwe": f.cwe, "owasp": f.owasp, "cvss_vector": f.cvss_vector,
    } for f in rows]


def _allowed_next_nodes(mode: str, state: GraphState) -> tuple[list[str], list[str]]:
    hist = state["history"]
    if mode == "sast":
        if "sast_scan" not in hist:
            return ["sast_scan"], SAST_SCANNERS
        if "analysis" not in hist:
            return ["analysis"], []
        if "remediation" not in hist:
            return ["remediation"], []
        if "reporting" not in hist:
            return ["reporting"], []
        return ["finish"], []
    else:
        if "recon" not in hist:
            return ["recon"], RECON_ORDER
        if "testing" not in hist:
            return ["testing"], list(CAPS)
        if state.get("needs_revisit") and state["revisits"] < MAX_TESTING_REVISITS:
            cands = state.get("revisit_caps") or list(CAPS)
            return ["testing", "remediation"], cands
        if hist[-1] == "testing" and state["revisits"] > 0:
            return ["analysis"], []
        if "analysis" not in hist:
            return ["analysis"], []
        if "remediation" not in hist:
            return ["remediation"], []
        if "reporting" not in hist:
            return ["reporting"], []
        return ["finish"], []


def build_and_run_graph(db: Session, a: Assessment, run: Run, job: Job,
                        mode: str, provider: OllamaProvider | None = None) -> GraphState:
    prov = provider if provider is not None else (
        None if a.config.get("tools_only") else OllamaProvider()
    )

    # Role 1: Supervisor Agent
    def supervisor_node(state: GraphState) -> dict:
        db.refresh(a)
        if a.status in ("paused", "cancelled"):
            _save_checkpoint(db, run, state)
            return {"next_node": "finish"}

        allowed, cands = _allowed_next_nodes(mode, state)
        active_budget = max(0, (TOTAL_LLM_BUDGET - RESERVED_FINAL_LLM_BUDGET) - state["llm_calls"])
        sup_out, used = run_supervisor(prov, mode, state["history"], allowed, cands, active_budget)
        spent = _calls_spent(prov, used)
        emit(db, a.id, "supervisor_step", {
            "next_node": sup_out.next_node, "ai_used": used, "rationale": sup_out.rationale[:200],
        })
        if sup_out.plan_note:
            planmod.save(db, a, f"# Supervisor Plan Adaptation\n\n- Next node: `{sup_out.next_node}`\n- Note: {sup_out.plan_note}")
        db.commit()
        upd = {
            "next_node": sup_out.next_node,
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 2: SAST Agent + isolated scanners + contextual false-positive review
    def sast_scan_node(state: GraphState) -> dict:
        active_budget = max(0, (TOTAL_LLM_BUDGET - RESERVED_FINAL_LLM_BUDGET) - state["llm_calls"])
        sel, used = run_selector_agent("SAST", prov, SAST_SCANNERS, {"mode": "sast"}, active_budget)
        spent = _calls_spent(prov, used)
        emit(db, a.id, "agent_selection", {"role": "SAST", "selected": sel.selected_candidates, "ai_used": used})
        db.commit()
        sast_stage(db, a, run, job, selected_scanners=sel.selected_candidates)

        # Bounded contextual AI review of static finding instances
        sast_fids = [f.id for f in db.scalars(select(Finding).where(Finding.assessment_id == a.id, Finding.source == "sast"))]
        inst_rows = list(db.scalars(select(FindingInstance).where(FindingInstance.finding_id.in_(sast_fids)))) if sast_fids else []
        ctx_items = [{"instance_id": str(i.id), "location": i.location, "detail": i.detail} for i in inst_rows[:20]]
        rev_out, rev_used = run_sast_review_agent(prov, ctx_items, max(0, active_budget - spent))
        spent += _calls_spent(prov, rev_used)
        for rev in rev_out.reviews:
            if rev.verdict == "false_positive":
                inst_obj = next((i for i in inst_rows if str(i.id) == rev.instance_id), None)
                if inst_obj:
                    inst_obj.status = assign_status("dast", "rejected", True, rev.evidence_reason)
                    db.add(Verification(
                        instance_id=inst_obj.id, verifier="sast_contextual_ai_review",
                        verifier_version="1", outcome="rejected",
                        reason=rev.evidence_reason[:300], evidence_ids=inst_obj.evidence_ids,
                    ))
        # Recompute parent static finding status if all instances were rejected as False Positive
        for fid in sast_fids:
            f_obj = db.get(Finding, fid)
            f_insts = list(db.scalars(select(FindingInstance).where(FindingInstance.finding_id == fid)))
            if f_obj and f_insts and all(x.status == "False Positive" for x in f_insts):
                f_obj.status = "False Positive"
        db.commit()

        upd = {
            "history": [*state["history"], "sast_scan"],
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 3: Recon Agent + recon tools
    def recon_node(state: GraphState) -> dict:
        active_budget = max(0, (TOTAL_LLM_BUDGET - RESERVED_FINAL_LLM_BUDGET) - state["llm_calls"])
        sel, used = run_selector_agent("Recon", prov, RECON_ORDER, {"mode": "dast"}, active_budget)
        spent = _calls_spent(prov, used)
        emit(db, a.id, "agent_selection", {"role": "Recon", "selected": sel.selected_candidates, "ai_used": used})
        planmod.save(db, a, planmod.render(a, list(CAPS)))
        recon_stage(db, a, run, job)
        upd = {
            "history": [*state["history"], "recon"],
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 4: Testing Agent + Hypothesis persistence + DAST capability checks & verifiers
    def testing_node(state: GraphState) -> dict:
        is_revisit = "testing" in state["history"]
        active_budget = max(0, (TOTAL_LLM_BUDGET - RESERVED_FINAL_LLM_BUDGET) - state["llm_calls"])
        assets = list(db.scalars(select(Asset).where(Asset.assessment_id == a.id)).all())
        cand_pool = state["revisit_caps"] if (is_revisit and state.get("revisit_caps")) else list(CAPS)
        sel, used = run_selector_agent(
            "Testing", prov, cand_pool,
            {"discovered_assets": len(assets), "revisit": is_revisit}, active_budget,
        )
        spent = _calls_spent(prov, used)
        selected = list(sel.selected_candidates)
        # Policy rule (plan1.md §3, design.md §7): both Nuclei and ZAP active run when applicable
        if not is_revisit:
            for mandatory in CAPS:
                if mandatory in CAPS and mandatory not in selected:
                    selected.append(mandatory)

        # Persist Hypothesis records in PostgreSQL
        primary_origin = (a.authorization_snapshot.get("scope", {}).get("origins") or ["target"])[0]
        for cap_name in selected:
            h_row = db.scalar(select(Hypothesis).where(
                Hypothesis.assessment_id == a.id, Hypothesis.capability == cap_name
            ))
            if h_row:
                h_row.revisit_count += 1
                h_row.status = "revisited"
            else:
                db.add(Hypothesis(
                    assessment_id=a.id, capability=cap_name, target=primary_origin,
                    rationale=sel.rationale[:400], status="tested",
                ))
        emit(db, a.id, "agent_selection", {"role": "Testing", "selected": selected, "ai_used": used, "revisit": is_revisit})
        db.commit()
        dast_stage(db, a, run, job, selected_caps=selected, skip_recon=True)
        upd = {
            "history": [*state["history"], "testing"],
            "revisits": state["revisits"] + (1 if is_revisit else 0),
            "needs_revisit": False,
            "revisit_caps": [],
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 5: Analysis Agent (uses reserved final budget; cannot manufacture Confirmed)
    def analysis_node(state: GraphState) -> dict:
        f_summary = _findings_payload(db, a.id, mode)
        ev_ids = {str(e.id) for e in db.scalars(select(Evidence).where(Evidence.assessment_id == a.id))}
        budget_left = max(0, TOTAL_LLM_BUDGET - state["llm_calls"])
        analysis_out, used = run_analysis_agent(prov, f_summary, ev_ids, budget_left,
                                                allowed_revisit_caps=list(CAPS) if mode == "dast" else [])
        spent = _calls_spent(prov, used)
        for prop in analysis_out.proposals:
            for f in db.scalars(select(Finding).where(Finding.assessment_id == a.id, Finding.source == mode)):
                if str(f.id) == prop.finding_id:
                    sc, _ = score(prop.proposed_cvss_vector)
                    f.cvss_vector = prop.proposed_cvss_vector
                    f.cvss_score = sc
                    f.description = prop.rationale[:2000]
                    if prop.limitations:
                        f.limitations = f"{f.limitations} {prop.limitations}"[:1000]
        db.commit()
        want_revisit = (
            mode == "dast"
            and analysis_out.next_recommendation == "revisit_testing"
            and state["revisits"] < MAX_TESTING_REVISITS
        )
        upd = {
            "history": [*state["history"], "analysis"],
            "needs_revisit": want_revisit,
            "revisit_caps": analysis_out.revisit_capabilities if want_revisit else [],
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and bool(f_summary) and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 6: Remediation Agent (RAG-backed over curated OWASP/CWE corpus)
    def remediation_node(state: GraphState) -> dict:
        f_summary = _findings_payload(db, a.id, mode)
        budget_left = max(0, TOTAL_LLM_BUDGET - state["llm_calls"])
        rem_items, used = run_remediation_agent(prov, f_summary, budget_left)
        spent = _calls_spent(prov, used)
        for item in rem_items:
            f_obj = next((f for f in db.scalars(select(Finding).where(Finding.assessment_id == a.id))
                          if str(f.id) == item["finding_id"]), None)
            if not f_obj:
                continue
            existing = db.scalar(select(RemediationProposal).where(RemediationProposal.finding_id == f_obj.id))
            if not existing:
                db.add(RemediationProposal(
                    finding_id=f_obj.id,
                    summary=item["summary"][:2000],
                    patch_diff=item["patch_diff"][:8000],
                    citations=item["citations"],
                    limitations=item["limitations"][:500],
                ))
        db.commit()
        upd = {
            "history": [*state["history"], "remediation"],
            "llm_calls": state["llm_calls"] + spent,
            "ai_incomplete": state["ai_incomplete"] or (not used and bool(f_summary) and prov is not None),
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    # Role 7: Reporting Agent
    def reporting_node(state: GraphState) -> dict:
        f_summary = _findings_payload(db, a.id, mode)
        cov_summary = [
            {"capability": c.capability, "outcome": c.outcome}
            for c in db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == a.id))
        ]
        budget_left = max(0, TOTAL_LLM_BUDGET - state["llm_calls"])
        rep_out, used = run_reporting_agent(prov, f_summary, cov_summary, False, budget_left)
        calls = state["llm_calls"] + _calls_spent(prov, used)
        incomplete = state["ai_incomplete"] or (not used and prov is not None)
        emit(db, a.id, "ai_analysis", {
            "source": mode, "llm_calls": calls, "ai_incomplete": incomplete,
            "executive_summary": rep_out.executive_summary[:500],
        })
        db.commit()
        upd = {
            "history": [*state["history"], "reporting"],
            "llm_calls": calls,
            "ai_incomplete": incomplete,
            "executive_summary": rep_out.executive_summary,
        }
        _save_checkpoint(db, run, {**state, **upd})
        return upd

    g = StateGraph(GraphState)
    g.add_node("supervisor", supervisor_node)
    if mode == "sast":
        g.add_node("sast_scan", sast_scan_node)
        g.add_edge("sast_scan", "supervisor")
    else:
        g.add_node("recon", recon_node)
        g.add_node("testing", testing_node)
        g.add_edge("recon", "supervisor")
        g.add_edge("testing", "supervisor")
    g.add_node("analysis", analysis_node)
    g.add_node("remediation", remediation_node)
    g.add_node("reporting", reporting_node)
    g.add_edge("analysis", "supervisor")
    g.add_edge("remediation", "supervisor")
    g.add_edge("reporting", "supervisor")
    g.set_entry_point("supervisor")
    g.add_conditional_edges("supervisor", lambda st: END if st["next_node"] == "finish" else st["next_node"])

    compiled = g.compile()
    saved = getattr(run, "checkpoint", None) if run is not None else None
    init: GraphState = {
        "mode": mode,
        "history": list(saved.get("history", [])) if isinstance(saved, dict) else [],
        "next_node": "",
        "revisits": int(saved.get("revisits", 0)) if isinstance(saved, dict) else 0,
        "needs_revisit": bool(saved.get("needs_revisit", False)) if isinstance(saved, dict) else False,
        "revisit_caps": list(saved.get("revisit_caps", [])) if isinstance(saved, dict) else [],
        "llm_calls": int(saved.get("llm_calls", 0)) if isinstance(saved, dict) else 0,
        "ai_incomplete": bool(saved.get("ai_incomplete", False)) if isinstance(saved, dict) else False,
        "executive_summary": str(saved.get("executive_summary", "")) if isinstance(saved, dict) else "",
    }
    return compiled.invoke(init)


def execute_sast_workflow(db: Session, a: Assessment, run: Run, job: Job) -> None:
    build_and_run_graph(db, a, run, job, "sast")


def execute_dast_workflow(db: Session, a: Assessment, run: Run, job: Job) -> None:
    build_and_run_graph(db, a, run, job, "dast")
