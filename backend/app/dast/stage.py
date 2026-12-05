import uuid
from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..egress import EgressProxy
from ..lifecycle import emit
from ..models_assess import (Asset, Assessment, CleanupEntry, CoverageRecord, Evidence, Finding,
                             FindingInstance, Job, Run, ScanIdentity, Verification)
from ..policy import CVSS_VERSION, assign_status, confidence, rank, score
from ..recon.ingest import recon_stage
from ..scope import Scope
from ..sessions import known_secret_strings
from ..tools import execute
from . import CAPS, EXTERNAL_UNVERIFIABLE
from . import plan as planmod
from .extended import record_and_cleanup
from .verifiers import VERSION, load, verify


def _targets(db, a) -> list[str]:
    urls = list(a.authorization_snapshot["scope"]["origins"])
    assets = list(db.scalars(select(Asset).where(Asset.assessment_id == a.id, Asset.method == "GET",
                                                 Asset.origin.like("http%")).limit(100)))
    # Prioritize parameterized / interactive API routes first so high-value endpoints are never truncated
    assets.sort(key=lambda x: (
        0 if (x.params or any(k in x.path.lower() for k in ("search", "user", "login", "product", "item", "order", "ftp", "metrics"))) else 1,
        x.path,
    ))
    for x in assets:
        if not x.path.rsplit("/", 1)[-1].endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2")):
            urls.append(x.origin + x.path + ("?" + urlencode({name: "1" for name in x.params}) if x.params else ""))
    return list(dict.fromkeys(urls))[:45]


def _persist(db, a, cap_id, verdicts, ev_ids):
    _tool, ftype, title, cwe, owasp, vector = CAPS[cap_id]
    if not verdicts:
        return
    sc, _sev = score(vector)  # validated + calculated
    f = db.scalar(select(Finding).where(Finding.assessment_id == a.id, Finding.source == "dast",
                                        Finding.type == ftype))
    best_status, best_conf = "Inconclusive", 0
    insts = []
    for v in verdicts:
        status = assign_status("dast", v.outcome, bool(ev_ids), v.reason if v.outcome == "rejected" else "")
        conf = confidence(v.outcome, v.outcome == "confirmed", len(ev_ids), v.controls)
        insts.append((v, status, conf))
        if rank(status) > rank(best_status):
            best_status, best_conf = status, conf
    if not f:
        f = Finding(assessment_id=a.id, source="dast", type=ftype, title=title, status=best_status,
                    confidence=best_conf, cvss_version=CVSS_VERSION, cvss_vector=vector, cvss_score=sc,
                    cwe=cwe, owasp=owasp,
                    limitations="Bounded probes only; absence of other issues is not implied.")
        db.add(f)
        db.flush()
    elif rank(best_status) > rank(f.status):
        f.status, f.confidence = best_status, best_conf
    for v, status, _conf in insts:
        i = FindingInstance(finding_id=f.id, location=v.location, detail=v.detail, status=status,
                            evidence_ids=ev_ids)
        db.add(i)
        db.flush()
        db.add(Verification(instance_id=i.id, verifier=f"{cap_id}_repeat_control", verifier_version=VERSION,
                            outcome=v.outcome, reason=v.reason, evidence_ids=ev_ids))
    db.commit()


def dast_stage(db: Session, a: Assessment, run: Run, job: Job,
               selected_caps: list[str] | None = None, skip_recon: bool = False) -> None:
    caps = [c for c in CAPS if not selected_caps or c in selected_caps]
    if not skip_recon:
        planmod.save(db, a, planmod.render(a, caps))  # plan exists BEFORE any active test
        recon_stage(db, a, run, job)
    targets = _targets(db, a)
    scope = Scope(**a.authorization_snapshot["scope"])
    proxy = EgressProxy(scope, settings.egress_max_requests, settings.egress_min_interval_s)
    bind = "127.0.0.1"
    if settings.sandbox_enabled:
        from ..sandbox import ensure_network
        bind = ensure_network()
    purl = proxy.start(bind) if (settings.egress_proxy or settings.sandbox_enabled) else None

    # Pass runtime read-only references via transient runtime_ctx (NEVER mutating immutable a.config)
    identities = list(db.scalars(select(ScanIdentity).where(ScanIdentity.assessment_id == a.id)))
    tech_assets = list(db.scalars(select(Asset).where(Asset.assessment_id == a.id, Asset.method == "TECH")))
    all_http_assets = list(db.scalars(select(Asset).where(
        Asset.assessment_id == a.id, Asset.origin.like("http%"), Asset.method.in_(("GET", "POST"))
    ).limit(150)))
    asset_params: dict[str, list[str]] = {}
    form_targets: list[dict] = []
    for x in all_http_assets:
        if x.params:
            base = f"{x.origin}{x.path}"
            asset_params[base] = sorted(set(asset_params.get(base, [])) | set(x.params))
            if x.method == "POST":
                form_targets.append({"url": base, "method": "POST", "params": list(x.params)})
    secrets = known_secret_strings(db, a.id)
    ephemeral_tokens: list[str] = []
    orig_cfg = dict(a.config)
    rt_ctx = {
        "_identities": identities,
        "_tech_assets": tech_assets,
        "_ephemeral_tokens": ephemeral_tokens,
        "_asset_params": asset_params,
        "_form_targets": form_targets,
    }

    try:
        for cap_id in caps:
            tool, *_rest = CAPS[cap_id]
            # Refresh secrets with any per-test SSRF callback tokens generated so far
            runs = []
            for _ in range(2):
                r = execute(db, a, run.id if run else None, tool, "dast", targets,
                            secrets=secrets + ephemeral_tokens, proxy=purl, runtime_ctx=rt_ctx)
                runs.append(r)
            bad = [r for r in runs if not r.evidence_id]
            if bad:
                db.add(CoverageRecord(assessment_id=a.id, capability=cap_id, outcome=bad[0].outcome.value,
                                      reason=bad[0].reason[:300]))
                emit(db, a.id, "capability", {"capability": cap_id, "outcome": bad[0].outcome.value})
                db.commit()
                continue
            docs = []
            for r in runs:
                ev = db.get(Evidence, uuid.UUID(r.evidence_id))
                docs.append(load(ev.storage_path) if ev.storage_path else {"items": []})
            limits = sorted({limit for doc in docs for limit in doc.get("coverage_limits", [])})
            if limits:
                db.add(CoverageRecord(assessment_id=a.id, capability=cap_id + "_coverage_limits",
                                      outcome="not_implemented", reason=" ".join(limits)[:300]))
            verdicts = verify(*docs)
            _persist(db, a, cap_id, verdicts, [r.evidence_id for r in runs])
            outcome = "indicator_found" if verdicts else "no_indicator"
            db.add(CoverageRecord(assessment_id=a.id, capability=cap_id, outcome=outcome))
            emit(db, a.id, "capability", {"capability": cap_id, "outcome": outcome, "instances": len(verdicts)})
            db.commit()

            # Automatic bounded SQLmap escalation ONLY if sqli found indicators and sqli_proof is permitted
            if cap_id == "sqli" and verdicts and "sqli_proof" in (orig_cfg.get("capabilities") or []):
                sm_runs = [execute(db, a, run.id if run else None, "cap_sqlmap", "dast", targets,
                                   secrets=secrets, proxy=purl) for _ in range(2)]
                if all(sr.evidence_id for sr in sm_runs):
                    sm_docs = [load(db.get(Evidence, uuid.UUID(sr.evidence_id)).storage_path) for sr in sm_runs]
                    sm_verdicts = verify(*sm_docs)
                    _persist(db, a, "sqli", sm_verdicts, [sr.evidence_id for sr in sm_runs])
                    db.add(CoverageRecord(assessment_id=a.id, capability="sqlmap",
                                          outcome="indicator_found" if sm_verdicts else "no_indicator"))
                else:
                    db.add(CoverageRecord(assessment_id=a.id, capability="sqlmap",
                                          outcome=sm_runs[0].outcome.value, reason=sm_runs[0].reason[:300]))
                db.commit()

        # Record explicit honest coverage for externally unverifiable categories + user hypotheses
        for cat_key, reason in EXTERNAL_UNVERIFIABLE.items():
            db.add(CoverageRecord(assessment_id=a.id, capability=cat_key,
                                  outcome="not_applicable", reason=reason[:300]))
        for hyp in (orig_cfg.get("user_hypotheses") or []):
            db.add(CoverageRecord(assessment_id=a.id, capability=f"hypothesis:{str(hyp)[:40]}",
                                  outcome="not_implemented",
                                  reason="User-supplied hypothesis recorded for manual review; no automated verifier."))
        db.commit()

        # Run idempotent cleanup ledger if any records/accounts were created
        entries = list(db.scalars(select(CleanupEntry).where(CleanupEntry.assessment_id == a.id)))
        if entries:
            summary = record_and_cleanup(db, a.id, scope, entries, proxy=purl)
            emit(db, a.id, "cleanup_completed", summary)
            db.commit()
    finally:
        proxy.stop()
    cov = list(db.scalars(select(CoverageRecord).where(CoverageRecord.assessment_id == a.id)))
    planmod.save(db, a, planmod.render(a, caps, cov))
