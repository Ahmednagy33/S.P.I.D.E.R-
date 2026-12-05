import json
import uuid
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..lifecycle import emit
from ..models_assess import Asset, Assessment, Evidence, Job, Run, ScanIdentity
from ..scope import Scope, in_scope, normalize_origin
from ..tools import Outcome, execute
from . import RECON_ORDER


def upsert(db: Session, aid, tool: str, o: dict) -> bool:
    url, kind = o.get("url"), o.get("kind")
    if not url or kind == "note":
        return False
    if url.startswith("tcp://"):
        origin, path = url, ""
    else:
        p = urlsplit(url)
        s, h, port = normalize_origin(url)
        origin, path = f"{s}://{h}:{port}", p.path or "/"
    params = sorted(set((o.get("attrs", {}).get("params") or []) + list(parse_qs(urlsplit(url).query))))
    method = o.get("method", "GET")
    a = db.scalar(select(Asset).where(Asset.assessment_id == aid, Asset.origin == origin,
                                      Asset.path == path, Asset.method == method))
    if not a:
        a = Asset(assessment_id=aid, origin=origin, path=path, method=method, params=[], sources=[], attrs={})
        db.add(a)
    a.sources = sorted(set(a.sources) | {tool})
    a.params = sorted(set(a.params) | set(params))
    a.attrs = {**a.attrs, **{f"{tool}.{k}": v for k, v in o.get("attrs", {}).items() if k != "params"}}
    return True


def ingest(db: Session, a: Assessment, tool: str, evidence_id: str) -> int:
    ev = db.get(Evidence, uuid.UUID(evidence_id))
    if not ev or not ev.storage_path:
        return 0
    n = 0
    scope = Scope(**a.authorization_snapshot["scope"])
    for o in json.load(open(ev.storage_path)).get("observations", []):
        u = o.get("url")
        if u and not u.startswith("tcp://") and not in_scope(u, scope):  # defense in depth
            continue
        n += upsert(db, a.id, tool, o)
    db.commit()
    return n


def recon_stage(db: Session, a: Assessment, run: Run, job: Job) -> None:
    """Runs every enabled recon tool; one tool failing never stops the others."""
    targets = [o for o in a.authorization_snapshot["scope"]["origins"]]
    from ..egress import EgressProxy
    proxy = EgressProxy(Scope(**a.authorization_snapshot["scope"]), max_requests=settings.egress_max_requests,
                        min_interval_s=settings.egress_min_interval_s)
    bind = "127.0.0.1"
    if settings.sandbox_enabled:  # containers can only reach the proxy on the internal network gateway
        from ..sandbox import ensure_network
        bind = ensure_network()
    proxy_url = proxy.start(bind) if (settings.egress_proxy or settings.sandbox_enabled) else None
    try:
        _recon_tools(db, a, run, targets, proxy_url)
    finally:
        proxy.stop()
        emit(db, a.id, "egress_summary", {"requests": proxy.count,
             "denied": sum(1 for _, d in proxy.log if d.startswith("deny"))})
        db.commit()


def _recon_tools(db, a, run, targets, proxy_url):
    identities = list(db.scalars(select(ScanIdentity).where(ScanIdentity.assessment_id == a.id)))
    rt_ctx = {"_identities": identities} if identities else None
    for tool in RECON_ORDER:
        tg = targets
        if tool == "openapi":
            up = a.config.get("openapi_upload_id")
            if not up:
                emit(db, a.id, "recon_tool", {"tool": tool, "outcome": "not_applicable", "reason": "no spec"})
                continue
            from ..models_assess import Upload
            u = db.get(Upload, uuid.UUID(up))
            tg = [u.storage_path] if u and u.owner_id == a.owner_id and u.storage_path else []
        r = execute(db, a, run.id, tool, "dast", tg, proxy=proxy_url, runtime_ctx=rt_ctx)
        n = ingest(db, a, tool, r.evidence_id) if r.evidence_id else 0
        emit(db, a.id, "recon_tool", {"tool": tool, "outcome": r.outcome.value, "reason": r.reason, "assets": n})
        db.commit()
