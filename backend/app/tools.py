"""Tool registry + executor. The AI/API never run executables; they request a registered
tool by name and the executor decides. Real adapters are added per tool in later phases."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from sqlalchemy.orm import Session

from .evidence import store
from .lifecycle import emit
from .models_assess import Assessment, AuditEvent
from .scope import Scope, in_scope


class Outcome(str, Enum):  # design.md §9 - never overload "passed"
    indicator_found = "indicator_found"
    no_indicator = "no_indicator"
    error = "error"
    not_applicable = "not_applicable"
    not_implemented = "not_implemented"
    budget_skipped = "budget_skipped"
    cancelled = "cancelled"


@dataclass(frozen=True)
class ToolDef:
    name: str
    version: str
    modes: tuple[str, ...]  # sast | dast
    permissions: tuple[str, ...] = ()  # capability flags required in assessment config
    network: bool = False  # True => every target URL must pass scope check
    timeout_s: int = 120
    max_output_bytes: int = 1_000_000


REGISTRY: dict[str, ToolDef] = {}
ADAPTERS: dict[str, Callable[..., str]] = {}  # name -> fn(targets, timeout, ctx) -> raw output


@dataclass
class ToolContext:
    scope: Scope | None
    config: dict = field(default_factory=dict)
    proxy: str | None = None  # egress proxy URL when enforcement is on


def register(t: ToolDef, adapter: Callable[..., str] | None = None) -> None:
    REGISTRY[t.name] = t
    if adapter:
        ADAPTERS[t.name] = adapter


@dataclass
class ExecResult:
    outcome: Outcome
    reason: str = ""
    evidence_id: str | None = None


def execute(db: Session, a: Assessment, run_id, tool: str, mode: str,
            targets: list[str], secrets: list[str] | None = None,
            proxy: str | None = None, runtime_ctx: dict | None = None) -> ExecResult:
    t = REGISTRY.get(tool)
    if not t:
        return ExecResult(Outcome.not_applicable, "unknown tool")
    if mode not in t.modes:
        return ExecResult(Outcome.not_applicable, "tool does not support mode")
    caps = set((a.config.get("capabilities") or []))
    missing = [p for p in t.permissions if p not in caps]
    if missing:
        return ExecResult(Outcome.not_applicable, f"missing permission: {missing[0]}")
    scope = Scope(**a.authorization_snapshot["scope"]) if a.authorization_snapshot.get("scope") else None
    if t.network:
        if not scope or not all(in_scope(u, scope) for u in targets):
            db.add(AuditEvent(action="tool.denied_scope", target=tool))
            db.commit()
            return ExecResult(Outcome.error, "target outside authorized scope")
    adapter = ADAPTERS.get(tool)
    if not adapter:
        return ExecResult(Outcome.not_implemented, "adapter not installed")
    merged_cfg = {**a.config, **(runtime_ctx or {})}
    try:
        raw = adapter(targets, t.timeout_s, ToolContext(scope, merged_cfg, proxy))[: t.max_output_bytes]
    except Exception as e:  # noqa: BLE001
        emit(db, a.id, "tool_error", {"tool": tool, "error": type(e).__name__})
        db.commit()
        from .recon.base import ToolMissing
        import re
        identifier = str(e) if isinstance(e, ToolMissing) else ""
        reason = ("Unavailable prerequisite: " + identifier) if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", identifier) else type(e).__name__
        return ExecResult(Outcome.error, reason)
    ev = store(db, a.id, run_id, "tool_output", raw, tool, t.version, secrets)
    emit(db, a.id, "tool_result", {"tool": tool, "evidence_id": str(ev.id),
                                   "redaction_failed": ev.redaction_failed})
    db.add(AuditEvent(action="tool.executed", target=tool))
    db.commit()
    return ExecResult(Outcome.no_indicator, evidence_id=str(ev.id))
