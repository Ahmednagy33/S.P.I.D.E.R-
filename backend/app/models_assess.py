import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base
from .models import utcnow

# Lifecycle states (design.md §4). Transitions enforced in app/lifecycle.py.
STATES = ["draft", "queued", "running", "paused", "awaiting_input", "interrupted",
          "completed", "failed", "cancelled"]


class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), index=True)
    mode: Mapped[str] = mapped_column(String(10))  # sast | dast | combined
    config: Mapped[dict] = mapped_column(JSON)  # immutable after creation
    authorization_snapshot: Mapped[dict] = mapped_column(JSON)  # scope as agreed at start
    status: Mapped[str] = mapped_column(String(20), default="draft")
    version: Mapped[int] = mapped_column(Integer, default=1)  # optimistic lock
    interruption_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # sast | dast
    status: Mapped[str] = mapped_column(String(20), default="queued")
    checkpoint: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # persisted LangGraph compact state
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Event(Base):
    """Append-only; seq is monotonic per assessment so WebSocket clients can replay."""
    __tablename__ = "events"
    __table_args__ = (UniqueConstraint("assessment_id", "seq"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    type: Mapped[str] = mapped_column(String(50))
    data: Mapped[dict] = mapped_column(JSON)  # sanitized payload only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Job(Base):
    """Durable work item. PostgreSQL is the source of truth; Redis is only a wake-up hint."""
    __tablename__ = "jobs"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id"))
    kind: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)
    # pending | leased | done | failed | cancelled
    lease_owner: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("runs.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(40))
    sha256: Mapped[str] = mapped_column(String(64))  # of the SANITIZED content
    storage_path: Mapped[str | None] = mapped_column(String(300), nullable=True)  # null = redaction failed
    producer: Mapped[str] = mapped_column(String(80))
    tool_version: Mapped[str] = mapped_column(String(40))
    byte_size: Mapped[int] = mapped_column(Integer, default=0)
    redaction_version: Mapped[str] = mapped_column(String(10))
    redaction_failed: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Upload(Base):
    __tablename__ = "uploads"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    status: Mapped[str] = mapped_column(String(12))  # accepted | rejected
    reason: Mapped[str | None] = mapped_column(String(100), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    byte_size: Mapped[int] = mapped_column(Integer, default=0)
    storage_path: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Asset(Base):
    """Normalized asset; `sources` keeps per-tool provenance so overlap is visible, not lost."""
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("assessment_id", "origin", "path", "method"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    origin: Mapped[str] = mapped_column(String(300))
    path: Mapped[str] = mapped_column(String(1000))
    method: Mapped[str] = mapped_column(String(12))
    params: Mapped[list] = mapped_column(JSON, default=list)
    sources: Mapped[list] = mapped_column(JSON, default=list)
    attrs: Mapped[dict] = mapped_column(JSON, default=dict)


class Finding(Base):
    """One row per vulnerability TYPE per assessment; concrete locations live in FindingInstance."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("assessment_id", "source", "type"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    source: Mapped[str] = mapped_column(String(10))  # dast | sast  (provenance never mixed)
    type: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[int] = mapped_column(Integer)  # 0-100 evidence confidence, NOT a probability
    cvss_version: Mapped[str] = mapped_column(String(5))
    cvss_vector: Mapped[str] = mapped_column(String(200))
    cvss_score: Mapped[float] = mapped_column()
    cwe: Mapped[str | None] = mapped_column(String(20), nullable=True)
    owasp: Mapped[str | None] = mapped_column(String(40), nullable=True)
    description: Mapped[str] = mapped_column(String(2000), default="")
    limitations: Mapped[str] = mapped_column(String(1000), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FindingInstance(Base):
    __tablename__ = "finding_instances"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), index=True)
    location: Mapped[dict] = mapped_column(JSON)  # {url, method, param} or {file, lines}
    detail: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(20))
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    instance_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding_instances.id"), index=True)
    verifier: Mapped[str] = mapped_column(String(60))
    verifier_version: Mapped[str] = mapped_column(String(10))
    outcome: Mapped[str] = mapped_column(String(25))  # confirmed|rejected|insufficient_evidence|error
    reason: Mapped[str] = mapped_column(String(300), default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class CoverageRecord(Base):
    """Which checks ran/skipped and why - prevents 'nothing found' being read as 'all clear'."""
    __tablename__ = "coverage"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    capability: Mapped[str] = mapped_column(String(60))
    outcome: Mapped[str] = mapped_column(String(25))
    reason: Mapped[str] = mapped_column(String(300), default="")


class PlanVersion(Base):
    __tablename__ = "plan_versions"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    markdown: Mapped[str] = mapped_column(String(20000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScanIdentity(Base):
    """Temporary encrypted credential/session container scoped to one assessment + origin."""
    __tablename__ = "scan_identities"
    __table_args__ = (UniqueConstraint("assessment_id", "label"),)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    label: Mapped[str] = mapped_column(String(60))  # role/label only, never raw secret
    role: Mapped[str] = mapped_column(String(40), default="user")
    origin: Mapped[str] = mapped_column(String(300))  # origin-scoped secret release
    auth_kind: Mapped[str] = mapped_column(String(20))  # bearer | cookie | basic | header
    encrypted_secret: Mapped[str | None] = mapped_column(String(4000), nullable=True)  # wiped on terminal state
    owned_paths: Mapped[list] = mapped_column(JSON, default=list)  # declared owned resource paths for IDOR
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CleanupEntry(Base):
    """Ledger for test accounts/records created during DAST; wiped/cleaned idempotently."""
    __tablename__ = "cleanup_ledger"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # account | record
    resource_ref: Mapped[str] = mapped_column(String(500))
    cleanup_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    cleanup_method: Mapped[str] = mapped_column(String(10), default="DELETE")
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | cleaned | failed | manual_required
    note: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class InputRequest(Base):
    """Typed expiring input/approval requests for manual auth or host-interaction gates."""
    __tablename__ = "input_requests"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # manual_auth | approval
    prompt: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | answered | skipped | expired
    response: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RemediationProposal(Base):
    """AI or deterministic remediation guidance + downloadable diff/snippet per finding."""
    __tablename__ = "remediations"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), unique=True, index=True)
    summary: Mapped[str] = mapped_column(String(2000))
    patch_diff: Mapped[str] = mapped_column(String(8000), default="")
    citations: Mapped[list] = mapped_column(JSON, default=list)
    limitations: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CorrelationLink(Base):
    """Cross-mode correlation linking a SAST FindingInstance to a DAST FindingInstance via route/handler proof."""
    __tablename__ = "correlations"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    sast_instance_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding_instances.id"))
    dast_instance_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding_instances.id"))
    linkage_basis: Mapped[str] = mapped_column(String(300))  # e.g. route /api/users -> handler src/users.py:12
    confidence: Mapped[int] = mapped_column(Integer, default=75)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ComparisonRecord(Base):
    """Coverage-aware comparison between baseline and current assessments."""
    __tablename__ = "comparisons"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"), index=True)
    baseline_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"))
    current_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"))
    summary: Mapped[dict] = mapped_column(JSON)  # {new, recurring, resolved, not_reobserved, qualifications}
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Hypothesis(Base):
    """Explicit testing hypothesis proposed by runtime agent or user and tracked through verification."""
    __tablename__ = "hypotheses"
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id"), index=True)
    capability: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(500))
    rationale: Mapped[str] = mapped_column(String(400), default="")
    revisit_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(25), default="proposed")  # proposed | tested | revisited
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
