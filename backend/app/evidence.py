import hashlib
import json
import os
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from .config import settings
from .models_assess import Evidence
from .redaction import REDACTION_VERSION, RedactionError, redact


def _redact_structured(raw: str, secrets) -> str:
    """JSON evidence is redacted per string leaf so masking can never break the document structure
    (line-based patterns would otherwise swallow the rest of a one-line JSON blob)."""
    try:
        doc = json.loads(raw)
    except ValueError:
        return redact(raw, secrets)

    def walk(x):
        if isinstance(x, str):
            return redact(x, secrets)
        if isinstance(x, list):
            return [walk(i) for i in x]
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items()}
        return x
    return json.dumps(walk(doc))


def store(db: Session, assessment_id, run_id, kind: str, raw: str, producer: str,
          tool_version: str, secrets: list[str] | None = None) -> Evidence:
    """Raw text is only ever a local variable here; only sanitized text reaches disk."""
    try:
        clean = _redact_structured(raw, secrets)
    except RedactionError:
        # Fail closed: keep a failure record, never the raw artifact.
        ev = Evidence(assessment_id=assessment_id, run_id=run_id, kind=kind, sha256="",
                      producer=producer, tool_version=tool_version,
                      redaction_version=REDACTION_VERSION, redaction_failed=True)
        db.add(ev)
        db.commit()
        return ev
    data = clean.encode()
    eid = uuid.uuid4()
    d = Path(settings.evidence_dir) / str(assessment_id)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = d / f"{eid}.txt"  # server-generated name, never user input
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    ev = Evidence(id=eid, assessment_id=assessment_id, run_id=run_id, kind=kind,
                  sha256=hashlib.sha256(data).hexdigest(), storage_path=str(path),
                  producer=producer, tool_version=tool_version, byte_size=len(data),
                  redaction_version=REDACTION_VERSION)
    db.add(ev)
    db.commit()
    return ev
