"""Encrypted temporary session & identity manager (design.md §2, §6, §7; plan1.md §4.5-4.6).
- Secrets are encrypted at rest with Fernet derived from settings.secret_key.
- Secrets are ONLY released to exact matching scheme+host+port origins (never leaked cross-origin).
- Secrets are wiped immediately when an assessment enters any terminal state.
"""
import base64
import hashlib
import json
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .models_assess import ScanIdentity
from .scope import Scope, in_scope, normalize_origin


def _fernet() -> Fernet:
    digest = hashlib.sha256(settings.secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(payload: dict) -> str:
    raw = json.dumps(payload).encode()
    return _fernet().encrypt(raw).decode()


def decrypt_secret(token: str) -> dict:
    try:
        return json.loads(_fernet().decrypt(token.encode()).decode())
    except (InvalidToken, ValueError):
        raise ValueError("corrupted or expired identity secret") from None


def canonical_origin(url: str) -> str:
    s, h, p = normalize_origin(url)
    return f"{s}://{h}:{p}"


def create_identity(db: Session, assessment_id, scope: Scope, label: str, role: str,
                    origin_url: str, auth_kind: str, secret_payload: dict,
                    owned_paths: list[str] | None = None) -> ScanIdentity:
    if not in_scope(origin_url if origin_url.endswith("/") else origin_url + "/", scope):
        raise ValueError("identity origin outside authorized scope")
    if auth_kind not in ("bearer", "cookie", "basic", "header"):
        raise ValueError("unsupported auth_kind")
    ident = ScanIdentity(
        assessment_id=assessment_id,
        label=label,
        role=role,
        origin=canonical_origin(origin_url),
        auth_kind=auth_kind,
        encrypted_secret=encrypt_secret(secret_payload),
        owned_paths=owned_paths or [],
    )
    db.add(ident)
    db.commit()
    return ident


def headers_for_url(ident: ScanIdentity, target_url: str) -> dict[str, str]:
    """Release authentication headers ONLY when target_url matches ident.origin exactly."""
    if not ident.encrypted_secret:
        return {}
    if canonical_origin(target_url) != ident.origin:
        return {}  # strict cross-origin block (design.md §6)
    sec = decrypt_secret(ident.encrypted_secret)
    if ident.auth_kind == "bearer":
        return {"Authorization": f"Bearer {sec.get('token', '')}"}
    if ident.auth_kind == "cookie":
        return {"Cookie": sec.get("cookie", "")}
    if ident.auth_kind == "basic":
        raw = f"{sec.get('username', '')}:{sec.get('password', '')}".encode()
        return {"Authorization": f"Basic {base64.b64encode(raw).decode()}"}
    if ident.auth_kind == "header":
        name = sec.get("header_name", "X-Auth-Token")
        if "\r" in name or "\n" in name or ":" in name:
            raise ValueError("invalid header name")
        return {name: sec.get("header_value", "")}
    return {}


def known_secret_strings(db: Session, assessment_id) -> list[str]:
    """Extract raw secret values solely so redaction.py can scrub them from every artifact."""
    out: list[str] = []
    for ident in db.scalars(select(ScanIdentity).where(ScanIdentity.assessment_id == assessment_id)):
        if not ident.encrypted_secret:
            continue
        try:
            sec = decrypt_secret(ident.encrypted_secret)
            out.extend(str(v) for v in sec.values() if v and len(str(v)) >= 4)
        except ValueError:
            continue
    return out


def wipe_secrets(db: Session, assessment_id) -> int:
    """Erase temporary credentials on terminal assessment state (plan1.md §4.6, §6)."""
    n = 0
    for ident in db.scalars(select(ScanIdentity).where(ScanIdentity.assessment_id == assessment_id)):
        if ident.encrypted_secret is not None:
            ident.encrypted_secret = None
            n += 1
    if n:
        db.commit()
    return n


def verify_authenticated_probe(probe_url: str, ident: ScanIdentity, scope: Scope,
                               safe_req_fn, proxy=None) -> tuple[bool, str]:
    """Verify auth using a protected-resource differential probe (200/cookie alone is insufficient)."""
    unauth = safe_req_fn(probe_url, scope, proxy=proxy)
    auth_hdrs = headers_for_url(ident, probe_url)
    if not auth_hdrs:
        return False, "identity origin mismatch for probe URL"
    authed = safe_req_fn(probe_url, scope, proxy=proxy, extra_headers=auth_hdrs)
    if unauth["status"] in (401, 403) and 200 <= authed["status"] < 300:
        return True, "protected probe transitioned from 401/403 to 2xx"
    if authed["status"] == 200 and unauth["status"] == 200 and authed["body"] != unauth["body"]:
        return True, "protected probe body differed under authenticated identity"
    return False, f"inconclusive auth probe (unauth={unauth['status']}, auth={authed['status']})"
