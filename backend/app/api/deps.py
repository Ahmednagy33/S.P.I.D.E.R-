from datetime import datetime, timezone

from fastapi import Cookie, Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import AuthSession, User
from ..security import sha256

COOKIE = "spider_session"
SAFE = {"GET", "HEAD", "OPTIONS"}


def current_session(
    request: Request,
    spider_session: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthSession:
    if not spider_session:
        raise HTTPException(401, "Not authenticated")
    s = db.scalar(select(AuthSession).where(AuthSession.token_hash == sha256(spider_session)))
    now = datetime.now(timezone.utc)
    exp = s.expires_at.replace(tzinfo=timezone.utc) if s and s.expires_at.tzinfo is None else (s.expires_at if s else None)
    if not s or s.revoked or exp <= now or not s.user.is_active:
        raise HTTPException(401, "Session invalid")
    # CSRF: every mutation must echo the per-session token.
    if request.method not in SAFE and x_csrf_token != s.csrf_token:
        raise HTTPException(403, "CSRF check failed")
    return s


def current_user(s: AuthSession = Depends(current_session)) -> User:
    return s.user


def require_admin(u: User = Depends(current_user)) -> User:
    if u.role != "admin":
        raise HTTPException(403, "Admin only")
    return u
