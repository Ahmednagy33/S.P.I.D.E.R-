from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import AuthSession, Invite, User
from ..security import (clear_failures, hash_password, new_token, record_failure,
                        sha256, throttled, verify_password)
from .deps import COOKIE, current_session, current_user, require_admin

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
# Verified against a real hash so unknown emails cost the same time as wrong passwords.
_DUMMY = hash_password("dummy-password")


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class InviteIn(BaseModel):
    email: EmailStr


class AcceptIn(BaseModel):
    token: str
    password: str = Field(min_length=12, max_length=256)


def _start_session(db: Session, user: User, resp: Response) -> dict:
    raw, csrf = new_token(), new_token()
    db.add(AuthSession(
        token_hash=sha256(raw), csrf_token=csrf, user_id=user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.session_ttl_minutes)))
    db.commit()
    resp.set_cookie(COOKIE, raw, httponly=True, secure=settings.cookie_secure,
                    samesite="strict", max_age=settings.session_ttl_minutes * 60, path="/")
    return {"csrf_token": csrf, "email": user.email, "role": user.role}


@router.post("/login")
def login(body: LoginIn, resp: Response, db: Session = Depends(get_db)):
    key = body.email.lower()
    if throttled(key):
        raise HTTPException(429, "Too many attempts")
    user = db.scalar(select(User).where(User.email == key))
    ok = verify_password(user.password_hash if user else _DUMMY, body.password)
    if not (user and ok and user.is_active):
        record_failure(key)
        raise HTTPException(401, "Invalid credentials")  # same message for all failures
    clear_failures(key)
    return _start_session(db, user, resp)


@router.post("/logout")
def logout(resp: Response, s: AuthSession = Depends(current_session), db: Session = Depends(get_db)):
    s.revoked = True
    db.add(s)
    db.commit()
    resp.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(s: AuthSession = Depends(current_session), u: User = Depends(current_user)):
    return {"email": u.email, "role": u.role, "csrf_token": s.csrf_token}


@router.post("/invites")
def create_invite(body: InviteIn, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    raw = new_token()
    db.add(Invite(email=body.email.lower(), token_hash=sha256(raw), created_by=admin.id,
                  expires_at=datetime.now(timezone.utc) + timedelta(hours=settings.invite_ttl_hours)))
    db.commit()
    return {"token": raw}  # shown once; only the hash is stored


@router.post("/accept-invite")
def accept_invite(body: AcceptIn, resp: Response, db: Session = Depends(get_db)):
    inv = db.scalar(select(Invite).where(Invite.token_hash == sha256(body.token)))
    exp = inv.expires_at.replace(tzinfo=timezone.utc) if inv and inv.expires_at.tzinfo is None else (inv.expires_at if inv else None)
    if not inv or inv.used_at or exp <= datetime.now(timezone.utc):
        raise HTTPException(400, "Invalid or expired invite")
    if db.scalar(select(User).where(User.email == inv.email)):
        raise HTTPException(400, "Invalid or expired invite")
    user = User(email=inv.email, password_hash=hash_password(body.password))
    inv.used_at = datetime.now(timezone.utc)  # single use
    db.add(user)
    db.commit()
    return _start_session(db, user, resp)
