"""Authenticated WebSocket `/api/v1/assessments/{aid}/live` (design.md §10).
- Authenticates via the HttpOnly `spider_session` cookie AND verifies exact `Origin` allowlist + ownership.
- Supports `?after=<seq>` replay directly from PostgreSQL so reconnects never lose events.
- Disconnecting the WebSocket NEVER cancels or interrupts a running assessment.
"""
import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from ..config import settings
from ..db import SessionLocal
from ..models import AuthSession
from ..models_assess import Assessment, Event
from ..security import sha256
from .deps import COOKIE

router = APIRouter(tags=["live"])


def _auth_ws(ws: WebSocket, aid: uuid.UUID) -> bool:
    allowed = {o.strip() for o in settings.allowed_origins.split(",") if o.strip()}
    origin = ws.headers.get("origin")
    if origin and origin not in allowed:
        return False
    raw_cookie = ws.cookies.get(COOKIE)
    if not raw_cookie:
        return False
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        s = db.scalar(select(AuthSession).where(AuthSession.token_hash == sha256(raw_cookie)))
        if not s or s.revoked or not s.user.is_active:
            return False
        exp = s.expires_at if s.expires_at.tzinfo else s.expires_at.replace(tzinfo=timezone.utc)
        if exp <= now:
            return False
        a = db.scalar(select(Assessment).where(Assessment.id == aid, Assessment.owner_id == s.user_id))
        return a is not None


@router.websocket("/api/v1/assessments/{aid}/live")
async def live_assessment(ws: WebSocket, aid: uuid.UUID, after: int = 0):
    if not _auth_ws(ws, aid):
        await ws.close(code=4401)
        return
    await ws.accept()
    last_seq = after
    try:
        while True:
            with SessionLocal() as db:
                a = db.get(Assessment, aid)
                rows = db.scalars(
                    select(Event).where(Event.assessment_id == aid, Event.seq > last_seq).order_by(Event.seq)
                ).all()
                payloads = [{"seq": e.seq, "type": e.type, "data": e.data, "ts": e.created_at.isoformat()} for e in rows]
                status = a.status if a else "unknown"
            for p in payloads:
                await ws.send_json(p)
                last_seq = p["seq"]
            # Check for non-blocking client ping/snapshot requests
            try:
                msg = await asyncio.wait_for(ws.receive_json(), timeout=0.4)
                if isinstance(msg, dict) and msg.get("type") == "snapshot":
                    await ws.send_json({"type": "snapshot", "status": status, "last_seq": last_seq})
            except asyncio.TimeoutError:
                pass
            if status in ("completed", "failed", "cancelled"):
                await ws.send_json({"type": "terminal", "status": status, "last_seq": last_seq})
                break
    except WebSocketDisconnect:
        # Disconnect never cancels a scan (design.md §10)
        return
