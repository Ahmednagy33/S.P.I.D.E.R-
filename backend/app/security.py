import hashlib
import secrets
import time
from collections import defaultdict, deque

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from .config import settings

_ph = PasswordHasher()


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(hashed: str, pw: str) -> bool:
    try:
        return _ph.verify(hashed, pw)
    except VerifyMismatchError:
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


_redis_client = None
_redis_checked_at = 0.0


def get_redis():
    """Return a connected Redis client if reachable, else None (graceful fallback)."""
    global _redis_client, _redis_checked_at
    if _redis_client is not None:
        return _redis_client
    now = time.monotonic()
    if now - _redis_checked_at < 5.0:
        return None
    _redis_checked_at = now
    try:
        import redis
        c = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=0.3, socket_timeout=2.5, decode_responses=True)
        c.ping()
        _redis_client = c
        return c
    except Exception:  # noqa: BLE001
        return None


# Fallback in-memory login throttle when Redis is absent (e.g. unit tests)
_attempts: dict[str, deque] = defaultdict(deque)


def throttled(key: str) -> bool:
    r = get_redis()
    if r is not None:
        try:
            cnt = r.get(f"spider:login_fail:{sha256(key)}")
            return int(cnt or 0) >= settings.login_max_attempts
        except Exception:  # noqa: BLE001
            pass
    now = time.monotonic()
    q = _attempts[key]
    while q and now - q[0] > settings.login_window_seconds:
        q.popleft()
    return len(q) >= settings.login_max_attempts


def record_failure(key: str) -> None:
    r = get_redis()
    if r is not None:
        try:
            rkey = f"spider:login_fail:{sha256(key)}"
            val = r.incr(rkey)
            if val == 1:
                r.expire(rkey, settings.login_window_seconds)
            return
        except Exception:  # noqa: BLE001
            pass
    _attempts[key].append(time.monotonic())


def clear_failures(key: str) -> None:
    r = get_redis()
    if r is not None:
        try:
            r.delete(f"spider:login_fail:{sha256(key)}")
        except Exception:  # noqa: BLE001
            pass
    _attempts.pop(key, None)
