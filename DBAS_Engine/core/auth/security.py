"""
Password hashing and JWT session tokens for Nyxel's user auth.

JWT signing key: DBAS_JWT_SECRET env var if set (required for any real
multi-instance/production deployment — every instance must share the same
secret or tokens issued by one won't validate on another), otherwise a
locally-generated key persisted to config/.jwt_signing_key, mirroring
authorization.py's _get_or_create_signing_key() for the engagement-file
signing key. Same tradeoff, stated the same way that file states it: this
is NOT real key management (HSM/KMS/secret store) — it's what stops the
key from silently being a different random value on every process restart
(which would invalidate every issued session) on a single local/dev
deployment.
"""
import os
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

_JWT_SIGNING_KEY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", ".jwt_signing_key"
)
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24


def _get_or_create_jwt_secret() -> str:
    env_secret = os.getenv("DBAS_JWT_SECRET")
    if env_secret:
        return env_secret
    if os.path.exists(_JWT_SIGNING_KEY_PATH):
        with open(_JWT_SIGNING_KEY_PATH, "r") as f:
            key = f.read().strip()
        if key:
            return key
    key = secrets.token_hex(32)
    os.makedirs(os.path.dirname(_JWT_SIGNING_KEY_PATH), exist_ok=True)
    with open(_JWT_SIGNING_KEY_PATH, "w") as f:
        f.write(key)
    try:
        os.chmod(_JWT_SIGNING_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


_JWT_SECRET = _get_or_create_jwt_secret()


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except (ValueError, TypeError):
        # Malformed hash (shouldn't happen for anything Nyxel itself wrote) —
        # fail closed, not with a 500.
        return False


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def session_version(sessions_valid_after: datetime | None) -> int | None:
    """Exact (microsecond) identity of a user's current session generation.
    Compared for equality, not ordering: JWT iat is whole seconds, so a
    time comparison can't tell apart sessions issued in the same second as
    a password change."""
    if sessions_valid_after is None:
        return None
    if sessions_valid_after.tzinfo is None:
        sessions_valid_after = sessions_valid_after.replace(tzinfo=timezone.utc)
    return (sessions_valid_after - _EPOCH) // timedelta(microseconds=1)


def create_access_token(user_id: str, role: str, sessions_valid_after: datetime | None = None) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "role": role,
        "jti": secrets.token_hex(16),
        "sv": session_version(sessions_valid_after),
        "iat": now,
        "exp": now + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS),
    }
    return jwt.encode(payload, _JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, _JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None
