"""
FastAPI dependencies for authenticated/role-gated routes.

Design note on how this relates to the existing DBAS_API_KEY gate
(server.py's verify_api_key): that gate is deployment-level — "does this
caller have the shared key at all" — and stays exactly as-is for
CLI/automation callers that never see a login page. User auth (this module)
is per-person and adds WHO is acting and WHAT they're allowed to do on top
of that. A dashboard request needs a valid user session; verify_api_key
still applies independently wherever it already did. They're not
alternatives to each other -- an automation caller with just the API key
and no user account can still drive the existing endpoints exactly as
before, since those aren't gated behind require_user; only the new
auth/team endpoints are.
"""
from typing import Optional

from fastapi import Cookie, Depends, HTTPException
from sqlalchemy.orm import Session

from .db import get_db
from .models import User, RevokedToken
from .security import decode_access_token, session_version

SESSION_COOKIE_NAME = "dbas_session"


def user_from_session(token: Optional[str], db: Session) -> Optional[User]:
    """The active user a session token belongs to, or None. The one place
    every session-authenticated route checks a token: signature/expiry,
    explicit logout, password-change cutoff, and current account state
    (the role/active claims baked into the JWT are never trusted)."""
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    jti = payload.get("jti")
    if jti and db.get(RevokedToken, jti):
        return None
    user = db.get(User, payload.get("sub"))
    if not user or not user.is_active:
        return None
    if user.workspace is not None and user.workspace.suspended_at is not None:
        return None
    if payload.get("sv") != session_version(user.sessions_valid_after):
        return None
    return user


def get_current_user(
    dbas_session: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
) -> User:
    user = user_from_session(dbas_session, db)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated — please log in.")
    return user


def is_platform_admin(user: User, db: Session) -> bool:
    """Operators of a hosted (SaaS) Nyxel: admins of the default (first)
    workspace. Self-hosted installs have no platform level."""
    from ..mode import is_saas
    from .workspaces import default_workspace_id
    return is_saas() and user.role == "admin" and user.workspace_id == default_workspace_id(db)


def require_platform_admin(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> User:
    if not is_platform_admin(user, db):
        raise HTTPException(status_code=404, detail="Not found.")
    return user


def require_role(*allowed_roles: str):
    """Dependency factory: require_role('admin') or require_role('admin', 'analyst')."""

    def _check(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=403,
                detail=f"This action requires one of these roles: {', '.join(allowed_roles)}.",
            )
        return user

    return _check
