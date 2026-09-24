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
from .models import User
from .security import decode_access_token

SESSION_COOKIE_NAME = "dbas_session"


def get_current_user(
    dbas_session: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
) -> User:
    if not dbas_session:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    payload = decode_access_token(dbas_session)
    if not payload:
        raise HTTPException(status_code=401, detail="Session expired or invalid — please log in again.")
    user = db.query(User).filter(User.id == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Account not found or deactivated.")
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
