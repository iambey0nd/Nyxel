"""
Auth + Team Management API routes.

No email sending exists anywhere in this codebase, and building a fake
"invite sent" flow that silently does nothing would be exactly the kind of
dishonest placeholder this project has deliberately avoided elsewhere (see
distributed_attack_assessor.py, breaking_point_analyzer.py). Instead,
POST /api/team/invite returns the invite link directly in the response —
the inviting admin copies and sends it themselves. Wiring up real email
delivery is a reasonable follow-up, not something to fake here.
"""
import hmac
import os
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from typing import Optional

from .db import get_db
from .models import User, Invite, RevokedToken, ROLES
from .security import hash_password, verify_password, create_access_token, decode_access_token
from .dependencies import get_current_user, require_role, SESSION_COOKIE_NAME
from ..rate_limit import limiter

router = APIRouter()

_COOKIE_MAX_AGE = 60 * 60 * 24  # 24h, matches ACCESS_TOKEN_EXPIRE_HOURS

# Creating the first account makes it admin. Requiring this token -- printed
# to the server console at startup while no accounts exist -- stops whoever
# reaches a freshly deployed instance first from claiming it.
_SETUP_TOKEN = os.getenv("DBAS_SETUP_TOKEN") or secrets.token_urlsafe(18)


def announce_setup_token_if_needed(db: Session) -> None:
    if db.query(User).count() == 0:
        print(
            "=" * 78 + "\n"
            "[*] No accounts exist yet. To create the first admin account, open the\n"
            f"    dashboard and enter this setup token:  {_SETUP_TOKEN}\n"
            + "=" * 78
        )


def _cookie_secure(request: Request) -> bool:
    forced = os.getenv("DBAS_COOKIE_SECURE", "").strip().lower()
    if forced in ("1", "true", "yes"):
        return True
    if forced in ("0", "false", "no"):
        return False
    # Behind a TLS-terminating proxy this reflects X-Forwarded-Proto only
    # when uvicorn runs with --proxy-headers (see OPERATIONS.md).
    return request.url.scheme == "https"


def _set_session_cookie(request: Request, response: Response, token: str):
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=_cookie_secure(request),
        samesite="lax",
        max_age=_COOKIE_MAX_AGE,
    )


class RegisterRequest(BaseModel):
    email: EmailStr
    name: str
    password: str
    invite_token: str = ""
    setup_token: str = ""


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class InviteRequest(BaseModel):
    email: EmailStr
    role: str = "viewer"


class RoleChangeRequest(BaseModel):
    role: str


class ProfileUpdateRequest(BaseModel):
    name: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/api/auth/register")
@limiter.limit("10/minute")
def register(request: Request, req: RegisterRequest, response: Response, db: Session = Depends(get_db)):
    if len(req.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    existing = db.query(User).filter(User.email == req.email.lower()).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    is_first_user = db.query(User).count() == 0

    if is_first_user:
        # Bootstrap: the very first account on a fresh install becomes admin.
        # No invite exists yet, so the console-printed setup token proves the
        # person registering actually operates this server.
        if not hmac.compare_digest(req.setup_token.strip(), _SETUP_TOKEN):
            raise HTTPException(
                status_code=403,
                detail="Enter the setup token printed in the Nyxel server console.",
            )
        role = "admin"
    else:
        if not req.invite_token:
            raise HTTPException(
                status_code=403,
                detail="Registration requires an invite. Ask an admin to invite you.",
            )
        invite = db.query(Invite).filter(Invite.token == req.invite_token).first()
        if not invite or not invite.is_valid():
            raise HTTPException(status_code=400, detail="Invite link is invalid or has expired.")
        if invite.email.lower() != req.email.lower():
            raise HTTPException(status_code=400, detail="This invite was issued for a different email address.")
        role = invite.role
        invite.accepted_at = datetime.now(timezone.utc)

    user = User(
        email=req.email.lower(),
        name=req.name.strip() or req.email.split("@")[0],
        hashed_password=hash_password(req.password),
        role=role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.role, user.sessions_valid_after)
    _set_session_cookie(request, response, token)
    return user.to_public_dict()


@router.post("/api/auth/login")
@limiter.limit("8/minute")
def login(request: Request, req: LoginRequest, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email.lower()).first()
    # Constant-shape response whether the email exists or the password is
    # wrong — don't let a login attempt double as an account-existence oracle.
    if not user or not verify_password(req.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect email or password.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="This account has been deactivated.")

    token = create_access_token(user.id, user.role, user.sessions_valid_after)
    _set_session_cookie(request, response, token)
    return user.to_public_dict()


@router.post("/api/auth/logout")
def logout(
    response: Response,
    dbas_session: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
):
    # Deleting the cookie alone leaves a copied token valid until it
    # expires; recording its jti makes logout actually end the session.
    payload = decode_access_token(dbas_session) if dbas_session else None
    if payload and payload.get("jti") and not db.get(RevokedToken, payload["jti"]):
        db.add(RevokedToken(jti=payload["jti"], expires_at=datetime.fromtimestamp(payload["exp"], timezone.utc)))
        db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"message": "Logged out."}


@router.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return user.to_public_dict()


@router.patch("/api/auth/me")
def update_profile(req: ProfileUpdateRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    name = req.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name can't be empty.")
    user.name = name
    db.commit()
    db.refresh(user)
    return user.to_public_dict()


@router.post("/api/auth/change-password")
def change_password(
    request: Request,
    response: Response,
    req: PasswordChangeRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(req.current_password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    if len(req.new_password) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters.")
    user.hashed_password = hash_password(req.new_password)
    # Ends every other session (e.g. one an attacker holds); this request
    # gets a fresh token so the person changing it stays logged in.
    user.sessions_valid_after = datetime.now(timezone.utc)
    db.commit()
    _set_session_cookie(request, response, create_access_token(user.id, user.role, user.sessions_valid_after))
    return {"message": "Password changed."}


@router.get("/api/auth/setup-required")
def setup_required(db: Session = Depends(get_db)):
    """Lets the frontend distinguish 'show login' vs 'show first-admin setup'
    without needing to be authenticated to ask."""
    return {"setup_required": db.query(User).count() == 0}


@router.get("/api/auth/invite/{token}")
def get_invite(token: str, db: Session = Depends(get_db)):
    """Public (no auth) lookup so the accept-invite page can show which
    email/role the invite is for before the person has an account to log
    in with at all."""
    invite = db.query(Invite).filter(Invite.token == token).first()
    if not invite or not invite.is_valid():
        raise HTTPException(status_code=404, detail="This invite link is invalid or has expired.")
    return {"email": invite.email, "role": invite.role}


# ── Team Management (admin only) ────────────────────────────────────────────

@router.get("/api/team/users")
def list_users(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    return [u.to_public_dict() for u in db.query(User).order_by(User.created_at).all()]


@router.get("/api/team/invites")
def list_invites(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    invites = db.query(Invite).filter(Invite.accepted_at.is_(None)).order_by(Invite.created_at.desc()).all()
    return [i.to_public_dict() for i in invites if i.is_valid()]


@router.post("/api/team/invite")
def create_invite(
    req: InviteRequest,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    if req.role not in ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {', '.join(ROLES)}")
    if db.query(User).filter(User.email == req.email.lower()).first():
        raise HTTPException(status_code=409, detail="This email already has an account.")

    invite = Invite(email=req.email.lower(), role=req.role, invited_by_id=admin.id)
    db.add(invite)
    db.commit()
    db.refresh(invite)

    return {
        **invite.to_public_dict(),
        # The frontend builds the shareable URL from this; kept server-side
        # generation minimal since the frontend knows its own origin.
        "token": invite.token,
    }


@router.delete("/api/team/invites/{invite_id}")
def revoke_invite(invite_id: str, _: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    invite = db.query(Invite).filter(Invite.id == invite_id).first()
    if not invite:
        raise HTTPException(status_code=404, detail="Invite not found.")
    db.delete(invite)
    db.commit()
    return {"message": "Invite revoked."}


@router.patch("/api/team/users/{user_id}/role")
def change_role(
    user_id: str,
    req: RoleChangeRequest,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    if req.role not in ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {', '.join(ROLES)}")
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="You can't change your own role — ask another admin.")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.role = req.role
    db.commit()
    return target.to_public_dict()


@router.delete("/api/team/users/{user_id}")
def deactivate_user(user_id: str, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="You can't deactivate your own account.")
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.is_active = False
    db.commit()
    return {"message": "User deactivated."}
