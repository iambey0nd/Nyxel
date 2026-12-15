"""
Auth + Team Management API routes.

Registration paths:
  - the very first account: needs the console setup token, creates the
    default workspace, becomes its admin
  - with an invite: joins the inviting workspace with the invite's role
  - SaaS mode only, with neither: public sign-up, creates a new workspace
    owned by the new user, who must verify their email before scanning

Emails (verification, password reset, invites) go through core/emailer.py,
which prints them to the console when SMTP isn't configured. Invite links
are also returned in the API response so an admin can always copy one.
"""
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from typing import Optional

from .db import get_db
from .models import User, Invite, RevokedToken, ROLES
from .security import hash_password, verify_password, create_access_token, decode_access_token
from .dependencies import get_current_user, require_role, SESSION_COOKIE_NAME
from .workspaces import create_workspace, issue_email_token, consume_email_token
from ..rate_limit import limiter
from ..mode import is_saas, mode
from .. import emailer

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


def signups_open() -> bool:
    """NYXEL_SIGNUPS_OPEN=0 makes a hosted install invite-only (closed beta)."""
    return os.getenv("NYXEL_SIGNUPS_OPEN", "1").strip().lower() not in ("0", "false", "no")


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
    workspace_name: str = ""
    accept_terms: bool = False


VERIFY_TTL = timedelta(days=2)
RESET_TTL = timedelta(hours=1)
MIN_PASSWORD_LENGTH = 8


def _send_verification_email(db: Session, user: User) -> None:
    token = issue_email_token(db, user, "verify_email", VERIFY_TTL)
    db.commit()
    link = f"{emailer.frontend_url()}/verify-email?token={token}"
    try:
        emailer.send_email(
            user.email, "Verify your Nyxel email address",
            f"Hi {user.name},\n\nConfirm your email address to start running scans:\n\n{link}\n\n"
            f"The link expires in 48 hours. If you didn't create a Nyxel account, ignore this email.\n",
        )
    except emailer.EmailError as e:
        print(f"[!] Verification email to user {user.id} failed: {e}")


class TokenRequest(BaseModel):
    token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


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
    if len(req.password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")

    existing = db.query(User).filter(User.email == req.email.lower()).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    is_first_user = db.query(User).count() == 0
    now = datetime.now(timezone.utc)
    needs_verification = False

    if is_first_user:
        # Bootstrap: the very first account on a fresh install becomes admin.
        # No invite exists yet, so the console-printed setup token proves the
        # person registering actually operates this server.
        if not hmac.compare_digest(req.setup_token.strip(), _SETUP_TOKEN):
            raise HTTPException(
                status_code=403,
                detail="Enter the setup token printed in the Nyxel server console.",
            )
        workspace = create_workspace(db, req.workspace_name or os.getenv("NYXEL_DEFAULT_WORKSPACE_NAME", "Default workspace"))
        role = "admin"
    elif req.invite_token:
        invite = db.query(Invite).filter(Invite.token == req.invite_token).first()
        if not invite or not invite.is_valid():
            raise HTTPException(status_code=400, detail="Invite link is invalid or has expired.")
        if invite.email.lower() != req.email.lower():
            raise HTTPException(status_code=400, detail="This invite was issued for a different email address.")
        workspace = invite.workspace
        if workspace is None:
            raise HTTPException(status_code=400, detail="Invite link is invalid or has expired.")
        role = invite.role
        invite.accepted_at = now
    elif is_saas():
        if not signups_open():
            raise HTTPException(status_code=403, detail="Sign-ups are invite-only right now.")
        if not req.accept_terms:
            raise HTTPException(status_code=400, detail="Please accept the Terms of Service and Acceptable Use Policy.")
        # Public sign-up: a new workspace the user owns. The inbox hasn't
        # been proven yet, so scanning waits for the emailed link.
        workspace = create_workspace(db, req.workspace_name or f"{req.name.strip() or req.email.split('@')[0]}'s workspace")
        role = "admin"
        needs_verification = True
    else:
        raise HTTPException(
            status_code=403,
            detail="Registration requires an invite. Ask an admin to invite you.",
        )

    user = User(
        email=req.email.lower(),
        name=req.name.strip() or req.email.split("@")[0],
        hashed_password=hash_password(req.password),
        role=role,
        workspace_id=workspace.id,
        # The setup token and an invite link both came through a channel
        # the operator/admin chose for this address; a public sign-up
        # proves its inbox by clicking the emailed link.
        email_verified_at=None if needs_verification else now,
        terms_accepted_at=now if req.accept_terms else None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if needs_verification:
        _send_verification_email(db, user)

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
    if user.workspace is not None and user.workspace.suspended_at is not None:
        raise HTTPException(status_code=403, detail="This workspace has been suspended. Contact support.")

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
def me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    from .dependencies import is_platform_admin
    return {**user.to_public_dict(), "is_platform_admin": is_platform_admin(user, db)}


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
    (and whether public sign-up exists) without being authenticated."""
    needs_setup = db.query(User).count() == 0
    return {
        "setup_required": needs_setup,
        "mode": mode(),
        "signup_enabled": is_saas() and not needs_setup and signups_open(),
    }


@router.post("/api/auth/verify-email")
@limiter.limit("20/minute")
def verify_email(request: Request, req: TokenRequest, db: Session = Depends(get_db)):
    user = consume_email_token(db, req.token, "verify_email")
    if not user:
        raise HTTPException(status_code=400, detail="This verification link is invalid or has expired.")
    if user.email_verified_at is None:
        user.email_verified_at = datetime.now(timezone.utc)
    # The free trial starts once a real inbox is proven, so throwaway
    # sign-ups can't farm credits.
    from .. import billing
    if billing.is_metered(db, user.workspace_id):
        billing.grant_trial_once(db, user.workspace_id)
    db.commit()
    return {"message": "Email verified."}


@router.post("/api/auth/resend-verification")
@limiter.limit("3/minute")
def resend_verification(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.email_verified_at is not None:
        return {"message": "Your email is already verified."}
    _send_verification_email(db, user)
    return {"message": "Verification email sent."}


@router.post("/api/auth/forgot-password")
@limiter.limit("5/minute")
def forgot_password(request: Request, req: ForgotPasswordRequest, db: Session = Depends(get_db)):
    # Same response whether or not the account exists: this must not tell
    # a stranger which emails have accounts.
    user = db.query(User).filter(User.email == req.email.lower()).first()
    if user and user.is_active:
        token = issue_email_token(db, user, "reset_password", RESET_TTL)
        db.commit()
        link = f"{emailer.frontend_url()}/reset-password?token={token}"
        try:
            emailer.send_email(
                user.email, "Reset your Nyxel password",
                f"Hi {user.name},\n\nSomeone asked to reset the password for this Nyxel account. "
                f"To choose a new password, open:\n\n{link}\n\nThe link expires in 1 hour. "
                f"If this wasn't you, ignore this email; your password hasn't changed.\n",
            )
        except emailer.EmailError as e:
            print(f"[!] Password reset email to user {user.id} failed: {e}")
    return {"message": "If an account exists for that email, a reset link has been sent."}


@router.post("/api/auth/reset-password")
@limiter.limit("10/minute")
def reset_password(request: Request, req: ResetPasswordRequest, db: Session = Depends(get_db)):
    if len(req.new_password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    user = consume_email_token(db, req.token, "reset_password")
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="This reset link is invalid or has expired.")
    now = datetime.now(timezone.utc)
    user.hashed_password = hash_password(req.new_password)
    # Every existing session ends, including one an attacker might hold.
    user.sessions_valid_after = now
    # Opening the emailed link proves the inbox, same as verification.
    if user.email_verified_at is None:
        user.email_verified_at = now
    db.commit()
    return {"message": "Password updated. Log in with your new password."}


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
def list_users(admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    users = db.query(User).filter(User.workspace_id == admin.workspace_id).order_by(User.created_at).all()
    return [u.to_public_dict() for u in users]


@router.get("/api/team/invites")
def list_invites(admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    invites = (db.query(Invite)
               .filter(Invite.workspace_id == admin.workspace_id, Invite.accepted_at.is_(None))
               .order_by(Invite.created_at.desc()).all())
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

    invite = Invite(email=req.email.lower(), role=req.role, invited_by_id=admin.id, workspace_id=admin.workspace_id)
    db.add(invite)
    db.commit()
    db.refresh(invite)

    if emailer.email_configured():
        link = f"{emailer.frontend_url()}/accept-invite?token={invite.token}"
        ws_name = admin.workspace.name if admin.workspace else "Nyxel"
        try:
            emailer.send_email(
                invite.email, f"{admin.name} invited you to {ws_name} on Nyxel",
                f"{admin.name} invited you to join the {ws_name} workspace on Nyxel as {invite.role}.\n\n"
                f"Accept the invite:\n\n{link}\n\nThe link expires in 7 days.\n",
            )
        except emailer.EmailError as e:
            print(f"[!] Invite email failed: {e}")

    return {
        **invite.to_public_dict(),
        # The frontend builds the shareable URL from this; kept server-side
        # generation minimal since the frontend knows its own origin.
        "token": invite.token,
    }


@router.delete("/api/team/invites/{invite_id}")
def revoke_invite(invite_id: str, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    invite = db.query(Invite).filter(Invite.id == invite_id, Invite.workspace_id == admin.workspace_id).first()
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
    target = db.query(User).filter(User.id == user_id, User.workspace_id == admin.workspace_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.role = req.role
    db.commit()
    return target.to_public_dict()


@router.delete("/api/team/users/{user_id}")
def deactivate_user(user_id: str, admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="You can't deactivate your own account.")
    target = db.query(User).filter(User.id == user_id, User.workspace_id == admin.workspace_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.is_active = False
    db.commit()
    return {"message": "User deactivated."}
