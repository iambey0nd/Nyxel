"""
GitHub OAuth connect/disconnect + repo listing API.

See core/github_integration.py's module docstring for the OAuth App
registration steps an operator needs to do themselves before this works,
and why a localhost redirect_uri is fine for local/offline dev.
"""
import os
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from .db import get_db
from .models import User, GithubConnection
from .dependencies import get_current_user, require_role
from .. import github_integration as gh
from ..rate_limit import limiter

router = APIRouter()

_STATE_COOKIE_NAME = "dbas_github_oauth_state"
# Mirrors auth/router.py's own cookie-security posture: Secure only when
# DBAS_API_KEY signals a real (non-local-dev) deployment.
_COOKIE_SECURE = bool(os.getenv("DBAS_API_KEY", ""))

# Where the browser lands after /callback finishes, one way or the other --
# the Settings page reads the query params to show a success/error toast.
_POST_CONNECT_REDIRECT = os.getenv("DBAS_FRONTEND_URL", "http://localhost:8000") + "/settings"


@router.get("/api/integrations/github/status")
def github_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    return {
        "configured": gh.is_configured(),
        "connected": conn is not None,
        "connection": conn.to_public_dict() if conn else None,
    }


@router.get("/api/integrations/github/authorize")
def github_authorize(response: Response, _: User = Depends(require_role("admin", "analyst"))):
    if not gh.is_configured():
        raise HTTPException(
            status_code=400,
            detail="GitHub integration isn't configured on this server — set GITHUB_CLIENT_ID and "
                   "GITHUB_CLIENT_SECRET (see .env.example).",
        )
    state = gh.generate_state()
    response.set_cookie(
        key=_STATE_COOKIE_NAME, value=state, httponly=True, secure=_COOKIE_SECURE,
        samesite="lax", max_age=600,  # 10 minutes is plenty to complete the redirect round trip
    )
    return {"authorize_url": gh.build_authorize_url(state)}


@router.get("/api/integrations/github/callback")
def github_callback(
    request: Request,
    code: str = "",
    state: str = "",
    error: str = "",
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    A real browser navigation (GitHub redirects the user's browser here
    directly), not a fetch() call -- the DBAS session cookie is still
    attached automatically since this is a same-origin request, which is
    why get_current_user works here with no extra wiring. Always redirects
    back to Settings rather than returning JSON, since there's no frontend
    JS running on this bare redirect landing to read a JSON body anyway.
    """
    def _redirect(qs: str) -> RedirectResponse:
        resp = RedirectResponse(url=f"{_POST_CONNECT_REDIRECT}?{qs}")
        resp.delete_cookie(_STATE_COOKIE_NAME)
        return resp

    if error:
        return _redirect(f"github=error&reason={error}")

    expected_state = request.cookies.get(_STATE_COOKIE_NAME)
    if not expected_state or state != expected_state:
        return _redirect("github=error&reason=state_mismatch")

    try:
        token_data = gh.exchange_code_for_token(code)
        gh_user = gh.get_authenticated_user(token_data["access_token"])
    except gh.GithubIntegrationError:
        return _redirect("github=error&reason=exchange_failed")

    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    if conn:
        conn.github_username = gh_user.get("login", "")
        conn.encrypted_access_token = gh.encrypt_token(token_data["access_token"])
        conn.scopes = token_data.get("scope", "")
    else:
        conn = GithubConnection(
            user_id=user.id,
            github_username=gh_user.get("login", ""),
            encrypted_access_token=gh.encrypt_token(token_data["access_token"]),
            scopes=token_data.get("scope", ""),
        )
        db.add(conn)
    db.commit()

    return _redirect("github=connected")


@router.delete("/api/integrations/github")
def github_disconnect(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    if conn:
        db.delete(conn)
        db.commit()
    return {"message": "GitHub account disconnected."}


@router.get("/api/integrations/github/repos")
@limiter.limit("30/minute")
def github_list_repos(
    request: Request,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    if not conn:
        raise HTTPException(status_code=400, detail="No GitHub account connected yet.")
    try:
        access_token = gh.decrypt_token(conn.encrypted_access_token)
        return gh.list_repos(access_token)
    except gh.GithubIntegrationError as e:
        raise HTTPException(status_code=502, detail=str(e))
