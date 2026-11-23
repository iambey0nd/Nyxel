"""
GitHub App install/uninstall + repo listing API.

See core/github_integration.py's module docstring for the GitHub App
registration steps an operator needs to do themselves before this works.
"""
import hmac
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

_STATE_COOKIE_NAME = "dbas_github_install_state"


def _allowed_accounts() -> set:
    """GitHub account/org logins whose installations may be connected. An
    installation_id arrives as a plain query parameter and the App's own
    credentials can look up ANY installation of this App, so without this
    (or the App being private to one account on GitHub's side) a user could
    connect another organization's installation and import its repos."""
    raw = os.getenv("GITHUB_ALLOWED_ACCOUNTS", "")
    return {a.strip().lower() for a in raw.split(",") if a.strip()}

# Where the browser lands after /callback finishes -- the Settings page
# reads the query params to show a success/error toast.
_POST_CONNECT_REDIRECT = os.getenv("DBAS_FRONTEND_URL", "http://localhost:8000") + "/settings"


@router.get("/api/integrations/github/status")
def github_status(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    return {
        "configured": gh.is_configured(),
        "connected": conn is not None,
        "connection": conn.to_public_dict() if conn else None,
        # PR Reviews needs GITHUB_WEBHOOK_SECRET set separately from the
        # base App credentials -- repo import/Code Review works without it,
        # so this is reported distinctly rather than folded into
        # "configured" above.
        "webhook_configured": gh.webhook_configured(),
    }


@router.get("/api/integrations/github/install-url")
def github_install_url(request: Request, response: Response, _: User = Depends(require_role("admin", "analyst"))):
    from .router import _cookie_secure
    if not gh.is_configured():
        raise HTTPException(
            status_code=400,
            detail="GitHub integration isn't configured on this server — set GITHUB_APP_ID, "
                   "GITHUB_APP_SLUG, and GITHUB_APP_PRIVATE_KEY_PATH (see .env.example).",
        )
    state = gh.generate_state()
    response.set_cookie(
        key=_STATE_COOKIE_NAME, value=state, httponly=True, secure=_cookie_secure(request),
        samesite="lax", max_age=600,  # 10 minutes is plenty for the install round trip
    )
    return {"install_url": gh.build_install_url(state)}


@router.get("/api/integrations/github/callback")
def github_callback(
    request: Request,
    installation_id: str = "",
    setup_action: str = "",
    state: str = "",
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """
    The GitHub App's Setup URL -- a real browser navigation GitHub
    redirects the user's browser to after they finish the install/update
    flow, carrying installation_id and setup_action (install/update) as
    query params. The Nyxel session cookie is still attached automatically
    since this is a same-origin request, which is why get_current_user
    works here with no extra wiring.
    """
    def _redirect(qs: str) -> RedirectResponse:
        resp = RedirectResponse(url=f"{_POST_CONNECT_REDIRECT}?{qs}")
        resp.delete_cookie(_STATE_COOKIE_NAME)
        return resp

    if not installation_id:
        return _redirect("github=error&reason=missing_installation_id")

    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()

    expected_state = request.cookies.get(_STATE_COOKIE_NAME)
    state_ok = bool(expected_state) and hmac.compare_digest(state, expected_state)
    # Re-configuring repo access from GitHub's own settings page carries no
    # Nyxel-issued state. That's only acceptable for the installation this
    # user already connected (its details are refreshed below).
    same_installation_update = setup_action == "update" and conn and conn.installation_id == installation_id
    if not (state_ok or same_installation_update):
        return _redirect("github=error&reason=state_mismatch")

    try:
        details = gh.get_installation_details(installation_id)
    except gh.GithubIntegrationError:
        return _redirect("github=error&reason=installation_lookup_failed")

    allowed = _allowed_accounts()
    if allowed and (details.get("account_login") or "").lower() not in allowed:
        return _redirect("github=error&reason=account_not_allowed")

    if conn:
        conn.installation_id = installation_id
        conn.account_login = details["account_login"]
        conn.repository_selection = details["repository_selection"]
    else:
        conn = GithubConnection(
            user_id=user.id,
            installation_id=installation_id,
            account_login=details["account_login"],
            repository_selection=details["repository_selection"],
        )
        db.add(conn)
    db.commit()

    return _redirect("github=connected")


@router.delete("/api/integrations/github")
def github_disconnect(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Removes Nyxel's own record of the connection. Does NOT uninstall the
    GitHub App itself -- that's a separate action the user takes on
    GitHub's side (Settings -> Applications -> Installed GitHub Apps) if
    they want to fully revoke repo access, which the Settings UI tells
    them explicitly rather than silently leaving them to wonder."""
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    if conn:
        db.delete(conn)
        db.commit()
    return {"message": "GitHub connection removed from Nyxel. To fully revoke repository access, "
                        "uninstall the app from your GitHub account's Installed GitHub Apps settings."}


@router.get("/api/integrations/github/repos")
@limiter.limit("30/minute")
def github_list_repos(
    request: Request,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
    if not conn:
        raise HTTPException(status_code=400, detail="No GitHub installation connected yet.")
    try:
        token = gh.get_installation_token(conn.installation_id)
        return gh.list_repos(token)
    except gh.GithubIntegrationError as e:
        raise HTTPException(status_code=502, detail=str(e))
