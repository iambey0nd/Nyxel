"""
GitHub OAuth App integration: connect a GitHub account, list its repos,
and import one as a Code Review (SAST) scan target.

Requires a GitHub OAuth App the operator registers themselves (this can't
be done on their behalf -- it grants an app access to their repos, and
GitHub's OAuth App creation has no API for it, only the website UI). See
README/.env.example for the exact registration steps. Configure via:
  GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET  -- from the registered OAuth App
  GITHUB_OAUTH_REDIRECT_URI               -- must exactly match the App's
                                              "Authorization callback URL"
                                              (defaults to
                                              http://localhost:8000/api/integrations/github/callback)

The OAuth callback itself works fine for local/offline dev despite using
a localhost redirect_uri -- GitHub's server never needs to reach back to
us. The redirect is the user's own browser following a normal HTTP
redirect from github.com back to our own already-running localhost
server; only the token-exchange step (a server-to-server POST DBAS makes
TO GitHub) needs outbound internet access, same as every other module
that calls out to a live target.
"""
import os
import secrets
import tarfile
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import requests

GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID", "")
GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET", "")
GITHUB_OAUTH_REDIRECT_URI = os.getenv(
    "GITHUB_OAUTH_REDIRECT_URI", "http://localhost:8000/api/integrations/github/callback"
)
# "repo" is required to list/import PRIVATE repos; a public-only integration
# could use the narrower "public_repo" instead, but DBAS's whole point is
# testing real (often private, pre-production) code, so the broader scope
# is the actually-useful default here.
GITHUB_OAUTH_SCOPE = "repo read:user"

_REQUEST_TIMEOUT = 15


class GithubIntegrationError(Exception):
    pass


def is_configured() -> bool:
    return bool(GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET)


# ── Token encryption at rest ─────────────────────────────────────────────
# Mirrors the exact pattern core/authorization.py's _get_or_create_signing_key()
# and core/auth/security.py's _get_or_create_jwt_secret() already use: an
# env var for real deployments, falling back to a locally-generated key
# persisted to config/ so it survives process restarts. Same stated
# tradeoff as those two -- this is what stops the key from silently being
# a different random value on every restart (which would make every
# already-connected account's stored token permanently undecryptable), not
# real key management (HSM/KMS/secret store).
_ENCRYPTION_KEY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", ".github_token_encryption_key"
)


def _get_or_create_encryption_key() -> bytes:
    from cryptography.fernet import Fernet

    env_key = os.getenv("DBAS_GITHUB_TOKEN_KEY")
    if env_key:
        return env_key.encode("ascii")
    if os.path.exists(_ENCRYPTION_KEY_PATH):
        with open(_ENCRYPTION_KEY_PATH, "rb") as f:
            key = f.read().strip()
        if key:
            return key
    key = Fernet.generate_key()
    os.makedirs(os.path.dirname(_ENCRYPTION_KEY_PATH), exist_ok=True)
    with open(_ENCRYPTION_KEY_PATH, "wb") as f:
        f.write(key)
    try:
        os.chmod(_ENCRYPTION_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


def encrypt_token(access_token: str) -> str:
    from cryptography.fernet import Fernet
    f = Fernet(_get_or_create_encryption_key())
    return f.encrypt(access_token.encode("utf-8")).decode("ascii")


def decrypt_token(encrypted: str) -> str:
    from cryptography.fernet import Fernet
    f = Fernet(_get_or_create_encryption_key())
    return f.decrypt(encrypted.encode("ascii")).decode("utf-8")


# ── OAuth flow ────────────────────────────────────────────────────────────

def generate_state() -> str:
    """CSRF nonce for the OAuth flow -- the caller stores this (e.g. a
    short-lived signed cookie) and verifies it matches what GitHub echoes
    back on /callback before exchanging the code."""
    return secrets.token_urlsafe(24)


def build_authorize_url(state: str) -> str:
    if not is_configured():
        raise GithubIntegrationError(
            "GitHub integration is not configured — set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET."
        )
    from urllib.parse import urlencode
    params = {
        "client_id": GITHUB_CLIENT_ID,
        "redirect_uri": GITHUB_OAUTH_REDIRECT_URI,
        "scope": GITHUB_OAUTH_SCOPE,
        "state": state,
    }
    return f"https://github.com/login/oauth/authorize?{urlencode(params)}"


def _parse_token_response(data: dict) -> dict:
    """
    Common shape for both the initial code exchange and a refresh --
    GitHub returns the same fields either way. expires_in/refresh_token
    are only present at all when the OAuth App has "Expire user
    authorization tokens" enabled; when it doesn't, GitHub returns just
    access_token/scope/token_type and the connection's token never
    expires. Both cases are valid and handled -- see ensure_valid_token().
    """
    if "error" in data:
        raise GithubIntegrationError(
            f"GitHub rejected the request: {data.get('error_description', data['error'])}"
        )
    access_token = data.get("access_token")
    if not access_token:
        raise GithubIntegrationError("GitHub's token response didn't include an access_token.")

    now = datetime.now(timezone.utc)
    expires_in = data.get("expires_in")
    refresh_expires_in = data.get("refresh_token_expires_in")
    return {
        "access_token": access_token,
        "scope": data.get("scope", ""),
        "refresh_token": data.get("refresh_token"),
        "expires_at": (now + timedelta(seconds=int(expires_in))) if expires_in else None,
        "refresh_token_expires_at": (now + timedelta(seconds=int(refresh_expires_in))) if refresh_expires_in else None,
    }


def exchange_code_for_token(code: str) -> dict:
    """Server-to-server exchange -- outbound only, works from any
    environment with internet access regardless of whether DBAS itself is
    reachable from the internet."""
    try:
        resp = requests.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": GITHUB_CLIENT_ID,
                "client_secret": GITHUB_CLIENT_SECRET,
                "code": code,
                "redirect_uri": GITHUB_OAUTH_REDIRECT_URI,
            },
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to reach GitHub for token exchange: {e}")
    return _parse_token_response(data)


def refresh_access_token(refresh_token: str) -> dict:
    """Exchanges a still-valid refresh_token for a new access_token (and,
    since GitHub rotates refresh tokens on every use, typically a new
    refresh_token too -- the caller must persist whatever comes back, not
    just reuse the old refresh_token next time)."""
    try:
        resp = requests.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": GITHUB_CLIENT_ID,
                "client_secret": GITHUB_CLIENT_SECRET,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to reach GitHub to refresh the access token: {e}")
    return _parse_token_response(data)


def ensure_valid_token(
    encrypted_access_token: str,
    encrypted_refresh_token: Optional[str],
    expires_at: Optional[datetime],
) -> dict:
    """
    Returns {"access_token": <plaintext, ready to call the GitHub API
    with>, "refreshed": bool, and -- only when refreshed is True -- the
    new encrypted_access_token/encrypted_refresh_token/expires_at/
    refresh_token_expires_at fields the caller must persist to the
    GithubConnection row (this function has no DB access itself; it's
    called from github_router.py and server.py, which do).

    expires_at is None whenever the connection's token doesn't expire at
    all (see GithubConnection's docstring) -- that's the common case for
    an OAuth App without "Expire user authorization tokens" enabled, and
    is simply "nothing to refresh," not an error condition.
    """
    access_token = decrypt_token(encrypted_access_token)
    if expires_at is None:
        return {"access_token": access_token, "refreshed": False}

    # 2-minute buffer so a token that's valid right now doesn't expire
    # mid-request against a slow GitHub API call.
    if expires_at > datetime.now(timezone.utc) + timedelta(minutes=2):
        return {"access_token": access_token, "refreshed": False}

    if not encrypted_refresh_token:
        raise GithubIntegrationError(
            "This GitHub connection's access token has expired and no refresh token was stored — "
            "reconnect the account in Settings."
        )

    refresh_token = decrypt_token(encrypted_refresh_token)
    try:
        refreshed = refresh_access_token(refresh_token)
    except GithubIntegrationError:
        raise GithubIntegrationError(
            "This GitHub connection's refresh token was rejected (it may have expired or been revoked) — "
            "reconnect the account in Settings."
        )

    return {
        "access_token": refreshed["access_token"],
        "refreshed": True,
        "encrypted_access_token": encrypt_token(refreshed["access_token"]),
        "encrypted_refresh_token": encrypt_token(refreshed["refresh_token"]) if refreshed.get("refresh_token") else encrypted_refresh_token,
        "expires_at": refreshed["expires_at"],
        "refresh_token_expires_at": refreshed["refresh_token_expires_at"],
    }


def get_authenticated_user(access_token: str) -> dict:
    try:
        resp = requests.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to fetch the connected GitHub account: {e}")


def list_repos(access_token: str, max_repos: int = 200) -> list:
    """Every repo the token can see (owned + collaborator + org, matching
    what a real dashboard picker should offer), newest-pushed first,
    paginated up to max_repos."""
    repos = []
    page = 1
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"}
    try:
        while len(repos) < max_repos:
            resp = requests.get(
                "https://api.github.com/user/repos",
                headers=headers,
                params={"per_page": 100, "page": page, "sort": "pushed", "affiliation": "owner,collaborator,organization_member"},
                timeout=_REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            repos.extend(batch)
            page += 1
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to list GitHub repositories: {e}")

    return [
        {
            "full_name": r["full_name"],
            "private": r.get("private", False),
            "default_branch": r.get("default_branch", "main"),
            "updated_at": r.get("pushed_at") or r.get("updated_at"),
            "description": r.get("description") or "",
        }
        for r in repos[:max_repos]
    ]


def download_and_extract_repo(access_token: str, full_name: str, branch: str, extract_dir: str) -> None:
    """
    Downloads {owner}/{repo}@{branch} as a tarball via GitHub's codeload
    service (no `git` binary dependency, and codeload works for private
    repos too when Authorization is supplied -- unlike a plain
    unauthenticated `git clone`) and extracts it into extract_dir, which
    the caller wires into the exact same SAST scan-target path the zip-
    upload flow already uses.

    Path-traversal-safe extraction mirrors the same safety check
    server.py's zip-upload endpoint already applies -- a member whose
    resolved path would land outside extract_dir is rejected rather than
    silently skipped, since a malicious tarball crafted to escape the
    extraction directory is exactly the kind of thing that must hard-fail,
    not degrade quietly.
    """
    url = f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{branch}"
    headers = {"Authorization": f"Bearer {access_token}"} if access_token else {}

    tmp_tarball = os.path.join(extract_dir, f".import-{uuid.uuid4().hex}.tar.gz")
    try:
        with requests.get(url, headers=headers, timeout=60, stream=True) as resp:
            if resp.status_code == 404:
                raise GithubIntegrationError(
                    f"Couldn't download {full_name}@{branch} — check the repository and branch name, "
                    f"and that the connected account still has access to it."
                )
            resp.raise_for_status()
            with open(tmp_tarball, "wb") as f:
                for chunk in resp.iter_content(chunk_size=1024 * 1024):
                    f.write(chunk)

        abs_extract_dir = os.path.abspath(extract_dir)
        with tarfile.open(tmp_tarball, "r:gz") as tf:
            members = tf.getmembers()
            for member in members:
                member_path = os.path.abspath(os.path.join(extract_dir, member.name))
                if member_path != abs_extract_dir and not member_path.startswith(abs_extract_dir + os.sep):
                    raise GithubIntegrationError("Downloaded archive contains an unsafe path and was rejected.")
                if member.issym() or member.islnk():
                    raise GithubIntegrationError("Downloaded archive contains a symlink and was rejected.")
            tf.extractall(extract_dir, members=members)

        # GitHub's tarball wraps everything in a single "{repo}-{branch}/"
        # top-level directory -- flatten it so extract_dir directly IS the
        # repo root, matching what the zip-upload path's extract_dir looks
        # like (the SAST modules scan whatever directory they're pointed
        # at; they don't know or care about GitHub's tarball layout
        # convention).
        entries = [e for e in os.listdir(extract_dir) if not e.startswith(".import-")]
        if len(entries) == 1:
            wrapper = os.path.join(extract_dir, entries[0])
            if os.path.isdir(wrapper):
                for name in os.listdir(wrapper):
                    os.rename(os.path.join(wrapper, name), os.path.join(extract_dir, name))
                os.rmdir(wrapper)
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to download {full_name}@{branch} from GitHub: {e}")
    except tarfile.TarError as e:
        raise GithubIntegrationError(f"{full_name}@{branch} didn't download as a valid archive: {e}")
    finally:
        if os.path.exists(tmp_tarball):
            os.remove(tmp_tarball)
