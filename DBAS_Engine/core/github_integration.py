"""
GitHub App integration: install DBAS onto specific repos, list them, and
import one as a Code Review (SAST) scan target.

Built on a GitHub APP installation, not an OAuth App user token -- see
core/auth/models.py's GithubConnection docstring for why: an OAuth App's
"repo" scope is all-or-nothing across the whole account, with no way for
the user to hand over just the one repo they actually want scanned. A
GitHub App installation is scoped by GitHub itself to exactly the repos
selected at install time, enforced at the API level, not by DBAS's own
restraint.

Requires a GitHub App the operator registers themselves (GitHub App
creation has no API for it, only the website UI, and it grants an app
access to real repos -- not something to automate on someone's behalf).
Register one at https://github.com/settings/apps/new:
  Homepage URL:  http://localhost:8000
  Setup URL:     http://localhost:8000/api/integrations/github/callback
                 (check "Redirect on update" too)
  Webhook:       uncheck "Active" -- DBAS doesn't need installation webhooks
  Permissions:   Repository permissions -> Contents: Read-only,
                 Metadata: Read-only (that's all a source-code scanner needs)
  Where can this GitHub App be installed: Only on this account, unless
    you specifically want other GitHub accounts/orgs to be able to
    install it too.
Then, on the App's page: note the App ID and the app's URL slug (from
its settings page URL, e.g. github.com/settings/apps/SLUG-HERE), and
generate + download a private key (.pem file). Configure via:
  GITHUB_APP_ID                -- numeric App ID
  GITHUB_APP_SLUG               -- the app's URL slug, used to build the
                                    installation URL
  GITHUB_APP_PRIVATE_KEY_PATH   -- path to the downloaded .pem file
                                    (simplest -- GitHub hands you this
                                    file directly)
  GITHUB_APP_PRIVATE_KEY         -- alternative: the PEM content itself,
                                    inline, if a file path isn't practical
                                    for your deployment

The install flow works fine for local/offline dev with a localhost Setup
URL for the same reason the earlier OAuth flow did: GitHub redirects the
user's own browser back to it, GitHub's servers never need to reach us.
Only the server-to-server calls DBAS itself makes TO GitHub (minting an
installation token, listing repos, downloading a tarball) need outbound
internet access.
"""
import os
import secrets
import tarfile
import time
import uuid
from typing import Optional

import jwt
import requests

GITHUB_APP_ID = os.getenv("GITHUB_APP_ID", "")
GITHUB_APP_SLUG = os.getenv("GITHUB_APP_SLUG", "")
_PRIVATE_KEY_PATH = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "")
_PRIVATE_KEY_INLINE = os.getenv("GITHUB_APP_PRIVATE_KEY", "")

_REQUEST_TIMEOUT = 15
_JWT_LIFETIME_SECONDS = 540  # GitHub caps this at 600s; stay comfortably under


class GithubIntegrationError(Exception):
    pass


def is_configured() -> bool:
    return bool(GITHUB_APP_ID and GITHUB_APP_SLUG and (_PRIVATE_KEY_PATH or _PRIVATE_KEY_INLINE))


def _load_private_key() -> str:
    if _PRIVATE_KEY_INLINE:
        return _PRIVATE_KEY_INLINE
    if _PRIVATE_KEY_PATH:
        if not os.path.exists(_PRIVATE_KEY_PATH):
            raise GithubIntegrationError(f"GITHUB_APP_PRIVATE_KEY_PATH is set but '{_PRIVATE_KEY_PATH}' doesn't exist.")
        with open(_PRIVATE_KEY_PATH, "r", encoding="utf-8") as f:
            return f.read()
    raise GithubIntegrationError(
        "GitHub App integration is not configured — set GITHUB_APP_ID, GITHUB_APP_SLUG, and "
        "GITHUB_APP_PRIVATE_KEY_PATH (see .env.example)."
    )


# ── Install flow ──────────────────────────────────────────────────────────

def generate_state() -> str:
    """CSRF nonce for the install flow -- the caller stores this (a
    short-lived signed cookie) and verifies it matches what GitHub echoes
    back on the Setup URL redirect before trusting the installation_id."""
    return secrets.token_urlsafe(24)


def build_install_url(state: str) -> str:
    if not is_configured():
        raise GithubIntegrationError(
            "GitHub App integration is not configured — set GITHUB_APP_ID, GITHUB_APP_SLUG, and "
            "GITHUB_APP_PRIVATE_KEY_PATH (see .env.example)."
        )
    from urllib.parse import urlencode
    return f"https://github.com/apps/{GITHUB_APP_SLUG}/installations/new?{urlencode({'state': state})}"


# ── App-level authentication (JWT) ──────────────────────────────────────────

def _generate_app_jwt() -> str:
    """A JWT DBAS mints itself (signed with the App's own private key,
    never sent to or issued by GitHub) that authenticates as the App
    itself -- used only to mint installation access tokens below, never
    for any other API call."""
    now = int(time.time())
    payload = {
        "iat": now - 30,  # small clock-skew allowance, same reasoning GitHub's own docs give
        "exp": now + _JWT_LIFETIME_SECONDS,
        "iss": GITHUB_APP_ID,
    }
    try:
        return jwt.encode(payload, _load_private_key(), algorithm="RS256")
    except (ValueError, jwt.InvalidKeyError) as e:
        raise GithubIntegrationError(f"GITHUB_APP_PRIVATE_KEY(_PATH) doesn't look like a valid RSA private key: {e}")


def get_installation_token(installation_id: str) -> str:
    """Mints a short-lived (~1 hour) installation access token, scoped by
    GitHub to exactly the repos this installation covers. Minted fresh on
    every use rather than cached/stored -- unlike the OAuth flow this
    replaced, there's no refresh-token bookkeeping needed at all: the
    App's private key can mint a new one on demand at any time, with no
    per-use user consent required."""
    app_jwt = _generate_app_jwt()
    try:
        resp = requests.post(
            f"https://api.github.com/app/installations/{installation_id}/access_tokens",
            headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"},
            timeout=_REQUEST_TIMEOUT,
        )
        if resp.status_code == 404:
            raise GithubIntegrationError(
                "This GitHub App installation no longer exists — it may have been uninstalled. "
                "Reconnect in Settings."
            )
        resp.raise_for_status()
        return resp.json()["token"]
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to obtain a GitHub installation token: {e}")


def get_installation_details(installation_id: str) -> dict:
    """Account login + repository_selection ("all" | "selected"), for
    display and for storing alongside the installation_id after install."""
    app_jwt = _generate_app_jwt()
    try:
        resp = requests.get(
            f"https://api.github.com/app/installations/{installation_id}",
            headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"},
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to fetch installation details: {e}")
    account = data.get("account") or {}
    return {
        "account_login": account.get("login", ""),
        "repository_selection": data.get("repository_selection", ""),
    }


# ── Installation-scoped API calls ────────────────────────────────────────

def list_repos(installation_token: str, max_repos: int = 200) -> list:
    """Every repo this installation was granted access to -- physically
    cannot include anything outside that set, since GitHub itself
    enforces the scoping on the installation token."""
    repos = []
    page = 1
    headers = {"Authorization": f"Bearer {installation_token}", "Accept": "application/vnd.github+json"}
    try:
        while len(repos) < max_repos:
            resp = requests.get(
                "https://api.github.com/installation/repositories",
                headers=headers,
                params={"per_page": 100, "page": page},
                timeout=_REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            batch = resp.json().get("repositories", [])
            if not batch:
                break
            repos.extend(batch)
            page += 1
    except requests.RequestException as e:
        raise GithubIntegrationError(f"Failed to list installed GitHub repositories: {e}")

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


def download_and_extract_repo(installation_token: str, full_name: str, branch: str, extract_dir: str) -> None:
    """
    Downloads {owner}/{repo}@{branch} as a tarball via GitHub's codeload
    service (no `git` binary dependency) and extracts it into extract_dir,
    which the caller wires into the exact same SAST scan-target path the
    zip-upload flow already uses.

    Path-traversal-safe extraction mirrors the same safety check
    server.py's zip-upload endpoint already applies -- a member whose
    resolved path would land outside extract_dir is rejected rather than
    silently skipped.
    """
    url = f"https://codeload.github.com/{full_name}/tar.gz/refs/heads/{branch}"
    headers = {"Authorization": f"Bearer {installation_token}"}

    tmp_tarball = os.path.join(extract_dir, f".import-{uuid.uuid4().hex}.tar.gz")
    try:
        with requests.get(url, headers=headers, timeout=60, stream=True) as resp:
            if resp.status_code == 404:
                raise GithubIntegrationError(
                    f"Couldn't download {full_name}@{branch} — check the repository and branch name, "
                    f"and that this installation still has access to it."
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
        # repo root, matching the zip-upload path's directory shape.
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
