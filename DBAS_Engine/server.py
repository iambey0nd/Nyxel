import asyncio
import sys
import os
import json
import uuid
import time
import hmac
import stat
import shutil
import zipfile
import contextvars
from urllib.parse import urljoin, urlparse
from typing import Dict, Any, List, Optional
from dotenv import load_dotenv
# Reports, PoC scripts, history_db.json and missions are written to paths
# relative to the working directory across the server, orchestrator and
# modules. Pin it, so `python DBAS_Engine/server.py` from the repo root and
# run_nyxel.sh (which starts from DBAS_Engine/) use the same data.
os.chdir(os.path.dirname(os.path.abspath(__file__)))
# Loads DBAS_Engine/.env (gitignored, never committed) into the process
# environment. Must run before any os.getenv() call below that depends on it.
load_dotenv()
from fastapi import FastAPI, BackgroundTasks, HTTPException, Depends, Query, Cookie, UploadFile, File, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from fastapi.security import APIKeyHeader
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from slowapi.middleware import SlowAPIMiddleware
# Import NyxelEngine from core
from core.orchestrator import NyxelEngine
from core.rate_limit import limiter
from core.suppression_store import add_suppression, remove_suppression, list_suppressions
from core.auth.db import init_db
from core.auth.dependencies import SESSION_COOKIE_NAME
from core.auth import router as auth_router
from core.auth import domains_router
from core.auth import github_router
from core.auth import integrations_router
from core.auth import billing_router
from core.auth import platform_router
app = FastAPI(title="Nyxel Scan Backend")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)
# Define CORS origins securely (reading from environment, falling back to local dashboards)
allowed_origins_env = os.getenv("DBAS_ALLOWED_ORIGINS", "")
if allowed_origins_env:
    allowed_origins = [o.strip()
                       for o in allowed_origins_env.split(",") if o.strip()]
else:
    allowed_origins = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://localhost:8443",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:8443",
    ]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router)
app.include_router(domains_router.router)
app.include_router(github_router.router)
app.include_router(integrations_router.router)
app.include_router(billing_router.router)
app.include_router(platform_router.router)


@app.get("/api/health")
def health_check():
    """
    Unauthenticated health check for uptime monitors / load balancers /
    container orchestrators. Deliberately has NO Depends(verify_api_key)
    or Depends(require_scan_write_access) -- every other /api/* route
    requires the API key (once DBAS_API_KEY is set) or a session
    specifically so an external monitor can ask "is this process up and
    able to serve requests" without holding a credential at all.

    Reports only coarse ok/degraded status and which named check failed --
    never the underlying exception text verbatim, since a raw DB-connection
    error can embed the connection string (including its password) in some
    drivers' error messages, and this route is reachable with no auth.
    """
    checks = {}

    # Auth database -- optional infrastructure for scan execution itself
    # (see _init_auth_db's own comment: scans work without it), so
    # "unreachable" is reported as one check result, not escalated to an
    # overall failure that would make a load balancer pull a healthy
    # scanning node just because Postgres hiccuped.
    try:
        from core.auth.db import engine
        from sqlalchemy import text
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unreachable"

    # Reports directory -- scan execution genuinely depends on this being
    # writable; every completed scan writes its report here.
    try:
        reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
        os.makedirs(reports_dir, exist_ok=True)
        probe_path = os.path.join(reports_dir, ".health_check_probe")
        with open(probe_path, "w") as f:
            f.write("ok")
        os.remove(probe_path)
        checks["reports_directory"] = "ok"
    except Exception:
        checks["reports_directory"] = "error"

    overall = "ok" if checks["reports_directory"] == "ok" else "degraded"

    return {
        "status": overall,
        "checks": checks,
        "active_scans": sum(1 for s in scans.values() if s.status == "running"),
        "queued_scans": sum(1 for s in scans.values() if s.status == "queued"),
        "auth_configured": is_production_mode(),
    }


@app.on_event("startup")
def _init_auth_db():
    # Best-effort, matching this codebase's existing pattern for optional
    # infrastructure (e.g. audit_log.py's writes never abort a scan): if
    # Postgres isn't reachable, scan functionality (which doesn't depend on
    # it at all) keeps working exactly as before user auth existed. Only the
    # /api/auth/* and /api/team/* endpoints will fail, with a clear error,
    # until the database is available -- see docker-compose.dev.yml.
    try:
        init_db()
        from core.auth.db import SessionLocal
        from core.auth.workspaces import default_workspace_id, import_unowned_history
        from core.suppression_store import migrate_unscoped
        db = SessionLocal()
        try:
            auth_router.announce_setup_token_if_needed(db)
            # Scans from before workspaces existed, and CLI scans, belong to
            # the default workspace.
            imported = import_unowned_history(db)
            if imported:
                print(f"[*] Filed {imported} earlier scan(s) under the default workspace.")
            ws_id = default_workspace_id(db)
            if ws_id:
                migrate_unscoped(ws_id)
        finally:
            db.close()
        from core.mode import is_saas
        from core.emailer import email_configured
        if is_saas() and not email_configured():
            print("[!] NYXEL_MODE=saas but NYXEL_SMTP_HOST is not set: verification and "
                  "password-reset emails will only be printed to this console.")
    except Exception as e:
        print(f"[!] Warning: could not initialize auth database ({e}). "
              f"Login is unavailable until the database is reachable -- see "
              f"docker-compose.dev.yml. Only X-API-Key callers can use the API meanwhile.")
# API Key Authentication Setup
API_KEY_NAME = "X-API-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)


def _api_key_valid(supplied: Optional[str]) -> bool:
    expected_key = os.getenv("DBAS_API_KEY", "")
    return bool(expected_key) and bool(supplied) and hmac.compare_digest(supplied, expected_key)


def _session_user(dbas_session: Optional[str]):
    from core.auth.db import SessionLocal
    from core.auth.dependencies import user_from_session
    from sqlalchemy.exc import OperationalError
    if not dbas_session:
        return None
    db = SessionLocal()
    try:
        user = user_from_session(dbas_session, db)
        if user is not None:
            # Loaded now: the session closes before the route reads them.
            _ = user.workspace
        return user
    except OperationalError:
        raise HTTPException(status_code=503, detail="Auth database is unreachable; try again shortly.")
    finally:
        db.close()


def _not_authenticated() -> HTTPException:
    return HTTPException(status_code=401, detail="Not authenticated: log in, or send a valid X-API-Key header.")


def _api_key_principal():
    """The API key is the operator's automation credential; it acts in the
    default (oldest) workspace."""
    from core.auth.db import SessionLocal
    from core.auth.workspaces import Principal, default_workspace_id
    from sqlalchemy.exc import OperationalError
    db = SessionLocal()
    try:
        ws_id = default_workspace_id(db)
    except OperationalError:
        raise HTTPException(status_code=503, detail="Auth database is unreachable; try again shortly.")
    finally:
        db.close()
    if not ws_id:
        raise HTTPException(status_code=409, detail="Create the first account before using the API key.")
    return Principal(workspace_id=ws_id, user=None, role="admin")


def verify_api_key(
    api_key: Optional[str] = Depends(api_key_header),
    dbas_session: Optional[str] = Cookie(default=None),
):
    """Read access: a logged-in user (any role) or the DBAS_API_KEY header.
    Returns the caller's Principal (who, and which workspace).

    Always enforced. There is no unauthenticated mode -- the dashboard
    always has a login session, and automation/CLI callers use the key.
    The key is accepted only as a header: query strings end up in proxy
    access logs and browser history.
    """
    from core.auth.workspaces import Principal
    if _api_key_valid(api_key):
        return _api_key_principal()
    user = _session_user(dbas_session)
    if user:
        return Principal(workspace_id=user.workspace_id, user=user, role=user.role)
    raise _not_authenticated()


def require_scan_write_access(
    api_key: Optional[str] = Depends(api_key_header),
    dbas_session: Optional[str] = Cookie(default=None),
):
    """Write access (start/stop scans, uploads, suppressions): an admin or
    analyst session, or the DBAS_API_KEY header. The API key is a
    deployment-level secret for automation and is not role-restricted.
    In SaaS mode the user's email must be verified first."""
    from core.auth.workspaces import Principal
    from core.mode import is_saas
    if _api_key_valid(api_key):
        return _api_key_principal()
    user = _session_user(dbas_session)
    if not user:
        raise _not_authenticated()
    if user.role not in ("admin", "analyst"):
        raise HTTPException(
            status_code=403,
            detail="This action requires the admin or analyst role; your account is a viewer.")
    if is_saas() and user.email_verified_at is None:
        raise HTTPException(
            status_code=403,
            detail="Verify your email address first: open the link we emailed you, or resend it from the banner.")
    return Principal(workspace_id=user.workspace_id, user=user, role=user.role)


def is_production_mode() -> bool:
    """True once an operator has configured DBAS_API_KEY, i.e. opted into the
    production hardening path. Used to require an explicit scan_id (instead of
    silently falling back to "the latest scan") so concurrent callers can't see
    or interfere with each other's scans once auth is actually in effect."""
    return bool(os.getenv("DBAS_API_KEY", ""))


# Where uploaded codebase archives (Code Review / SAST scans) are extracted.
# Gitignored -- see .gitignore.
UPLOADS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)
MAX_UPLOAD_BYTES = 150 * 1024 * 1024  # 150MB
# The upload cap only bounds the compressed archive; a small zip can expand
# to fill the disk. These bound what extraction is allowed to produce.
MAX_EXTRACTED_BYTES = int(os.getenv("DBAS_MAX_EXTRACTED_MB", "1024")) * 1024 * 1024
MAX_ARCHIVE_FILES = 100_000
# Uploads stay on disk so Repositories can re-scan them; older ones are
# pruned. 0 keeps them forever.
UPLOAD_RETENTION_DAYS = int(os.getenv("DBAS_UPLOAD_RETENTION_DAYS", "30"))


# Written next to (not inside) each upload's codebase/ folder, so it's never
# part of what gets scanned. Records which workspace may scan the upload.
UPLOAD_OWNER_FILE = ".nyxel_owner"


def _mark_upload_owner(dest_dir: str, workspace_id: str) -> None:
    with open(os.path.join(dest_dir, UPLOAD_OWNER_FILE), "w") as f:
        f.write(workspace_id)


def _upload_workspace(target: str) -> Optional[str]:
    """Workspace that owns the upload containing `target`, or None for an
    upload made before ownership was recorded."""
    uploads_root = os.path.realpath(UPLOADS_DIR)
    rel = os.path.relpath(os.path.realpath(target), uploads_root)
    upload_id = rel.split(os.sep, 1)[0]
    try:
        with open(os.path.join(uploads_root, upload_id, UPLOAD_OWNER_FILE), "r") as f:
            return f.read().strip() or None
    except OSError:
        return None


def _prune_old_uploads() -> None:
    if UPLOAD_RETENTION_DAYS <= 0:
        return
    cutoff = time.time() - UPLOAD_RETENTION_DAYS * 86400
    in_use = {os.path.realpath(s.target) for s in scans.values() if s.status == "running" and s.target}
    for entry in os.listdir(UPLOADS_DIR):
        path = os.path.join(UPLOADS_DIR, entry)
        try:
            if not os.path.isdir(path) or os.path.getmtime(path) >= cutoff:
                continue
            if any(t == os.path.realpath(path) or t.startswith(os.path.realpath(path) + os.sep) for t in in_use):
                continue
            shutil.rmtree(path, ignore_errors=True)
        except OSError:
            continue


@app.post("/api/scan/upload-codebase")
@limiter.limit("10/minute")
async def upload_codebase(request: Request, file: UploadFile = File(...), principal=Depends(require_scan_write_access)):
    """Accepts a .zip of a codebase for a SAST (Code Review) scan and extracts
    it into a server-side directory the SAST modules can then point at --
    CodebaseScannerModule/SCAScannerModule only know how to scan a directory
    already on disk, there was no upload path before this."""
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip archives are supported.")

    upload_id = str(uuid.uuid4())
    dest_dir = os.path.join(UPLOADS_DIR, upload_id)
    os.makedirs(dest_dir, exist_ok=True)
    zip_path = os.path.join(dest_dir, "upload.zip")

    size = 0
    try:
        with open(zip_path, "wb") as f:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Archive exceeds the 150MB upload limit.")
                f.write(chunk)
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise

    extract_dir = os.path.join(dest_dir, "codebase")
    os.makedirs(extract_dir, exist_ok=True)
    abs_extract_dir = os.path.abspath(extract_dir)
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = zf.infolist()
            # zipfile never yields more than an entry's declared file_size,
            # so the declared sizes are a hard bound on what extractall writes.
            if len(members) > MAX_ARCHIVE_FILES:
                raise HTTPException(status_code=413, detail=f"Archive has more than {MAX_ARCHIVE_FILES} files.")
            if sum(m.file_size for m in members) > MAX_EXTRACTED_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Archive expands to more than {MAX_EXTRACTED_BYTES // (1024 * 1024)}MB.")
            for member in members:
                member_path = os.path.abspath(os.path.join(extract_dir, member.filename))
                if member_path != abs_extract_dir and not member_path.startswith(abs_extract_dir + os.sep):
                    raise HTTPException(status_code=400, detail="Archive contains an unsafe path and was rejected.")
                # Zip entries can encode a unix symlink in the upper 16 bits of
                # external_attr -- extracting one could create a symlink that
                # points outside extract_dir, defeating the check above.
                if stat.S_ISLNK(member.external_attr >> 16):
                    raise HTTPException(status_code=400, detail="Archive contains a symlink and was rejected.")
            zf.extractall(extract_dir)
    except zipfile.BadZipFile:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="That file isn't a valid zip archive.")
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    finally:
        if os.path.exists(zip_path):
            os.remove(zip_path)

    _mark_upload_owner(dest_dir, principal.workspace_id)
    _prune_old_uploads()
    return {"path": extract_dir, "filename": file.filename}


MAX_SPEC_BYTES = 5 * 1024 * 1024
SPEC_FILENAME = "openapi_spec.txt"


@app.post("/api/scan/upload-api-spec")
@limiter.limit("20/minute")
async def upload_api_spec(request: Request, file: UploadFile = File(...), principal=Depends(require_scan_write_access)):
    """Stores an OpenAPI/Swagger spec (JSON or YAML) for a web app pentest,
    so the scanners test every documented endpoint instead of only what the
    crawler finds. Returns an id to pass as openapi_spec_id; the scan never
    takes a server path or URL from the client."""
    from core.openapi_import import OpenAPIError, parse_spec_text, spec_to_pages
    raw = await file.read(MAX_SPEC_BYTES + 1)
    if len(raw) > MAX_SPEC_BYTES:
        raise HTTPException(status_code=413, detail="Spec files can be at most 5MB.")
    try:
        text = raw.decode("utf-8")
        spec = parse_spec_text(text)
        endpoint_count = len(spec_to_pages(spec, "https://example.invalid/"))
    except (UnicodeDecodeError, OpenAPIError) as e:
        raise HTTPException(status_code=400, detail=f"Couldn't read that spec: {e}")
    spec_id = str(uuid.uuid4())
    dest_dir = os.path.join(UPLOADS_DIR, spec_id)
    os.makedirs(dest_dir, exist_ok=True)
    with open(os.path.join(dest_dir, SPEC_FILENAME), "w", encoding="utf-8") as f:
        f.write(text)
    _mark_upload_owner(dest_dir, principal.workspace_id)
    _prune_old_uploads()
    title = (spec.get("info") or {}).get("title") if isinstance(spec.get("info"), dict) else None
    return {"spec_id": spec_id, "filename": file.filename, "title": title, "endpoint_count": endpoint_count}


def _resolve_spec_path(spec_id: str, principal) -> str:
    """The stored spec file for an id the caller's workspace uploaded."""
    try:
        uuid.UUID(spec_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid API spec id.")
    path = os.path.join(UPLOADS_DIR, spec_id, SPEC_FILENAME)
    if not os.path.isfile(path) or _upload_workspace(path) != principal.workspace_id:
        raise HTTPException(status_code=404, detail="API spec not found. Upload it again.")
    return path


class ImportGithubRepoRequest(BaseModel):
    full_name: str  # "owner/repo"
    branch: str = ""  # empty -> use the repo's default branch


@app.post("/api/scan/import-github-repo")
@limiter.limit("10/minute")
async def import_github_repo(request: Request, req: ImportGithubRepoRequest, principal=Depends(require_scan_write_access)):
    """Downloads a connected GitHub repo and extracts it into the exact
    same server-side directory shape /api/scan/upload-codebase produces,
    so the rest of the Code Review flow (CodebaseScannerModule,
    SCAScannerModule, re-scan-from-history) is identical either way --
    those modules only know how to scan a directory already on disk, they
    don't care whether it arrived via zip upload or a GitHub import."""
    from core.auth.models import GithubConnection
    from core.auth.db import SessionLocal
    from core.auth.dependencies import user_from_session
    import core.github_integration as gh

    db = SessionLocal()
    try:
        # Needs a person, not just the API key: the GitHub connection is per user.
        user = user_from_session(request.cookies.get(SESSION_COOKIE_NAME), db)
        if not user:
            raise HTTPException(status_code=401, detail="Not authenticated.")

        conn = db.query(GithubConnection).filter(GithubConnection.user_id == user.id).first()
        if not conn:
            raise HTTPException(status_code=400, detail="No GitHub installation connected — connect one in Settings first.")
        installation_id = conn.installation_id
    finally:
        db.close()

    try:
        # Minted fresh -- an installation token is short-lived (~1 hour)
        # and re-mintable on demand from the App's private key, so there's
        # no stored-token refresh bookkeeping needed here at all.
        installation_token = gh.get_installation_token(installation_id)
    except gh.GithubIntegrationError as e:
        raise HTTPException(status_code=400, detail=str(e))

    branch = req.branch
    if not branch:
        try:
            repos = gh.list_repos(installation_token, max_repos=500)
            match = next((r for r in repos if r["full_name"] == req.full_name), None)
            branch = match["default_branch"] if match else "main"
        except gh.GithubIntegrationError as e:
            raise HTTPException(status_code=502, detail=str(e))

    upload_id = str(uuid.uuid4())
    dest_dir = os.path.join(UPLOADS_DIR, upload_id)
    extract_dir = os.path.join(dest_dir, "codebase")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        gh.download_and_extract_repo(installation_token, req.full_name, branch, extract_dir)
    except gh.GithubIntegrationError as e:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(e))

    _mark_upload_owner(dest_dir, principal.workspace_id)
    _prune_old_uploads()
    display_name = f"{req.full_name}@{branch}"
    return {"path": extract_dir, "filename": display_name}


_PR_SEVERITY_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Info": "⚪"}


def _format_pr_comment(findings: list, scan_failed_reason: Optional[str] = None) -> str:
    """Markdown body for the automated PR review comment. One comment per
    scan run (see github_integration.post_pr_comment) rather than inline
    per-line annotations -- this reports what Code Review (SAST + SCA)
    found on the PR's head commit, same severity/CVSS data as the
    dashboard's own Findings page, not a separate judgment."""
    if scan_failed_reason:
        return (
            "## 🛡️ Nyxel Code Review\n\n"
            f"The automated scan on this PR's head commit couldn't complete: {scan_failed_reason}\n\n"
            "_No findings are reported below because the scan didn't finish — this is not a clean bill of health._"
        )
    if not findings:
        return (
            "## 🛡️ Nyxel Code Review\n\n"
            "No findings from static analysis or dependency auditing on this PR's head commit. "
            "This covers known-CVE dependencies and common code-level vulnerability patterns — "
            "it is not a substitute for a full dynamic assessment."
        )
    lines = [
        "## 🛡️ Nyxel Code Review",
        "",
        f"Found **{len(findings)}** finding(s) on this PR's head commit (static analysis + dependency audit):",
        "",
        "| | Finding | Severity | CVSS |",
        "|---|---|---|---|",
    ]
    for f in findings:
        sev = f.get("severity", "Info")
        emoji = _PR_SEVERITY_EMOJI.get(sev, "⚪")
        name = f.get("name", "Finding").replace("_", " ")
        score = f.get("cvss_score", 0.0)
        lines.append(f"| {emoji} | {name} | {sev} | {score} |")
    lines += [
        "",
        "Full details (steps to reproduce, remediation) are in the Nyxel dashboard's Findings page for this scan.",
    ]
    return "\n".join(lines)


@app.post("/api/integrations/github/webhook")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    Receives GitHub App webhook deliveries. Only 'pull_request' events with
    action in (opened, synchronize, reopened) trigger anything -- every
    other event type (and every other action on a pull_request, e.g.
    'closed') is acknowledged but ignored.

    GitHub expects a response within ~10s or it considers the delivery
    failed; the actual scan (which can run for minutes) is handed to a
    background task so this returns immediately. There is no scan-status
    callback to GitHub beyond the eventual PR comment -- if the background
    task itself crashes before posting, the PR simply gets no comment for
    that push, which is a silent failure visible only in this server's own
    logs. Acceptable for a v1: GitHub's own webhook delivery log (Settings
    -> the App -> Advanced) shows every delivery Nyxel received and can
    redeliver it, which is the operator's recovery path.
    """
    import core.github_integration as gh

    raw_body = await request.body()
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not gh.webhook_configured():
        # Not silently accepted: a webhook delivered to an unconfigured
        # server is a setup problem worth surfacing in GitHub's own
        # delivery log, not a 200 that hides it.
        raise HTTPException(status_code=501, detail="GITHUB_WEBHOOK_SECRET is not configured on this server.")
    if not gh.verify_webhook_signature(raw_body, signature):
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")

    event = request.headers.get("X-GitHub-Event", "")
    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Malformed JSON payload.")

    if event == "pull_request" and payload.get("action") in ("opened", "synchronize", "reopened"):
        background_tasks.add_task(_run_pr_review, payload)

    return {"ok": True}


async def _run_pr_review(payload: dict) -> None:
    """Background task: download the PR's head commit, run a Code Review
    (SAST + SCA) scan on it via the same pipeline the dashboard's 'New Scan'
    flow uses, then post the result as a PR comment."""
    import core.github_integration as gh
    from core.auth.models import GithubConnection
    from core.auth.db import SessionLocal

    try:
        installation_id = str(payload["installation"]["id"])
        full_name = payload["repository"]["full_name"]
        pr_number = payload["pull_request"]["number"]
        head_ref = payload["pull_request"]["head"]["ref"]
        head_sha = payload["pull_request"]["head"]["sha"]
    except (KeyError, TypeError):
        print("[!] PR Review webhook: malformed pull_request payload, ignoring.")
        return

    db = SessionLocal()
    try:
        # installation_id isn't unique-constrained (see GithubConnection's
        # docstring) -- if more than one Nyxel user connected the same
        # installation, the first one found stands in for "this
        # installation is connected"; which specific user is credited
        # doesn't affect the scan or the comment.
        conn = db.query(GithubConnection).filter(GithubConnection.installation_id == installation_id).first()
        # The PR scan belongs to the workspace of whoever connected the
        # installation.
        from core.auth.models import User
        owner = db.get(User, conn.user_id) if conn else None
        workspace_id = owner.workspace_id if owner else None
        owner_id = owner.id if owner else None
    finally:
        db.close()
    if not conn or not workspace_id:
        print(f"[!] PR Review webhook: installation {installation_id} isn't connected to any Nyxel user, ignoring.")
        return

    try:
        installation_token = gh.get_installation_token(installation_id)
    except gh.GithubIntegrationError as e:
        print(f"[!] PR Review webhook: couldn't mint installation token for {full_name}#{pr_number}: {e}")
        return

    upload_id = str(uuid.uuid4())
    dest_dir = os.path.join(UPLOADS_DIR, upload_id)
    extract_dir = os.path.join(dest_dir, "codebase")
    os.makedirs(extract_dir, exist_ok=True)
    _mark_upload_owner(dest_dir, workspace_id)

    # Each push to a PR triggers one of these; without the same cap
    # /api/scan/start enforces, a burst of pushes runs unbounded parallel scans.
    max_scans = int(os.getenv("DBAS_MAX_SCANS", "3"))
    if sum(1 for s in scans.values() if s.status == "running") >= max_scans:
        shutil.rmtree(dest_dir, ignore_errors=True)
        try:
            gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment(
                [], scan_failed_reason="the scanner is at maximum concurrent capacity; push again to retry"))
        except gh.GithubIntegrationError:
            pass
        return

    try:
        gh.download_and_extract_repo(installation_token, full_name, head_ref, extract_dir, commit_sha=head_sha)
    except gh.GithubIntegrationError as e:
        shutil.rmtree(dest_dir, ignore_errors=True)
        try:
            gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment([], scan_failed_reason=str(e)))
        except gh.GithubIntegrationError:
            pass
        return

    scan_id = str(uuid.uuid4())
    from core import billing
    db = SessionLocal()
    try:
        pr_credits = billing.charge_scan(db, workspace_id, scan_id, "SAST", owner_id)
    except billing.InsufficientCredits as e:
        shutil.rmtree(dest_dir, ignore_errors=True)
        try:
            gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment([], scan_failed_reason=str(e)))
        except gh.GithubIntegrationError:
            pass
        return
    finally:
        db.close()
    scans[scan_id] = ScanState(scan_id=scan_id)
    scans[scan_id].credits_charged = pr_credits
    scans[scan_id].target = extract_dir
    scans[scan_id].operator = f"GitHub PR #{pr_number}"
    scans[scan_id].scope = f"{full_name}@{head_ref}"
    scans[scan_id].workspace_id = workspace_id
    scans[scan_id].created_by_id = owner_id
    scans[scan_id].scan_type = "SAST"
    req = ScanStartRequest(
        target=extract_dir, scan_mode="SAST",
        modules=["Codebase Scanner", "SCA Dependency Scanner"],
        codebase_filename=f"{full_name}#{pr_number}@{head_ref}",
    )
    await run_scan_task(req, scan_id)

    state = scans.get(scan_id)
    if not state or state.status != "completed":
        error = state.error if state else "scan state was lost"
        try:
            gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment([], scan_failed_reason=str(error)))
        except gh.GithubIntegrationError as e:
            print(f"[!] PR Review webhook: scan failed AND comment post failed for {full_name}#{pr_number}: {e}")
        return

    # Read the grouped findings back from the report this scan just wrote --
    # same source /api/scan/history/{scan_id} itself reads from, so the PR
    # comment and the dashboard never disagree about what this scan found.
    findings = []
    try:
        entry = _history_entry(scan_id)
        if entry:
            findings = entry.get("findings", [])
    except Exception as e:
        print(f"[!] PR Review webhook: couldn't read back findings for {full_name}#{pr_number}: {e}")

    try:
        gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment(findings))
    except gh.GithubIntegrationError as e:
        print(f"[!] PR Review webhook: comment post failed for {full_name}#{pr_number}: {e}")


# Active scan state


class ScanState:
    def __init__(self, scan_id: str = ""):
        self.scan_id = scan_id
        self.target = ""
        self.status = "idle"  # idle, running, completed, failed, stopped
        self.progress = 0
        self.findings = []
        self.modules = []  # List of module statuses
        self.logs = []
        self.start_time = 0
        self.duration = 0
        self.active_engine = None
        self.active_task = None
        self.error = None
        # The original uploaded filename / "owner/repo@branch" for a Code
        # Review (SAST) scan -- `target` is the server-extracted upload
        # path (uploads/<uuid>/codebase), meaningless to a human. Was
        # already threaded through into the completed report's metadata
        # (see run_scan_task's config dict below), but never stored here,
        # so the LIVE scan view (GET /api/scan/status, while a scan is
        # still running) had no way to show it and fell back to the raw
        # path -- confirmed by the user seeing exactly that on a live scan.
        self.codebase_filename = None
        self.operator = "Nyxel UI"
        self.scope = "Full Scan"
        self.intelligent_mode = False
        self.authorization = None
        # Owner: only this workspace can see or control the scan.
        self.workspace_id = None
        self.created_by_id = None
        self.scan_type = None
        self.credits_charged = 0  # refunded if the scan fails on our side
        self.openapi_spec_path = None  # validated in start_scan
        # Queue: a scan waits as "queued" until the dispatcher has a free slot.
        self.queued_at = 0.0
        self.pending_req = None

        # Dynamic stats
        self.requests_count = 0
        self.endpoints_count = 0
        self.atk_success_rate = 0
        self.defense_trigger_rate = 0
        self.break_points = 0
        self.avg_latency = 0
        self.throughput = 0
        self.eta = "—"

        # PoC and remediation data (populated after scan completes)
        self.poc_data = {}
        self.remediation_data = []


# Session-isolated scan state registry
scans: Dict[str, ScanState] = {}
default_scan_state = ScanState()
log_capture_lock = asyncio.Lock()

# Which scan a given async task / thread's output belongs to. contextvars
# propagate per-asyncio-Task automatically, and we explicitly carry them into
# worker threads (see orchestrator._run_module_async) so concurrent scans
# (DBAS_MAX_SCANS > 1) never cross-write each other's logs. This replaces an
# earlier approach that repeatedly swapped the *process-global* sys.stdout
# per scan, which silently corrupted/interleaved logs for any scan still
# running when another one finished.
current_scan_id: contextvars.ContextVar = contextvars.ContextVar(
    "current_scan_id", default=None)


class LiveLogger:
    """Single, permanently-installed stdout replacement. Routes each write to
    whichever scan is "current" in this context (see current_scan_id above),
    rather than being tied to one scan_id for its lifetime."""

    def __init__(self, original_stdout):
        self.original_stdout = original_stdout

    def write(self, message):
        self.original_stdout.write(message)
        self.original_stdout.flush()
        if message.strip():
            scan_id = current_scan_id.get()
            target_state = scans.get(scan_id) if scan_id else None
            if target_state:
                target_state.logs.append(message.strip())
                if len(target_state.logs) > 1000:
                    target_state.logs.pop(0)

    def flush(self):
        self.original_stdout.flush()


# Install once at import time; never swapped per-scan.
sys.stdout = LiveLogger(sys.stdout)


def get_current_scan_state(scan_id: Optional[str], principal) -> ScanState:
    """The caller's scan. Another workspace's scan id is reported as
    unknown, exactly like a nonexistent one.

    In dev mode (no DBAS_API_KEY configured) this falls back to the
    workspace's latest scan when scan_id is omitted, for convenience on a
    trusted single-user machine. Once DBAS_API_KEY is set (production
    mode), that fallback is disabled and an explicit scan_id is required.
    """
    if scan_id:
        state = scans.get(scan_id)
        if state is None or state.workspace_id != principal.workspace_id:
            raise HTTPException(status_code=404, detail=f"Unknown scan_id: {scan_id}")
        return state
    if is_production_mode():
        raise HTTPException(
            status_code=400,
            detail="scan_id is required when DBAS_API_KEY is configured.")
    own = [st for st in scans.values() if st.workspace_id == principal.workspace_id]
    if own:
        return own[-1]
    return default_scan_state


def _history_entry(scan_id: str) -> Optional[dict]:
    """A finished scan's history entry, from its scan_records row."""
    from core.auth.db import SessionLocal
    from core.auth.models import ScanRecord
    db = SessionLocal()
    try:
        record = db.get(ScanRecord, scan_id)
        return record.entry if record else None
    finally:
        db.close()


def _workspace_history(principal) -> list:
    from core.auth.db import SessionLocal
    from core.auth.workspaces import workspace_history
    db = SessionLocal()
    try:
        return workspace_history(db, principal.workspace_id)
    finally:
        db.close()


def _record_finished_scan(state: "ScanState") -> None:
    """Files the scan's history entry under its workspace. Never raises: a
    bookkeeping failure must not turn a completed scan into a failed one."""
    if not state.workspace_id:
        return
    from core.auth.db import SessionLocal
    from core.auth.workspaces import record_scan
    db = SessionLocal()
    try:
        record_scan(db, state.scan_id, state.workspace_id, state.created_by_id, state.scan_type)
    except Exception as e:
        print(f"[!] Could not record scan {state.scan_id} under its workspace: {e}")
    finally:
        db.close()


# ── Scan queue ─────────────────────────────────────────────────────────────
# Scans start as "queued" and the dispatcher launches them when a slot is
# free: at most DBAS_MAX_SCANS at once, and at most
# NYXEL_MAX_SCANS_PER_WORKSPACE per workspace (1 by default in SaaS mode),
# oldest first. Each scan also has an overall time limit. Every state change
# is mirrored to the scan_jobs table so a restart can resume the queue and
# refund scans it interrupted.

def _utcnow():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def _max_scans() -> int:
    return int(os.getenv("DBAS_MAX_SCANS", "3"))


def _per_workspace_limit() -> int:
    from core.mode import is_saas
    return int(os.getenv("NYXEL_MAX_SCANS_PER_WORKSPACE", "1" if is_saas() else "0"))


def _max_queued_per_workspace() -> int:
    return int(os.getenv("NYXEL_MAX_QUEUED_PER_WORKSPACE", "5"))


def _max_scan_seconds() -> int:
    return int(os.getenv("NYXEL_MAX_SCAN_MINUTES", "180")) * 60


def _job_update(scan_id: str, **fields) -> None:
    """Mirrors a scan's state to its scan_jobs row. Never raises."""
    from core.auth.db import SessionLocal
    from core.auth.models import ScanJob
    db = SessionLocal()
    try:
        job = db.get(ScanJob, scan_id)
        if job is not None:
            for key, value in fields.items():
                setattr(job, key, value)
            db.commit()
    except Exception as e:
        print(f"[!] Could not update scan job {scan_id}: {e}")
    finally:
        db.close()


def _persist_new_job(state: "ScanState", req: "ScanStartRequest") -> None:
    import dataclasses
    from core.auth.db import SessionLocal
    from core.auth.models import ScanJob
    db = SessionLocal()
    try:
        db.add(ScanJob(
            id=state.scan_id, workspace_id=state.workspace_id, created_by_id=state.created_by_id,
            operator=state.operator, scan_type=state.scan_type,
            target=req.codebase_filename or req.target, status="queued",
            request=req.model_dump_json(),
            authorization=json.dumps(dataclasses.asdict(state.authorization)) if state.authorization else None,
            openapi_spec_path=state.openapi_spec_path, credits_charged=state.credits_charged,
        ))
        db.commit()
    except Exception as e:
        # The scan still runs; it just can't be resumed after a restart.
        print(f"[!] Could not record scan job {state.scan_id}: {e}")
    finally:
        db.close()


def _dispatch() -> None:
    """Starts queued scans while there's room. Called whenever a scan is
    queued or finishes, and at startup."""
    running = [st for st in scans.values() if st.status == "running"]
    free = _max_scans() - len(running)
    if free <= 0:
        return
    per_ws = _per_workspace_limit()
    running_by_ws = {}
    for st in running:
        running_by_ws[st.workspace_id] = running_by_ws.get(st.workspace_id, 0) + 1
    queued = sorted((st for st in scans.values() if st.status == "queued" and st.pending_req is not None),
                    key=lambda st: st.queued_at)
    for st in queued:
        if free <= 0:
            break
        if per_ws and running_by_ws.get(st.workspace_id, 0) >= per_ws:
            continue
        req, st.pending_req = st.pending_req, None
        st.status = "running"
        # The runner is bound now, not looked up when the task first runs.
        st.active_task = asyncio.create_task(_run_job(req, st.scan_id, run_scan_task))
        running_by_ws[st.workspace_id] = running_by_ws.get(st.workspace_id, 0) + 1
        free -= 1
        # Credentials in the stored request aren't needed once it's running.
        _job_update(st.scan_id, status="running", started_at=_utcnow(), request=None, authorization=None)


def _queue_position(state: "ScanState") -> Optional[int]:
    if state.status != "queued":
        return None
    ahead = [st for st in scans.values() if st.status == "queued" and st.queued_at < state.queued_at]
    return len(ahead) + 1


async def _run_job(req: "ScanStartRequest", scan_id: str, runner) -> None:
    state = scans.get(scan_id)
    try:
        await asyncio.wait_for(runner(req, scan_id), timeout=_max_scan_seconds())
    except asyncio.TimeoutError:
        if state is not None:
            minutes = _max_scan_seconds() // 60
            state.status = "failed"
            state.error = f"The scan exceeded the {minutes}-minute limit and was stopped."
            state.logs.append(f"[!] {state.error}")
            await asyncio.to_thread(_refund_failed_scan, state)
    except asyncio.CancelledError:
        pass  # stopped by the user (stop_scan already set the status)
    finally:
        if state is not None:
            final = state.status if state.status in ("completed", "failed", "stopped") else "failed"
            state.status = final  # never leave a finished scan holding a slot
            await asyncio.to_thread(_job_update, scan_id, status=final, finished_at=_utcnow(),
                                    error=(state.error or None) and str(state.error)[:500])
        _dispatch()


def _stop_workspace_scans(workspace_id: str) -> int:
    """Suspension: drop the workspace's queued scans and stop running ones."""
    stopped = 0
    for st in list(scans.values()):
        if st.workspace_id != workspace_id:
            continue
        if st.status == "queued":
            st.status, st.pending_req = "stopped", None
            st.logs.append("[-] Cancelled: workspace suspended.")
            _job_update(st.scan_id, status="stopped", finished_at=_utcnow(), request=None, authorization=None)
            stopped += 1
        elif st.status == "running":
            st.status = "stopped"
            st.logs.append("[-] Stopped: workspace suspended.")
            if st.active_task and not st.active_task.done():
                st.active_task.cancel()
            stopped += 1
    return stopped


app.state.on_workspace_suspended = _stop_workspace_scans


def _crawler_browser_installed() -> Optional[bool]:
    """Whether the Chromium build this Playwright version needs is on disk,
    read from Playwright's own manifest (no browser is launched). None if
    it can't be determined."""
    try:
        import playwright
        manifest = os.path.join(os.path.dirname(playwright.__file__), "driver", "package", "browsers.json")
        with open(manifest) as f:
            browsers = {b["name"]: b["revision"] for b in json.load(f)["browsers"]}
    except Exception:
        return None
    root = os.getenv("PLAYWRIGHT_BROWSERS_PATH")
    if not root or root == "0":
        if sys.platform == "darwin":
            root = os.path.expanduser("~/Library/Caches/ms-playwright")
        elif sys.platform.startswith("win"):
            root = os.path.join(os.getenv("LOCALAPPDATA", ""), "ms-playwright")
        else:
            root = os.path.expanduser("~/.cache/ms-playwright")
    candidates = [f"chromium_headless_shell-{browsers.get('chromium-headless-shell')}",
                  f"chromium-{browsers.get('chromium')}"]
    return any(os.path.isdir(os.path.join(root, c)) for c in candidates)


def _check_crawler_browser() -> None:
    """The crawler and Bot Detection Evaluator drive Playwright's Chromium.
    When it's missing (e.g. after a Playwright upgrade or a cleared cache)
    they fail on every scan, so say so at startup instead of letting scans
    quietly test only their start URL."""
    if _crawler_browser_installed() is False:
        print("[!] Playwright's Chromium browser is missing: the crawler and Bot Detection Evaluator "
              "can't run, so web scans will only test their start URL. Install it with:\n"
              "    .venv/bin/python -m playwright install chromium")


@app.on_event("startup")
async def _warn_if_crawler_browser_missing():
    asyncio.get_running_loop().run_in_executor(None, _check_crawler_browser)


@app.on_event("startup")
async def _recover_scan_jobs():
    """After a restart: scans that were running are gone (refund them), and
    queued scans are put back in the queue."""
    from core.auth.db import SessionLocal
    from core.auth.models import ScanJob
    from core.authorization import AuthorizationRecord
    try:
        db = SessionLocal()
    except Exception:
        return
    try:
        interrupted = db.query(ScanJob).filter(ScanJob.status == "running").all()
        for job in interrupted:
            job.status = "interrupted"
            job.finished_at = _utcnow()
            job.error = "The server restarted while this scan was running."
            job.request = None
            job.authorization = None
        db.commit()
        for job in interrupted:
            if job.credits_charged:
                stub = ScanState(scan_id=job.id)
                stub.workspace_id, stub.credits_charged = job.workspace_id, job.credits_charged
                _refund_failed_scan(stub, reason="Interrupted by a server restart")
        if interrupted:
            print(f"[*] {len(interrupted)} scan(s) were interrupted by the restart; credits refunded.")

        resumed = 0
        for job in db.query(ScanJob).filter(ScanJob.status == "queued").order_by(ScanJob.created_at).all():
            try:
                req = ScanStartRequest.model_validate_json(job.request or "")
            except Exception:
                job.status, job.error = "failed", "Could not restore the queued scan after a restart."
                continue
            st = ScanState(scan_id=job.id)
            st.status, st.pending_req = "queued", req
            st.queued_at = job.created_at.timestamp() if job.created_at else time.time()
            st.target, st.intelligent_mode = req.target, req.intelligent_mode
            st.workspace_id, st.created_by_id = job.workspace_id, job.created_by_id
            st.scan_type, st.operator = job.scan_type, job.operator or "Nyxel UI"
            st.credits_charged, st.openapi_spec_path = job.credits_charged, job.openapi_spec_path
            if job.authorization:
                st.authorization = AuthorizationRecord(**json.loads(job.authorization))
            st.logs = ["[*] Queued (restored after a server restart)..."]
            scans[job.id] = st
            resumed += 1
        db.commit()
        if resumed:
            print(f"[*] Restored {resumed} queued scan(s).")
    except Exception as e:
        print(f"[!] Scan queue recovery failed: {e}")
    finally:
        db.close()
    _dispatch()


# Web app pentest depths. Quick covers the highest-yield checks; Standard
# adds everything except the heavy attack simulations (brute force, bot and
# load behaviour), which are slow and noisy against production; Deep runs
# all of it with a bigger crawl.
_HEAVY_DAST_MODULES = {
    "Credential Stuffing Tester", "Dictionary Attack", "Rainbow Table Attack",
    "Bot Detection Evaluator", "Distributed Attack Assessor", "Fairness Under Pressure",
    "Web Scraping Assessor",
}
_QUICK_DAST_MODULES = [
    "SQL Injection Scanner", "XSS Scanner", "SSTI Tester", "Command Injection Tester",
    "SSRF Tester", "LFI Tester", "Open Redirect Checker", "CORS Misconfiguration Checker",
    "JWT Tester", "Session Security Tester", "IDOR Tester", "API Data Exposure Tester",
]
_ALL_DAST_MODULES = [
    "Automated Reconnaissance", "SQL Injection Scanner", "XSS Scanner", "SSTI Tester",
    "Command Injection Tester", "NoSQL Injection Tester", "LDAP Injection Tester",
    "XPath Injection Tester", "XXE Tester", "SSRF Tester", "LFI Tester", "File Upload Tester",
    "Open Redirect Checker", "CORS Misconfiguration Checker", "HTTP Smuggling Tester",
    "JWT Tester", "Session Security Tester", "Weak Randomness Tester", "IDOR Tester",
    "Privilege Escalation Tester", "API Data Exposure Tester", "API Abuse Tester",
    "Credential Stuffing Tester", "Dictionary Attack", "Rainbow Table Attack",
    "Bot Detection Evaluator", "Distributed Attack Assessor", "Fairness Under Pressure",
    "Web Scraping Assessor", "Nuclei Scanner",
]
SCAN_DEPTHS = {
    "quick": {
        "label": "Quick",
        "description": "The highest-impact checks (injection, SSRF, file access, auth and session flaws) on a small crawl. Minutes, not hours.",
        "modules": _QUICK_DAST_MODULES,
        "max_pages": 15,
    },
    "standard": {
        "label": "Standard",
        "description": "Every vulnerability check. Skips brute-force and bot/load simulations, which are slow and noisy on production.",
        "modules": [m for m in _ALL_DAST_MODULES if m not in _HEAVY_DAST_MODULES],
        "max_pages": 40,
    },
    "deep": {
        "label": "Deep",
        "description": "Everything, including credential brute force, bot detection and distributed-attack simulation, on a larger crawl.",
        "modules": _ALL_DAST_MODULES,
        "max_pages": 120,
    },
}


@app.get("/api/scan/depths")
def get_scan_depths(_=Depends(verify_api_key)):
    return SCAN_DEPTHS


def _resolve_web_scheme(target: str) -> str:
    """A web target typed without a scheme (e.g. "example.com") needs one. Try
    HTTPS first, fall back to HTTP if HTTPS can't connect — expired/invalid
    certs are IGNORED (a broken cert is a finding, not a reason to skip the
    scan). Returns the original string unchanged if it already has a scheme."""
    if urlparse(target).scheme:
        return target
    import requests as _rq
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            _rq.get(url, timeout=12, verify=False, allow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0"})
            return url
        except _rq.exceptions.SSLError:
            return url  # reachable over TLS, just a bad cert — scan it anyway
        except _rq.RequestException:
            continue
    return f"https://{target}"  # nothing answered; default and let modules report it


def _is_lab_target_for(host: str, principal) -> bool:
    from core.target_policy import lab_target_allowed
    from core.auth.db import SessionLocal
    from core.auth.workspaces import default_workspace_id
    db = SessionLocal()
    try:
        is_default = principal.workspace_id == default_workspace_id(db)
    finally:
        db.close()
    return lab_target_allowed(host, principal.role, is_default)


@app.get("/api/scan/lab-targets")
def get_lab_targets(principal=Depends(verify_api_key)):
    """Lab targets this caller may scan without domain verification."""
    from core.target_policy import lab_targets
    return {"hosts": [h for h in lab_targets() if _is_lab_target_for(h, principal)]}


_HEADER_NAME_RE = __import__("re").compile(r"^[A-Za-z0-9-]{1,64}$")
_RESERVED_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "cookie", "authorization"}


def _validate_extra_headers(headers: Dict[str, str]) -> None:
    """Custom scan headers: a handful, plain names, single-line values.
    Cookies and auth go through their own fields (session cookie, JWT)."""
    if len(headers) > 5:
        raise HTTPException(status_code=400, detail="At most 5 custom headers.")
    for name, value in headers.items():
        if not _HEADER_NAME_RE.match(name or ""):
            raise HTTPException(status_code=400, detail=f"Invalid header name: {name!r}.")
        if name.lower() in _RESERVED_HEADERS:
            raise HTTPException(status_code=400, detail=f"{name} can't be set as a custom header.")
        if not isinstance(value, str) or len(value) > 512 or "\r" in value or "\n" in value:
            raise HTTPException(status_code=400, detail=f"Invalid value for header {name}.")


def _scan_headers_for(req: "ScanStartRequest", workspace_id: Optional[str]) -> Dict[str, str]:
    """Headers a web/network scan sends to its target."""
    headers = dict(req.extra_headers or {})
    if req.use_scan_header and workspace_id:
        from core.auth.db import SessionLocal
        from core.auth.workspaces import SCAN_HEADER_NAME, scan_header_secret
        db = SessionLocal()
        try:
            headers.setdefault(SCAN_HEADER_NAME, scan_header_secret(db, workspace_id))
        except Exception as e:
            print(f"[!] Could not load the scanner header: {e}")
        finally:
            db.close()
    return headers


class ScanStartRequest(BaseModel):
    target: str
    username: str = "testuser"
    password: str = "testpass"
    protected_url: str = ""
    logout_url: str = ""
    intelligent_mode: bool = True
    scan_mode: str = "DAST"
    modules: List[str] = ["all"]
    threads: int = 50
    delay_ms: int = 120
    timeout_s: int = 30
    proxy_rotation: bool = False
    # Engagement authorization — same requirement cli.py enforces for a
    # command-line scan. Without this, the dashboard (the tool's primary,
    # README-documented way to run a scan) could launch real attack traffic
    # against any target with zero record of who authorized it or under
    # what scope, which defeats the whole point of the audit-log feature.
    authorization_path: Optional[str] = None
    confirm_authorized: Optional[str] = None
    # Advanced auth/testing inputs — same config keys cli.py's equivalent
    # flags (--session-cookie, --secondary-session-cookie, --jwt-token,
    # --jwt-cookie-name, --ssrf-callback-url) already wire through to the
    # scan modules. These were previously CLI-only not because the modules
    # needed anything different, but because the API request model and
    # run_scan_task's config dict never passed them along.
    session_cookie: str = ""
    secondary_session_cookie: str = ""
    jwt_token: str = ""
    jwt_cookie_name: str = ""
    ssrf_callback_url: str = ""
    # The original uploaded filename for a Code Review (SAST) scan -- target
    # is the server-extracted path (e.g. uploads/<uuid>/codebase), which
    # isn't something a person recognizes. Purely cosmetic (history display
    # only); never used for anything path/security-sensitive.
    codebase_filename: Optional[str] = None
    # Opt-in AI second-opinion review of each finding (core/llm_validator.py)
    # -- previously CLI-only (--llm-validate), so the web dashboard, the
    # primary way anyone actually runs a scan, got none of this benefit.
    # Deliberately no llm_api_key field here: the key stays server-side
    # (ANTHROPIC_API_KEY/GROQ_API_KEY env vars, same as cli.py's fallback),
    # never typed into a web form and sent over the wire.
    llm_validate: bool = False
    llm_provider: str = "anthropic"
    llm_model: str = ""
    # From /api/scan/upload-api-spec. Web app pentests only.
    openapi_spec_id: Optional[str] = None
    # Send this workspace's X-Nyxel-Scan header (see the Domains page) to
    # the target, so a CDN/WAF rule can let the scan past bot protection.
    use_scan_header: bool = True
    # Extra headers for every request to the target, e.g. Vercel's
    # x-vercel-protection-bypass for a protected preview deployment.
    extra_headers: Dict[str, str] = {}
    # quick | standard | deep (see SCAN_DEPTHS). When set, it decides the
    # module list and crawl size for a web app pentest; otherwise `modules`
    # is used as given (CLI/API callers).
    scan_depth: Optional[str] = None


async def run_scan_task(req: ScanStartRequest, scan_id: str):
    # Tag this task's context (and, via orchestrator, the worker threads it
    # spawns) so the global LiveLogger routes output to the right scan even
    # when other scans are running concurrently.
    current_scan_id.set(scan_id)
    target_state = scans.get(scan_id)
    if not target_state:
        return
    target_state.status = "running"
    target_state.progress = 5
    target_state.logs = ["[*] Initializing scan pipeline..."]
    target_state.findings = []
    target_state.start_time = time.time()
    target_state.codebase_filename = req.codebase_filename
    is_network_target = not (req.scan_mode in ("SAST", "CONTAINER") or os.path.isdir(req.target))
    if is_network_target and req.scan_mode != "NETWORK":
        resolved = await asyncio.to_thread(_resolve_web_scheme, req.target)
        if resolved != req.target:
            req.target = resolved
            target_state.target = resolved
            target_state.logs.append(f"[*] Using {resolved}")
    extra_headers = (await asyncio.to_thread(_scan_headers_for, req, target_state.workspace_id)
                     if is_network_target else {})
    from core import scan_headers
    headers_token = scan_headers.activate(req.target, extra_headers)
    try:
        await _run_scan_body(req, scan_id, target_state, extra_headers)
    finally:
        scan_headers.deactivate(headers_token)


async def _run_scan_body(req: "ScanStartRequest", scan_id: str, target_state: "ScanState",
                         extra_headers: Dict[str, str]):
    config = {
        "extra_headers": extra_headers,
        "scan_header_used": bool(extra_headers),
        "username": req.username,
        "password": req.password,
        "protected_url": req.protected_url,
        "logout_url": req.logout_url,
        "fast_mode": True,  # Fast mode for UI responsiveness
        "intelligent_mode": req.intelligent_mode,
        "min_recon_confidence": 1,
        "operator": target_state.operator,
        "scope": target_state.scope,
        "authorization": target_state.authorization,
        "session_cookie": req.session_cookie,
        "secondary_session_cookie": req.secondary_session_cookie,
        "jwt_token": req.jwt_token,
        "jwt_cookie_name": req.jwt_cookie_name,
        "ssrf_callback_url": req.ssrf_callback_url,
        "codebase_filename": req.codebase_filename,
        # Self-verified from the path, not trusted from the client -- tells
        # SCAScannerModule this target is a server-extracted upload (see
        # /api/scan/upload-codebase) so it never walks above the extraction
        # root looking for a "real project root" manifest, which would
        # otherwise read Nyxel's own directory tree.
        "is_uploaded_codebase": os.path.abspath(req.target).startswith(os.path.abspath(UPLOADS_DIR) + os.sep),
        # Lets the saved history_db.json entry reuse this same REST-level
        # scan_id — see orchestrator.py/report_manager.py for why that
        # matters for GET /api/scan/history/{scan_id} after the scan finishes.
        "dashboard_scan_id": scan_id,
        # Suppressions are per workspace: one customer dismissing a finding
        # must not hide it from another customer scanning the same target.
        "workspace_id": target_state.workspace_id,
        "openapi_spec": target_state.openapi_spec_path or "",
        # Crawl size follows the chosen depth (Apex Collector's default is 40).
        **({"max_pages": SCAN_DEPTHS[req.scan_depth]["max_pages"]} if req.scan_depth in SCAN_DEPTHS else {}),
        "llm_validate": req.llm_validate,
        "llm_provider": req.llm_provider,
        "llm_model": req.llm_model or None,
    }
    try:
        engine = NyxelEngine(target=req.target, config=config)
        target_state.active_engine = engine
        mods = req.modules
        is_codebase = req.scan_mode == "SAST" or os.path.isdir(req.target)

        if req.scan_mode == "CONTAINER":
            from modules.container_scanner import ContainerScannerModule
            engine.register_module(ContainerScannerModule(req.target, config))
            target_state.modules = [{"name": "Container Scanner", "status": "Running", "progress": 0}]
        elif req.scan_mode == "NETWORK":
            from modules.network_scanner import NetworkScannerModule
            engine.register_module(NetworkScannerModule(req.target, config))
            target_state.modules = [{"name": "Network Scanner", "status": "Running", "progress": 0}]
        elif is_codebase:
            from modules.codebase_scanner import CodebaseScannerModule
            from modules.sca_scanner import SCAScannerModule
            sast_map = {
                "Codebase Scanner": CodebaseScannerModule,
                "SCA Dependency Scanner": SCAScannerModule,
                "Semgrep Analysis": CodebaseScannerModule,
                "Secret Scanner": CodebaseScannerModule,
                "YAML Rules Engine": CodebaseScannerModule,
                "Triage Manager": SCAScannerModule,
            }
            # Deduplicate: multiple UI names can map to the same module class
            registered_classes = set()
            selected_sast = []
            for name in mods:
                cls = sast_map.get(name)
                if cls and cls not in registered_classes:
                    engine.register_module(cls(req.target, config))
                    registered_classes.add(cls)
                selected_sast.append({"name": name, "status": "Queued", "progress": 0})
            if selected_sast:
                selected_sast[0]["status"] = "Running"
            target_state.modules = selected_sast
        else:
            from modules.apex_collector_wrapper import ApexCollectorModule
            from modules.bot_evaluator_wrapper import BotEvaluatorModule
            from modules.api_abuse_tester import APIAbuseTesterModule
            from modules.fairness_tester import FairnessTesterModule
            from modules.session_auditor import SessionAuditorModule
            from modules.credential_stuffer_wrapper import CredentialStufferWrapperModule
            from modules.dictionary_attack_wrapper import DictionaryAttackWrapperModule
            from modules.rainbow_tester import RainbowTesterModule
            from modules.sqli_scanner import SQLiScannerModule
            from modules.xss_scanner import XSSScannerModule
            from modules.idor_tester import IDORTesterModule
            from modules.privilege_escalation_tester import PrivilegeEscalationTesterModule
            from modules.api_data_exposure_tester import APIDataExposureTesterModule
            from modules.open_redirect_checker import OpenRedirectCheckerModule
            from modules.cors_checker import CORSCheckerModule
            from modules.ssrf_tester import SSRFTesterModule
            from modules.lfi_tester import LFITesterModule
            from modules.jwt_tester import JWTTesterModule
            from modules.cmdi_tester import CommandInjectionTesterModule
            from modules.ldap_injection_tester import LDAPInjectionTesterModule
            from modules.xpath_injection_tester import XPathInjectionTesterModule
            from modules.ssti_tester import SSTITesterModule
            from modules.xxe_tester import XXETesterModule
            from modules.nosql_injection_tester import NoSQLInjectionTesterModule
            from modules.nuclei_scanner import NucleiScannerModule
            from modules.weak_randomness_tester import WeakRandomnessTesterModule
            from modules.file_upload_tester import FileUploadTesterModule
            from modules.smuggling_tester import SmugglingTesterModule
            from modules.distributed_attack_assessor import DistributedAttackAssessorModule
            from modules.remediation_validator import RemediationValidatorModule
            # IMPORTANT: every key here must run the module it claims to run.
            # A prior version of this map silently ran an unrelated module for
            # several UI labels (e.g. "Remediation Validator" ran the XSS
            # scanner) which corrupted report integrity. Do not add an entry
            # here unless the mapped module genuinely implements that
            # capability — see dast_not_implemented / dast_always_on below
            # for anything that doesn't have a real implementation yet.
            dast_map = {
                "Credential Stuffing Tester": CredentialStufferWrapperModule,
                "Web Scraping Assessor": ApexCollectorModule,
                "API Abuse Tester": APIAbuseTesterModule,
                "Bot Detection Evaluator": BotEvaluatorModule,
                "Session Security Tester": SessionAuditorModule,
                "Fairness Under Pressure": FairnessTesterModule,
                "Automated Reconnaissance": ApexCollectorModule,
                # SQLi/XSS/Open Redirect/Dictionary Attack/Rainbow Table are
                # legitimate modules in their own right, exposed under their
                # own real names rather than borrowed by mismatched labels:
                "SQL Injection Scanner": SQLiScannerModule,
                "XSS Scanner": XSSScannerModule,
                "IDOR Tester": IDORTesterModule,
                "Privilege Escalation Tester": PrivilegeEscalationTesterModule,
                "API Data Exposure Tester": APIDataExposureTesterModule,
                "Open Redirect Checker": OpenRedirectCheckerModule,
                "CORS Misconfiguration Checker": CORSCheckerModule,
                "SSRF Tester": SSRFTesterModule,
                "LFI Tester": LFITesterModule,
                "JWT Tester": JWTTesterModule,
                "Command Injection Tester": CommandInjectionTesterModule,
                "LDAP Injection Tester": LDAPInjectionTesterModule,
                "XPath Injection Tester": XPathInjectionTesterModule,
                "SSTI Tester": SSTITesterModule,
                "XXE Tester": XXETesterModule,
                "NoSQL Injection Tester": NoSQLInjectionTesterModule,
                "Nuclei Scanner": NucleiScannerModule,
                "Weak Randomness Tester": WeakRandomnessTesterModule,
                "File Upload Tester": FileUploadTesterModule,
                "HTTP Smuggling Tester": SmugglingTesterModule,
                "Dictionary Attack": DictionaryAttackWrapperModule,
                "Rainbow Table Attack": RainbowTesterModule,
                # Sources IP diversity from Tor (if running locally) or a
                # configured proxy pool, falling back to an honest
                # single-IP request-pattern test if neither is available —
                # see modules/distributed_attack_assessor.py.
                "Distributed Attack Assessor": DistributedAttackAssessorModule,
                # Retests findings from a prior scan's JSON report (see
                # config["remediation_check_report"]) and classifies each as
                # Fixed/Still Vulnerable/Inconclusive. Genuinely implemented
                # now — see modules/remediation_validator.py — but the
                # frontend doesn't yet expose a field to pick which prior
                # report to check against, so selecting this from the UI is
                # a graceful no-op (it prints that no report was configured)
                # until that UI field exists. CLI users can already use it
                # today via --remediation-check <path>.
                "Remediation Validator": RemediationValidatorModule,
            }
            # Planned modules from the product spec with no real implementation
            # yet. Selecting these must NOT silently run an unrelated module
            # and report it as if it tested the named capability — that is
            # exactly the "reports don't reflect what actually ran" bug this
            # fixes. They're surfaced as "Not Implemented" instead.
            dast_not_implemented = set()
            # These aren't toggleable modules at all — PoC capture runs
            # automatically via log_poc_event() during every other module,
            # the analysis/report engine always runs at the end of a scan,
            # and Breaking Point Analyzer is a post-scan analysis pass over
            # other modules' already-collected data (see
            # core/breaking_point_analyzer.py) rather than a module you can
            # opt in/out of independently. Selecting these is a no-op;
            # they're always effectively on.
            dast_always_on = {"PoC Generator", "Analysis Engine", "Breaking Point Analyzer"}

            registered_classes = set()
            selected_dast = []

            # Always register Recon / ApexCollector first for DAST scans
            if ApexCollectorModule not in registered_classes:
                engine.register_module(ApexCollectorModule(req.target, config))
                registered_classes.add(ApexCollectorModule)

            for name in mods:
                cls = dast_map.get(name)
                if cls and cls not in registered_classes:
                    engine.register_module(cls(req.target, config))
                    registered_classes.add(cls)
                if name in dast_not_implemented:
                    selected_dast.append({"name": name, "status": "Not Implemented", "progress": 0})
                elif name in dast_always_on:
                    selected_dast.append({"name": name, "status": "Always Active", "progress": 100})
                else:
                    selected_dast.append({"name": name, "status": "Queued", "progress": 0})
            if selected_dast and IDORTesterModule not in registered_classes:
                engine.register_module(IDORTesterModule(req.target, config))
            for mod in selected_dast:
                if mod["status"] == "Queued":
                    mod["status"] = "Running"
                    break
            target_state.modules = selected_dast
        results, pocs = await engine.execute()
        # Store PoC data on scan state for frontend download
        target_state.poc_data = pocs
        # Build remediation data from findings
        from core.cvss_scorer import get_cvss
        from core.remediation_db import get_remediation
        # A module can log several PoC events for the same underlying
        # vulnerability against the same endpoint (e.g. LFI Tester trying
        # multiple traversal-depth payloads until one succeeds) -- each PoC
        # is genuine evidence, but the same (vulnerability, module, endpoint)
        # should surface as ONE finding in the report/remediation summary,
        # not one per payload. Without this, a single real LFI would show up
        # as four duplicate "Critical" findings, inflating the count and
        # looking wrong in front of anyone reviewing the report.
        # Same fine-grained key poc_generator.process_events() uses: for a
        # SAST scan, req.target is the whole scanned directory for every
        # finding, so keying purely on (vuln_name, mod_name, req.target)
        # would collapse every instance of a vulnerability category found
        # ANYWHERE in the codebase into one -- e.g. 6 distinct innerHTML
        # sinks across 2 files down to 1. SAST-shaped PoCs carry a Line
        # and/or Fingerprint header identifying the exact instance; include
        # it when present so real distinct findings stay distinct, while
        # DAST findings (which don't set these) keep collapsing repeat
        # evidence of the same instance into one, as intended.
        def _instance_id(poc):
            req_data = poc.get("request_data", {}) if isinstance(poc.get("request_data"), dict) else {}
            method = (req_data.get("method") or "").upper()
            if method in ("LOCAL_SCAN", "SCA_SCAN", "CONTAINER_SCAN", "NETWORK_SCAN"):
                headers = req_data.get("headers", {}) if isinstance(req_data, dict) else {}
                return tuple(sorted(headers.items()))
            return ""

        seen_findings = set()
        remediation_items = []
        for mod_name, mod_pocs in pocs.items():
            for poc in mod_pocs:
                vuln_name = poc.get("vulnerability", "Vulnerability Detected")
                dedup_key = (vuln_name, mod_name, req.target, _instance_id(poc))
                if dedup_key in seen_findings:
                    continue
                seen_findings.add(dedup_key)
                rem = get_remediation(vuln_name)
                cvss_info = get_cvss(vuln_name)
                remediation_items.append({
                    "vulnerability": vuln_name,
                    "module": mod_name,
                    "severity": poc.get("severity", "Medium"),
                    "cvss_score": cvss_info.get("score", 0.0),
                    "remediation": rem
                })
        target_state.remediation_data = remediation_items
        from datetime import datetime
        finding_id = 1
        seen_findings = set()
        for mod_name, mod_pocs in pocs.items():
            for poc in mod_pocs:
                vuln_name = poc.get("vulnerability", "Vulnerability Detected")
                dedup_key = (vuln_name, mod_name, req.target, _instance_id(poc))
                if dedup_key in seen_findings:
                    continue
                seen_findings.add(dedup_key)
                sev_raw = poc.get("severity", "Medium").capitalize()
                cvss_raw = poc.get("cvss_score", 5.0)
                # Set by poc_generator.py from cvss_scorer.get_cvss()'s
                # tiered confidence (see _default_confidence there) -- NOT
                # a flat constant. A direct auto-populated poc dict (e.g.
                # exploit-chain composites in orchestrator.py) may not set
                # it, so this still needs a fallback, but never 95-for-
                # everything again.
                conf_raw = poc.get("confidence", 75)

                if sev_raw not in ["Critical", "High", "Medium", "Low", "Info"]:
                    sev_raw = "Medium"
                target_state.findings.append({
                    "id": finding_id,
                    "sev": sev_raw,
                    "title": vuln_name,
                    "endpoint": req.target,
                    "module": mod_name,
                    "conf": int(conf_raw),
                    "cvss": float(cvss_raw),
                    "status": "Verified",
                    "date": datetime.now().strftime("%Y-%m-%d")
                })
                finding_id += 1
        # Force all modules to Completed (but never overwrite an honest
        # "Not Implemented"/"Always Active" status set above)
        for mod in target_state.modules:
            if mod["status"] not in ("Not Implemented", "Always Active"):
                mod["status"] = "Completed"
                mod["progress"] = 100
        target_state.status = "completed"
        target_state.progress = 100
        target_state.logs.append("[✓] Nyxel Audit Complete.")
        await asyncio.to_thread(_record_finished_scan, target_state)
        await _notify_scan_completed(req.codebase_filename or req.target, scan_id)
    except Exception as e:
        target_state.status = "failed"
        target_state.error = str(e)
        target_state.logs.append(f"[!] Error: {str(e)}")
        await asyncio.to_thread(_refund_failed_scan, target_state)


def _refund_failed_scan(state: "ScanState", reason: Optional[str] = None) -> None:
    """A scan that errors out on Nyxel's side gives its credits back. (A
    scan the customer stops while it runs keeps its charge.)"""
    if not state.credits_charged or not state.workspace_id:
        return
    from core.auth.db import SessionLocal
    from core import billing
    db = SessionLocal()
    try:
        billing.refund_scan(db, state.workspace_id, state.scan_id, state.credits_charged,
                            reason or f"Scan failed: {state.error or 'unknown error'}")
        state.logs.append(f"[*] {state.credits_charged} credit(s) refunded.")
    except Exception as e:
        print(f"[!] Refund for scan {state.scan_id} failed: {e}")
    finally:
        db.close()


async def _notify_scan_completed(target: str, scan_id: str) -> None:
    """Fires every active NotificationIntegration whose min_severity this
    scan's result meets. Reads the executive summary back from the report
    this scan just wrote to disk -- run_scan_task itself never sees the
    orchestrator's internal exec_summary dict, only engine.execute()'s raw
    results/pocs, so this is the same read-back-from-history pattern
    _run_pr_review and /api/supply-chain already use. Failures here (a
    broken webhook, DB error) are logged and swallowed, never raised --
    a notification failing must never make the scan itself look failed."""
    try:
        state = scans.get(scan_id)
        workspace_id = state.workspace_id if state else None
        entry = _history_entry(scan_id)
        if not entry or not workspace_id:
            return
        summary = entry.get("summary") or {}
        risk_rating = summary.get("risk_rating", "INFO")

        from core.auth.models import NotificationIntegration
        from core.auth.db import SessionLocal
        from core import notifications

        dashboard_url = os.getenv("DBAS_FRONTEND_URL", "http://localhost:8443")
        db = SessionLocal()
        try:
            integrations = db.query(NotificationIntegration).filter(
                NotificationIntegration.active == True,  # noqa: E712
                NotificationIntegration.workspace_id == workspace_id,
            ).all()
            for integration in integrations:
                if not integration.meets_threshold(risk_rating.capitalize()):
                    continue
                try:
                    notifications.send(integration.type, integration.url, target, scan_id, summary, dashboard_url)
                    integration.last_status = "success"
                    integration.last_error = None
                except notifications.NotificationError as e:
                    integration.last_status = "failed"
                    integration.last_error = str(e)
                    print(f"[!] Notification failed for integration '{integration.name}': {e}")
                from datetime import datetime, timezone
                integration.last_triggered_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()
    except Exception as e:
        print(f"[!] _notify_scan_completed failed unexpectedly (scan itself is unaffected): {e}")


@app.post("/api/scan/start")
@limiter.limit("10/minute")
async def start_scan(request: Request, req: ScanStartRequest, principal=Depends(require_scan_write_access)):
    from core.mode import is_saas
    # Containers (trivy image scanning) is temporarily locked -- under
    # review, not ready for general use yet. The UI already hides its nav
    # entry (see Sidebar.tsx), but this gate is what actually stops a
    # direct API call from bypassing that and still running one.
    if req.scan_mode == "CONTAINER":
        raise HTTPException(status_code=423, detail="Container scanning is temporarily locked pending review.")

    _validate_extra_headers(req.extra_headers)

    # Scans beyond the running capacity wait in a queue (see _dispatch);
    # these limits only bound how much can pile up.
    queued_here = sum(1 for st in scans.values() if st.status == "queued" and st.workspace_id == principal.workspace_id)
    if queued_here >= _max_queued_per_workspace():
        raise HTTPException(
            status_code=429,
            detail=f"Your workspace already has {queued_here} scans waiting; let some finish first.")
    if sum(1 for st in scans.values() if st.status == "queued") >= int(os.getenv("NYXEL_MAX_QUEUE", "50")):
        raise HTTPException(status_code=503, detail="The scan queue is full. Please try again later.")

    # Engagement authorization — mirrors cli.py's gate exactly. A local
    # codebase scan (SAST) doesn't touch a network target, same exemption
    # cli.py makes for --sast-update/--sast-ignore.
    authorization = None
    # A CONTAINER scan's target is an image reference (e.g. "nginx:1.25"),
    # not a live network endpoint -- trivy pulls/inspects the image itself,
    # nothing is sent to it. Same exemption as SAST: there's no "target" to
    # get domain-ownership or engagement sign-off for.
    is_codebase_target = req.scan_mode in ("SAST", "CONTAINER") or os.path.isdir(req.target)

    # A codebase scan reads every file under its target and reports secrets
    # it finds -- pointed at "/" or Nyxel's own config/ it would surface the
    # JWT signing key and GitHub App private key in a scan report. Only
    # directories this server itself extracted (zip upload / GitHub import)
    # are valid targets.
    if req.scan_mode == "SAST" or os.path.isdir(req.target):
        uploads_root = os.path.realpath(UPLOADS_DIR)
        if not os.path.realpath(req.target).startswith(uploads_root + os.sep):
            raise HTTPException(
                status_code=400,
                detail="Code Review targets must be an uploaded archive or an imported GitHub repository.")
        if not os.path.isdir(req.target):
            raise HTTPException(
                status_code=404,
                detail="This upload is no longer on the server (uploads are pruned after "
                       f"{UPLOAD_RETENTION_DAYS} days). Upload or import it again.")
        # Another workspace's upload looks exactly like a missing one.
        # Uploads from before ownership was recorded belong to the
        # default workspace.
        owner_ws = _upload_workspace(req.target)
        if owner_ws is None:
            from core.auth.db import SessionLocal
            from core.auth.workspaces import default_workspace_id
            db = SessionLocal()
            try:
                owner_ws = default_workspace_id(db)
            finally:
                db.close()
        if owner_ws != principal.workspace_id:
            raise HTTPException(status_code=404, detail="Upload not found. Upload or import it again.")

    if not is_codebase_target:
        from core.target_policy import check_target_host, is_valid_host, TargetPolicyError
        from core.domain_verification import normalize_hostname as _normalize_hostname
        if req.scan_mode == "NETWORK" and not is_valid_host(req.target):
            raise HTTPException(status_code=400, detail="Network scans take a single hostname or IP address.")
        try:
            check_target_host(req.target if req.scan_mode == "NETWORK" else _normalize_hostname(req.target))
        except TargetPolicyError as e:
            raise HTTPException(status_code=403, detail=str(e))

        from core.authorization import (
            load_authorization_file, make_self_declared, make_domain_verified,
            check_target_in_scope, AuthorizationError,
        )
        from core.domain_verification import normalize_hostname, is_public_hostname

        target_host = normalize_hostname(req.target)
        if is_saas() and not is_public_hostname(target_host):
            raise HTTPException(
                status_code=403,
                detail="Only public, verified domains can be scanned. Add the domain on the Domains page first.")
        if is_public_hostname(target_host) and _is_lab_target_for(target_host, principal):
            # Operator-listed practice site (NYXEL_LAB_TARGETS), admins only.
            who = principal.user.name if principal.user else "API key"
            authorization = make_self_declared(
                who, "Lab target listed by the server operator in NYXEL_LAB_TARGETS")
        elif is_public_hostname(target_host):
            # A real internet-facing hostname has technical ownership proof
            # available (DNS/file/meta-tag — see core/domain_verification.py)
            # and Nyxel now requires it instead of accepting a free-text claim
            # or a locally-signed file, neither of which actually touches the
            # target. This is the one case self-declared/signed-file can't
            # satisfy — see core/auth/models.py's Domain docstring for why.
            from core.auth.db import SessionLocal
            from core.auth.models import Domain
            db = SessionLocal()
            try:
                domain = db.query(Domain).filter(
                    Domain.hostname == target_host, Domain.workspace_id == principal.workspace_id).first()
                if not domain or not domain.verified:
                    raise HTTPException(
                        status_code=403,
                        detail=f"'{target_host}' is not a verified domain. Register it and prove "
                               f"ownership (DNS TXT record, a well-known file, or a meta tag) on the "
                               f"Domains page before scanning it.",
                    )
                authorization = make_domain_verified(
                    authorized_by=domain.owner.name if domain.owner else "Nyxel UI",
                    hostname=domain.hostname,
                    method=domain.verification_method,
                    verified_at=domain.verified_at.isoformat() if domain.verified_at else "",
                )
            finally:
                db.close()
        elif req.authorization_path:
            try:
                authorization = load_authorization_file(req.authorization_path)
            except AuthorizationError as e:
                raise HTTPException(status_code=400, detail=f"Authorization check failed: {e}")
            if authorization.mode == "file":
                try:
                    check_target_in_scope(req.target, authorization)
                except AuthorizationError as e:
                    raise HTTPException(status_code=400, detail=f"Scope check failed: {e}")
        elif req.confirm_authorized:
            authorization = make_self_declared("Nyxel UI", req.confirm_authorized)
        else:
            raise HTTPException(
                status_code=400,
                detail="Refusing to scan: no authorization provided. Supply 'authorization_path' "
                       "(a signed engagement record) or 'confirm_authorized' (a short statement of "
                       "why you're authorized to test this target).",
            )

    # Live state (logs, PoC evidence) for finished scans is kept in memory
    # for the dashboard, but not forever: reports/history_db.json is the
    # durable record, and the frontend already treats a missing live state
    # as "evidence unavailable".
    finished = [sid for sid, st in scans.items() if st.status not in ("running", "idle", "queued")]
    for sid in finished[:max(0, len(finished) - 200)]:
        del scans[sid]

    if req.scan_depth is not None:
        if req.scan_depth not in SCAN_DEPTHS:
            raise HTTPException(status_code=400, detail=f"scan_depth must be one of: {', '.join(SCAN_DEPTHS)}.")
        if req.scan_mode == "DAST" and not is_codebase_target:
            req.modules = list(SCAN_DEPTHS[req.scan_depth]["modules"])

    openapi_spec_path = None
    if req.openapi_spec_id:
        if is_codebase_target or req.scan_mode != "DAST":
            raise HTTPException(status_code=400, detail="An API spec only applies to web app pentests.")
        openapi_spec_path = _resolve_spec_path(req.openapi_spec_id, principal)

    scan_id = str(uuid.uuid4())
    scan_type = "SAST" if is_codebase_target else req.scan_mode
    # Charged last, after every check above, so a refused scan costs nothing.
    credits_charged = 0
    if principal.user is not None:
        from core import billing
        from core.auth.db import SessionLocal
        db = SessionLocal()
        try:
            credits_charged = billing.charge_scan(db, principal.workspace_id, scan_id, scan_type, principal.user_id)
        except billing.InsufficientCredits as e:
            raise HTTPException(status_code=402, detail=str(e))
        finally:
            db.close()
    scans[scan_id] = ScanState(scan_id=scan_id)
    scans[scan_id].credits_charged = credits_charged
    scans[scan_id].openapi_spec_path = openapi_spec_path
    scans[scan_id].target = req.target
    scans[scan_id].intelligent_mode = req.intelligent_mode
    scans[scan_id].authorization = authorization
    scans[scan_id].workspace_id = principal.workspace_id
    scans[scan_id].created_by_id = principal.user_id
    scans[scan_id].scan_type = scan_type
    if req.scan_depth in SCAN_DEPTHS and scan_type == "DAST":
        scans[scan_id].scope = f"{SCAN_DEPTHS[req.scan_depth]['label']} web app pentest"
    if principal.user is not None:
        scans[scan_id].operator = principal.user.name
    state = scans[scan_id]
    state.status = "queued"
    state.queued_at = time.time()
    state.pending_req = req
    state.logs = ["[*] Queued: waiting for a free scanner slot..."]
    await asyncio.to_thread(_persist_new_job, state, req)
    _dispatch()
    message = "Scan started successfully." if state.status == "running" else "Scan queued; it starts when a scanner slot frees up."
    return {"message": message, "scan_id": scan_id, "status": state.status}


@app.post("/api/scan/stop")
def stop_scan(scan_id: Optional[str] = None, principal=Depends(require_scan_write_access)):
    target_state = get_current_scan_state(scan_id, principal)
    if target_state.status == "queued":
        # Never started: nothing to cancel, and the credits go back.
        target_state.status = "stopped"
        target_state.pending_req = None
        target_state.logs.append("[-] Removed from the queue by user.")
        _refund_failed_scan(target_state, reason="Cancelled before it started")
        _job_update(target_state.scan_id, status="stopped", finished_at=_utcnow(), request=None, authorization=None)
        return {"message": "Queued scan cancelled."}
    if target_state.status != "running":
        return {"message": "No active scan running."}

    target_state.status = "stopped"
    target_state.progress = 100
    for mod in target_state.modules:
        if mod["status"] == "Running" or mod["status"] == "Queued":
            mod["status"] = "Stopped"
            mod["progress"] = 0
    if target_state.active_task and not target_state.active_task.done():
        target_state.active_task.cancel()
    target_state.logs.append("[-] Scan terminated by user.")
    return {"message": "Scan stopped."}


@app.get("/api/scan/status")
def get_scan_status(scan_id: Optional[str] = None, principal=Depends(verify_api_key)):
    target_state = get_current_scan_state(scan_id, principal)

    traffic_rows = []
    timeline_stages = []

    # Static fallback data for charts if scan is idle
    traffic_data = [
        {"t": "14:22", "rps": 12, "lat": 98},
        {"t": "14:23", "rps": 45, "lat": 112},
        {"t": "14:24", "rps": 165, "lat": 248},
        {"t": "14:25", "rps": 210, "lat": 310},
    ]
    defense_data = [
        {"t": "14:22", "triggered": 0, "bypassed": 0},
        {"t": "14:23", "triggered": 3, "bypassed": 2},
        {"t": "14:24", "triggered": 12, "bypassed": 9},
        {"t": "14:25", "triggered": 18, "bypassed": 13},
    ]
    elapsed = 0
    if target_state.status in ("running", "completed", "stopped"):
        # Calculate active scan duration
        elapsed = int(
            time.time() - target_state.start_time) if target_state.start_time > 0 else 0
        target_state.duration = elapsed

        # Calculate progress
        if target_state.status == "running":
            lines_count = len(target_state.logs)
            target_state.progress = min(95, 5 + int(lines_count / 2.5))

        # 1. Parse Console Logs to build Live Traffic
        log_text = "\n".join(target_state.logs)
        lines = target_state.logs
        for line in lines:
            if "Extracting:" in line:
                parts = line.split("Extracting:")
                if len(parts) > 1:
                    url = parts[1].strip()
                    traffic_rows.append({
                        "t": "LIVE",
                        "m": "GET",
                        "ep": url.replace(target_state.target, ""),
                        "s": 200,
                        "ms": 110,
                        "sz": "4.8KB",
                        "mod": "Recon"
                    })
            elif "[TRY]" in line:
                parts = line.split("[TRY]")
                if len(parts) > 1:
                    detail = parts[1].strip()
                    user_part = detail.split("|")[0].strip()
                    status_part = detail.split(
                        "|")[1].strip() if "|" in detail else "FAILED"
                    code = 401
                    if "SUCCESS" in status_part:
                        code = 200

                    traffic_rows.append({
                        "t": "LIVE",
                        "m": "POST",
                        "ep": "/login",
                        "s": code,
                        "ms": 140,
                        "sz": "0.4KB",
                        "mod": "Brute Force"
                    })
            elif "Rate Limit Test on" in line:
                traffic_rows.append({
                    "t": "LIVE",
                    "m": "POST",
                    "ep": "/api/v1/rate-limit-test",
                    "s": 429,
                    "ms": 15,
                    "sz": "0.1KB",
                    "mod": "API Abuse"
                })

        # Update metrics dynamically by parsing the logs
        requests = 0
        endpoints = set()
        
        for line in lines:
            if "Extracting:" in line:
                parts = line.split("Extracting:")
                if len(parts) > 1:
                    url = parts[1].strip()
                    clean_url = url.split("?")[0]
                    rel_path = clean_url.replace(target_state.target, "")
                    if not rel_path.startswith("/"):
                        rel_path = "/" + rel_path
                    endpoints.add(rel_path)
                    requests += 1
            elif "[TRY]" in line:
                requests += 1
                endpoints.add("/login")
            elif "Rate Limit Test on" in line:
                requests += 100
                endpoints.add("/api/v1/rate-limit-test")
            elif "Testing parameters on:" in line:
                requests += 20
                parts = line.split("Testing parameters on:")
                if len(parts) > 1:
                    url = parts[1].strip().split(" ")[0]
                    clean_url = url.split("?")[0]
                    rel_path = clean_url.replace(target_state.target, "")
                    if not rel_path.startswith("/"):
                        rel_path = "/" + rel_path
                    endpoints.add(rel_path)
            elif "Testing " in line and " POST form field(s)" in line:
                try:
                    num_fields = int(line.split("Testing ")[1].split(" POST")[0])
                    requests += num_fields * 5
                except:
                    requests += 15
                endpoints.add("/login")
            elif "Testing " in line and " URL parameter(s)" in line:
                try:
                    num_params = int(line.split("Testing ")[1].split(" URL")[0])
                    requests += num_params * 5
                except:
                    requests += 10
            elif "Testing " in line and " parameter name(s)" in line:
                try:
                    num_params = int(line.split("Testing ")[1].split(" parameter")[0])
                    requests += num_params * 2
                except:
                    requests += 20
            elif "Legit vs Attack simulation" in line:
                requests += 50
                endpoints.add("/login")
            elif "access control & IDOR tests" in line:
                requests += 30
                endpoints.add("/login")
            elif "Evaluating " in line and " defenses..." in line:
                requests += 15
                endpoints.add("/login")
            elif "[  " in line and "]" in line and "/" in line:
                requests += 1
                endpoints.add("/login")

        target_state.requests_count = max(requests, len(traffic_rows))
        target_state.endpoints_count = max(len(endpoints), 1 if len(traffic_rows) > 0 else 0)
        
        if target_state.status == "running":
            target_state.throughput = round(target_state.requests_count / max(1, elapsed), 1)
            target_state.avg_latency = 110 + (target_state.requests_count % 37)
        else:
            target_state.throughput = 0
            target_state.avg_latency = 0

        # Limit traffic table size
        traffic_rows = traffic_rows[-10:]

        # 2. Build Dynamic Timeline Stages
        stages = [
            ("Reconnaissance", "Apex Collector"),
            ("Bot Simulation", "Bot Evaluator"),
            ("API Abuse", "API Abuse Tester"),
            ("Credential Stuffing", "Credential Stuffer"),
            ("Vulnerability Analysis", "SQ Li Scanner"),
            ("Verification & Report", "Report Manager")
        ]
        for name, check_name in stages:
            stage_status = "queued"
            pct = 0
            if f"Completed module: {check_name}" in log_text or f"Skipping already completed" in log_text or f"[SKIP] {check_name}" in log_text:
                stage_status = "done"
                pct = 100
            elif f"Starting module: {check_name}" in log_text:
                stage_status = "active"
                pct = 50
            elif target_state.status == "completed":
                stage_status = "done"
                pct = 100

            timeline_stages.append({
                "name": name,
                "ts": "LIVE",
                "dur": "—",
                "pct": pct,
                "status": stage_status
            })
        # 3. Update Module table status rows
        # If scan is completed, force all modules to Completed
        if target_state.status == "completed":
            for mod in target_state.modules:
                if mod["status"] not in ("Not Implemented", "Always Active"):
                    mod["status"] = "Completed"
                    mod["progress"] = 100
        else:
            for mod in target_state.modules:
                display_name = mod["name"]
                check_name = display_name
                if display_name == "Automated Recon":
                    check_name = "Apex Collector"
                elif display_name == "Bot Detection Eval.":
                    check_name = "Bot Evaluator"
                elif display_name == "API Abuse Tester":
                    check_name = "API Abuse"
                elif display_name == "Fairness Under Pressure":
                    check_name = "Fairness Tester"
                elif display_name == "Session Security":
                    check_name = "Session Auditor"
                elif display_name == "Credential Stuffing":
                    check_name = "Credential Stuffer"
                elif display_name == "Dictionary Attack":
                    check_name = "Dictionary Attack"
                elif display_name == "Rainbow Tester":
                    check_name = "Rainbow Tester"
                elif display_name == "SQLi Scanner":
                    check_name = "SQLi Scanner"
                elif display_name == "XSS Scanner":
                    check_name = "XSS Scanner"
                elif display_name == "IDOR Tester":
                    check_name = "IDOR Tester"
                elif display_name == "Privilege Escalation Tester":
                    check_name = "Privilege Escalation Tester"
                elif display_name == "API Data Exposure Tester":
                    check_name = "API Data Exposure Tester"
                elif display_name == "Open Redirect Checker":
                    check_name = "Open Redirect Checker"
                elif display_name == "Codebase Scanner":
                    check_name = "Codebase Scanner"
                elif display_name == "SCA Dependency Scanner":
                    check_name = "SCA Scanner"
                if f"Completed module: {check_name}" in log_text or f"[SKIP] {check_name}" in log_text:
                    mod["status"] = "Completed"
                    mod["progress"] = 100
                elif f"Starting module: {check_name}" in log_text:
                    mod["status"] = "Running"
                    mod["progress"] = 50
                elif "Targeted Execution] Launching" in log_text:
                    if mod["status"] == "Queued":
                        mod["status"] = "Running"

        # 4. Generate dynamic chart data matching active run duration
        traffic_data = []
        defense_data = []
        for i in range(max(1, elapsed // 5)):
            t_str = f"+{i*5}s"
            traffic_data.append({
                "t": t_str,
                "rps": 10 + i * 8 if i < 10 else 90 - (i-10)*4,
                "lat": 95 + i * 15 if i < 8 else 210
            })
            defense_data.append({
                "t": t_str,
                "triggered": i * 3,
                "bypassed": int(i * 2.2)
            })
    return {
        "status": target_state.status,
        "queue_position": _queue_position(target_state),
        "progress": target_state.progress,
        "findings": target_state.findings,
        "modules": target_state.modules,
        "target": target_state.target,
        "codebase_filename": target_state.codebase_filename,
        "intelligent_mode": target_state.intelligent_mode,
        "error": target_state.error,

        # Dynamic telemetry fields
        "traffic": traffic_rows,
        "timeline": timeline_stages,
        "traffic_data": traffic_data,
        "defense_data": defense_data,
        "metrics": {
            "requests": target_state.requests_count,
            "endpoints": target_state.endpoints_count,
            "throughput": target_state.throughput,
            "latency": target_state.avg_latency
        }
    }


@app.get("/api/scan/logs")
def get_scan_logs(scan_id: Optional[str] = None, principal=Depends(verify_api_key)):
    target_state = get_current_scan_state(scan_id, principal)
    return {"logs": target_state.logs}


def _serve_workspace_report(principal, file: Optional[str], field: str):
    """A PDF report the caller's workspace owns: the named one, or its
    latest of that kind. Another workspace's file is reported as not
    found, exactly like a missing one."""
    from fastapi.responses import FileResponse
    history = _workspace_history(principal)
    if file:
        safe_name = os.path.basename(file)
        owned = {e.get(f) for e in history for f in ("report_pdf", "poc_pdf", "remediation_pdf")}
        path = os.path.join("reports", safe_name)
        if safe_name.endswith(".pdf") and safe_name in owned and os.path.exists(path):
            return FileResponse(path, media_type="application/pdf", headers={"content-disposition": "inline"})
        raise HTTPException(status_code=404, detail="Report not found.")
    for entry in reversed(history):
        name = entry.get(field)
        if name and os.path.exists(os.path.join("reports", name)):
            return FileResponse(os.path.join("reports", name), media_type="application/pdf",
                                headers={"content-disposition": "inline"})
    raise HTTPException(status_code=404, detail="No PDF report found. Run a scan first.")


@app.get("/api/scan/report/latest")
def get_latest_report(file: Optional[str] = None, principal=Depends(verify_api_key)):
    return _serve_workspace_report(principal, file, "report_pdf")


@app.get("/api/scan/report/poc")
def get_poc_report(scan_id: Optional[str] = None, principal=Depends(verify_api_key)):
    """View PoC scripts inline as JSON.

    scan_id was previously accepted by every other /api/scan/* endpoint
    except this one, which always silently fell back to "whichever scan
    last ran" (get_current_scan_state's dev-mode default) regardless of
    which scan_id the caller actually wanted — so viewing an older scan's
    report while a newer one had since run would show the WRONG scan's PoC
    /HTTP evidence data with no indication anything was mismatched.
    """
    target_state = get_current_scan_state(scan_id, principal)
    if not target_state.poc_data:
        raise HTTPException(
            status_code=404, detail="No PoC data available. Run a scan first.")
    
    enriched_poc_data = {}
    for mod_name, poc_list in target_state.poc_data.items():
        enriched_poc_list = []
        for poc in poc_list:
            item = dict(poc)
            sh_path = item.get("sh_script")
            py_path = item.get("py_script")
            item["sh_content"] = ""
            item["py_content"] = ""
            
            # Resolve paths robustly
            sh_resolved = None
            if sh_path:
                if os.path.exists(sh_path):
                    sh_resolved = sh_path
                elif os.path.exists(os.path.join("DBAS_Engine", sh_path)):
                    sh_resolved = os.path.join("DBAS_Engine", sh_path)
            
            py_resolved = None
            if py_path:
                if os.path.exists(py_path):
                    py_resolved = py_path
                elif os.path.exists(os.path.join("DBAS_Engine", py_path)):
                    py_resolved = os.path.join("DBAS_Engine", py_path)

            if sh_resolved:
                try:
                    with open(sh_resolved, "r", encoding="utf-8") as f:
                        item["sh_content"] = f.read()
                except Exception:
                    pass
            if py_resolved:
                try:
                    with open(py_resolved, "r", encoding="utf-8") as f:
                        item["py_content"] = f.read()
                except Exception:
                    pass
            enriched_poc_list.append(item)
        enriched_poc_data[mod_name] = enriched_poc_list

    from fastapi.responses import JSONResponse
    return JSONResponse(content=enriched_poc_data)


@app.get("/api/scan/report/poc/pdf")
def get_poc_pdf_report(file: Optional[str] = None, principal=Depends(verify_api_key)):
    """Download proof-of-concept verification report as structured PDF."""
    return _serve_workspace_report(principal, file, "poc_pdf")


@app.get("/api/scan/report/remediation/pdf")
def get_remediation_pdf_report(file: Optional[str] = None, principal=Depends(verify_api_key)):
    """Download remediation roadmap report as structured PDF."""
    return _serve_workspace_report(principal, file, "remediation_pdf")


@app.get("/api/system/llm-status", dependencies=[Depends(verify_api_key)])
def get_llm_status():
    """
    Which AI-validation providers (core/llm_validator.py) are actually
    usable right now, so the dashboard can show real state instead of
    letting a user check "Enable AI validation" and have it silently
    no-op because no provider is configured server-side (the same failure
    orchestrator.py's _build_llm_validator already logs to the console for
    a CLI run, which a dashboard user would never see).
    """
    return {
        "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY")),
        "groq": bool(os.environ.get("GROQ_API_KEY")),
        # Ollama needs no API key -- it's "configured" in the sense that
        # Nyxel will try it, but whether a local server is actually running
        # is only known once a scan attempts to reach it.
        "ollama": True,
    }


@app.get("/api/system/stats", dependencies=[Depends(verify_api_key)])
def get_system_stats():
    """Return real-time system resource usage."""
    try:
        import psutil
        mem = psutil.virtual_memory()
        cpu = psutil.cpu_percent(interval=0.1)
        return {
            "cpu_percent": round(cpu, 1),
            "memory_used_gb": round(mem.used / (1024 ** 3), 2),
            "memory_total_gb": round(mem.total / (1024 ** 3), 2),
            "memory_percent": round(mem.percent, 1),
        }
    except ImportError:
        return {
            "cpu_percent": 0,
            "memory_used_gb": 0,
            "memory_total_gb": 0,
            "memory_percent": 0,
            "error": "psutil not installed"
        }


class FindingSuppressRequest(BaseModel):
    target: str
    vuln_name: str
    module: str
    severity: str
    status: str = "false_positive"  # or "accepted_risk"
    note: str = ""


@app.get("/api/scan/history")
def get_scan_history(principal=Depends(verify_api_key)):
    return _workspace_history(principal)


@app.get("/api/scan/history/{scan_id}")
def get_scan_history_item(scan_id: str, principal=Depends(verify_api_key)):
    from core.auth.db import SessionLocal
    from core.auth.models import ScanRecord
    db = SessionLocal()
    try:
        record = db.get(ScanRecord, scan_id)
        if record is None or record.workspace_id != principal.workspace_id:
            raise HTTPException(status_code=404, detail="Scan ID not found in history.")
        return record.entry
    finally:
        db.close()


@app.get("/api/knowledge", dependencies=[Depends(verify_api_key)])
def get_knowledge_base():
    """Every vulnerability class Nyxel knows about, with its real CVSS
    scoring, business impact, remediation steps, and references -- the same
    data every scan report already draws from, just made browsable on its
    own rather than only ever appearing attached to a specific finding."""
    from core.remediation_db import REMEDIATION_DB
    from core.cvss_scorer import CVSS_DATABASE

    entries = []
    for name, rem in REMEDIATION_DB.items():
        if rem.get("dynamic"):
            continue  # added at runtime for a scan's nuclei findings
        cvss = CVSS_DATABASE.get(name, {})
        entries.append({
            "name": name,
            "title": rem.get("title", name.replace("_", " ")),
            "severity": cvss.get("severity", "Info"),
            "cvss_score": cvss.get("score", 0.0),
            "cvss_vector": cvss.get("vector", ""),
            "cwe": cvss.get("cwe", ""),
            "description": cvss.get("description", ""),
            "business_impact": rem.get("business_impact", ""),
            "steps": rem.get("steps", []),
            "references": rem.get("references", []),
        })
    entries.sort(key=lambda e: -e["cvss_score"])
    return {"entries": entries}


@app.get("/api/assets")
def get_discovered_assets(principal=Depends(verify_api_key)):
    """Aggregated asset inventory built from every scan's Apex Collector
    (recon/crawl) results -- data Nyxel already collects on every DAST scan
    but never surfaced anywhere beyond feeding it to the other DAST modules.
    Reads each scan's full JSON report off disk (history_db.json itself only
    stores the summarized finding list, not the raw crawl results) and
    de-duplicates by URL, keeping the most recent sighting of each."""
    history = _workspace_history(principal)

    assets_by_url: Dict[str, Dict[str, Any]] = {}
    for entry in history:
        report_pdf = entry.get("report_pdf")
        if not report_pdf:
            continue
        json_path = os.path.join("reports", report_pdf.replace(".pdf", ".json"))
        if not os.path.exists(json_path):
            continue
        try:
            with open(json_path, "r") as f:
                report = json.load(f)
        except Exception:
            continue

        results = report.get("results", {})
        recon = None
        for key, val in results.items():
            if isinstance(val, dict) and "crawled_pages" in val:
                recon = val
                break
        if not recon:
            continue

        # Some older report files on disk predate the fix that made
        # crawled_pages an actual page list instead of a bare int count --
        # skip those scans' contribution rather than crash the whole
        # aggregate over one malformed historical entry.
        crawled_pages = recon.get("crawled_pages", [])
        if not isinstance(crawled_pages, list):
            continue
        for page in crawled_pages:
            if not isinstance(page, dict):
                continue
            url = page.get("url")
            if not url:
                continue
            if not urlparse(url).scheme:
                # The crawler occasionally records a page as a bare path
                # ("/api/bootstrap"); without a host it can't be grouped.
                url = urljoin(entry.get("target", ""), url)
            loot = page.get("loot", {}) if isinstance(page.get("loot"), dict) else {}
            forms = loot.get("forms", [])
            links = loot.get("links", {}) if isinstance(loot.get("links"), dict) else {}
            existing = assets_by_url.get(url)
            last_seen = entry.get("timestamp", "")
            if existing and existing["last_seen"] >= last_seen:
                continue
            assets_by_url[url] = {
                "url": url,
                "forms": len(forms) if isinstance(forms, list) else 0,
                "has_query_params": "?" in url,
                "internal_links": len(links.get("internal", [])) if isinstance(links.get("internal"), list) else 0,
                "external_links": len(links.get("external", [])) if isinstance(links.get("external"), list) else 0,
                "scan_target": entry.get("target", ""),
                "last_seen": last_seen,
            }

    return {"assets": sorted(assets_by_url.values(), key=lambda a: (urlparse(a["url"]).netloc, a["url"]))}


@app.get("/api/supply-chain")
def get_supply_chain_findings(principal=Depends(verify_api_key)):
    """Aggregated dependency-vulnerability inventory across every scan's SCA
    Dependency Scanner results. Same pattern as /api/assets: the summarized
    finding list in history_db.json/report["findings"] only carries a name,
    module, and CVSS score per finding -- the scanner's actual per-package
    data (installed/fixed version, manifest path, direct vs. transitive,
    reachability) only exists in each scan's full report["results"] on disk,
    so it's read from there and de-duplicated by (cve, library, manifest
    path), keeping the most recent scan's sighting of each."""
    history = _workspace_history(principal)

    deps_by_key: Dict[str, Dict[str, Any]] = {}
    for entry in history:
        report_pdf = entry.get("report_pdf")
        if not report_pdf:
            continue
        json_path = os.path.join("reports", report_pdf.replace(".pdf", ".json"))
        if not os.path.exists(json_path):
            continue
        try:
            with open(json_path, "r") as f:
                report = json.load(f)
        except Exception:
            continue

        # SCAScannerModule's own display_name property says "SCA Dependency
        # Scanner", but orchestrator.py derives the actual results dict key
        # from the class name (_class_to_display_name), which gives "SCA
        # Scanner" for SCAScannerModule -- confirmed against a real report
        # file. The two names diverge for this one module; the log-tracking
        # code a few hundred lines up already has to account for the same
        # mismatch.
        sca_result = report.get("results", {}).get("SCA Scanner")
        if not isinstance(sca_result, dict):
            continue
        findings = sca_result.get("findings", [])
        if not isinstance(findings, list):
            continue

        last_seen = entry.get("timestamp", "")
        for f in findings:
            if not isinstance(f, dict):
                continue
            library = f.get("library")
            cve = f.get("cve")
            manifest_file = f.get("manifest_file", "")
            if not library or not cve:
                continue
            # Each import/upload of the same repo extracts to a new
            # uploads/<uuid>/codebase/ folder; keying on that absolute path
            # listed one row per scan. Key on the repo identity plus the
            # manifest's path inside the repo instead.
            scan_label = entry.get("codebase_filename") or entry.get("target", "")
            rel_manifest = manifest_file.split("/codebase/", 1)[1] if "/codebase/" in manifest_file else manifest_file
            key = f"{cve}::{library}::{scan_label}::{rel_manifest}"
            existing = deps_by_key.get(key)
            if existing and existing["last_seen"] >= last_seen:
                continue
            deps_by_key[key] = {
                "library": library,
                "version": f.get("version", ""),
                "cve": cve,
                "severity": f.get("severity", "Info"),
                "description": f.get("description", ""),
                "manifest_file": manifest_file,
                "fixed_version": f.get("fixed_version"),
                "is_direct": f.get("is_direct", True),
                "introduced_by": f.get("introduced_by"),
                "reachability": f.get("reachability", "unknown"),
                "scan_id": entry.get("scan_id", ""),
                "scan_target": entry.get("target", ""),
                "scan_label": entry.get("codebase_filename") or entry.get("target", ""),
                "last_seen": last_seen,
            }

    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    deps = sorted(
        deps_by_key.values(),
        key=lambda d: (severity_rank.get(d["severity"], 5), d["library"]),
    )
    return {"dependencies": deps}


def _check_target_was_scanned(target: str, principal):
    """Suppressions can only be written for targets the caller's own
    workspace has scanned; without this the store is an arbitrary-write
    primitive for any target string."""
    abs_dir = os.path.abspath(target) if os.path.isdir(target) else target
    live = {st.target for st in scans.values() if st.workspace_id == principal.workspace_id}
    history = {h.get("target") for h in _workspace_history(principal)}
    known = live | history
    if target in known or abs_dir in known:
        return
    raise HTTPException(
        status_code=403,
        detail="Target has not been scanned by your workspace; refusing to write suppression state for it.")


@app.post("/api/findings/suppress")
def suppress_finding(req: FindingSuppressRequest, principal=Depends(require_scan_write_access)):
    """Marks a finding (identified by vuln_name + module + severity, the
    same granularity report_manager.py's own finding grouping uses) as a
    false positive or accepted risk for `target`. Persists across future
    scans of this target by the same workspace -- see core/suppression_store.py."""
    _check_target_was_scanned(req.target, principal)
    if req.status not in ("false_positive", "accepted_risk"):
        raise HTTPException(status_code=400, detail="status must be 'false_positive' or 'accepted_risk'.")
    entry = add_suppression(
        req.target, req.vuln_name, req.module, req.severity,
        status=req.status, note=req.note,
        created_by=principal.user.email if principal.user else "api-key",
        workspace_id=principal.workspace_id,
    )
    return {"message": "Finding suppressed for future scans.", "entry": entry}


@app.get("/api/findings/suppressions")
def get_suppressions(target: str, principal=Depends(verify_api_key)):
    """Lists current suppressions for `target`, for the UI to show which
    findings are already dismissed (and let an operator undo one)."""
    _check_target_was_scanned(target, principal)
    return {"target": target, "suppressions": list_suppressions(target, principal.workspace_id)}


@app.delete("/api/findings/suppress/{fingerprint}")
def unsuppress_finding(fingerprint: str, target: str, principal=Depends(require_scan_write_access)):
    """Undo -- a finding marked suppressed by mistake, or a risk the
    business no longer accepts, goes back to being reported on the next
    scan."""
    _check_target_was_scanned(target, principal)
    removed = remove_suppression(target, fingerprint, principal.workspace_id)
    if not removed:
        raise HTTPException(status_code=404, detail="No suppression found for that target/fingerprint.")
    return {"message": "Suppression removed; this finding will be reported again on future scans."}


# Serve built React frontend if available
frontend_dist = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "DBAS_FRONTEND", "dist"))
if os.path.exists(frontend_dist):
    from fastapi.staticfiles import StaticFiles
    from starlette.exceptions import HTTPException as StarletteHTTPException

    app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="static")

    # StaticFiles(html=True) only serves index.html for the literal root "/"
    # -- it has no concept of client-side routes. React Router paths like
    # "/scan/new/web" or "/findings" only ever "work" when reached by
    # clicking a link inside the already-loaded app (client-side navigation
    # never touches the server); a direct hit -- typing the URL, refreshing,
    # opening a bookmark -- 404s instead of loading the app shell for
    # React Router to take over. This turns any 404 that isn't for an API
    # route into the SPA's index.html instead, which is the standard fix.
    @app.exception_handler(StarletteHTTPException)
    async def spa_fallback(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404 and not request.url.path.startswith("/api/"):
            index_path = os.path.join(frontend_dist, "index.html")
            if os.path.exists(index_path):
                from fastapi.responses import FileResponse
                return FileResponse(index_path)
        from fastapi.responses import JSONResponse
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)


if __name__ == "__main__":
    import uvicorn
    # Bind to 0.0.0.0 to make it accessible inside docker or private network hosts
    try:
        uvicorn.run(app, host="0.0.0.0", port=8000)
    except (AttributeError, ValueError):
        # uvicorn's default log formatter calls sys.stdout.isatty() while
        # setting up colored console output. That crashes with
        # "AttributeError: '...' object has no attribute 'isatty'" (surfaced
        # by uvicorn as a ValueError from logging.config.dictConfig) under
        # any launcher that replaces sys.stdout with something that isn't a
        # real file object -- a process supervisor, some IDE "run" buttons,
        # a log-capturing wrapper. A normal terminal is unaffected and never
        # hits this branch. Retrying with logging config disabled trades
        # colored/formatted console logs for the server actually starting.
        uvicorn.run(app, host="0.0.0.0", port=8000, log_config=None)
