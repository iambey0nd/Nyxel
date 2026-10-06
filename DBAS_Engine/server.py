from fastapi.responses import HTMLResponse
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
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional
from dotenv import load_dotenv
# Loads DBAS_Engine/.env (gitignored, never committed) into the process
# environment -- e.g. GEMINI_API_KEY for core/ai_chat.py. Must run before
# any os.getenv() call below that depends on it.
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
from core.auth.security import decode_access_token
from core.auth.dependencies import SESSION_COOKIE_NAME
from core.auth import router as auth_router
from core.auth import domains_router
from core.auth import github_router
from core.auth import integrations_router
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
    except Exception as e:
        print(f"[!] Warning: could not initialize auth database ({e}). "
              f"/api/auth/* and /api/team/* will be unavailable until the database "
              f"is reachable -- see docker-compose.dev.yml. Scan functionality is unaffected.")


@app.on_event("startup")
def _warn_if_api_key_unset():
    # The dev-mode no-op in verify_api_key() is a deliberate, documented
    # tradeoff (see its own docstring) -- but a README note an operator has
    # to go looking for is easy to miss when standing up a real deployment,
    # and this server's own scan reports can contain operator-supplied
    # secrets in plaintext by design (session cookies, test-account
    # passwords -- see report_manager.py's file-permission hardening for
    # that). Printing this loudly at every startup, not just documenting it
    # once, is the cheap insurance against "we forgot to set DBAS_API_KEY
    # before exposing this past localhost."
    if not os.getenv("DBAS_API_KEY", ""):
        print(
            "=" * 78 + "\n"
            "[!] WARNING: DBAS_API_KEY is not set -- every API endpoint is UNAUTHENTICATED.\n"
            "    This is fine for local/dev use on your own machine. Before exposing this\n"
            "    server to a network, a team, or the internet, set DBAS_API_KEY (see the\n"
            "    README's 'Production Deployment Configuration' section).\n"
            + "=" * 78
        )
# API Key Authentication Setup
API_KEY_NAME = "X-API-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)


def verify_api_key(
    api_key: str = Depends(api_key_header),
    api_key_qs: Optional[str] = Query(None, alias="api_key"),
    dbas_session: Optional[str] = Cookie(default=None),
):
    """Enforces API key validation if configured in environment, OR a valid
    logged-in user session (see core/auth/) as an alternative.

    Dev-mode note: if DBAS_API_KEY is unset, auth is a deliberate no-op so the
    tool works out of the box on a trusted local machine. Any real deployment
    (see README "Production Deployment Configuration") MUST set DBAS_API_KEY,
    at which point every route below actually enforces it.

    Accepts the key via the X-API-Key header (used by all JSON fetch() calls)
    or an api_key query param (needed for the PDF report endpoints, which the
    frontend opens via <iframe src>/window.open — direct navigation can't
    carry a custom header).

    User auth is additive, not a replacement: an automation/CLI caller that
    only ever knew the API key keeps working exactly as before. The
    dashboard frontend, once a user is logged in, never needs to know the
    API key at all — its session cookie satisfies this same gate.
    """
    expected_key = os.getenv("DBAS_API_KEY", "")
    supplied = api_key or api_key_qs or ""
    key_valid = bool(expected_key) and hmac.compare_digest(supplied, expected_key)

    if key_valid:
        return supplied

    if dbas_session and decode_access_token(dbas_session):
        return supplied

    if expected_key:
        raise HTTPException(
            status_code=403,
            detail="Invalid or missing X-API-Key (header or api_key query param), and no valid login session.")

    # Dev mode: no DBAS_API_KEY configured at all -- unchanged no-op behavior
    # for a trusted local machine, same as before user auth existed.
    return supplied


def require_scan_write_access(
    api_key: str = Depends(api_key_header),
    api_key_qs: Optional[str] = Query(None, alias="api_key"),
    dbas_session: Optional[str] = Cookie(default=None),
):
    """
    Same gate as verify_api_key, PLUS a role check for the session path.

    Bug found by review: every scan-mutating route (start/stop a scan,
    import/upload a codebase, suppress a finding) was gated by
    verify_api_key alone, which only asks "does this caller have the
    shared API key, OR a session cookie that merely DECODES (valid
    signature, not expired)?" -- it never checks WHICH role that session
    belongs to, and never re-checks the DB (a deactivated account's
    still-unexpired JWT would also pass). That let a logged-in `viewer`
    account -- documented in core/auth/models.py as "read-only... Cannot
    start/stop scans" -- actually start scans, stop scans, import/upload
    codebases, and suppress findings, identically to admin/analyst. The
    per-user RBAC system (require_role, used correctly by
    core/auth/router.py's team-management routes) was simply never wired
    into these specific endpoints, which predate per-user roles and still
    only had the deployment-level API-key gate.

    An API-key caller is intentionally NOT subject to this role check --
    see core/auth/dependencies.py's own design note: the shared API key
    is a deployment-level secret for automation/CLI callers that have no
    user account at all, and stays exactly as unrestricted as before
    per-user roles existed. Only the user-session path gets the added
    role check, layered on top of (not replacing) verify_api_key's
    existing gate.
    """
    expected_key = os.getenv("DBAS_API_KEY", "")
    supplied = api_key or api_key_qs or ""
    key_valid = bool(expected_key) and hmac.compare_digest(supplied, expected_key)

    if key_valid:
        return supplied

    if dbas_session:
        payload = decode_access_token(dbas_session)
        if payload:
            from core.auth.db import SessionLocal
            from core.auth.models import User
            db = SessionLocal()
            try:
                # Fresh DB lookup, not the stale role claim baked into the
                # JWT at login time -- a role change or deactivation must
                # take effect immediately, same as get_current_user already
                # does for the /api/auth/* and /api/team/* routes.
                user = db.query(User).filter(User.id == payload.get("sub")).first()
                if user and user.is_active and user.role in ("admin", "analyst"):
                    return supplied
                if user and user.is_active:
                    raise HTTPException(
                        status_code=403,
                        detail="This action requires the admin or analyst role; your account is a viewer.")
            finally:
                db.close()

    if expected_key:
        raise HTTPException(
            status_code=403,
            detail="Invalid or missing X-API-Key (header or api_key query param), and no valid login session.")

    # Dev mode: no DBAS_API_KEY configured at all -- unchanged no-op behavior
    # for a trusted local machine, same as before user auth existed.
    return supplied


def is_production_mode() -> bool:
    """True once an operator has configured DBAS_API_KEY, i.e. opted into the
    production hardening path. Used to require an explicit scan_id (instead of
    silently falling back to "the latest scan") so concurrent callers can't see
    or interfere with each other's scans once auth is actually in effect."""
    return bool(os.getenv("DBAS_API_KEY", ""))


# Targets that have actually been scanned through this server, used to stop
# /api/sast/triage from being usable as an arbitrary-directory file-write
# primitive (see server-side hardening below).
scanned_targets: set = set()

# Where uploaded codebase archives (Code Review / SAST scans) are extracted.
# Gitignored -- see .gitignore.
UPLOADS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)
MAX_UPLOAD_BYTES = 150 * 1024 * 1024  # 150MB


@app.post("/api/scan/upload-codebase", dependencies=[Depends(require_scan_write_access)])
@limiter.limit("10/minute")
async def upload_codebase(request: Request, file: UploadFile = File(...)):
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
            for member in zf.infolist():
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

    scanned_targets.add(abs_extract_dir)
    return {"path": extract_dir, "filename": file.filename}


class ImportGithubRepoRequest(BaseModel):
    full_name: str  # "owner/repo"
    branch: str = ""  # empty -> use the repo's default branch


@app.post("/api/scan/import-github-repo", dependencies=[Depends(require_scan_write_access)])
@limiter.limit("10/minute")
async def import_github_repo(request: Request, req: ImportGithubRepoRequest):
    """Downloads a connected GitHub repo and extracts it into the exact
    same server-side directory shape /api/scan/upload-codebase produces,
    so the rest of the Code Review flow (CodebaseScannerModule,
    SCAScannerModule, re-scan-from-history) is identical either way --
    those modules only know how to scan a directory already on disk, they
    don't care whether it arrived via zip upload or a GitHub import."""
    from core.auth.dependencies import get_current_user
    from core.auth.models import GithubConnection
    from core.auth.db import SessionLocal
    import core.github_integration as gh

    db = SessionLocal()
    try:
        dbas_session = request.cookies.get(SESSION_COOKIE_NAME)
        payload = decode_access_token(dbas_session) if dbas_session else None
        if not payload:
            raise HTTPException(status_code=401, detail="Not authenticated.")
        from core.auth.models import User
        user = db.query(User).filter(User.id == payload["sub"]).first()
        if not user or not user.is_active:
            raise HTTPException(status_code=401, detail="Account not found or deactivated.")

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

    abs_extract_dir = os.path.abspath(extract_dir)
    scanned_targets.add(abs_extract_dir)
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
    finally:
        db.close()
    if not conn:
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

    try:
        gh.download_and_extract_repo(installation_token, full_name, head_ref, extract_dir)
    except gh.GithubIntegrationError as e:
        shutil.rmtree(dest_dir, ignore_errors=True)
        try:
            gh.post_pr_comment(installation_token, full_name, pr_number, _format_pr_comment([], scan_failed_reason=str(e)))
        except gh.GithubIntegrationError:
            pass
        return

    scan_id = str(uuid.uuid4())
    scans[scan_id] = ScanState(scan_id=scan_id)
    scans[scan_id].target = extract_dir
    scans[scan_id].operator = f"GitHub PR #{pr_number}"
    scans[scan_id].scope = f"{full_name}@{head_ref}"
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
        history_file = "reports/history_db.json"
        if os.path.exists(history_file):
            with open(history_file, "r") as f:
                history = json.load(f)
            entry = next((h for h in history if h.get("scan_id") == scan_id), None)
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


def get_current_scan_state(scan_id: Optional[str] = None) -> ScanState:
    """Retrieves session-isolated scan state.

    In dev mode (no DBAS_API_KEY configured) this falls back to "the latest
    scan" when scan_id is omitted, for convenience on a trusted single-user
    machine. Once DBAS_API_KEY is set (production mode), that fallback is
    disabled and an explicit, correct scan_id is required — otherwise one
    caller could read or stop a scan that belongs to someone else.
    """
    if scan_id and scan_id in scans:
        return scans[scan_id]
    if scan_id:
        raise HTTPException(status_code=404, detail=f"Unknown scan_id: {scan_id}")
    if is_production_mode():
        raise HTTPException(
            status_code=400,
            detail="scan_id is required when DBAS_API_KEY is configured.")
    if scans:
        latest_id = list(scans.keys())[-1]
        return scans[latest_id]
    return default_scan_state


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
    config = {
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
        await _notify_scan_completed(req.target, scan_id)
    except Exception as e:
        target_state.status = "failed"
        target_state.error = str(e)
        target_state.logs.append(f"[!] Error: {str(e)}")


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
        history_file = "reports/history_db.json"
        if not os.path.exists(history_file):
            return
        with open(history_file, "r") as f:
            history = json.load(f)
        entry = next((h for h in history if h.get("scan_id") == scan_id), None)
        if not entry:
            return
        summary = entry.get("summary") or {}
        risk_rating = summary.get("risk_rating", "INFO")

        from core.auth.models import NotificationIntegration
        from core.auth.db import SessionLocal
        from core import notifications

        dashboard_url = os.getenv("DBAS_FRONTEND_URL", "http://localhost:8443")
        db = SessionLocal()
        try:
            integrations = db.query(NotificationIntegration).filter(NotificationIntegration.active == True).all()  # noqa: E712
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


@app.post("/api/scan/start", dependencies=[Depends(require_scan_write_access)])
@limiter.limit("10/minute")
async def start_scan(request: Request, req: ScanStartRequest, api_key: str = Depends(require_scan_write_access)):
    # Enforce capacity limit to prevent server thread exhaustion
    max_scans = int(os.getenv("DBAS_MAX_SCANS", "3"))
    active_scans = sum(1 for s in scans.values() if s.status == "running")
    if active_scans >= max_scans:
        raise HTTPException(
            status_code=503, detail="Scanner is at maximum concurrent capacity. Please try again later.")

    # Engagement authorization — mirrors cli.py's gate exactly. A local
    # codebase scan (SAST) doesn't touch a network target, same exemption
    # cli.py makes for --sast-update/--sast-ignore.
    authorization = None
    # A CONTAINER scan's target is an image reference (e.g. "nginx:1.25"),
    # not a live network endpoint -- trivy pulls/inspects the image itself,
    # nothing is sent to it. Same exemption as SAST: there's no "target" to
    # get domain-ownership or engagement sign-off for.
    is_codebase_target = req.scan_mode in ("SAST", "CONTAINER") or os.path.isdir(req.target)
    if not is_codebase_target:
        from core.authorization import (
            load_authorization_file, make_self_declared, make_domain_verified,
            check_target_in_scope, AuthorizationError,
        )
        from core.domain_verification import normalize_hostname, is_public_hostname

        target_host = normalize_hostname(req.target)
        if is_public_hostname(target_host):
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
                domain = db.query(Domain).filter(Domain.hostname == target_host).first()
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

    scan_id = str(uuid.uuid4())
    scans[scan_id] = ScanState(scan_id=scan_id)
    scans[scan_id].target = req.target
    scans[scan_id].intelligent_mode = req.intelligent_mode
    scans[scan_id].authorization = authorization
    if os.path.isdir(req.target):
        scanned_targets.add(os.path.abspath(req.target))
    else:
        # A bare URL (DAST) target has no filesystem path to canonicalize --
        # tracked verbatim so the findings-suppression endpoints below can
        # verify a suppression write is for a target this server has
        # actually scanned, the same ownership check SAST triage already
        # does for directory targets.
        scanned_targets.add(req.target)
    task = asyncio.create_task(run_scan_task(req, scan_id))
    scans[scan_id].active_task = task
    return {"message": "Scan started successfully.", "scan_id": scan_id, "status": "running"}


@app.post("/api/scan/stop", dependencies=[Depends(require_scan_write_access)])
def stop_scan(scan_id: Optional[str] = None):
    target_state = get_current_scan_state(scan_id)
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


@app.get("/api/scan/status", dependencies=[Depends(verify_api_key)])
def get_scan_status(scan_id: Optional[str] = None):
    target_state = get_current_scan_state(scan_id)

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


@app.get("/api/scan/logs", dependencies=[Depends(verify_api_key)])
def get_scan_logs(scan_id: Optional[str] = None):
    target_state = get_current_scan_state(scan_id)
    return {"logs": target_state.logs}


@app.get("/api/scan/report/latest", dependencies=[Depends(verify_api_key)])
def get_latest_report(file: Optional[str] = None):
    reports_dir = "reports"
    if not os.path.exists(reports_dir):
        raise HTTPException(
            status_code=404, detail="Reports directory not found")

    if file:
        safe_name = os.path.basename(file)
        target_path = os.path.join(reports_dir, safe_name)
        if os.path.exists(target_path) and safe_name.endswith(".pdf"):
            from fastapi.responses import FileResponse
            return FileResponse(target_path, media_type="application/pdf", headers={"content-disposition": "inline"})

    # Filter to return only vulnerability audit reports (ignore PoC reports)
    pdf_files = [
        os.path.join(reports_dir, f) 
        for f in os.listdir(reports_dir) 
        if f.endswith(".pdf") and f.startswith("dbas_report_") and not f.startswith("dbas_poc_report_")
    ]
    if not pdf_files:
        raise HTTPException(status_code=404, detail="No PDF report file found")

    latest_file = max(pdf_files, key=os.path.getmtime)
    from fastapi.responses import FileResponse
    return FileResponse(latest_file, media_type="application/pdf", headers={"content-disposition": "inline"})


@app.get("/api/scan/report/poc", dependencies=[Depends(verify_api_key)])
def get_poc_report(scan_id: Optional[str] = None):
    """View PoC scripts inline as JSON.

    scan_id was previously accepted by every other /api/scan/* endpoint
    except this one, which always silently fell back to "whichever scan
    last ran" (get_current_scan_state's dev-mode default) regardless of
    which scan_id the caller actually wanted — so viewing an older scan's
    report while a newer one had since run would show the WRONG scan's PoC
    /HTTP evidence data with no indication anything was mismatched.
    """
    target_state = get_current_scan_state(scan_id)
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


@app.get("/api/scan/report/poc/pdf", dependencies=[Depends(verify_api_key)])
def get_poc_pdf_report(file: Optional[str] = None):
    """Download proof-of-concept verification report as structured PDF."""
    reports_dir = "reports"
    if os.path.exists(reports_dir):
        if file:
            safe_name = os.path.basename(file)
            target_path = os.path.join(reports_dir, safe_name)
            if os.path.exists(target_path) and safe_name.endswith(".pdf"):
                from fastapi.responses import FileResponse
                return FileResponse(target_path, media_type="application/pdf", headers={"content-disposition": "inline"})

        poc_files = [
            os.path.join(reports_dir, f) 
            for f in os.listdir(reports_dir) 
            if f.endswith(".pdf") and f.startswith("dbas_poc_report_")
        ]
        if poc_files:
            latest_poc = max(poc_files, key=os.path.getmtime)
            from fastapi.responses import FileResponse
            return FileResponse(latest_poc, media_type="application/pdf", headers={"content-disposition": "inline"})
    
    raise HTTPException(
        status_code=404, detail="No PoC PDF report found. Run a scan first.")


@app.get("/api/scan/report/remediation/pdf", dependencies=[Depends(verify_api_key)])
def get_remediation_pdf_report(file: Optional[str] = None):
    """Download remediation roadmap report as structured PDF."""
    reports_dir = "reports"
    if os.path.exists(reports_dir):
        if file:
            safe_name = os.path.basename(file)
            target_path = os.path.join(reports_dir, safe_name)
            if os.path.exists(target_path) and safe_name.endswith(".pdf"):
                from fastapi.responses import FileResponse
                return FileResponse(target_path, media_type="application/pdf", headers={"content-disposition": "inline"})

        rem_files = [
            os.path.join(reports_dir, f) 
            for f in os.listdir(reports_dir) 
            if f.endswith(".pdf") and f.startswith("dbas_remediation_report_")
        ]
        if rem_files:
            latest_rem = max(rem_files, key=os.path.getmtime)
            from fastapi.responses import FileResponse
            return FileResponse(latest_rem, media_type="application/pdf", headers={"content-disposition": "inline"})
    
    return get_latest_report(file=file)


@app.get("/api/scan/report/remediation", dependencies=[Depends(verify_api_key)])
def get_remediation_report():
    """View remediation roadmap inline as JSON."""
    target_state = get_current_scan_state()
    if not target_state.remediation_data:
        raise HTTPException(
            status_code=404, detail="No remediation data available. Run a scan first.")
    from fastapi.responses import JSONResponse
    return JSONResponse(content=target_state.remediation_data)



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


class SastTriageRequest(BaseModel):
    target: str
    fingerprint: str


class FindingSuppressRequest(BaseModel):
    target: str
    vuln_name: str
    module: str
    severity: str
    status: str = "false_positive"  # or "accepted_risk"
    note: str = ""


class ChatMessage(BaseModel):
    role: str  # "user" | "model"
    text: str


class ChatRequest(BaseModel):
    message: str
    history: List[ChatMessage] = []
    # Optional: ground the assistant in a specific scan's findings.
    scan_id: Optional[str] = None


@app.post("/api/chat", dependencies=[Depends(verify_api_key)])
@limiter.limit("15/minute")
def chat(request: Request, req: ChatRequest):
    from core.ai_chat import ask, AIChatError

    context = None
    if req.scan_id:
        history_file = "reports/history_db.json"
        if os.path.exists(history_file):
            try:
                with open(history_file, "r") as f:
                    history = json.load(f)
                entry = next((h for h in history if h.get("scan_id") == req.scan_id), None)
                if entry:
                    context = {"target": entry.get("target"), "findings": entry.get("findings", [])}
            except Exception:
                pass  # chat still works without scan grounding if history can't be read

    try:
        reply = ask(req.message, history=[h.model_dump() for h in req.history], context=context)
    except AIChatError as e:
        raise HTTPException(status_code=503, detail=str(e))

    return {"reply": reply}


@app.get("/api/scan/history", dependencies=[Depends(verify_api_key)])
def get_scan_history():
    history_file = "reports/history_db.json"
    if not os.path.exists(history_file):
        return []
    try:
        with open(history_file, "r") as f:
            return json.load(f)
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to read history database: {e}")


@app.get("/api/scan/history/{scan_id}", dependencies=[Depends(verify_api_key)])
def get_scan_history_item(scan_id: str):
    history_file = "reports/history_db.json"
    if not os.path.exists(history_file):
        raise HTTPException(status_code=404, detail="Scan history is empty.")
    try:
        with open(history_file, "r") as f:
            history = json.load(f)
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Failed to read history database: {e}")

    # Deliberately outside the try/except above: HTTPException is itself an
    # Exception subclass, so raising the intended 404 here from inside that
    # try block was being caught by its own `except Exception` and
    # re-wrapped into a 500 "Failed to read history database: 404: Scan ID
    # not found in history." — a normal, expected "not found" lookup was
    # reported to the client as an internal server error.
    for item in history:
        if item.get("scan_id") == scan_id:
            return item
    raise HTTPException(status_code=404, detail="Scan ID not found in history.")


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


@app.get("/api/assets", dependencies=[Depends(verify_api_key)])
def get_discovered_assets():
    """Aggregated asset inventory built from every scan's Apex Collector
    (recon/crawl) results -- data Nyxel already collects on every DAST scan
    but never surfaced anywhere beyond feeding it to the other DAST modules.
    Reads each scan's full JSON report off disk (history_db.json itself only
    stores the summarized finding list, not the raw crawl results) and
    de-duplicates by URL, keeping the most recent sighting of each."""
    history_file = "reports/history_db.json"
    if not os.path.exists(history_file):
        return {"assets": []}
    try:
        with open(history_file, "r") as f:
            history = json.load(f)
    except Exception:
        return {"assets": []}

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


@app.get("/api/supply-chain", dependencies=[Depends(verify_api_key)])
def get_supply_chain_findings():
    """Aggregated dependency-vulnerability inventory across every scan's SCA
    Dependency Scanner results. Same pattern as /api/assets: the summarized
    finding list in history_db.json/report["findings"] only carries a name,
    module, and CVSS score per finding -- the scanner's actual per-package
    data (installed/fixed version, manifest path, direct vs. transitive,
    reachability) only exists in each scan's full report["results"] on disk,
    so it's read from there and de-duplicated by (cve, library, manifest
    path), keeping the most recent scan's sighting of each."""
    history_file = "reports/history_db.json"
    if not os.path.exists(history_file):
        return {"dependencies": []}
    try:
        with open(history_file, "r") as f:
            history = json.load(f)
    except Exception:
        return {"dependencies": []}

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
            key = f"{cve}::{library}::{manifest_file}"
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
                "last_seen": last_seen,
            }

    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    deps = sorted(
        deps_by_key.values(),
        key=lambda d: (severity_rank.get(d["severity"], 5), d["library"]),
    )
    return {"dependencies": deps}


@app.post("/api/sast/triage", dependencies=[Depends(require_scan_write_access)])
def sast_triage(req: SastTriageRequest):
    if not os.path.isdir(req.target):
        raise HTTPException(
            status_code=400, detail="Target path is not a valid directory.")

    abs_target = os.path.abspath(req.target)
    # This endpoint writes a JSON file into req.target. Without an allow-list
    # it's an arbitrary-directory file-write primitive for anyone who can
    # reach the API. Only allow directories this server has actually scanned.
    if abs_target not in scanned_targets:
        raise HTTPException(
            status_code=403,
            detail="Target has not been scanned by this server; refusing to write triage state there.")

    triage_file = os.path.join(abs_target, ".dbas_sast_state.json")
    state_data = {"ignored_fingerprints": []}
    if os.path.exists(triage_file):
        try:
            with open(triage_file, "r") as f:
                state_data = json.load(f)
        except Exception:
            pass

    fingerprints = state_data.get("ignored_fingerprints", [])
    if req.fingerprint not in fingerprints:
        fingerprints.append(req.fingerprint)
        state_data["ignored_fingerprints"] = fingerprints
        try:
            with open(triage_file, "w") as f:
                json.dump(state_data, f, indent=4)
            return {"message": "Fingerprint ignored successfully.", "ignored_fingerprints": fingerprints}
        except Exception as e:
            raise HTTPException(
                status_code=500, detail=f"Failed to write triage file: {e}")
    else:
        return {"message": "Fingerprint is already ignored.", "ignored_fingerprints": fingerprints}


def _check_target_was_scanned(target: str):
    """Shared ownership check for the DAST findings-suppression endpoints
    below -- same rationale as sast_triage's own check: without this, the
    suppression store is an arbitrary-write primitive for any target
    string, scanned by this server or not."""
    abs_dir = os.path.abspath(target) if os.path.isdir(target) else target
    if abs_dir not in scanned_targets:
        raise HTTPException(
            status_code=403,
            detail="Target has not been scanned by this server; refusing to write suppression state for it.")


@app.post("/api/findings/suppress", dependencies=[Depends(require_scan_write_access)])
def suppress_finding(req: FindingSuppressRequest):
    """Marks a finding (identified by vuln_name + module + severity, the
    same granularity report_manager.py's own finding grouping uses) as a
    false positive or accepted risk for `target`. Persists across future
    scans of this target -- see core/suppression_store.py."""
    _check_target_was_scanned(req.target)
    if req.status not in ("false_positive", "accepted_risk"):
        raise HTTPException(status_code=400, detail="status must be 'false_positive' or 'accepted_risk'.")
    entry = add_suppression(
        req.target, req.vuln_name, req.module, req.severity,
        status=req.status, note=req.note,
    )
    return {"message": "Finding suppressed for future scans.", "entry": entry}


@app.get("/api/findings/suppressions", dependencies=[Depends(verify_api_key)])
def get_suppressions(target: str):
    """Lists current suppressions for `target`, for the UI to show which
    findings are already dismissed (and let an operator undo one)."""
    _check_target_was_scanned(target)
    return {"target": target, "suppressions": list_suppressions(target)}


@app.delete("/api/findings/suppress/{fingerprint}", dependencies=[Depends(require_scan_write_access)])
def unsuppress_finding(fingerprint: str, target: str):
    """Undo -- a finding marked suppressed by mistake, or a risk the
    business no longer accepts, goes back to being reported on the next
    scan."""
    _check_target_was_scanned(target)
    removed = remove_suppression(target, fingerprint)
    if not removed:
        raise HTTPException(status_code=404, detail="No suppression found for that target/fingerprint.")
    return {"message": "Suppression removed; this finding will be reported again on future scans."}


@app.get("/dashboard", response_class=HTMLResponse)
def get_dashboard():
    html_content = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nyxel SAST Management Dashboard</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0b0f19;
            --sidebar-bg: #0f1524;
            --card-bg: #141c2f;
            --text-main: #f3f4f6;
            --text-muted: #9ca3af;
            --primary: #6366f1;
            --primary-glow: rgba(99, 102, 241, 0.15);
            --accent: #10b981;
            --accent-glow: rgba(16, 185, 129, 0.15);
            --warn: #f59e0b;
            --error: #ef4444;
            --border: #1e293b;
        }
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Outfit', sans-serif;
        }
        body {
            background-color: var(--bg);
            color: var(--text-main);
            display: flex;
            height: 100vh;
            overflow: hidden;
        }
        .sidebar {
            width: 260px;
            background-color: var(--sidebar-bg);
            border-right: 1px solid var(--border);
            display: flex;
            flex-direction: column;
            padding: 24px;
        }
        .logo-section {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 40px;
        }
        .logo-icon {
            width: 32px;
            height: 32px;
            background: linear-gradient(135deg, var(--primary), #a855f7);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            font-size: 18px;
            box-shadow: 0 0 15px var(--primary-glow);
        }
        .logo-text {
            font-weight: 700;
            font-size: 20px;
            letter-spacing: 0.5px;
            background: linear-gradient(135deg, #fff, var(--text-muted));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .nav-menu {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .nav-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 16px;
            border-radius: 10px;
            color: var(--text-muted);
            text-decoration: none;
            font-weight: 500;
            transition: all 0.3s ease;
            cursor: pointer;
        }
        .nav-item:hover, .nav-item.active {
            color: #fff;
            background-color: var(--card-bg);
            box-shadow: inset 3px 0 0 var(--primary);
        }
        .main-content {
            flex: 1;
            display: flex;
            flex-direction: column;
            overflow-y: auto;
            padding: 40px;
        }
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 32px;
        }
        .title-area h1 {
            font-size: 28px;
            font-weight: 700;
            margin-bottom: 6px;
        }
        .title-area p {
            color: var(--text-muted);
            font-size: 14px;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 24px;
            margin-bottom: 32px;
        }
        .stat-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 24px;
            display: flex;
            flex-direction: column;
            gap: 8px;
            position: relative;
            overflow: hidden;
            transition: transform 0.3s ease;
        }
        .stat-card:hover {
            transform: translateY(-4px);
        }
        .stat-label {
            font-size: 14px;
            color: var(--text-muted);
            font-weight: 500;
        }
        .stat-value {
            font-size: 32px;
            font-weight: 700;
        }
        .stat-value.critical { color: var(--error); }
        .stat-value.high { color: var(--warn); }
        .stat-value.medium { color: var(--primary); }
        .stat-value.success { color: var(--accent); }
        
        .panel {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 24px;
            margin-bottom: 32px;
        }
        .panel-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }
        .panel-title {
            font-size: 18px;
            font-weight: 600;
        }
        .data-table-container {
            overflow-x: auto;
        }
        .data-table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }
        .data-table th {
            padding: 12px 16px;
            border-bottom: 1px solid var(--border);
            color: var(--text-muted);
            font-size: 13px;
            font-weight: 600;
            text-transform: uppercase;
        }
        .data-table td {
            padding: 16px;
            border-bottom: 1px solid var(--border);
            font-size: 14px;
        }
        .data-table tr:hover {
            background-color: rgba(255, 255, 255, 0.01);
        }
        .severity-badge {
            display: inline-flex;
            align-items: center;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
        }
        .severity-badge.critical { background: rgba(239, 68, 68, 0.15); color: var(--error); }
        .severity-badge.high { background: rgba(245, 158, 11, 0.15); color: var(--warn); }
        .severity-badge.medium { background: rgba(99, 102, 241, 0.15); color: #818cf8; }
        .severity-badge.low { background: rgba(16, 185, 129, 0.15); color: var(--accent); }
        .severity-badge.info { background: rgba(255, 255, 255, 0.1); color: var(--text-muted); }
        
        .btn {
            background-color: var(--primary);
            color: #fff;
            border: none;
            padding: 10px 20px;
            border-radius: 8px;
            font-weight: 500;
            font-size: 14px;
            cursor: pointer;
            transition: all 0.3s ease;
        }
        .btn:hover {
            opacity: 0.9;
            box-shadow: 0 0 15px var(--primary-glow);
        }
        .btn-outline {
            background: transparent;
            border: 1px solid var(--border);
            color: var(--text-main);
        }
        .btn-outline:hover {
            background-color: var(--border);
        }
        .btn-sm {
            padding: 6px 12px;
            font-size: 12px;
        }
        .modal {
            display: none;
            position: fixed;
            top: 0; left: 0;
            width: 100%; height: 100%;
            background-color: rgba(11, 15, 25, 0.85);
            backdrop-filter: blur(8px);
            align-items: center;
            justify-content: center;
            z-index: 1000;
        }
        .modal-content {
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            width: 850px;
            max-width: 90%;
            max-height: 85vh;
            padding: 32px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.5);
            display: flex;
            flex-direction: column;
            gap: 20px;
            overflow-y: auto;
        }
        .modal-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 16px;
        }
        .modal-title {
            font-size: 20px;
            font-weight: 600;
        }
        .close-btn {
            font-size: 24px;
            cursor: pointer;
            color: var(--text-muted);
            transition: color 0.2s;
        }
        .close-btn:hover {
            color: #fff;
        }
    </style>
</head>
<body>
    <div class="sidebar">
        <div class="logo-section">
            <div class="logo-icon">N</div>
            <div class="logo-text">Nyxel SAST</div>
        </div>
        <div class="nav-menu">
            <div id="nav-history" class="nav-item active" onclick="switchTab('history')">Scan History</div>
            <div id="nav-ignored" class="nav-item" onclick="switchTab('ignored')">Triage Settings</div>
        </div>
    </div>
    
    <div class="main-content">
        <div class="header">
            <div class="title-area">
                <h1 id="view-title">Scan Auditing Center</h1>
                <p id="view-subtitle">Review historical vulnerability analysis runs and configure ignored findings</p>
            </div>
            <button class="btn" onclick="triggerNewScan()">Run New Codebase Scan</button>
        </div>
        
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Audits</div>
                <div class="stat-value" id="stat-total-scans">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Critical Findings</div>
                <div class="stat-value critical" id="stat-critical">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">High Findings</div>
                <div class="stat-value warn" id="stat-high">0</div>
            </div>
            <div class="stat-card">
                <div class="stat-label">Medium & Low</div>
                <div class="stat-value medium" id="stat-medium-low">0</div>
            </div>
        </div>
        
        <!-- Tab 1: Scan History -->
        <div id="tab-history" class="panel">
            <div class="panel-header">
                <div class="panel-title">Historical Scan Pipeline Runs</div>
            </div>
            <div class="data-table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Run Timestamp</th>
                            <th>Target Scope</th>
                            <th>Operator</th>
                            <th>Critical</th>
                            <th>High</th>
                            <th>Medium/Low</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="history-table-body">
                        <!-- Filled by JS -->
                    </tbody>
                </table>
            </div>
        </div>
        
        <!-- Tab 2: Ignored/Triage Settings -->
        <div id="tab-ignored" class="panel" style="display:none;">
            <div class="panel-header">
                <div class="panel-title">Triaged & Ignored Findings</div>
            </div>
            <div class="data-table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Triage Guidelines</th>
                        </tr>
                    </thead>
                    <tbody id="ignored-table-body">
                        <tr>
                            <td style="color:var(--text-muted); line-height: 1.6;">
                                Triaged and ignored findings are written inside each project's codebase root folder in the <code>.dbas_sast_state.json</code> file.
                                <br><br>
                                To exclude false-positives or accepted risks, copy a finding fingerprint from the Run details view, or run:
                                <br>
                                <code style="display:block; background:#1b243b; padding:12px; border-radius:8px; margin-top:8px; color:#818cf8;">python DBAS_Engine/cli.py --target [codebase_path] --sast-ignore [fingerprint]</code>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    
    <!-- Run Modal -->
    <div id="run-modal" class="modal" onclick="closeModal(event)">
        <div class="modal-content" onclick="event.stopPropagation()">
            <div class="modal-header">
                <div class="modal-title" id="modal-title">Scan Run Details</div>
                <span class="close-btn" onclick="hideModal()">&times;</span>
            </div>
            <div class="data-table-container">
                <table class="data-table">
                    <thead>
                        <tr>
                            <th>Finding</th>
                            <th>Severity</th>
                            <th>Category</th>
                            <th>Details</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="modal-table-body">
                        <!-- Filled by JS -->
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    
    <script>
        let scanHistory = [];
        
        async function fetchHistory() {
            try {
                const r = await fetch('/api/scan/history');
                scanHistory = await r.json();
                
                // Calculate metrics
                document.getElementById('stat-total-scans').innerText = scanHistory.length;
                let critical = 0, high = 0, medLow = 0;
                scanHistory.forEach(s => {
                    (s.findings || []).forEach(f => {
                        const sev = f.severity.toUpperCase();
                        if (sev === 'CRITICAL') critical++;
                        else if (sev === 'HIGH') high++;
                        else medLow++;
                    });
                });
                document.getElementById('stat-critical').innerText = critical;
                document.getElementById('stat-high').innerText = high;
                document.getElementById('stat-medium-low').innerText = medLow;
                
                renderHistory();
            } catch(e) {
                console.error(e);
            }
        }
        
        function renderHistory() {
            const tbody = document.getElementById('history-table-body');
            tbody.innerHTML = '';
            if (scanHistory.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color:var(--text-muted); padding:24px;">No scan runs recorded. Run scans via the CLI or click the scan button above.</td></tr>';
                return;
            }
            scanHistory.forEach(s => {
                let crit = 0, high = 0, medLow = 0;
                (s.findings || []).forEach(f => {
                    const sev = f.severity.toUpperCase();
                    if (sev === 'CRITICAL') crit++;
                    else if (sev === 'HIGH') high++;
                    else medLow++;
                });
                
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td>\${s.timestamp}</td>
                    <td><code style="background:#1e293b; padding:2px 6px; border-radius:4px;">\${s.target}</code></td>
                    <td>\${s.operator}</td>
                    <td><span class="severity-badge critical">\${crit}</span></td>
                    <td><span class="severity-badge high">\${high}</span></td>
                    <td><span class="severity-badge medium">\${medLow}</span></td>
                    <td><button class="btn btn-outline btn-sm" onclick="showRunDetails('\${s.scan_id}')">View Details</button></td>
                `;
                tbody.appendChild(tr);
            });
        }
        
        function showRunDetails(scanId) {
            const s = scanHistory.find(item => item.scan_id === scanId);
            if (!s) return;
            
            document.getElementById('modal-title').innerText = `Scan Run Details - \${s.timestamp}`;
            const tbody = document.getElementById('modal-table-body');
            tbody.innerHTML = '';
            
            if (!s.findings || s.findings.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:24px;">No findings reported. Codebase is secure!</td></tr>';
            } else {
                s.findings.forEach(f => {
                    const tr = document.createElement('tr');
                    // Fingerprint placeholder for frontend triage
                    const fingerprint = btoa(f.name + ":" + f.severity).slice(0, 16).toLowerCase();
                    tr.innerHTML = `
                        <td><strong>\${f.name}</strong></td>
                        <td><span class="severity-badge \${f.severity.toLowerCase()}">\text{\${f.severity}}</span></td>
                        <td>\${f.module}</td>
                        <td>
                            <div style="font-size:12px; color:var(--text-muted); max-width:320px; overflow:hidden; text-overflow:ellipsis;">\&bull; CWE/CVE: \${f.cwe || 'N/A'}<br>\&bull; \${f.description}</div>
                        </td>
                        <td>
                            <button class="btn btn-outline btn-sm" onclick="ignoreFinding('\${s.target}', '\${fingerprint}')">Triage Ignore</button>
                        </td>
                    `;
                    tbody.appendChild(tr);
                });
            }
            document.getElementById('run-modal').style.display = 'flex';
        }
        
        async function ignoreFinding(target, fingerprint) {
            if(!confirm('Are you sure you want to ignore this finding fingerprint? It will be skipped in future codebase scans.')) return;
            try {
                const r = await fetch('/api/sast/triage', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ target: target, fingerprint: fingerprint })
                });
                if(r.ok) {
                    alert('Fingerprint triaged successfully.');
                    hideModal();
                    fetchHistory();
                } else {
                    const res = await r.json();
                    alert('Triage failed: ' + res.detail);
                }
            } catch(e) {
                alert('Triage post request error: ' + e);
            }
        }
        
        function hideModal() {
            document.getElementById('run-modal').style.display = 'none';
        }
        
        function closeModal(e) {
            if (e.target === document.getElementById('run-modal')) hideModal();
        }
        
        function switchTab(tab) {
            document.getElementById('nav-history').classList.remove('active');
            document.getElementById('nav-ignored').classList.remove('active');
            
            document.getElementById('tab-history').style.display = 'none';
            document.getElementById('tab-ignored').style.display = 'none';
            
            if (tab === 'history') {
                document.getElementById('nav-history').classList.add('active');
                document.getElementById('tab-history').style.display = 'block';
                document.getElementById('view-title').innerText = 'Scan Auditing Center';
            } else {
                document.getElementById('nav-ignored').classList.add('active');
                document.getElementById('tab-ignored').style.display = 'block';
                document.getElementById('view-title').innerText = 'Triage Settings';
            }
        }
        
        function triggerNewScan() {
            const target = prompt("Enter codebase absolute directory path to scan:", "/Users/James/Downloads/Nyxel_2");
            if (!target) return;
            fetch('/api/scan/start', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ target: target, modules: ["all"] })
            }).then(r => {
                if(r.ok) {
                    alert('Scan task started in background successfully. Check status telemetry.');
                    setTimeout(fetchHistory, 3000);
                } else {
                    alert('Scan start failed.');
                }
            });
        }
        
        window.onload = fetchHistory;
    </script>
</body>
</html>"""
    return HTMLResponse(content=html_content, status_code=200)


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
