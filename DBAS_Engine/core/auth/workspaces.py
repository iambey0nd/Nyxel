"""
Workspace (tenant) helpers shared by the auth routers and server.py.

Every request that touches customer data resolves to a Principal: who is
acting (a user, or the deployment API key) and which workspace they act in.
The API key is the operator's automation credential and acts in the
default (oldest) workspace -- the original team's in self-hosted mode, the
operator's own in SaaS mode.
"""
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from .models import EmailToken, ScanRecord, User, Workspace

HISTORY_FILE = "reports/history_db.json"


@dataclass
class Principal:
    workspace_id: str
    user: Optional[User] = None  # None for API-key callers
    role: str = "admin"

    @property
    def user_id(self) -> Optional[str]:
        return self.user.id if self.user else None

    @property
    def can_write(self) -> bool:
        return self.role in ("admin", "analyst")


def default_workspace_id(db: Session) -> Optional[str]:
    ws = db.query(Workspace).order_by(Workspace.created_at).first()
    return ws.id if ws else None


def create_workspace(db: Session, name: str) -> Workspace:
    ws = Workspace(name=(name or "").strip()[:80] or "My workspace")
    db.add(ws)
    db.flush()
    return ws


# ── Scanner allowlist header ───────────────────────────────────────────────

SCAN_HEADER_NAME = "X-Nyxel-Scan"


def scan_header_secret(db: Session, workspace_id: str, rotate: bool = False) -> str:
    """The workspace's scanner-header value, created on first use."""
    ws = db.get(Workspace, workspace_id)
    if ws is None:
        raise ValueError("unknown workspace")
    if rotate or not ws.scan_header_secret:
        ws.scan_header_secret = "nyx_" + secrets.token_urlsafe(24)
        db.commit()
    return ws.scan_header_secret


# ── One-time email tokens ──────────────────────────────────────────────────

def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_email_token(db: Session, user: User, purpose: str, ttl: timedelta) -> str:
    """Creates a token and returns the plaintext (only its hash is stored).
    Any earlier unused token for the same purpose is invalidated, so only
    the most recent link works."""
    now = datetime.now(timezone.utc)
    db.query(EmailToken).filter(
        EmailToken.user_id == user.id, EmailToken.purpose == purpose, EmailToken.used_at.is_(None)
    ).update({EmailToken.used_at: now})
    token = secrets.token_urlsafe(32)
    db.add(EmailToken(user_id=user.id, purpose=purpose, token_hash=_hash_token(token), expires_at=now + ttl))
    db.flush()
    return token


def consume_email_token(db: Session, token: str, purpose: str) -> Optional[User]:
    """The user a valid, unused, unexpired token belongs to (marking it
    used), or None."""
    if not token:
        return None
    row = db.query(EmailToken).filter(
        EmailToken.token_hash == _hash_token(token), EmailToken.purpose == purpose
    ).first()
    if not row or row.used_at is not None:
        return None
    expires_at = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) >= expires_at:
        return None
    row.used_at = datetime.now(timezone.utc)
    return db.get(User, row.user_id)


# ── Scan ownership ─────────────────────────────────────────────────────────

def _read_history_file() -> list:
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r") as f:
            # Older versions wrote "SQ Li Scanner"; fix it up for display.
            return json.loads(f.read().replace('"SQ Li Scanner"', '"SQLi Scanner"'))
    except (OSError, ValueError):
        return []


def _scan_type_of(entry: dict) -> str:
    modules = entry.get("modules_run") or []
    if any(m in ("Codebase Scanner", "SCA Scanner") for m in modules):
        return "SAST"
    if "Network Scanner" in modules:
        return "NETWORK"
    return "DAST"


def record_scan(db: Session, scan_id: str, workspace_id: str, created_by_id: Optional[str],
                scan_type: Optional[str] = None) -> Optional[ScanRecord]:
    """Copies a finished scan's history entry into scan_records under its
    workspace. Returns None if report_manager never wrote an entry (the
    scan failed before reporting)."""
    entry = next((h for h in _read_history_file() if h.get("scan_id") == scan_id), None)
    if entry is None:
        return None
    record = db.get(ScanRecord, scan_id)
    if record is None:
        record = ScanRecord(scan_id=scan_id, workspace_id=workspace_id)
        db.add(record)
    record.workspace_id = workspace_id
    record.created_by_id = created_by_id
    record.scan_type = scan_type or _scan_type_of(entry)
    record.target = entry.get("target")
    record.entry = entry
    db.commit()
    return record


def import_unowned_history(db: Session) -> int:
    """Gives every history_db.json entry with no scan_records row (scans
    from before workspaces existed, and CLI scans) to the default
    workspace. Run at startup."""
    ws_id = default_workspace_id(db)
    if not ws_id:
        return 0
    known = {sid for (sid,) in db.query(ScanRecord.scan_id).all()}
    added = 0
    for entry in _read_history_file():
        sid = entry.get("scan_id")
        if not sid or sid in known:
            continue
        known.add(sid)
        db.add(ScanRecord(
            scan_id=sid, workspace_id=ws_id, scan_type=_scan_type_of(entry),
            target=entry.get("target"), entry=entry,
        ))
        added += 1
    if added:
        db.commit()
    return added


def workspace_history(db: Session, workspace_id: str) -> list:
    """The workspace's scan history entries, oldest first (the order
    history_db.json has always had)."""
    rows = db.query(ScanRecord).filter(ScanRecord.workspace_id == workspace_id).all()
    entries = [r.entry for r in rows]
    entries.sort(key=lambda e: e.get("timestamp", ""))
    return entries


REPORT_FIELDS = ("report_pdf", "poc_pdf", "remediation_pdf")


def workspace_report_files(db: Session, workspace_id: str) -> set:
    """Every report file name (PDF and its JSON twin) the workspace owns."""
    names = set()
    for entry in workspace_history(db, workspace_id):
        for field in REPORT_FIELDS:
            name = entry.get(field)
            if name:
                names.add(name)
                names.add(name.replace(".pdf", ".json"))
    return names
