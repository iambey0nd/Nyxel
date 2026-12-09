"""
False-Positive Triage Store for Nyxel.

Lets an operator mark a specific finding (by its stable fingerprint) as a
false positive or an accepted risk, and have that suppression persist
across future scans of the SAME target -- without this, every rescan
re-reports the exact same noise an operator already reviewed and
dismissed, which is the kind of gap that makes a tool look unfinished to
anyone evaluating it seriously.

File-based, like history_db.json and the SAST triage state
(.dbas_sast_state.json) already are in this codebase -- core/auth/db.py's
own docstring explains why scan data stays file-based while the real
Postgres DB is reserved for relational account state (users, domains,
integrations); a suppression list is scan data, keyed by target, so it
follows that same existing convention rather than introducing a DB table
against it. Unlike the SAST triage file (which lives inside the scanned
CODEBASE directory, since that always exists for a filesystem target),
this store has to live in Nyxel's own reports/ directory, because a DAST
target is a bare URL with nowhere on disk to write a sidecar file at all.

Fingerprint granularity deliberately matches report_manager.py's own
finding-grouping key (vuln_name, module, severity) -- that's the finest
granularity a finding actually has in the rendered report (per-instance
URL/parameter detail is kept in the separate proof_of_concepts section,
not in a "finding"), so suppressing "this finding" can only mean
suppressing that group for this target, not a narrower slice the UI
doesn't expose anyway.
"""

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Optional

_STORE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports", "suppressions.json")
_LOCK = threading.Lock()


def compute_fingerprint(target: str, vuln_name: str, module: str, severity: str) -> str:
    """Stable identity for a finding GROUP (same vuln_name/module/severity
    on the same target), independent of timestamp/scan_id -- so the same
    underlying issue gets the same fingerprint on every rescan."""
    sev_key = severity.lower() if isinstance(severity, str) else "info"
    hash_input = f"{target}|{vuln_name}|{module}|{sev_key}"
    return hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:16]


def _load_store() -> dict:
    if not os.path.exists(_STORE_PATH):
        return {}
    try:
        with open(_STORE_PATH, "r") as f:
            return json.load(f)
    except Exception:
        # A corrupted store file shouldn't take down scanning/reporting --
        # treat it as empty rather than raising, the same fail-open
        # posture history_db.json's own load path already uses.
        return {}


def _save_store(store: dict) -> None:
    os.makedirs(os.path.dirname(_STORE_PATH), exist_ok=True)
    with open(_STORE_PATH, "w") as f:
        json.dump(store, f, indent=2)


def _key(target: str, workspace_id: Optional[str]) -> str:
    """Store key. Suppressions belong to a workspace: one customer
    dismissing a finding must not hide it from another customer scanning
    the same target. Callers with no workspace (the CLI) use the bare
    target, as before workspaces existed."""
    return f"ws:{workspace_id}|{target}" if workspace_id else target


def migrate_unscoped(default_workspace_id: str) -> int:
    """Moves suppressions recorded before workspaces existed into the
    default workspace. Run at server startup."""
    with _LOCK:
        store = _load_store()
        legacy = [k for k in store if not k.startswith("ws:")]
        for target in legacy:
            entries = store.pop(target)
            merged = store.setdefault(_key(target, default_workspace_id), [])
            have = {e.get("fingerprint") for e in merged}
            merged.extend(e for e in entries if e.get("fingerprint") not in have)
        if legacy:
            _save_store(store)
        return len(legacy)


def load_suppressed_fingerprints(target: str, workspace_id: Optional[str] = None) -> set:
    """Fingerprint set for `target` -- what report_manager.py checks
    against while compiling a fresh scan's findings."""
    store = _load_store()
    entries = store.get(_key(target, workspace_id), [])
    return {e["fingerprint"] for e in entries}


def list_suppressions(target: str, workspace_id: Optional[str] = None) -> list:
    store = _load_store()
    return store.get(_key(target, workspace_id), [])


def add_suppression(target: str, vuln_name: str, module: str, severity: str,
                     status: str = "false_positive", note: Optional[str] = None,
                     created_by: Optional[str] = None, workspace_id: Optional[str] = None) -> dict:
    """Records a suppression. `status` is "false_positive" or
    "accepted_risk" -- both hide the finding from future scans the same
    way, but kept as distinct labels since they mean different things to
    an auditor (one says the finding is wrong, the other says it's real
    but the business has chosen to live with it)."""
    fingerprint = compute_fingerprint(target, vuln_name, module, severity)
    entry = {
        "fingerprint": fingerprint,
        "vuln_name": vuln_name,
        "module": module,
        "severity": severity,
        "status": status,
        "note": note or "",
        "created_by": created_by,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    with _LOCK:
        store = _load_store()
        entries = store.setdefault(_key(target, workspace_id), [])
        # Replace any existing entry for this exact fingerprint rather than
        # accumulating duplicates if the same finding is re-suppressed
        # (e.g. updating the note or flipping false_positive <-> accepted_risk).
        entries[:] = [e for e in entries if e.get("fingerprint") != fingerprint]
        entries.append(entry)
        _save_store(store)
    return entry


def remove_suppression(target: str, fingerprint: str, workspace_id: Optional[str] = None) -> bool:
    """Undo -- returns True if a matching entry was actually removed."""
    key = _key(target, workspace_id)
    with _LOCK:
        store = _load_store()
        entries = store.get(key, [])
        remaining = [e for e in entries if e.get("fingerprint") != fingerprint]
        if len(remaining) == len(entries):
            return False
        store[key] = remaining
        _save_store(store)
        return True
