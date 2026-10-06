"""
Append-only, hash-chained audit trail for Nyxel scans.

Every scan writes a "scan_started" line and (on successful completion) a
"scan_completed" line to <repo>/audit_log/audit.jsonl, correlated by
scan_id. Intentionally simple -- no database, no external service. The
property that actually matters for a VAPT tool is "there is a durable,
tamper-evident record of what ran against what, under what authorization" --
a real client engagement can point at this file (or a filtered view of it)
as evidence of what was and wasn't run.

Hash-chaining, honestly scoped: each entry embeds a SHA-256 hash of the
previous entry's content. This means deleting or editing a past line breaks
the chain from that point forward -- verify_audit_log() below detects
exactly that. It does NOT mean the log cannot be tampered with by someone
with full filesystem access and the willingness to rewrite the entire file
consistently (there's no external anchor, signature, or write-once storage
here) -- that would need a remote/immutable log sink, which is a real
future improvement, not something this lightweight local file can promise.
What this chain buys you: an operator can no longer quietly delete or edit
ONE old entry (e.g. to hide a scan that went out of scope) without it being
detectable by anyone who runs verify_audit_log() -- a silent partial edit is
the realistic tampering scenario this defends against.

Best-effort: a failure to write the audit log never aborts a scan, mirroring
how the rest of the codebase treats other non-critical side effects (e.g.
the tech-stack cache in remediation_db.py).
"""
import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone

try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:
    # Windows has no fcntl -- the in-process threading.Lock below still
    # protects against concurrent threads in one process, it just can't
    # protect against two separate OS processes racing on the file.
    _HAS_FCNTL = False

_AUDIT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "audit_log")
_AUDIT_FILE = os.path.join(_AUDIT_DIR, "audit.jsonl")
_LOCK_FILE = os.path.join(_AUDIT_DIR, ".audit.lock")
_GENESIS_HASH = "0" * 64

# Guards read-then-append-then-write-state within THIS process so two
# concurrent scans/threads here can't both read the same prev_hash and
# each think they're extending the chain, which would corrupt it. This
# alone is not enough: running two scans at once means two separate CLI
# processes, each with its own _CHAIN_LOCK, so an OS-level file lock
# (below) is also needed to serialize across processes, not just threads.
_CHAIN_LOCK = threading.Lock()


def _canonical(entry: dict) -> str:
    """Deterministic serialization for hashing -- sorted keys, no
    whitespace variance, so the same logical entry always hashes the same
    way regardless of dict insertion order."""
    return json.dumps(entry, sort_keys=True, default=str)


def _read_last_hash() -> str:
    if not os.path.exists(_AUDIT_FILE):
        return _GENESIS_HASH
    last_hash = _GENESIS_HASH
    try:
        with open(_AUDIT_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except Exception:
                    continue
                last_hash = entry.get("entry_hash", last_hash)
    except Exception:
        pass
    return last_hash


def _append(entry: dict):
    try:
        os.makedirs(_AUDIT_DIR, exist_ok=True)
        with _CHAIN_LOCK:
            # Cross-process exclusive lock for the read-prev_hash +
            # write-entry critical section. Without this, two Nyxel
            # processes scanning concurrently could both read the same
            # prev_hash and each append an entry chained from it,
            # silently corrupting the tamper-evident chain (and making
            # verify_audit_log() misreport a benign race as tampering).
            lock_fh = open(_LOCK_FILE, "a+")
            try:
                if _HAS_FCNTL:
                    fcntl.flock(lock_fh, fcntl.LOCK_EX)
                entry["logged_at_utc"] = datetime.now(timezone.utc).isoformat()
                prev_hash = _read_last_hash()
                entry["prev_hash"] = prev_hash
                # Hash covers everything except the hash field itself.
                entry["entry_hash"] = hashlib.sha256(
                    (prev_hash + _canonical(entry)).encode("utf-8")
                ).hexdigest()
                with open(_AUDIT_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, default=str) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                if _HAS_FCNTL:
                    fcntl.flock(lock_fh, fcntl.LOCK_UN)
                lock_fh.close()
    except Exception as e:
        print(f"[!] Warning: could not write to audit log ({_AUDIT_FILE}): {e}")


def log_scan_started(target: str, operator: str, authorization, modules_requested: list) -> str:
    scan_id = uuid.uuid4().hex
    _append({
        "event": "scan_started",
        "scan_id": scan_id,
        "target": target,
        "operator": operator,
        "authorization": authorization.to_dict() if authorization else None,
        "modules_requested": modules_requested,
    })
    return scan_id


def log_scan_completed(scan_id: str, duration_seconds, modules_run: list,
                        modules_skipped: list, report_paths: dict, finding_counts: dict = None):
    _append({
        "event": "scan_completed",
        "scan_id": scan_id,
        "duration_seconds": duration_seconds,
        "modules_run": modules_run,
        "modules_skipped": modules_skipped,
        "report_paths": report_paths,
        "finding_counts": finding_counts or {},
    })


def log_scan_failed(scan_id: str, error: str):
    _append({
        "event": "scan_failed",
        "scan_id": scan_id,
        "error": error,
    })


def verify_audit_log(path: str = None):
    """
    Walks the audit log and confirms the hash chain is unbroken. Returns
    (ok: bool, details: list[str]). Call this from a CLI flag or ad-hoc
    script when you need to demonstrate the log hasn't been edited after
    the fact -- e.g. for a client asking for evidence of engagement scope.
    """
    path = path or _AUDIT_FILE
    if not os.path.exists(path):
        return True, ["Audit log does not exist yet (nothing to verify)."]

    problems = []
    expected_prev = _GENESIS_HASH
    line_no = 0
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line_no += 1
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except Exception as e:
                problems.append(f"Line {line_no}: could not parse as JSON ({e}).")
                continue

            stored_hash = entry.get("entry_hash")
            stored_prev = entry.get("prev_hash")
            if stored_prev != expected_prev:
                problems.append(
                    f"Line {line_no}: prev_hash mismatch -- expected {expected_prev[:12]}..., "
                    f"found {str(stored_prev)[:12]}.... A prior entry was likely edited, "
                    f"reordered, or removed."
                )

            recomputed_input = dict(entry)
            recomputed_input.pop("entry_hash", None)
            recomputed = hashlib.sha256(
                (str(stored_prev) + _canonical(recomputed_input)).encode("utf-8")
            ).hexdigest()
            if recomputed != stored_hash:
                problems.append(f"Line {line_no}: entry_hash does not match its own content -- this entry was edited after being written.")

            expected_prev = stored_hash or expected_prev

    return (len(problems) == 0), (problems or [f"Chain verified OK across {line_no} entries."])
