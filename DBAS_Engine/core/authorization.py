"""
Minimal engagement authorization & scope-enforcement layer for Nyxel.

Nyxel is an authorized VAPT tool: every real scan should be traceable to an
explicit authorization for that specific target's scope. This module does
NOT implement cryptographic signing/PKI (that's a separate, heavier project
if it's ever actually needed) — it implements the two things that stop the
most common real-world mistakes: accidentally running a scan against a
target that isn't in an engagement's written scope, and having no record of
who authorized the scan and against what boundaries.

Two supported modes, both normalize to an AuthorizationRecord:

  1. File-based (--authorization <path.json>): a structured engagement
     record with an explicit target scope list and a validity window.
     This is the mode to use for real client engagements — see
     config/authorization.example.json for the expected format. Every file-based authorization MUST be signed before use (sign it with `python3 cli.py --sign-authorization <path.json>`, which computes an HMAC-SHA256 over the file's content using a local signing key at config/.authorization_signing_key, generated on first use). This catches accidental or casual edits to a scope/date after signing -- it is NOT protection against a determined attacker with filesystem access to both the authorization file and the signing key; that would need real key management (HSM/KMS, a CI secret store), which is outside what a local file can promise.

  2. Self-declared (--confirm-authorized "<why you're authorized>"): for
     the operator's own ad-hoc/dev testing against infrastructure they
     personally own or have standing permission for. No scope list is
     enforced in this mode (there's nothing written down to check against)
     — it exists purely so every scan still produces an audit trail of who
     claimed authorization and why, instead of silently assuming it.

cli.py refuses to build the engine at all if neither mode is supplied —
see the authorization check near the top of main().
"""
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse


class AuthorizationError(Exception):
    """Raised when a scan is not authorized to proceed against its target."""
    pass


@dataclass
class AuthorizationRecord:
    mode: str                     # "file" or "self-declared"
    authorized_by: str
    engagement_id: str
    target_scope: List[str] = field(default_factory=list)  # meaningful only for mode == "file"
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    notes: str = ""

    def to_dict(self):
        return {
            "mode": self.mode,
            "authorized_by": self.authorized_by,
            "engagement_id": self.engagement_id,
            "target_scope": self.target_scope,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "notes": self.notes,
        }


_SIGNING_KEY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", ".authorization_signing_key"
)


def _get_or_create_signing_key() -> bytes:
    if os.path.exists(_SIGNING_KEY_PATH):
        with open(_SIGNING_KEY_PATH, "rb") as f:
            key = f.read().strip()
        if key:
            return key
    key_hex = secrets.token_bytes(32).hex().encode("ascii")
    os.makedirs(os.path.dirname(_SIGNING_KEY_PATH), exist_ok=True)
    with open(_SIGNING_KEY_PATH, "wb") as f:
        f.write(key_hex)
    try:
        os.chmod(_SIGNING_KEY_PATH, 0o600)
    except OSError:
        pass
    return key_hex


def _canonical_signable_fields(data: dict) -> str:
    """The exact fields a signature covers, in a deterministic order --
    signing must exclude the "signature" field itself (it doesn't exist yet
    at signing time, and verification recomputes over everything else)."""
    fields = {k: v for k, v in data.items() if k not in ("signature", "_comment")}
    return json.dumps(fields, sort_keys=True)


def sign_authorization_file(path: str) -> str:
    """Computes and writes an HMAC-SHA256 signature into the authorization
    file at `path`, covering every field except "signature" and "_comment"
    (the latter is a documentation-only field in the example file). Returns
    the signature hex string. Overwrites any existing signature -- re-run
    this after any legitimate edit to the file."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    key = _get_or_create_signing_key()
    signature = hmac.new(key, _canonical_signable_fields(data).encode("utf-8"), hashlib.sha256).hexdigest()
    data["signature"] = signature
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return signature


def _verify_signature(path: str, data: dict):
    signature = data.get("signature")
    if not signature:
        raise AuthorizationError(
            f"Authorization file '{path}' is not signed. Sign it with: "
            f"python3 cli.py --sign-authorization {path}"
        )
    key = _get_or_create_signing_key()
    expected = hmac.new(key, _canonical_signable_fields(data).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise AuthorizationError(
            f"Authorization file '{path}' failed signature verification -- its content "
            f"was edited after it was signed. Re-sign it (if the edit was intentional and "
            f"authorized) with: python3 cli.py --sign-authorization {path}"
        )


def _parse_iso(value: str, field_name: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        raise AuthorizationError(
            f"Authorization field '{field_name}' is not a valid ISO-8601 date/time: '{value}'"
        )


def _check_validity_window(record: "AuthorizationRecord"):
    now = datetime.now(timezone.utc)
    valid_from = _parse_iso(record.valid_from, "valid_from")
    valid_until = _parse_iso(record.valid_until, "valid_until")
    if now < valid_from:
        raise AuthorizationError(
            f"Authorization '{record.engagement_id}' is not yet in effect "
            f"(valid from {record.valid_from}, current time {now.isoformat()})."
        )
    if now > valid_until:
        raise AuthorizationError(
            f"Authorization '{record.engagement_id}' expired on {record.valid_until} "
            f"(current time {now.isoformat()}). Renew the authorization before scanning."
        )


def load_authorization_file(path: str) -> AuthorizationRecord:
    if not os.path.exists(path):
        raise AuthorizationError(f"Authorization file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        raise AuthorizationError(f"Could not parse authorization file '{path}': {e}")

    required = ["authorized_by", "engagement_id", "target_scope", "valid_from", "valid_until"]
    missing = [k for k in required if not data.get(k)]
    if missing:
        raise AuthorizationError(
            f"Authorization file '{path}' is missing required field(s): {', '.join(missing)}. "
            f"See config/authorization.example.json for the expected format."
        )
    if not isinstance(data["target_scope"], list) or not data["target_scope"]:
        raise AuthorizationError(f"Authorization file '{path}': 'target_scope' must be a non-empty list.")

    _verify_signature(path, data)

    record = AuthorizationRecord(
        mode="file",
        authorized_by=data["authorized_by"],
        engagement_id=data["engagement_id"],
        target_scope=data["target_scope"],
        valid_from=data["valid_from"],
        valid_until=data["valid_until"],
        notes=data.get("notes", ""),
    )
    _check_validity_window(record)
    return record


def make_self_declared(authorized_by: str, statement: str) -> AuthorizationRecord:
    return AuthorizationRecord(
        mode="self-declared",
        authorized_by=authorized_by,
        engagement_id="self-declared",
        target_scope=[],
        valid_from=None,
        valid_until=None,
        notes=statement,
    )


def make_domain_verified(authorized_by: str, hostname: str, method: str, verified_at: str) -> AuthorizationRecord:
    """
    For a target whose hostname has technical ownership proof on file (see
    core/domain_verification.py) rather than a free-text claim or a signed
    file -- this is Nyxel's strongest authorization mode, since it's the
    only one that actually touches the target to confirm control of it.
    """
    return AuthorizationRecord(
        mode="domain-verified",
        authorized_by=authorized_by,
        engagement_id=f"domain-verified:{hostname}",
        target_scope=[hostname],
        valid_from=None,
        valid_until=None,
        notes=f"Ownership of '{hostname}' verified via {method} on {verified_at}.",
    )


def _host_matches_scope_entry(host: str, entry: str) -> bool:
    host = host.lower().strip()
    entry = entry.strip()

    # IP / CIDR scope entry (e.g. "10.0.0.0/24" or "203.0.113.5")
    try:
        network = ipaddress.ip_network(entry, strict=False)
        try:
            return ipaddress.ip_address(host) in network
        except ValueError:
            return False
    except ValueError:
        pass  # not an IP/CIDR entry — fall through to hostname matching

    entry_l = entry.lower()
    if entry_l.startswith("*."):
        return host == entry_l[2:] or host.endswith(entry_l[1:])
    return host == entry_l


def check_target_in_scope(target: str, record: AuthorizationRecord) -> None:
    """Raises AuthorizationError if `target` is not covered by `record`'s
    scope. No-op for self-declared authorization (nothing written down to
    check against — that's the tradeoff of skipping the structured file)."""
    if record.mode == "self-declared":
        return

    parsed = urlparse(target if "://" in target else f"//{target}")
    host = parsed.hostname or target

    if not any(_host_matches_scope_entry(host, entry) for entry in record.target_scope):
        raise AuthorizationError(
            f"Target host '{host}' is not covered by authorization "
            f"'{record.engagement_id}' scope: {record.target_scope}. "
            f"Refusing to scan infrastructure outside the written scope."
        )
